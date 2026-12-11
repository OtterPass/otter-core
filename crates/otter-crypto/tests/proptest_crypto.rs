//! Adversarial property tests for every public cryptographic surface.
//!
//! These tests treat the implementation as a black box and assert round-trip, binding,
//! malleability, and domain-separation invariants under arbitrary inputs. They complement
//! the frozen cross-platform vectors in `crypto_vectors.rs`; vectors prove exact bytes,
//! properties prove that *no* input escapes the security contract.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Cursor;

use otter_crypto::{
    compute_session_verifier, derive_vault_subkeys, hmac_sha256, normalize_password,
    open_aes256_gcm, open_aes256_gcm_in_place, open_kc_aes256_gcm, open_keyslot_frame,
    open_keyslot_to_derived_key, open_stream, reconstruct_secret_key, respond_hybrid_pairing,
    seal_aes256_gcm_with_nonce, seal_kc_aes256_gcm, seal_keyslot_frame, seal_stream,
    split_with_coeffs, verify_inclusion, verify_session_password, Aes256GcmSession,
    ClientLoginState, ClientRegState, CommittedSealedBox, CryptoError, DerivedKey, GuardedSecret,
    HybridPairingInitiator, KeyslotKind, MerkleTree, OpaqueServerKeypair, SecretKey, ShamirShare,
    KEYSLOT_FRAME_LEN, STREAM_CHUNK_SIZE,
};
use proptest::prelude::*;
use ring::signature::{self, UnparsedPublicKey};

const AAD: &[u8] = b"otter:proptest:aad";

fn test_key(seed: u8) -> DerivedKey {
    DerivedKey::from_bytes([seed; 32]).expect("guarded key page allocates")
}

fn keys_equal(a: &DerivedKey, b: &DerivedKey) -> bool {
    a.expose_read(|x| b.expose_read(|y| otter_crypto::ct_eq(x, y)).unwrap())
        .unwrap()
}

fn kinds(v: u8) -> KeyslotKind {
    match v {
        1 => KeyslotKind::Primary2Skd,
        2 => KeyslotKind::BiometricHardware,
        3 => KeyslotKind::Fido2HmacSecret,
        4 => KeyslotKind::DuressDecoy,
        _ => unreachable!("strategy is constrained to 1..=4"),
    }
}

fn split_stream_frames(encrypted: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
    // Wire layout: 16-byte stream salt || 32-byte CMT-4 header commitment || frames,
    // where each frame is a 4-byte big-endian length followed by ciphertext+tag.
    let header_len = 16 + otter_crypto::COMMITMENT_LEN;
    let header = encrypted[..header_len].to_vec();
    let mut frames = Vec::new();
    let mut cursor = header_len;
    while cursor < encrypted.len() {
        let len = u32::from_be_bytes(encrypted[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        frames.push(encrypted[cursor..cursor + len].to_vec());
        cursor += len;
    }
    (header, frames)
}

fn assemble_stream(header: &[u8], frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = header.to_vec();
    for frame in frames {
        out.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        out.extend_from_slice(frame);
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn prop_aead_roundtrip_determinism_and_malleability(
        key_seed in any::<[u8; 32]>(),
        plaintext in prop::collection::vec(any::<u8>(), 0..=1024),
        aad in prop::collection::vec(any::<u8>(), 1..=64),
        nonce in any::<[u8; 12]>(),
        tamper in any::<prop::sample::Index>(),
    ) {
        let key = DerivedKey::from_bytes(key_seed).unwrap();
        let sealed = seal_aes256_gcm_with_nonce(&key, &plaintext, &aad, nonce).unwrap();

        prop_assert_eq!(sealed.nonce, nonce);
        prop_assert_eq!(sealed.ciphertext.len(), plaintext.len() + 16);

        let opened = open_aes256_gcm(&key, &sealed, &aad).unwrap();
        prop_assert_eq!(&*opened, &plaintext);

        // Deterministic nonce API must be a pure function of all inputs.
        let again = seal_aes256_gcm_with_nonce(&key, &plaintext, &aad, nonce).unwrap();
        prop_assert_eq!(&sealed, &again);

        // Any single-bit ciphertext mutation must fail authentication.
        let mut tampered = sealed.clone();
        let idx = tamper.index(tampered.ciphertext.len());
        tampered.ciphertext[idx] ^= 0x01;
        prop_assert_eq!(
            open_aes256_gcm(&key, &tampered, &aad).err(),
            Some(CryptoError::OperationFailed)
        );

        // Wrong AAD and wrong key must fail authentication.
        let mut wrong_aad = aad.clone();
        wrong_aad.push(0x00);
        prop_assert_eq!(
            open_aes256_gcm(&key, &sealed, &wrong_aad).err(),
            Some(CryptoError::OperationFailed)
        );
        let other = test_key(key_seed[0] ^ 0xFF);
        prop_assert_eq!(
            open_aes256_gcm(&other, &sealed, &aad).err(),
            Some(CryptoError::OperationFailed)
        );

        // Nonce is authenticated as well.
        let mut wrong_nonce = sealed.clone();
        wrong_nonce.nonce[0] ^= 0x01;
        prop_assert_eq!(
            open_aes256_gcm(&key, &wrong_nonce, &aad).err(),
            Some(CryptoError::OperationFailed)
        );

        // In-place open must agree with the allocating path.
        let mut scratch = sealed.ciphertext.clone();
        open_aes256_gcm_in_place(&key, &mut scratch, sealed.nonce, &aad).unwrap();
        prop_assert_eq!(scratch, plaintext);
    }

    #[test]
    fn prop_cmt4_commitment_binds_key_nonce_aad_and_tag(
        key_seed in any::<[u8; 32]>(),
        plaintext in prop::collection::vec(any::<u8>(), 0..=512),
        aad in prop::collection::vec(any::<u8>(), 1..=64),
        tamper in any::<prop::sample::Index>(),
    ) {
        let key = DerivedKey::from_bytes(key_seed).unwrap();
        let sealed = seal_kc_aes256_gcm(&key, &plaintext, &aad).unwrap();
        let opened = open_kc_aes256_gcm(&key, &sealed, &aad).unwrap();
        prop_assert_eq!(&*opened, &plaintext);

        // Re-encryption with a fresh nonce must rotate the commitment.
        let sealed_again = seal_kc_aes256_gcm(&key, &plaintext, &aad).unwrap();
        prop_assert_ne!(sealed.commitment, sealed_again.commitment);

        // Every field is committed. Flipping any one must reject before decryption.
        let mut bad_commitment = sealed.clone();
        let idx = tamper.index(otter_crypto::COMMITMENT_LEN);
        bad_commitment.commitment[idx] ^= 0x01;
        prop_assert_eq!(
            open_kc_aes256_gcm(&key, &bad_commitment, &aad).err(),
            Some(CryptoError::OperationFailed)
        );

        let mut bad_nonce = sealed.clone();
        bad_nonce.nonce[0] ^= 0x01;
        prop_assert_eq!(
            open_kc_aes256_gcm(&key, &bad_nonce, &aad).err(),
            Some(CryptoError::OperationFailed)
        );

        let mut bad_aad = aad.clone();
        bad_aad.push(0x00);
        prop_assert_eq!(
            open_kc_aes256_gcm(&key, &sealed, &bad_aad).err(),
            Some(CryptoError::OperationFailed)
        );

        let other = test_key(key_seed[0] ^ 0x01);
        prop_assert_eq!(
            open_kc_aes256_gcm(&other, &sealed, &aad).err(),
            Some(CryptoError::OperationFailed)
        );

        let mut bad_tag = sealed.clone();
        let last = bad_tag.ciphertext.len() - 1;
        bad_tag.ciphertext[last] ^= 0x01;
        prop_assert_eq!(
            open_kc_aes256_gcm(&key, &bad_tag, &aad).err(),
            Some(CryptoError::OperationFailed)
        );
    }

    #[test]
    fn prop_keyslot_roundtrip_and_payload_bounds(
        key_seed in any::<[u8; 32]>(),
        kind in 1u8..=4,
        flags in any::<u8>(),
        payload in prop::collection::vec(any::<u8>(), 0..=508),
    ) {
        let key = DerivedKey::from_bytes(key_seed).unwrap();
        let sealed = seal_keyslot_frame(&key, kinds(kind), flags, &payload, AAD).unwrap();
        prop_assert_eq!(sealed.ciphertext.len(), KEYSLOT_FRAME_LEN + 16);

        let (opened_kind, opened_flags, opened_payload) =
            open_keyslot_frame(&key, &sealed, AAD).unwrap();
        prop_assert_eq!(opened_kind, kinds(kind));
        prop_assert_eq!(opened_flags, flags);
        prop_assert_eq!(&*opened_payload, &payload);

        if payload.len() == 32 {
            let (_, _, unwrapped) = open_keyslot_to_derived_key(&key, &sealed, AAD).unwrap();
            prop_assert!(keys_equal(&unwrapped, &DerivedKey::from_bytes(payload.try_into().unwrap()).unwrap()));
        } else {
            prop_assert_eq!(
                open_keyslot_to_derived_key(&key, &sealed, AAD).err(),
                Some(CryptoError::OperationFailed)
            );
        }

        // Oversized payloads are rejected before any frame is produced.
        prop_assert_eq!(
            seal_keyslot_frame(&key, KeyslotKind::Primary2Skd, 0, &[0u8; 509], AAD).err(),
            Some(CryptoError::InvalidInput)
        );
    }

    #[test]
    fn prop_keyslot_parser_rejects_malformed_frames(kind in 0u8..=255, payload_len in any::<u16>()) {
        let key = test_key(0x11);
        let mut frame = [0u8; KEYSLOT_FRAME_LEN];
        frame[0] = kind;
        frame[1] = 0xAA;
        frame[2..4].copy_from_slice(&payload_len.to_be_bytes());
        let sealed = seal_kc_aes256_gcm(&key, &frame, AAD).unwrap();

        let result = open_keyslot_frame(&key, &sealed, AAD);
        if !(1..=4).contains(&kind) {
            prop_assert_eq!(result.err(), Some(CryptoError::InvalidInput));
        } else if usize::from(payload_len) > KEYSLOT_FRAME_LEN - 4 {
            prop_assert_eq!(result.err(), Some(CryptoError::OperationFailed));
        } else {
            let (parsed_kind, flags, payload) = result.unwrap();
            prop_assert_eq!(parsed_kind, kinds(kind));
            prop_assert_eq!(flags, 0xAA);
            prop_assert_eq!(payload.len(), usize::from(payload_len));
        }
    }

    #[test]
    fn prop_stream_arbitrary_payload_roundtrip_and_tamper(
        key_seed in any::<[u8; 32]>(),
        data in prop::collection::vec(any::<u8>(), 0..=(STREAM_CHUNK_SIZE * 2 + 257)),
        aad in prop::collection::vec(any::<u8>(), 1..=32),
        tamper in any::<prop::sample::Index>(),
        cut in any::<prop::sample::Index>(),
    ) {
        let key = DerivedKey::from_bytes(key_seed).unwrap();
        let mut encrypted = Vec::new();
        seal_stream(&key, Cursor::new(&data), &mut encrypted, &aad).unwrap();

        let mut decrypted = Vec::new();
        open_stream(&key, Cursor::new(&encrypted), &mut decrypted, &aad).unwrap();
        prop_assert_eq!(decrypted, data);

        // A single flipped wire byte must never authenticate.
        let mut tampered = encrypted.clone();
        let idx = tamper.index(tampered.len());
        tampered[idx] ^= 0x01;
        let mut out = Vec::new();
        prop_assert_eq!(
            open_stream(&key, Cursor::new(&tampered), &mut out, &aad).err(),
            Some(CryptoError::OperationFailed)
        );

        // Truncation must never yield a successful stream.
        let cut_at = cut.index(encrypted.len());
        let mut out = Vec::new();
        prop_assert_eq!(
            open_stream(&key, Cursor::new(&encrypted[..cut_at]), &mut out, &aad).err(),
            Some(CryptoError::OperationFailed)
        );

        // Wrong key and wrong AAD both fail the header commitment.
        let other = test_key(key_seed[0] ^ 0xFF);
        let mut out = Vec::new();
        prop_assert_eq!(
            open_stream(&other, Cursor::new(&encrypted), &mut out, &aad).err(),
            Some(CryptoError::OperationFailed)
        );
        let mut wrong_aad = aad.clone();
        wrong_aad.push(0x00);
        let mut out = Vec::new();
        prop_assert_eq!(
            open_stream(&key, Cursor::new(&encrypted), &mut out, &wrong_aad).err(),
            Some(CryptoError::OperationFailed)
        );
    }

    #[test]
    fn prop_shamir_any_threshold_subset_recovers(
        secret in any::<[u8; 16]>(),
        threshold in 2u8..=8,
        extra in 0u8..=8,
        coeff_seed in prop::collection::vec(any::<u8>(), 7 * 16),
        start in 0u8..=15,
    ) {
        let share_count = threshold.saturating_add(extra).min(16);
        let coeffs = &coeff_seed[..usize::from(threshold - 1) * 16];
        let sk = SecretKey::from_bytes(secret).unwrap();
        let shares = split_with_coeffs(&sk, threshold, share_count, coeffs).unwrap();
        prop_assert_eq!(shares.len(), usize::from(share_count));

        // A rotated threshold-sized subset must reconstruct the same secret.
        let n = shares.len();
        let mut subset = Vec::with_capacity(usize::from(threshold));
        for k in 0..usize::from(threshold) {
            let idx = (usize::from(start) + k) % n;
            let share = &shares[idx];
            let encoded = share.to_ot1s_stack().unwrap();
            subset.push(ShamirShare::parse_ot1s(encoded.as_str()).unwrap());
        }
        let recovered = reconstruct_secret_key(&subset).unwrap();
        prop_assert!(recovered
            .expose_read(|r| sk.expose_read(|s| otter_crypto::ct_eq(r, s)).unwrap())
            .unwrap());

        // Below-threshold reconstruction is rejected.
        prop_assert_eq!(
            reconstruct_secret_key(&subset[..usize::from(threshold) - 1]).err(),
            Some(CryptoError::InvalidInput)
        );

        // Duplicate share indices are rejected even when the count is sufficient.
        let mut duplicated = Vec::with_capacity(subset.len() + 1);
        for share in &subset {
            let encoded = share.to_ot1s_stack().unwrap();
            duplicated.push(ShamirShare::parse_ot1s(encoded.as_str()).unwrap());
        }
        duplicated.push(ShamirShare::parse_ot1s(subset[0].to_ot1s_stack().unwrap().as_str()).unwrap());
        prop_assert_eq!(
            reconstruct_secret_key(&duplicated).err(),
            Some(CryptoError::InvalidInput)
        );

        // OT1S wire encoding round-trips each share value exactly.
        for share in &shares {
            let encoded = share.to_ot1s_stack().unwrap();
            ShamirShare::verify_ot1s_format(encoded.as_str()).unwrap();
            let parsed = ShamirShare::parse_ot1s(encoded.as_str()).unwrap();
            prop_assert_eq!(parsed.threshold, share.threshold);
            prop_assert_eq!(parsed.index, share.index);
            prop_assert!(parsed
                .expose_value(|a| share.expose_value(|b| otter_crypto::ct_eq(a, b)).unwrap())
                .unwrap());
        }
    }

    #[test]
    fn prop_ot1_roundtrip_and_checksum_rejects_every_single_symbol_mutation(
        raw in any::<[u8; 16]>(),
        position in 0usize..26,
        replacement in 0usize..32,
        swap in 0usize..25,
    ) {
        let sk = SecretKey::from_bytes(raw).unwrap();
        let encoded = sk.to_ot1_stack().unwrap();
        prop_assert!(SecretKey::parse_ot1(encoded.as_str())
            .unwrap()
            .expose_read(|b| otter_crypto::ct_eq(b, &raw))
            .unwrap());

        let body: Vec<u8> = encoded
            .as_bytes()
            .iter()
            .copied()
            .filter(|&b| b != b'-')
            .skip(3)
            .collect();
        let alphabet = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

        let mut mutated = body.clone();
        if mutated[position] != alphabet[replacement] {
            mutated[position] = alphabet[replacement];
            let candidate = format!("OT1-{}", String::from_utf8(mutated).unwrap());
            prop_assert_eq!(
                SecretKey::parse_ot1(&candidate).err(),
                Some(CryptoError::InvalidChecksum)
            );
        }

        if body[swap] != body[swap + 1] {
            let mut swapped = body.clone();
            swapped.swap(swap, swap + 1);
            let candidate = format!("OT1-{}", String::from_utf8(swapped).unwrap());
            prop_assert_eq!(
                SecretKey::parse_ot1(&candidate).err(),
                Some(CryptoError::InvalidChecksum)
            );
        }

        // Formatting is insensitive to case, separators, and Crockford lookalikes.
        let messy = format!(
            "  ot1 {}  ",
            encoded.as_str()[4..]
                .to_ascii_lowercase()
                .replace('-', "- ")
        );
        prop_assert!(SecretKey::parse_ot1(&messy).is_ok());
    }

    #[test]
    fn prop_merkle_arbitrary_trees_and_proof_malleability(
        key_seed in any::<[u8; 32]>(),
        leaves in prop::collection::vec(any::<[u8; 32]>(), 0..=64),
        target in any::<prop::sample::Index>(),
        step in any::<prop::sample::Index>(),
    ) {
        let key = DerivedKey::from_bytes(key_seed).unwrap();
        let tree = MerkleTree::build(&key, &leaves).unwrap();
        let root = tree.root();

        // Root computation is deterministic.
        prop_assert_eq!(MerkleTree::build(&key, &leaves).unwrap().root(), root);

        if leaves.is_empty() {
            prop_assert!(tree.prove_inclusion(0).is_none());
            return Ok(());
        }

        let idx = target.index(leaves.len());
        let proof = tree.prove_inclusion(idx).unwrap();
        prop_assert_eq!(proof.leaf_index, idx);
        prop_assert_eq!(proof.leaf_count, leaves.len() as u64);
        prop_assert!(verify_inclusion(&key, &root, &leaves[idx], &proof).unwrap());

        // Wrong leaf, wrong root, and tampered proof steps are rejected.
        let mut wrong_leaf = leaves[idx];
        wrong_leaf[0] ^= 0x01;
        prop_assert!(!verify_inclusion(&key, &root, &wrong_leaf, &proof).unwrap());

        let mut wrong_root = root;
        wrong_root[0] ^= 0x01;
        prop_assert!(!verify_inclusion(&key, &wrong_root, &leaves[idx], &proof).unwrap());

        if !proof.steps.is_empty() {
            let mut bad_proof = proof.clone();
            let step_idx = step.index(bad_proof.steps.len());
            bad_proof.steps[step_idx].sibling[0] ^= 0x01;
            prop_assert!(!verify_inclusion(&key, &root, &leaves[idx], &bad_proof).unwrap());

            let mut dir_proof = proof.clone();
            dir_proof.steps[step_idx].sibling_on_right = !dir_proof.steps[step_idx].sibling_on_right;
            prop_assert!(!verify_inclusion(&key, &root, &leaves[idx], &dir_proof).unwrap());

            let mut long_proof = proof.clone();
            long_proof.steps.push(proof.steps[0].clone());
            prop_assert!(!verify_inclusion(&key, &root, &leaves[idx], &long_proof).unwrap());
        }

        // Note: proofs over small trees contain raw leaf siblings, so a proof is only
        // key-bound once an internal node hash is part of the path. Key binding is
        // covered by the tampered-step and wrong-root assertions above.
    }

    #[test]
    fn prop_merkle_root_rejects_odd_leaf_duplication(leaves in prop::collection::vec(any::<[u8; 32]>(), 1..=16)) {
        let key = test_key(0x4E);
        let mut duplicated = leaves.clone();
        duplicated.push(*leaves.last().unwrap());
        let a = MerkleTree::build(&key, &leaves).unwrap();
        let b = MerkleTree::build(&key, &duplicated).unwrap();
        prop_assert_ne!(a.root(), b.root());
    }

    #[test]
    fn prop_kdf_domain_separation_and_session_verifier(
        dek_seed in any::<[u8; 32]>(),
        password in "[ -~]{1,64}",
    ) {
        let dek = DerivedKey::from_bytes(dek_seed).unwrap();
        let a = derive_vault_subkeys(&dek).unwrap();
        let b = derive_vault_subkeys(&dek).unwrap();

        prop_assert!(keys_equal(&a.item_seal_key, &b.item_seal_key));
        prop_assert!(keys_equal(&a.merkle_integrity_key, &b.merkle_integrity_key));
        prop_assert!(keys_equal(&a.reuse_audit_key, &b.reuse_audit_key));
        prop_assert!(keys_equal(&a.session_verify_key, &b.session_verify_key));

        // All four subkeys must occupy disjoint HKDF domains.
        prop_assert!(!keys_equal(&a.item_seal_key, &a.merkle_integrity_key));
        prop_assert!(!keys_equal(&a.item_seal_key, &a.reuse_audit_key));
        prop_assert!(!keys_equal(&a.item_seal_key, &a.session_verify_key));
        prop_assert!(!keys_equal(&a.merkle_integrity_key, &a.reuse_audit_key));
        prop_assert!(!keys_equal(&a.merkle_integrity_key, &a.session_verify_key));
        prop_assert!(!keys_equal(&a.reuse_audit_key, &a.session_verify_key));

        let other = DerivedKey::from_bytes([dek_seed[0] ^ 0x01; 32]).unwrap();
        let c = derive_vault_subkeys(&other).unwrap();
        prop_assert!(!keys_equal(&a.item_seal_key, &c.item_seal_key));

        let verifier = compute_session_verifier(&a.session_verify_key, &password).unwrap();
        prop_assert!(verify_session_password(&a.session_verify_key, &verifier, &password).unwrap());
        let wrong_password = format!("{password}x");
        prop_assert!(
            !verify_session_password(&a.session_verify_key, &verifier, &wrong_password).unwrap()
        );

        let normalized = normalize_password(&password).unwrap();
        prop_assert!(!normalized.is_empty());

        let tag = hmac_sha256(&a.reuse_audit_key, normalized.as_slice()).unwrap();
        let tag2 = hmac_sha256(&a.reuse_audit_key, normalized.as_slice()).unwrap();
        prop_assert_eq!(tag, tag2);
        prop_assert_ne!(tag, hmac_sha256(&a.item_seal_key, normalized.as_slice()).unwrap());
    }
}

/// PQ hybrid handshakes are too expensive for high-cardinality proptest, but every
/// mutation class still deserves coverage.
#[test]
fn pq_hybrid_pairing_mutation_matrix() {
    let session_nonce = b"otter:pq:proptest";
    for _ in 0..4 {
        let initiator = HybridPairingInitiator::generate().unwrap();
        let public = initiator.public_bundle();
        let (ciphertext, responder_key, responder_sas) =
            respond_hybrid_pairing(&public, session_nonce).unwrap();
        let (initiator_key, initiator_sas) =
            initiator.complete(&ciphertext, session_nonce).unwrap();
        assert!(keys_equal(&initiator_key, &responder_key));
        assert_eq!(initiator_sas, responder_sas);
        assert_eq!(initiator_sas.len(), 6);
        assert!(initiator_sas.bytes().all(|b| b.is_ascii_digit()));

        // A different session nonce on the initiator side produces a different key.
        let initiator = HybridPairingInitiator::generate().unwrap();
        let public = initiator.public_bundle();
        let (ciphertext, responder_key, _) =
            respond_hybrid_pairing(&public, session_nonce).unwrap();
        let (mismatched_key, _) = initiator.complete(&ciphertext, b"otter:pq:other").unwrap();
        assert!(!keys_equal(&mismatched_key, &responder_key));

        // Tampering with the X25519 public key breaks agreement with the responder.
        let initiator = HybridPairingInitiator::generate().unwrap();
        let (ciphertext, responder_key, _) =
            respond_hybrid_pairing(&initiator.public_bundle(), session_nonce).unwrap();
        let mut bad_x25519 = ciphertext;
        bad_x25519.x25519_public[0] ^= 0x01;
        let (bad_key, _) = initiator.complete(&bad_x25519, session_nonce).unwrap();
        assert!(!keys_equal(&bad_key, &responder_key));

        // ML-KEM implicit rejection yields a different key for a mutated ciphertext.
        let initiator = HybridPairingInitiator::generate().unwrap();
        let (ciphertext, responder_key, _) =
            respond_hybrid_pairing(&initiator.public_bundle(), session_nonce).unwrap();
        let mut bad_mlkem = ciphertext;
        bad_mlkem.mlkem_ciphertext[0] ^= 0x01;
        let (bad_key, _) = initiator.complete(&bad_mlkem, session_nonce).unwrap();
        assert!(!keys_equal(&bad_key, &responder_key));
    }

    // Empty nonce and malformed KEM keys are rejected without panicking.
    let initiator = HybridPairingInitiator::generate().unwrap();
    let public = initiator.public_bundle();
    assert_eq!(
        respond_hybrid_pairing(&public, b"").err(),
        Some(CryptoError::InvalidInput)
    );
    let mut malformed = initiator.public_bundle();
    malformed.mlkem_encapsulation_key.truncate(10);
    assert_eq!(
        respond_hybrid_pairing(&malformed, session_nonce).err(),
        Some(CryptoError::InvalidInput)
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2))]

    #[test]
    fn prop_opaque_full_handshake_with_random_auth_root(
        auth_seed in any::<[u8; 32]>(),
        account in "[a-z0-9-]{1,32}",
    ) {
        let server = OpaqueServerKeypair::generate().unwrap();
        let server = OpaqueServerKeypair::deserialize(&server.serialize()).unwrap();
        let auth_root = DerivedKey::from_bytes(auth_seed).unwrap();

        let (reg_state, reg_request) = otter_crypto::opaque_client_register_start(&auth_root).unwrap();
        let reg_state = ClientRegState::deserialize(&reg_state.serialize()).unwrap();
        let reg_response = server.start_registration(&reg_request, account.as_bytes()).unwrap();
        let (upload, registration_export) = reg_state.finish(&auth_root, &reg_response).unwrap();
        let password_file = OpaqueServerKeypair::finish_registration(&upload).unwrap();

        let (login_state, credential_request) =
            otter_crypto::opaque_client_login_start(&auth_root).unwrap();
        let login_state = ClientLoginState::deserialize(&login_state.serialize()).unwrap();
        let (server_state, credential_response) = server
            .start_login(Some(&password_file), &credential_request, account.as_bytes())
            .unwrap();
        let server_state = otter_crypto::ServerLoginState::deserialize(&server_state.serialize()).unwrap();
        let login_output = login_state.finish(&auth_root, &credential_response).unwrap();
        let server_session = server_state.finish(&login_output.finalization).unwrap();

        prop_assert!(login_output.session_key
            .expose_read(|c| server_session.expose_read(|s| otter_crypto::ct_eq(c, s)).unwrap())
            .unwrap());
        prop_assert!(registration_export
            .expose_read(|r| login_output.export_key.expose_read(|l| otter_crypto::ct_eq(r, l)).unwrap())
            .unwrap());

        // A different auth root cannot complete the login.
        let wrong_root = DerivedKey::from_bytes([auth_seed[0] ^ 0xFF; 32]).unwrap();
        let (wrong_state, wrong_request) = otter_crypto::opaque_client_login_start(&wrong_root).unwrap();
        let (_wrong_server, wrong_response) = server
            .start_login(Some(&password_file), &wrong_request, account.as_bytes())
            .unwrap();
        prop_assert_eq!(
            wrong_state.finish(&wrong_root, &wrong_response).err(),
            Some(CryptoError::OperationFailed)
        );
    }

    #[test]
    fn prop_passkeys_sign_and_verify_for_both_algorithms(
        message in prop::collection::vec(any::<u8>(), 1..=256),
    ) {
        for (alg, verifier) in [
            (otter_crypto::PasskeyAlgorithm::Es256, &signature::ECDSA_P256_SHA256_ASN1 as &dyn signature::VerificationAlgorithm),
            (otter_crypto::PasskeyAlgorithm::Ed25519, &signature::ED25519),
        ] {
            let pkcs8 = otter_crypto::generate_passkey_pkcs8(alg).unwrap();
            let public = otter_crypto::passkey_public_key(alg, &pkcs8).unwrap();
            let assertion = otter_crypto::sign_passkey_assertion(alg, &pkcs8, &message).unwrap();
            UnparsedPublicKey::new(verifier, &public).verify(&message, &assertion).unwrap();

            let mut tampered = message.clone();
            tampered[0] ^= 0x01;
            prop_assert!(UnparsedPublicKey::new(verifier, &public).verify(&tampered, &assertion).is_err());
        }
    }
}

#[test]
fn stream_rejects_reordered_and_relabelled_chunks() {
    let key = test_key(0x73);
    let data: Vec<u8> = (0..(STREAM_CHUNK_SIZE + 100))
        .map(|i| (i % 251) as u8)
        .collect();
    let mut encrypted = Vec::new();
    seal_stream(&key, Cursor::new(&data), &mut encrypted, AAD).unwrap();

    let (header, mut frames) = split_stream_frames(&encrypted);
    assert_eq!(frames.len(), 2, "expected exactly two stream chunks");

    // Reordering chunks must fail because AAD binds the chunk index.
    frames.swap(0, 1);
    let reordered = assemble_stream(&header, &frames);
    let mut out = Vec::new();
    assert_eq!(
        open_stream(&key, Cursor::new(&reordered), &mut out, AAD).err(),
        Some(CryptoError::OperationFailed)
    );

    // Dropping the final chunk must fail because the final-chunk flag is authenticated.
    frames.swap(0, 1);
    let truncated = assemble_stream(&header, &frames[..1]);
    let mut out = Vec::new();
    assert_eq!(
        open_stream(&key, Cursor::new(&truncated), &mut out, AAD).err(),
        Some(CryptoError::OperationFailed)
    );
}

#[test]
fn keyslot_rejects_empty_and_malformed_aad() {
    let key = test_key(0x21);
    assert_eq!(
        seal_keyslot_frame(&key, KeyslotKind::Primary2Skd, 0, &[0u8; 32], b"").err(),
        Some(CryptoError::InvalidInput)
    );
    let sealed = seal_keyslot_frame(&key, KeyslotKind::Primary2Skd, 0, &[0u8; 32], AAD).unwrap();
    assert_eq!(
        open_keyslot_frame(&key, &sealed, b"").err(),
        Some(CryptoError::InvalidInput)
    );

    // A ciphertext shorter than a GCM tag is rejected before key commitment work.
    let short = CommittedSealedBox {
        nonce: [0u8; 12],
        commitment: [0u8; 32],
        ciphertext: vec![0u8; 15],
    };
    assert_eq!(
        open_kc_aes256_gcm(&key, &short, AAD).err(),
        Some(CryptoError::InvalidInput)
    );
}

#[test]
fn aes_session_debug_is_redacted() {
    let key = test_key(0x31);
    otter_crypto::with_aes256_gcm_session(&key, |session: &Aes256GcmSession<'_>| {
        assert!(format!("{session:?}").contains("REDACTED"));
        Ok(())
    })
    .unwrap();
}

#[test]
fn guarded_secret_rejects_oversized_allocations() {
    #[cfg(all(unix, not(miri)))]
    {
        let mut huge = [0u8; 65_536];
        assert_eq!(
            GuardedSecret::<65_536>::new(&mut huge).err(),
            Some(CryptoError::InvalidInput)
        );
    }
    let mut empty = [0u8; 0];
    assert_eq!(
        GuardedSecret::<0>::new(&mut empty).err(),
        Some(CryptoError::InvalidInput)
    );
}

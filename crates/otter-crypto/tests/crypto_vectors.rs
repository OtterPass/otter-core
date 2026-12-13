#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Cursor;

use otter_crypto::{
    compute_audit_chain_mac, compute_session_verifier, ct_eq, derive_backup_key_2skd,
    derive_backup_key_portable, derive_master_keys_2skd, derive_portable_argon2id,
    derive_vault_subkeys, generate_passkey_pkcs8, harden_process_memory, hmac_sha256,
    merkle_leaf_hash, opaque_client_login_start, opaque_client_register_start, open_aes256_gcm,
    open_aes256_gcm_in_place, open_kc_aes256_gcm, open_keyslot_frame, open_keyslot_to_derived_key,
    open_stream, passkey_public_key, reconstruct_secret_key, respond_hybrid_pairing,
    seal_aes256_gcm_in_place, seal_aes256_gcm_with_nonce, seal_kc_aes256_gcm, seal_keyslot_frame,
    seal_stream, sign_passkey_assertion, split_secret_key, split_with_coeffs, verify_inclusion,
    verify_session_password, with_aes256_gcm_session, ClientLoginState, ClientRegState,
    CryptoError, DerivedKey, GuardedSecret, HybridPairingInitiator, KdfConfig, KeyslotKind,
    MerkleTree, OpaqueServerKeypair, PasskeyAlgorithm, SealedBox, SecretKey, ServerLoginState,
    ShamirShare, KEYSLOT_FRAME_LEN, STREAM_CHUNK_SIZE,
};
use proptest::prelude::*;
use ring::signature::{self, UnparsedPublicKey};
use serde::Deserialize;

#[derive(Deserialize)]
struct Ot1Vectors {
    cases: Vec<Ot1Case>,
}

#[derive(Deserialize)]
struct Ot1Case {
    secret_key_hex: String,
    ot1: String,
}

#[derive(Deserialize)]
struct ShamirVectors {
    secret_key_ot1: String,
    threshold: u8,
    share_count: u8,
    coeffs_hex: String,
    shares: Vec<ShamirShareVec>,
}

#[derive(Deserialize)]
struct ShamirShareVec {
    index: u8,
    value_hex: String,
    ot1s: String,
}

#[derive(Deserialize)]
struct TwoSkdVectors {
    pbkdf2_iterations: u32,
    password_nfkc_decomposed: String,
    password_nfkc_composed: String,
    secret_key_ot1: String,
    kdf_salt_hex: String,
    vault_id: String,
    keyslot_id: String,
    expected: ExpectedMasterKeys,
    dek_hex: String,
    vault_subkeys: ExpectedVaultSubkeys,
}

#[derive(Deserialize)]
struct ExpectedMasterKeys {
    muk_hex: String,
    sync_auth_root_hex: String,
    local_db_key_hex: String,
}

#[derive(Deserialize)]
struct ExpectedVaultSubkeys {
    item_seal_key_hex: String,
    merkle_integrity_key_hex: String,
    reuse_audit_key_hex: String,
    session_verify_key_hex: String,
}

#[derive(Deserialize)]
struct KeyslotEnvelopeVectors {
    aad: String,
    nonce_hex: String,
    plaintext_hex: String,
    ciphertext_hex: String,
    reuse_input: String,
    reuse_hmac_hex: String,
    audit_chain: AuditChainVec,
}

#[derive(Deserialize)]
struct AuditChainVec {
    prev_mac_hex: String,
    sequence: u64,
    timestamp_ms: u64,
    event_kind: String,
    payload_digest_hex: String,
    expected_mac_hex: String,
}

#[test]
fn ot1_damm_vectors_match_frozen_json() {
    let raw = include_str!("vectors/secret-key-ot1.json");
    let vecs: Ot1Vectors = serde_json::from_str(raw).unwrap();
    assert_eq!(vecs.cases.len(), 2);

    for case in vecs.cases {
        let bytes: [u8; 16] = hex::decode(&case.secret_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let sk = SecretKey::from_bytes(bytes).unwrap();
        let dbg_sk = format!("{sk:?}");
        assert!(dbg_sk.contains("REDACTED"));
        assert_eq!(sk.to_ot1_stack().unwrap().as_str(), &case.ot1);
        assert_eq!(&*sk.to_ot1_string().unwrap(), &case.ot1);
        SecretKey::verify_ot1_format(&case.ot1).unwrap();

        let parsed = SecretKey::parse_ot1(&case.ot1).unwrap();
        parsed.expose_read(|raw| assert_eq!(raw, &bytes)).unwrap();
    }

    assert_eq!(
        SecretKey::parse_ot1("OT2-000000-000000-000000-000000-000").err(),
        Some(CryptoError::InvalidSecretKey)
    );
}

#[test]
fn shamir_gf256_vectors_match_frozen_json() {
    let vecs: ShamirVectors =
        serde_json::from_str(include_str!("vectors/shamir-gf256.json")).unwrap();
    let sk = SecretKey::parse_ot1(&vecs.secret_key_ot1).unwrap();
    let coeffs = hex::decode(&vecs.coeffs_hex).unwrap();
    let derived_shares = split_with_coeffs(&sk, vecs.threshold, vecs.share_count, &coeffs).unwrap();
    assert_eq!(derived_shares.len(), vecs.shares.len());

    for (actual, expected) in derived_shares.iter().zip(vecs.shares.iter()) {
        assert_eq!(actual.index, expected.index);
        let actual_hex = actual.expose_value(|v| hex::encode(v)).unwrap();
        assert_eq!(actual_hex, expected.value_hex);
        assert_eq!(actual.to_ot1s_stack().unwrap().as_str(), &expected.ot1s);
        assert_eq!(&*actual.to_ot1s_string().unwrap(), &expected.ot1s);
        ShamirShare::verify_ot1s_format(&expected.ot1s).unwrap();
        let parsed = ShamirShare::parse_ot1s(&expected.ot1s).unwrap();
        parsed
            .expose_value(|pv| actual.expose_value(|av| assert!(ct_eq(pv, av))).unwrap())
            .unwrap();
    }

    let subset = vec![
        ShamirShare::parse_ot1s(&vecs.shares[0].ot1s).unwrap(),
        ShamirShare::parse_ot1s(&vecs.shares[2].ot1s).unwrap(),
        ShamirShare::parse_ot1s(&vecs.shares[4].ot1s).unwrap(),
    ];
    let recovered = reconstruct_secret_key(&subset).unwrap();
    recovered
        .expose_read(|rec| sk.expose_read(|orig| assert!(ct_eq(rec, orig))).unwrap())
        .unwrap();
    assert_eq!(
        reconstruct_secret_key(&subset[..2]).err(),
        Some(CryptoError::InvalidInput)
    );
}

#[test]
fn two_skd_subkeys_session_verify_and_argon2id_match() {
    let vecs: TwoSkdVectors =
        serde_json::from_str(include_str!("vectors/2skd-pbkdf2.json")).unwrap();
    let sk = SecretKey::parse_ot1(&vecs.secret_key_ot1).unwrap();
    let salt = hex::decode(&vecs.kdf_salt_hex).unwrap();
    let cfg = KdfConfig {
        iterations: vecs.pbkdf2_iterations,
    };

    let t0 = std::time::Instant::now();
    let master_decomposed = derive_master_keys_2skd(
        &vecs.password_nfkc_decomposed,
        &sk,
        &salt,
        vecs.vault_id.as_bytes(),
        vecs.keyslot_id.as_bytes(),
        cfg,
    )
    .unwrap();
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(
        elapsed_ms < 2_500,
        "ring 650k PBKDF2-HMAC-SHA256 expected well under 2500ms, got {elapsed_ms}ms"
    );

    // Ensure redacted Debug never exposes key bytes
    let dbg = format!("{master_decomposed:?}");
    assert!(dbg.contains("REDACTED"));
    assert!(!dbg.contains(&vecs.expected.muk_hex));

    master_decomposed
        .muk
        .expose_read(|b| assert_eq!(hex::encode(b), vecs.expected.muk_hex))
        .unwrap();
    master_decomposed
        .sync_auth_root
        .expose_read(|b| assert_eq!(hex::encode(b), vecs.expected.sync_auth_root_hex))
        .unwrap();
    master_decomposed
        .local_db_key
        .expose_read(|b| assert_eq!(hex::encode(b), vecs.expected.local_db_key_hex))
        .unwrap();

    let master_composed = derive_master_keys_2skd(
        &vecs.password_nfkc_composed,
        &sk,
        &salt,
        vecs.vault_id.as_bytes(),
        vecs.keyslot_id.as_bytes(),
        cfg,
    )
    .unwrap();
    master_decomposed
        .muk
        .expose_read(|a| {
            master_composed
                .muk
                .expose_read(|b| assert!(ct_eq(a, b)))
                .unwrap();
        })
        .unwrap();

    let dek_bytes: [u8; 32] = hex::decode(&vecs.dek_hex).unwrap().try_into().unwrap();
    let dek = DerivedKey::from_bytes(dek_bytes).unwrap();
    let subkeys = derive_vault_subkeys(&dek).unwrap();
    subkeys
        .item_seal_key
        .expose_read(|b| assert_eq!(hex::encode(b), vecs.vault_subkeys.item_seal_key_hex))
        .unwrap();
    subkeys
        .merkle_integrity_key
        .expose_read(|b| assert_eq!(hex::encode(b), vecs.vault_subkeys.merkle_integrity_key_hex))
        .unwrap();
    subkeys
        .reuse_audit_key
        .expose_read(|b| assert_eq!(hex::encode(b), vecs.vault_subkeys.reuse_audit_key_hex))
        .unwrap();
    subkeys
        .session_verify_key
        .expose_read(|b| assert_eq!(hex::encode(b), vecs.vault_subkeys.session_verify_key_hex))
        .unwrap();

    // Fast in-session verification (zero extra PBKDF2 pass)
    let verifier =
        compute_session_verifier(&subkeys.session_verify_key, &vecs.password_nfkc_decomposed)
            .unwrap();
    assert!(verify_session_password(
        &subkeys.session_verify_key,
        &verifier,
        &vecs.password_nfkc_composed
    )
    .unwrap());
    assert!(!verify_session_password(
        &subkeys.session_verify_key,
        &verifier,
        "wrong-master-password"
    )
    .unwrap());

    // Portable Argon2id backup KDF (smaller params in unit test for snappy CI)
    let a2_a = derive_portable_argon2id(&vecs.password_nfkc_decomposed, &salt, 4096, 1, 2).unwrap();
    let a2_b = derive_portable_argon2id(&vecs.password_nfkc_composed, &salt, 4096, 1, 2).unwrap();
    a2_a.expose_read(|ka| a2_b.expose_read(|kb| assert!(ct_eq(ka, kb))).unwrap())
        .unwrap();
}

#[test]
fn keyslot_envelope_cmt4_kc_aead_and_stream_encryption_work() {
    let two_skd: TwoSkdVectors =
        serde_json::from_str(include_str!("vectors/2skd-pbkdf2.json")).unwrap();
    let env: KeyslotEnvelopeVectors =
        serde_json::from_str(include_str!("vectors/keyslot-envelope.json")).unwrap();

    let muk_bytes: [u8; 32] = hex::decode(&two_skd.expected.muk_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let muk = DerivedKey::from_bytes(muk_bytes).unwrap();
    let nonce: [u8; 12] = hex::decode(&env.nonce_hex).unwrap().try_into().unwrap();
    let pt = hex::decode(&env.plaintext_hex).unwrap();
    let expected_ct = hex::decode(&env.ciphertext_hex).unwrap();

    let sealed = seal_aes256_gcm_with_nonce(&muk, &pt, env.aad.as_bytes(), nonce).unwrap();
    assert_eq!(sealed.ciphertext, expected_ct);

    let opened = open_aes256_gcm(&muk, &sealed, env.aad.as_bytes()).unwrap();
    assert_eq!(&*opened, &pt);

    let mut scratch = pt.clone();
    let in_place_nonce = seal_aes256_gcm_in_place(&muk, &mut scratch, env.aad.as_bytes()).unwrap();
    open_aes256_gcm_in_place(&muk, &mut scratch, in_place_nonce, env.aad.as_bytes()).unwrap();
    assert_eq!(scratch, pt);

    // CMT-4 KC-AES-256-GCM rejects different key or tampered tag/commitment
    let mut committed = seal_kc_aes256_gcm(&muk, b"secret-dek", b"otter:kc-test").unwrap();
    let opened_kc = open_kc_aes256_gcm(&muk, &committed, b"otter:kc-test").unwrap();
    assert_eq!(&*opened_kc, b"secret-dek");
    let other_key = DerivedKey::from_bytes([0x55; 32]).unwrap();
    assert_eq!(
        open_kc_aes256_gcm(&other_key, &committed, b"otter:kc-test").err(),
        Some(CryptoError::OperationFailed)
    );
    let last_idx = committed.ciphertext.len() - 1;
    committed.ciphertext[last_idx] ^= 0x01;
    assert_eq!(
        open_kc_aes256_gcm(&muk, &committed, b"otter:kc-test").err(),
        Some(CryptoError::OperationFailed)
    );

    assert_eq!(
        open_aes256_gcm(
            &muk,
            &SealedBox {
                nonce,
                ciphertext: expected_ct
            },
            b"otter:keyslot:wrong-vault:slot-1"
        )
        .err(),
        Some(CryptoError::OperationFailed)
    );

    // Streaming AEAD across empty, exact chunk boundary, and multi-chunk boundaries
    for size in [0usize, 17, STREAM_CHUNK_SIZE, STREAM_CHUNK_SIZE * 2 + 123] {
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut encrypted = Vec::new();
        seal_stream(&muk, Cursor::new(&data), &mut encrypted, b"otter:backup").unwrap();

        let mut decrypted = Vec::new();
        open_stream(
            &muk,
            Cursor::new(&encrypted),
            &mut decrypted,
            b"otter:backup",
        )
        .unwrap();
        assert_eq!(decrypted, data);

        if encrypted.len() > 20 {
            let truncated = &encrypted[..encrypted.len() - 10];
            let mut out = Vec::new();
            assert!(open_stream(&muk, Cursor::new(truncated), &mut out, b"otter:backup").is_err());

            let mut tampered_header = encrypted.clone();
            tampered_header[20] ^= 0x01;
            let mut out = Vec::new();
            assert_eq!(
                open_stream(
                    &muk,
                    Cursor::new(&tampered_header),
                    &mut out,
                    b"otter:backup"
                )
                .err(),
                Some(CryptoError::OperationFailed)
            );

            let mut out = Vec::new();
            assert_eq!(
                open_stream(
                    &other_key,
                    Cursor::new(&encrypted),
                    &mut out,
                    b"otter:backup"
                )
                .err(),
                Some(CryptoError::OperationFailed)
            );
        }
    }

    let reuse_key = DerivedKey::from_bytes(
        hex::decode(&two_skd.vault_subkeys.reuse_audit_key_hex)
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        hex::encode(hmac_sha256(&reuse_key, env.reuse_input.as_bytes()).unwrap()),
        env.reuse_hmac_hex
    );

    let merkle_key = DerivedKey::from_bytes(
        hex::decode(&two_skd.vault_subkeys.merkle_integrity_key_hex)
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let prev_mac: [u8; 32] = hex::decode(&env.audit_chain.prev_mac_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let payload_digest: [u8; 32] = hex::decode(&env.audit_chain.payload_digest_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let actual_mac = compute_audit_chain_mac(
        &merkle_key,
        &prev_mac,
        env.audit_chain.sequence,
        env.audit_chain.timestamp_ms,
        &env.audit_chain.event_kind,
        &payload_digest,
    )
    .unwrap();
    assert_eq!(hex::encode(actual_mac), env.audit_chain.expected_mac_hex);

    let primary =
        seal_keyslot_frame(&muk, KeyslotKind::Primary2Skd, 0, &[0x11; 32], b"slot:1").unwrap();
    let duress =
        seal_keyslot_frame(&muk, KeyslotKind::DuressDecoy, 1, &[0x22; 160], b"slot:2").unwrap();
    assert_eq!(primary.ciphertext.len(), KEYSLOT_FRAME_LEN + 16);
    assert_eq!(duress.ciphertext.len(), KEYSLOT_FRAME_LEN + 16);

    let (kind, flags, unwrapped) = open_keyslot_frame(&muk, &duress, b"slot:2").unwrap();
    assert_eq!(kind, KeyslotKind::DuressDecoy);
    assert_eq!(flags, 1);
    assert_eq!(&*unwrapped, &[0x22; 160]);

    let (p_kind, p_flags, unwrapped_dek) =
        open_keyslot_to_derived_key(&muk, &primary, b"slot:1").unwrap();
    assert_eq!(p_kind, KeyslotKind::Primary2Skd);
    assert_eq!(p_flags, 0);
    unwrapped_dek
        .expose_read(|b| assert_eq!(b, &[0x11; 32]))
        .unwrap();

    let mut bad_commit_slot = primary;
    bad_commit_slot.commitment[0] ^= 0x01;
    assert_eq!(
        open_keyslot_to_derived_key(&muk, &bad_commit_slot, b"slot:1").err(),
        Some(CryptoError::OperationFailed)
    );

    with_aes256_gcm_session(&muk, |sess| {
        let mut batch = vec![b"row-1".to_vec(), b"row-2".to_vec()];
        let mut nonces = Vec::new();
        for item in &mut batch {
            nonces.push(sess.seal_in_place(item, b"otter:batch")?);
        }
        for (item, n) in batch.iter_mut().zip(nonces) {
            sess.open_in_place(item, n, b"otter:batch")?;
        }
        assert_eq!(batch, vec![b"row-1".to_vec(), b"row-2".to_vec()]);
        let kc = sess.seal_kc(b"row-kc", b"otter:kc-batch")?;
        assert_eq!(&*sess.open_kc(&kc, b"otter:kc-batch")?, b"row-kc");
        Ok(())
    })
    .unwrap();
}

#[test]
fn merkle_rejects_cve_2012_2459_odd_leaf_duplication() {
    let merkle_key = DerivedKey::from_bytes([0x4E; 32]).unwrap();
    let leaves_3 = vec![
        merkle_leaf_hash(&merkle_key, b"id-1", 1, &[1u8; 16]).unwrap(),
        merkle_leaf_hash(&merkle_key, b"id-2", 1, &[2u8; 16]).unwrap(),
        merkle_leaf_hash(&merkle_key, b"id-3", 1, &[3u8; 16]).unwrap(),
    ];
    let mut leaves_4_dup = leaves_3.clone();
    leaves_4_dup.push(leaves_3[2]);

    let tree_3 = MerkleTree::build(&merkle_key, &leaves_3).unwrap();
    let tree_4 = MerkleTree::build(&merkle_key, &leaves_4_dup).unwrap();
    assert_ne!(
        tree_3.root(),
        tree_4.root(),
        "RFC 6962 promotion + leaf_count root binding must prevent odd-leaf duplication malleability"
    );

    let mut proof = tree_4.prove_inclusion(0).unwrap();
    assert!(verify_inclusion(&merkle_key, &tree_4.root(), &leaves_4_dup[0], &proof).unwrap());

    let mut flipped_dir = proof.clone();
    flipped_dir.steps[0].sibling_on_right = !flipped_dir.steps[0].sibling_on_right;
    assert!(
        !verify_inclusion(&merkle_key, &tree_4.root(), &leaves_4_dup[0], &flipped_dir).unwrap()
    );

    proof.leaf_index = 1;
    assert!(!verify_inclusion(&merkle_key, &tree_4.root(), &leaves_4_dup[0], &proof).unwrap());
}

#[test]
fn guarded_secret_protects_wipes_input_and_exposes_scoped_reads() {
    let mut raw = [0xA7; 32];
    let guarded = GuardedSecret::new(&mut raw).expect("guarded mmap page allocates cleanly");
    assert_eq!(raw, [0u8; 32], "source input must be zeroized on wrap");
    assert!(format!("{guarded:?}").contains("REDACTED"));

    let sum = guarded
        .expose_read(|secret| secret.iter().map(|&b| u32::from(b)).sum::<u32>())
        .expect("scoped read succeeds cleanly");
    assert_eq!(sum, 32 * 0xA7);

    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                guarded
                    .expose_read(|sec| assert_eq!(sec, &[0xA7; 32]))
                    .unwrap();
            });
        }
    });
}

#[test]
fn opaque_rfc9807_registration_and_login_handshake_succeed() {
    let server = OpaqueServerKeypair::generate().unwrap();
    let server_bytes = server.serialize();
    let server = OpaqueServerKeypair::deserialize(&server_bytes).unwrap();

    let auth_root = DerivedKey::from_bytes([0x3C; 32]).unwrap();
    let account = b"user-vault-01945";

    let (reg_state, reg_req) = opaque_client_register_start(&auth_root).unwrap();
    let reg_state = ClientRegState::deserialize(&reg_state.serialize()).unwrap();
    let reg_resp = server.start_registration(&reg_req, account).unwrap();
    let (reg_upload, export_reg) = reg_state.finish(&auth_root, &reg_resp).unwrap();
    let stored_pw_file = OpaqueServerKeypair::finish_registration(&reg_upload).unwrap();

    let (login_state, cred_req) = opaque_client_login_start(&auth_root).unwrap();
    let login_state = ClientLoginState::deserialize(&login_state.serialize()).unwrap();
    let (srv_login_state, cred_resp) = server
        .start_login(Some(&stored_pw_file), &cred_req, account)
        .unwrap();
    let srv_login_state = ServerLoginState::deserialize(&srv_login_state.serialize()).unwrap();
    let login_out = login_state.finish(&auth_root, &cred_resp).unwrap();
    let server_session_key = srv_login_state.finish(&login_out.finalization).unwrap();

    login_out
        .session_key
        .expose_read(|cli_k| {
            server_session_key
                .expose_read(|srv_k| assert!(ct_eq(cli_k, srv_k)))
                .unwrap();
        })
        .unwrap();
    export_reg
        .expose_read(|r_k| {
            login_out
                .export_key
                .expose_read(|l_k| assert!(ct_eq(r_k, l_k)))
                .unwrap();
        })
        .unwrap();

    let wrong_root = DerivedKey::from_bytes([0x99; 32]).unwrap();
    let (bad_state, bad_req) = opaque_client_login_start(&wrong_root).unwrap();
    let (_srv_bad, bad_resp) = server
        .start_login(Some(&stored_pw_file), &bad_req, account)
        .unwrap();
    assert_eq!(
        bad_state.finish(&wrong_root, &bad_resp).err(),
        Some(CryptoError::OperationFailed)
    );
}

#[test]
fn passkey_and_pq_hybrid_mlkem768_x25519_pairing_succeed() {
    harden_process_memory();

    let msg = b"webauthn-authenticatorData||clientDataHash";
    for (alg, verifier) in [
        (
            PasskeyAlgorithm::Es256,
            &signature::ECDSA_P256_SHA256_ASN1 as &dyn signature::VerificationAlgorithm,
        ),
        (PasskeyAlgorithm::Ed25519, &signature::ED25519),
    ] {
        let pkcs8 = generate_passkey_pkcs8(alg).unwrap();
        let pub_bytes = passkey_public_key(alg, &pkcs8).unwrap();
        let sig = sign_passkey_assertion(alg, &pkcs8, msg).unwrap();
        UnparsedPublicKey::new(verifier, &pub_bytes)
            .verify(msg, &sig)
            .expect("passkey assertion signature must verify cleanly");
    }

    let phone = HybridPairingInitiator::generate().unwrap();
    let phone_pub = phone.public_bundle();
    assert_eq!(phone_pub.mlkem_encapsulation_key.len(), 1184);

    let session_nonce = b"pq-pair-session-01945";
    let (ct_bundle, desktop_key, desktop_sas) =
        respond_hybrid_pairing(&phone_pub, session_nonce).unwrap();
    assert_eq!(ct_bundle.mlkem_ciphertext.len(), 1088);

    let (phone_key, phone_sas) = phone.complete(&ct_bundle, session_nonce).unwrap();
    assert_eq!(phone_sas, desktop_sas);
    assert_eq!(phone_sas.len(), 6);
    phone_key
        .expose_read(|a| desktop_key.expose_read(|b| assert!(ct_eq(a, b))).unwrap())
        .unwrap();

    let phone2 = HybridPairingInitiator::generate().unwrap();
    let mut forged_pub = phone2.public_bundle();
    forged_pub.x25519_public[0] ^= 0x01;
    let (ct_bundle_2, dk_2, _) = respond_hybrid_pairing(&forged_pub, session_nonce).unwrap();
    let (pk_2, _) = phone2.complete(&ct_bundle_2, session_nonce).unwrap();
    pk_2.expose_read(|a| dk_2.expose_read(|b| assert!(!ct_eq(a, b))).unwrap())
        .unwrap();
}

#[cfg(all(target_os = "linux", not(miri)))]
#[test]
fn guarded_secret_wipeonfork_zeroes_child_page() {
    let mut raw = [0xA7; 32];
    let guarded = GuardedSecret::new(&mut raw).unwrap();

    // SAFETY: Single-threaded section during fork checks MADV_WIPEONFORK; child exits with async-signal-safe _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");

    if pid == 0 {
        let mut all_zero = false;
        let ok = guarded
            .expose_read(|bytes| {
                all_zero = bytes.iter().all(|&b| b == 0);
            })
            .is_ok();
        let code = if ok && all_zero { 0 } else { 1 };
        // SAFETY: Immediate child termination without unwinding or touching stdio buffers.
        unsafe { libc::_exit(code) };
    }

    let mut status: libc::c_int = 0;
    // SAFETY: Waiting on known direct child PID.
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);

    guarded
        .expose_read(|bytes| assert_eq!(bytes, &[0xA7; 32]))
        .unwrap();
}

#[test]
fn backup_archive_kdfs_match_pinned_vectors_and_reject_bad_parameters() {
    let vecs: TwoSkdVectors =
        serde_json::from_str(include_str!("vectors/2skd-pbkdf2.json")).unwrap();
    let sk = SecretKey::parse_ot1(&vecs.secret_key_ot1).unwrap();
    let salt = hex::decode(&vecs.kdf_salt_hex).unwrap();

    // Independent PBKDF2 + HKDF cross-check for the v1 2SKD archive key.
    let composed = derive_backup_key_2skd(
        &vecs.password_nfkc_composed,
        &sk,
        &salt,
        vecs.pbkdf2_iterations,
    )
    .unwrap();
    composed
        .expose_read(|key| {
            assert_eq!(
                hex::encode(key),
                "f9c68f917adf010ba060d319993bf2481ffc3d7c6ec90b8a51e14ad8019996bd"
            );
        })
        .unwrap();

    // NFKC must make composed and decomposed spellings identical.
    let decomposed = derive_backup_key_2skd(
        &vecs.password_nfkc_decomposed,
        &sk,
        &salt,
        vecs.pbkdf2_iterations,
    )
    .unwrap();
    composed
        .expose_read(|a| decomposed.expose_read(|b| assert!(ct_eq(a, b))).unwrap())
        .unwrap();

    assert!(matches!(
        derive_backup_key_2skd(&vecs.password_nfkc_composed, &sk, &salt, 599_999),
        Err(CryptoError::InvalidInput)
    ));
    assert!(matches!(
        derive_backup_key_2skd(&vecs.password_nfkc_composed, &sk, &salt, 10_000_001),
        Err(CryptoError::InvalidInput)
    ));
    assert!(matches!(
        derive_backup_key_2skd(&vecs.password_nfkc_composed, &sk, &salt[1..], 650_000),
        Err(CryptoError::InvalidInput)
    ));

    // Portable mode must be deterministic and domain-separated from raw Argon2id.
    let portable = derive_backup_key_portable(&vecs.password_nfkc_composed, &salt).unwrap();
    let raw_argon =
        derive_portable_argon2id(&vecs.password_nfkc_composed, &salt, 65_536, 3, 4).unwrap();
    portable
        .expose_read(|archive| {
            raw_argon
                .expose_read(|raw| assert!(!ct_eq(archive, raw)))
                .unwrap();
        })
        .unwrap();
    let portable_again = derive_backup_key_portable(&vecs.password_nfkc_decomposed, &salt).unwrap();
    portable
        .expose_read(|a| {
            portable_again
                .expose_read(|b| assert!(ct_eq(a, b)))
                .unwrap()
        })
        .unwrap();
}

proptest! {
    #[test]
    fn prop_ot1_roundtrip_and_damm_rejects_typos_and_swaps(
        raw in prop::array::uniform16(any::<u8>()),
        pos in 0usize..27,
        replacement in 0usize..32,
        swap_pos in 0usize..26,
    ) {
        let sk = SecretKey::from_bytes(raw).unwrap();
        let stack_buf = sk.to_ot1_stack().unwrap();
        let parsed = SecretKey::parse_ot1(stack_buf.as_str()).unwrap();
        let matches = parsed.expose_read(|b| ct_eq(b, &raw)).unwrap();
        prop_assert!(matches);

        let body: Vec<u8> = stack_buf.as_bytes()[4..].iter().copied().filter(|&b| b != b'-').collect();
        let alphabet = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

        let new_sym = alphabet[replacement];
        if new_sym != body[pos] {
            let mut mutated = body.clone();
            mutated[pos] = new_sym;
            let candidate = format!("OT1-{}", String::from_utf8(mutated).unwrap());
            prop_assert_eq!(SecretKey::parse_ot1(&candidate).err(), Some(CryptoError::InvalidChecksum));
        }

        if body[swap_pos] != body[swap_pos + 1] {
            let mut swapped = body.clone();
            swapped.swap(swap_pos, swap_pos + 1);
            let candidate = format!("OT1-{}", String::from_utf8(swapped).unwrap());
            prop_assert_eq!(SecretKey::parse_ot1(&candidate).err(), Some(CryptoError::InvalidChecksum));
        }
    }

    #[test]
    fn prop_shamir_gf256_recovers_arbitrary_subsets(
        raw in prop::array::uniform16(any::<u8>()),
        threshold in 2u8..=5,
        extra in 0u8..=3,
    ) {
        let n = threshold + extra;
        let sk = SecretKey::from_bytes(raw).unwrap();
        let shares = split_secret_key(&sk, threshold, n).unwrap();

        let subset: Vec<ShamirShare> = shares
            .into_iter()
            .rev()
            .take(usize::from(threshold))
            .collect();
        let recovered = reconstruct_secret_key(&subset).unwrap();
        let matches = recovered.expose_read(|b| ct_eq(b, &raw)).unwrap();
        prop_assert!(matches);
    }

    #[test]
    fn prop_blake3_merkle_tree_inclusion_proofs(count in 1usize..=37, target_seed in 0usize..100) {
        let merkle_key = DerivedKey::from_bytes([0x4E; 32]).unwrap();
        let leaves: Vec<[u8; 32]> = (0..count)
            .map(|i| merkle_leaf_hash(&merkle_key, format!("item-{i}").as_bytes(), i as u64 + 1, &[i as u8; 16]).unwrap())
            .collect();
        let tree = MerkleTree::build(&merkle_key, &leaves).unwrap();
        let root = tree.root();

        let idx = target_seed % count;
        let proof = tree.prove_inclusion(idx).unwrap();
        prop_assert!(verify_inclusion(&merkle_key, &root, &leaves[idx], &proof).unwrap());

        let mut tampered_leaf = leaves[idx];
        tampered_leaf[0] ^= 0x01;
        prop_assert!(!verify_inclusion(&merkle_key, &root, &tampered_leaf, &proof).unwrap());
    }
}

use otter_crypto::{
    compute_audit_chain_mac, ct_eq, derive_master_keys_2skd, derive_vault_subkeys,
    generate_passkey_pkcs8, harden_process_memory, hmac_sha256, merkle_leaf_hash,
    opaque_client_login_start, opaque_client_register_start, open_aes256_gcm,
    open_aes256_gcm_in_place, open_kc_aes256_gcm, open_keyslot_frame, passkey_public_key,
    reconstruct_secret_key, respond_hybrid_pairing, seal_aes256_gcm_in_place,
    seal_aes256_gcm_with_nonce, seal_kc_aes256_gcm, seal_keyslot_frame, sign_passkey_assertion,
    split_secret_key, split_with_coeffs, verify_inclusion, CryptoError, DerivedKey, GuardedSecret,
    HybridPairingInitiator, KdfConfig, KeyslotKind, MerkleTree, OpaqueServerKeypair,
    PasskeyAlgorithm, SealedBox, SecretKey, ShamirShare, KEYSLOT_FRAME_LEN,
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
        let sk = SecretKey::from_bytes(bytes);
        assert_eq!(sk.to_ot1_stack().as_str(), &case.ot1);
        assert_eq!(&*sk.to_ot1_string(), &case.ot1);

        let parsed = SecretKey::parse_ot1(&case.ot1).unwrap();
        assert_eq!(parsed.as_bytes(), &bytes);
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
        assert_eq!(hex::encode(actual.value), expected.value_hex);
        assert_eq!(&*actual.to_ot1s_string().unwrap(), &expected.ot1s);
        let parsed = ShamirShare::parse_ot1s(&expected.ot1s).unwrap();
        assert_eq!(parsed.value, actual.value);
    }

    let subset = vec![
        ShamirShare::parse_ot1s(&vecs.shares[0].ot1s).unwrap(),
        ShamirShare::parse_ot1s(&vecs.shares[2].ot1s).unwrap(),
        ShamirShare::parse_ot1s(&vecs.shares[4].ot1s).unwrap(),
    ];
    let recovered = reconstruct_secret_key(&subset).unwrap();
    assert!(ct_eq(recovered.as_bytes(), sk.as_bytes()));
    assert_eq!(
        reconstruct_secret_key(&subset[..2]).err(),
        Some(CryptoError::InvalidInput)
    );
}

#[test]
fn two_skd_and_subkeys_match_frozen_json_and_nfkc() {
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

    assert_eq!(
        hex::encode(master_decomposed.muk.as_bytes()),
        vecs.expected.muk_hex
    );
    assert_eq!(
        hex::encode(master_decomposed.sync_auth_root.as_bytes()),
        vecs.expected.sync_auth_root_hex
    );
    assert_eq!(
        hex::encode(master_decomposed.local_db_key.as_bytes()),
        vecs.expected.local_db_key_hex
    );

    let master_composed = derive_master_keys_2skd(
        &vecs.password_nfkc_composed,
        &sk,
        &salt,
        vecs.vault_id.as_bytes(),
        vecs.keyslot_id.as_bytes(),
        cfg,
    )
    .unwrap();
    assert!(ct_eq(
        master_decomposed.muk.as_bytes(),
        master_composed.muk.as_bytes()
    ));

    let dek_bytes: [u8; 32] = hex::decode(&vecs.dek_hex).unwrap().try_into().unwrap();
    let dek = DerivedKey::from_bytes(dek_bytes);
    let subkeys = derive_vault_subkeys(&dek).unwrap();
    assert_eq!(
        hex::encode(subkeys.item_seal_key.as_bytes()),
        vecs.vault_subkeys.item_seal_key_hex
    );
    assert_eq!(
        hex::encode(subkeys.merkle_integrity_key.as_bytes()),
        vecs.vault_subkeys.merkle_integrity_key_hex
    );
    assert_eq!(
        hex::encode(subkeys.reuse_audit_key.as_bytes()),
        vecs.vault_subkeys.reuse_audit_key_hex
    );
    assert_eq!(
        hex::encode(subkeys.session_verify_key.as_bytes()),
        vecs.vault_subkeys.session_verify_key_hex
    );
}

#[test]
fn keyslot_envelope_kc_aead_and_in_place_work() {
    let two_skd: TwoSkdVectors =
        serde_json::from_str(include_str!("vectors/2skd-pbkdf2.json")).unwrap();
    let env: KeyslotEnvelopeVectors =
        serde_json::from_str(include_str!("vectors/keyslot-envelope.json")).unwrap();

    let muk_bytes: [u8; 32] = hex::decode(&two_skd.expected.muk_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let muk = DerivedKey::from_bytes(muk_bytes);
    let nonce: [u8; 12] = hex::decode(&env.nonce_hex).unwrap().try_into().unwrap();
    let pt = hex::decode(&env.plaintext_hex).unwrap();
    let expected_ct = hex::decode(&env.ciphertext_hex).unwrap();

    let sealed = seal_aes256_gcm_with_nonce(&muk, &pt, env.aad.as_bytes(), nonce).unwrap();
    assert_eq!(sealed.ciphertext, expected_ct);

    let opened = open_aes256_gcm(&muk, &sealed, env.aad.as_bytes()).unwrap();
    assert_eq!(&*opened, &pt);

    // Zero-alloc in-place seal + open over reusable buffer
    let mut scratch = pt.clone();
    let in_place_nonce = seal_aes256_gcm_in_place(&muk, &mut scratch, env.aad.as_bytes()).unwrap();
    open_aes256_gcm_in_place(&muk, &mut scratch, in_place_nonce, env.aad.as_bytes()).unwrap();
    assert_eq!(scratch, pt);

    // Key-committing KC-AES-256-GCM rejects different key and tampered commitment
    let committed = seal_kc_aes256_gcm(&muk, b"secret-dek", b"otter:kc-test").unwrap();
    let opened_kc = open_kc_aes256_gcm(&muk, &committed, b"otter:kc-test").unwrap();
    assert_eq!(&*opened_kc, b"secret-dek");
    let other_key = DerivedKey::from_bytes([0x55; 32]);
    assert_eq!(
        open_kc_aes256_gcm(&other_key, &committed, b"otter:kc-test").err(),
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

    let reuse_key = DerivedKey::from_bytes(
        hex::decode(&two_skd.vault_subkeys.reuse_audit_key_hex)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        hex::encode(hmac_sha256(&reuse_key, env.reuse_input.as_bytes())),
        env.reuse_hmac_hex
    );

    let merkle_key = DerivedKey::from_bytes(
        hex::decode(&two_skd.vault_subkeys.merkle_integrity_key_hex)
            .unwrap()
            .try_into()
            .unwrap(),
    );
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
    );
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
}

#[test]
fn guarded_secret_protects_wipes_input_and_exposes_scoped_reads() {
    let mut raw = [0xA7; 32];
    let guarded = GuardedSecret::new(&mut raw).expect("guarded mmap page allocates cleanly");
    assert_eq!(raw, [0u8; 32], "source input must be zeroized on wrap");

    let sum = guarded
        .expose_read(|secret| secret.iter().map(|&b| u32::from(b)).sum::<u32>())
        .expect("scoped read succeeds cleanly");
    assert_eq!(sum, 32 * 0xA7);

    // Concurrent reads serialize cleanly without racing mprotect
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
    let server = OpaqueServerKeypair::generate();
    let server_bytes = server.serialize();
    let server = OpaqueServerKeypair::deserialize(&server_bytes).unwrap();

    let auth_root = DerivedKey::from_bytes([0x3C; 32]);
    let account = b"user-vault-01945";

    // Step 1: Registration
    let (reg_state, reg_req) = opaque_client_register_start(&auth_root).unwrap();
    let reg_resp = server.start_registration(&reg_req, account).unwrap();
    let (reg_upload, export_reg) = reg_state.finish(&auth_root, &reg_resp).unwrap();
    let stored_pw_file = OpaqueServerKeypair::finish_registration(&reg_upload).unwrap();

    // Step 2: Successful login derives identical 64-byte session key & export key
    let (login_state, cred_req) = opaque_client_login_start(&auth_root).unwrap();
    let (srv_login_state, cred_resp) = server
        .start_login(Some(&stored_pw_file), &cred_req, account)
        .unwrap();
    let login_out = login_state.finish(&auth_root, &cred_resp).unwrap();
    let server_session_key = srv_login_state.finish(&login_out.finalization).unwrap();

    assert!(ct_eq(&login_out.session_key, &server_session_key));
    assert!(ct_eq(&export_reg, &login_out.export_key));

    // Step 3: Wrong auth root fails OPAQUE verification
    let wrong_root = DerivedKey::from_bytes([0x99; 32]);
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
    assert!(ct_eq(phone_key.as_bytes(), desktop_key.as_bytes()));
}

proptest! {
    #[test]
    fn prop_ot1_roundtrip_and_damm_rejects_typos_and_swaps(
        raw in prop::array::uniform16(any::<u8>()),
        pos in 0usize..27,
        replacement in 0usize..32,
        swap_pos in 0usize..26,
    ) {
        let sk = SecretKey::from_bytes(raw);
        let stack_buf = sk.to_ot1_stack();
        let parsed = SecretKey::parse_ot1(stack_buf.as_str()).unwrap();
        prop_assert_eq!(parsed.as_bytes(), &raw);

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
        let sk = SecretKey::from_bytes(raw);
        let shares = split_secret_key(&sk, threshold, n).unwrap();

        let subset: Vec<ShamirShare> = shares
            .into_iter()
            .rev()
            .take(usize::from(threshold))
            .collect();
        let recovered = reconstruct_secret_key(&subset).unwrap();
        prop_assert_eq!(recovered.as_bytes(), &raw);
    }

    #[test]
    fn prop_blake3_merkle_tree_inclusion_proofs(count in 1usize..=37, target_seed in 0usize..100) {
        let merkle_key = DerivedKey::from_bytes([0x4E; 32]);
        let leaves: Vec<[u8; 32]> = (0..count)
            .map(|i| merkle_leaf_hash(&merkle_key, format!("item-{i}").as_bytes(), i as u64 + 1, &[i as u8; 16]))
            .collect();
        let tree = MerkleTree::build(&merkle_key, &leaves);
        let root = tree.root();

        let idx = target_seed % count;
        let proof = tree.prove_inclusion(idx).unwrap();
        prop_assert!(verify_inclusion(&merkle_key, &root, &leaves[idx], &proof));

        // Flipping one bit in leaf rejects inclusion proof
        let mut tampered_leaf = leaves[idx];
        tampered_leaf[0] ^= 0x01;
        prop_assert!(!verify_inclusion(&merkle_key, &root, &tampered_leaf, &proof));
    }
}

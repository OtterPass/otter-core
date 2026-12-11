use otter_crypto::{
    complete_pairing_key_agreement, ct_eq, derive_master_keys_2skd, derive_vault_subkeys,
    generate_pairing_keypair, generate_passkey_pkcs8, harden_process_memory, hmac_sha256,
    open_aes256_gcm, passkey_public_key, seal_aes256_gcm_with_nonce, sign_passkey_assertion,
    CryptoError, DerivedKey, KdfConfig, PasskeyAlgorithm, SealedBox, SecretKey,
};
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
}

#[derive(Deserialize)]
struct KeyslotEnvelopeVectors {
    aad: String,
    nonce_hex: String,
    plaintext_hex: String,
    ciphertext_hex: String,
    reuse_input: String,
    reuse_hmac_hex: String,
}

#[test]
fn ot1_vectors_match_frozen_json() {
    let raw = include_str!("vectors/secret-key-ot1.json");
    let vecs: Ot1Vectors = serde_json::from_str(raw).unwrap();
    assert_eq!(vecs.cases.len(), 2);

    for case in vecs.cases {
        let bytes: [u8; 16] = hex::decode(&case.secret_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let sk = SecretKey::from_bytes(bytes);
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

    // Ensure domain separation never collides across subkeys
    assert_ne!(
        master_decomposed.muk.as_bytes(),
        master_decomposed.sync_auth_root.as_bytes()
    );
    assert_ne!(
        master_decomposed.muk.as_bytes(),
        master_decomposed.local_db_key.as_bytes()
    );

    // Composed UTF-8 NFKC password must derive identical MUK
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
}

#[test]
fn keyslot_envelope_and_reuse_hmac_match_frozen_json() {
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

    // Wrong AAD must reject authentication tag cleanly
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

    let reuse_key_bytes: [u8; 32] = hex::decode(&two_skd.vault_subkeys.reuse_audit_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let reuse_key = DerivedKey::from_bytes(reuse_key_bytes);
    let tag = hmac_sha256(&reuse_key, env.reuse_input.as_bytes());
    assert_eq!(hex::encode(tag), env.reuse_hmac_hex);
}

#[test]
fn passkey_es256_ed25519_and_x25519_qr_pairing_work_end_to_end() {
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

    // Ephemeral X25519 QR device pairing (phone <-> desktop)
    let (phone_priv, phone_pub) = generate_pairing_keypair().unwrap();
    let (desktop_priv, desktop_pub) = generate_pairing_keypair().unwrap();
    let session_nonce = b"pair-session-01945";

    let (phone_key, phone_sas) =
        complete_pairing_key_agreement(phone_priv, &desktop_pub, session_nonce).unwrap();
    let (desktop_key, desktop_sas) =
        complete_pairing_key_agreement(desktop_priv, &phone_pub, session_nonce).unwrap();

    assert_eq!(phone_sas, desktop_sas);
    assert_eq!(phone_sas.len(), 6);
    assert!(ct_eq(phone_key.as_bytes(), desktop_key.as_bytes()));
}

//! Runtime-hardening invariants: redacted diagnostics, panic/poison recovery, input
//! zeroization, thread contention, malformed-input totality, and empty-AAD rejection.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Cursor;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::thread;

use otter_crypto::{
    compute_session_verifier, harden_process_memory, opaque_client_login_start,
    opaque_client_register_start, open_aes256_gcm, open_kc_aes256_gcm, open_keyslot_frame,
    open_stream, respond_hybrid_pairing, seal_aes256_gcm_with_nonce, seal_kc_aes256_gcm,
    seal_keyslot_frame, seal_stream, verify_inclusion, ClientLoginState, ClientRegState,
    CommittedSealedBox, CryptoError, DerivedKey, GuardedSecret, HybridPairingInitiator,
    KeyslotKind, MerkleProof, MerkleProofStep, OpaqueServerKeypair, PasskeyAlgorithm, SecretKey,
    ServerLoginState, ShamirShare, KEYSLOT_FRAME_LEN,
};

const AAD: &[u8] = b"otter:hardening:aad";

fn key(seed: u8) -> DerivedKey {
    DerivedKey::from_bytes([seed; 32]).expect("guarded key page allocates")
}

#[test]
fn debug_representation_never_leaks_secret_material() {
    let raw = [0xAB; 16];
    let sk = SecretKey::from_bytes(raw).unwrap();
    let encoded = sk.to_ot1_stack().unwrap();
    let debug = format!("{sk:?}");
    assert!(debug.contains("REDACTED"));
    assert!(!debug.contains(&hex::encode(raw)));
    assert!(!debug.contains(encoded.as_str()));
    assert!(format!("{encoded:?}").contains("REDACTED"));

    let derived = key(0xCD);
    let debug = format!("{derived:?}");
    assert!(debug.contains("REDACTED"));
    assert!(!debug.contains(&hex::encode([0xCD; 32])));

    let mut guarded_raw = [0xEF; 32];
    let guarded = GuardedSecret::new(&mut guarded_raw).unwrap();
    let debug = format!("{guarded:?}");
    assert!(debug.contains("REDACTED"));
    assert!(!debug.contains(&hex::encode([0xEF; 32])));

    let master = {
        let sk = SecretKey::from_bytes([0x42; 16]).unwrap();
        otter_crypto::derive_master_keys_2skd(
            "correct horse battery staple",
            &sk,
            &[0x11; 16],
            b"vault-debug",
            b"slot-debug",
            otter_crypto::KdfConfig {
                iterations: otter_crypto::MIN_PBKDF2_ITERATIONS,
            },
        )
        .unwrap()
    };
    assert!(format!("{master:?}").contains("REDACTED"));

    let subkeys = otter_crypto::derive_vault_subkeys(&derived).unwrap();
    assert!(format!("{subkeys:?}").contains("REDACTED"));

    let shares = otter_crypto::split_secret_key(&sk, 2, 3).unwrap();
    let share_debug = format!("{:?}", shares[0]);
    assert!(share_debug.contains("REDACTED"));
    assert!(format!("{:?}", shares[0].to_ot1s_stack().unwrap()).contains("REDACTED"));

    let initiator = HybridPairingInitiator::generate().unwrap();
    assert!(format!("{initiator:?}").contains("REDACTED"));

    let server = OpaqueServerKeypair::generate().unwrap();
    assert!(format!("{server:?}").contains("REDACTED"));
    let auth_root = key(0x3C);
    let (reg_state, _reg_request) = opaque_client_register_start(&auth_root).unwrap();
    assert!(format!("{reg_state:?}").contains("REDACTED"));
    let (login_state, _) = opaque_client_login_start(&auth_root).unwrap();
    assert!(format!("{login_state:?}").contains("REDACTED"));

    // Drive a full login so every server/client state and output type is constructed.
    let (reg_state, reg_request) = {
        let (state, request) = opaque_client_register_start(&auth_root).unwrap();
        (
            ClientRegState::deserialize(&state.serialize()).unwrap(),
            request,
        )
    };
    let reg_response = server
        .start_registration(&reg_request, b"debug-user")
        .unwrap();
    let (upload, _) = reg_state.finish(&auth_root, &reg_response).unwrap();
    let password_file = OpaqueServerKeypair::finish_registration(&upload).unwrap();

    let (login_state, credential_request) = opaque_client_login_start(&auth_root).unwrap();
    let login_state = ClientLoginState::deserialize(&login_state.serialize()).unwrap();
    let (server_state, credential_response) = server
        .start_login(Some(&password_file), &credential_request, b"debug-user")
        .unwrap();
    let server_state = ServerLoginState::deserialize(&server_state.serialize()).unwrap();
    assert!(format!("{server_state:?}").contains("REDACTED"));
    let output = login_state
        .finish(&auth_root, &credential_response)
        .unwrap();
    assert!(format!("{output:?}").contains("REDACTED"));
    assert!(!format!("{output:?}").contains(&hex::encode([0x3C; 32])));
    let _ = server_state.finish(&output.finalization).unwrap();

    // Session debug output is redacted while a key schedule is expanded.
    otter_crypto::with_aes256_gcm_session(&derived, |session| {
        assert!(format!("{session:?}").contains("REDACTED"));
        Ok(())
    })
    .unwrap();
}

#[test]
fn guarded_secret_reseals_and_recovers_after_closure_panic() {
    let mut raw = [0x5A; 32];
    let guarded = GuardedSecret::new(&mut raw).unwrap();
    assert_eq!(raw, [0u8; 32], "caller input must be zeroized");

    let result = catch_unwind(AssertUnwindSafe(|| {
        let _ = guarded.expose_read(|_| -> () { panic!("intentional panic inside read window") });
    }));
    assert!(result.is_err());

    // The page must be sealed again and the poisoned mutex must not brick access.
    guarded
        .expose_read(|bytes| assert_eq!(bytes, &[0x5A; 32]))
        .expect("poison recovery keeps the guarded secret readable");
}

#[test]
fn guarded_secret_serializes_heavy_thread_contention() {
    let guarded = Arc::new(GuardedSecret::new(&mut [0x6B; 32]).unwrap());
    let mut handles = Vec::new();
    for _ in 0..8 {
        let guarded = Arc::clone(&guarded);
        handles.push(thread::spawn(move || {
            for _ in 0..250 {
                guarded
                    .expose_read(|bytes| assert_eq!(bytes, &[0x6B; 32]))
                    .unwrap();
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
}

#[test]
fn malformed_inputs_are_total_and_never_panic() {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        for candidate in [
            "",
            " ",
            "OT1",
            "OT1-",
            "OT1-000000-000000-000000-000000-000",
            "OT1S-000000-000000-000000-000000-000-0",
            "ΩT1-000000-000000-000000-000000-000",
            "OT1-000000-000000-000000-000000-00\x00",
        ] {
            let _ = SecretKey::verify_ot1_format(candidate);
            let _ = SecretKey::parse_ot1(candidate);
            let _ = ShamirShare::verify_ot1s_format(candidate);
            let _ = ShamirShare::parse_ot1s(candidate);
        }
        let long = "A".repeat(1 << 20);
        let _ = SecretKey::parse_ot1(&long);
        let _ = ShamirShare::parse_ot1s(&long);

        let mut out = Vec::new();
        let _ = open_stream(&key(1), Cursor::new(&[][..]), &mut out, AAD);
        let _ = open_stream(&key(1), Cursor::new(&[0u8; 7][..]), &mut out, AAD);
        let _ = open_stream(&key(1), Cursor::new(vec![0xFFu8; 4096]), &mut out, AAD);

        let empty_box = CommittedSealedBox {
            nonce: [0u8; 12],
            commitment: [0u8; 32],
            ciphertext: Vec::new(),
        };
        let _ = open_kc_aes256_gcm(&key(1), &empty_box, AAD);
        let _ = open_keyslot_frame(&key(1), &empty_box, AAD);
        let _ = open_aes256_gcm(
            &key(1),
            &otter_crypto::SealedBox {
                nonce: [0u8; 12],
                ciphertext: vec![0u8; 3],
            },
            AAD,
        );

        let _ = OpaqueServerKeypair::deserialize(&[]);
        let _ = OpaqueServerKeypair::deserialize(&[0xFF; 64]);
        let _ = ClientRegState::deserialize(&[0u8; 64]);
        let _ = ClientLoginState::deserialize(&[0u8; 64]);
        let _ = ServerLoginState::deserialize(&[0u8; 64]);

        let initiator = HybridPairingInitiator::generate().unwrap();
        let public = initiator.public_bundle();
        let mut bad = public.clone();
        bad.mlkem_encapsulation_key.clear();
        let _ = respond_hybrid_pairing(&bad, AAD);
        let mut bad_ciphertext = respond_hybrid_pairing(&public, AAD).unwrap().0;
        bad_ciphertext.mlkem_ciphertext.truncate(1);
        let _ = initiator.complete(&bad_ciphertext, AAD);

        let _ = otter_crypto::passkey_public_key(PasskeyAlgorithm::Es256, &[0u8; 3]);
        let _ = otter_crypto::sign_passkey_assertion(PasskeyAlgorithm::Ed25519, &[0u8; 3], AAD);

        let proof = MerkleProof {
            leaf_index: usize::MAX,
            leaf_count: u64::MAX,
            steps: vec![MerkleProofStep {
                sibling: [0u8; 32],
                sibling_on_right: true,
            }],
        };
        assert!(!verify_inclusion(&key(1), &[0u8; 32], &[0u8; 32], &proof).unwrap());
    }));
    assert!(outcome.is_ok(), "parsers must return errors, never panic");
}

#[test]
fn empty_aad_is_rejected_at_every_layer() {
    let key = key(0x44);
    let plaintext = b"otter";
    assert_eq!(
        seal_aes256_gcm_with_nonce(&key, plaintext, b"", [0u8; 12]).err(),
        Some(CryptoError::InvalidInput)
    );
    assert_eq!(
        open_aes256_gcm(
            &key,
            &otter_crypto::SealedBox {
                nonce: [0u8; 12],
                ciphertext: vec![0u8; 22],
            },
            b""
        )
        .err(),
        Some(CryptoError::InvalidInput)
    );
    assert_eq!(
        seal_kc_aes256_gcm(&key, plaintext, b"").err(),
        Some(CryptoError::InvalidInput)
    );
    assert_eq!(
        open_kc_aes256_gcm(
            &key,
            &seal_kc_aes256_gcm(&key, plaintext, AAD).unwrap(),
            b""
        )
        .err(),
        Some(CryptoError::InvalidInput)
    );
    assert_eq!(
        seal_keyslot_frame(&key, KeyslotKind::Primary2Skd, 0, plaintext, b"").err(),
        Some(CryptoError::InvalidInput)
    );
    assert_eq!(
        seal_stream(&key, Cursor::new(plaintext), &mut Vec::new(), b"").err(),
        Some(CryptoError::InvalidInput)
    );
    assert_eq!(
        open_stream(&key, Cursor::new(&[][..]), &mut Vec::new(), b"").err(),
        Some(CryptoError::InvalidInput)
    );

    let sealed = seal_keyslot_frame(&key, KeyslotKind::Primary2Skd, 0, plaintext, AAD).unwrap();
    assert_eq!(sealed.ciphertext.len(), KEYSLOT_FRAME_LEN + 16);
    assert_eq!(
        open_keyslot_frame(&key, &sealed, b"").err(),
        Some(CryptoError::InvalidInput)
    );
}

#[test]
fn session_verifier_rejects_empty_passwords() {
    let subkeys = otter_crypto::derive_vault_subkeys(&key(0x55)).unwrap();
    assert_eq!(
        compute_session_verifier(&subkeys.session_verify_key, "").err(),
        Some(CryptoError::InvalidInput)
    );
    let verifier = compute_session_verifier(&subkeys.session_verify_key, "valid").unwrap();
    assert!(
        !otter_crypto::verify_session_password(&subkeys.session_verify_key, &verifier, "").unwrap()
    );
}

#[test]
fn process_memory_hardening_is_idempotent_and_safe() {
    harden_process_memory();
    harden_process_memory();
}

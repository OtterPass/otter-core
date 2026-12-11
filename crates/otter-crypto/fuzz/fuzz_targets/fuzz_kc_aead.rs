#![no_main]

use libfuzzer_sys::fuzz_target;
use otter_crypto::{open_kc_aes256_gcm, CommittedSealedBox, DerivedKey, COMMITMENT_LEN, NONCE_LEN};

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 + NONCE_LEN + COMMITMENT_LEN + 1 {
        return;
    }
    let key_bytes: [u8; 32] = match data[..32].try_into() {
        Ok(b) => b,
        Err(_) => return,
    };
    let nonce: [u8; NONCE_LEN] = match data[32..32 + NONCE_LEN].try_into() {
        Ok(b) => b,
        Err(_) => return,
    };
    let comm_start = 32 + NONCE_LEN;
    let commitment: [u8; COMMITMENT_LEN] =
        match data[comm_start..comm_start + COMMITMENT_LEN].try_into() {
            Ok(b) => b,
            Err(_) => return,
        };
    let ciphertext = data[comm_start + COMMITMENT_LEN..].to_vec();
    if let Ok(key) = DerivedKey::from_bytes(key_bytes) {
        let sealed = CommittedSealedBox {
            nonce,
            commitment,
            ciphertext,
        };
        let _ = open_kc_aes256_gcm(&key, &sealed, b"otter:fuzz-aad");
    }
});

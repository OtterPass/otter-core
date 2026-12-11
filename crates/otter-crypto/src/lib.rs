//! Cryptography kernel for Otter (`ring` + `ML-KEM-768` + `2SKD` + `OT1` + Shamir `GF(256)` + OS hardening).

pub mod aead;
pub mod error;
pub mod kdf;
pub mod keyslot;
pub mod memory;
pub mod passkeys;
pub mod pq_pairing;
pub mod secret_key;
pub mod shamir;

pub use aead::{
    open_aes256_gcm, seal_aes256_gcm, seal_aes256_gcm_with_nonce, SealedBox, NONCE_LEN,
};
pub use error::CryptoError;
pub use kdf::{
    derive_master_keys_2skd, derive_vault_subkeys, hmac_sha256, normalize_password, DerivedKey,
    KdfConfig, MasterKeys, VaultSubkeys, DEFAULT_PBKDF2_ITERATIONS, KEY_LEN, MIN_PBKDF2_ITERATIONS,
    SALT_LEN,
};
pub use keyslot::{
    compute_audit_chain_mac, open_keyslot_frame, seal_keyslot_frame, KeyslotKind, KEYSLOT_FRAME_LEN,
};
pub use memory::{ct_eq, harden_process_memory};
pub use passkeys::{
    generate_passkey_pkcs8, passkey_public_key, sign_passkey_assertion, PasskeyAlgorithm,
};
pub use pq_pairing::{
    respond_hybrid_pairing, HybridCiphertextBundle, HybridPairingInitiator, HybridPublicBundle,
};
pub use secret_key::{SecretKey, SECRET_KEY_LEN};
pub use shamir::{
    reconstruct_secret_key, split_secret_key, split_with_coeffs, ShamirShare, MAX_SHARE_COUNT,
    MIN_SHARE_THRESHOLD,
};

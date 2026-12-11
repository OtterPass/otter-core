//! Cryptography kernel for Otter (`ring` + `2SKD` + `OT1` + `AES-256-GCM` + OS hardening).

pub mod aead;
pub mod error;
pub mod kdf;
pub mod memory;
pub mod passkeys;
pub mod secret_key;

pub use aead::{
    open_aes256_gcm, seal_aes256_gcm, seal_aes256_gcm_with_nonce, SealedBox, NONCE_LEN,
};
pub use error::CryptoError;
pub use kdf::{
    derive_master_keys_2skd, derive_vault_subkeys, hmac_sha256, normalize_password, DerivedKey,
    KdfConfig, MasterKeys, VaultSubkeys, DEFAULT_PBKDF2_ITERATIONS, KEY_LEN, MIN_PBKDF2_ITERATIONS,
    SALT_LEN,
};
pub use memory::{ct_eq, harden_process_memory};
pub use passkeys::{
    complete_pairing_key_agreement, generate_pairing_keypair, generate_passkey_pkcs8,
    passkey_public_key, sign_passkey_assertion, PasskeyAlgorithm,
};
pub use secret_key::{SecretKey, SECRET_KEY_LEN};

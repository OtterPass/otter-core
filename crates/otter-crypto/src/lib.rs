#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_debug_implementations)]

pub mod aead;
pub mod error;
#[cfg(feature = "fault-injection")]
pub mod fault;
#[cfg(not(feature = "fault-injection"))]
#[path = "fault_stub.rs"]
mod fault;
pub mod guarded;
pub mod kdf;
pub mod keyslot;
pub mod memory;
pub mod merkle;
pub mod opaque_auth;
pub mod passkeys;
pub mod pq_pairing;
pub mod secret_key;
pub mod shamir;
pub mod stream;

pub use aead::{
    open_aes256_gcm, open_aes256_gcm_in_place, open_kc_aes256_gcm, seal_aes256_gcm,
    seal_aes256_gcm_in_place, seal_aes256_gcm_with_nonce, seal_kc_aes256_gcm,
    with_aes256_gcm_session, Aes256GcmSession, CommittedSealedBox, SealedBox, COMMITMENT_LEN,
    NONCE_LEN,
};
pub use error::CryptoError;
pub use guarded::GuardedSecret;
pub use kdf::{
    compute_session_verifier, derive_backup_key_2skd, derive_backup_key_portable,
    derive_master_keys_2skd, derive_portable_argon2id, derive_vault_subkeys, hmac_sha256,
    normalize_password, verify_session_password, DerivedKey, KdfConfig, MasterKeys, VaultSubkeys,
    ARGON2_BACKUP_ITERATIONS, ARGON2_BACKUP_MEMORY_KIB, ARGON2_BACKUP_PARALLELISM,
    DEFAULT_PBKDF2_ITERATIONS, KEY_LEN, MAX_BACKUP_PBKDF2_ITERATIONS, MIN_PBKDF2_ITERATIONS,
    SALT_LEN,
};
pub use keyslot::{
    compute_audit_chain_mac, open_keyslot_frame, open_keyslot_to_derived_key, seal_keyslot_frame,
    KeyslotKind, KEYSLOT_FRAME_LEN,
};
pub use memory::{ct_eq, harden_process_memory};
pub use merkle::{
    merkle_leaf_hash, verify_inclusion, MerkleProof, MerkleProofStep, MerkleTree, DIGEST_LEN,
};
pub use opaque_auth::{
    opaque_client_login_start, opaque_client_register_start, ClientLoginState, ClientRegState,
    OpaqueLoginOutput, OpaqueServerKeypair, OtterOpaqueSuite, ServerLoginState, OPAQUE_KEY_LEN,
};
pub use passkeys::{
    generate_passkey_pkcs8, passkey_public_key, sign_passkey_assertion, PasskeyAlgorithm,
};
pub use pq_pairing::{
    respond_hybrid_pairing, HybridCiphertextBundle, HybridPairingInitiator, HybridPublicBundle,
};
pub use secret_key::{Ot1StackBuf, SecretKey, SECRET_KEY_LEN};
pub use shamir::{
    reconstruct_secret_key, split_secret_key, split_with_coeffs, Ot1sStackBuf, ShamirShare,
    MAX_SHARE_COUNT, MIN_SHARE_THRESHOLD,
};
pub use stream::{open_stream, seal_stream, STREAM_CHUNK_SIZE};

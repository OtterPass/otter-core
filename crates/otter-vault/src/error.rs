//! Non-leaking vault errors safe to map across FFI boundaries.

use otter_crypto::CryptoError;
use thiserror::Error;

/// Generic vault error that never carries plaintext secrets.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VaultError {
    /// Payload is malformed, inconsistent, or exceeds a bound.
    #[error("invalid vault item payload")]
    InvalidPayload,
    /// Vault identifier is empty or contains the AAD separator.
    #[error("invalid vault identifier")]
    InvalidVaultId,
    /// Cryptographic operation failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

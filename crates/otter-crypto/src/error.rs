use thiserror::Error;

/// Generic, non-leaking cryptographic errors safe to map across FFI boundaries.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid cryptographic input")]
    InvalidInput,
    #[error("invalid secret key format")]
    InvalidSecretKey,
    #[error("secret key checksum mismatch")]
    InvalidChecksum,
    #[error("cryptographic operation failed")]
    OperationFailed,
}

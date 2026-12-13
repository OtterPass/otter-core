use thiserror::Error;

/// Failures from the encrypted storage layer.
///
/// Variants are intentionally coarse: callers learn whether the database, the
/// key, the row, or the envelope failed without exposing SQL, paths, or tag
/// details across an FFI boundary.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StorageError {
    /// The database key is wrong or the file is not a SQLCipher database.
    #[error("invalid database key")]
    InvalidKey,
    /// The database exists but has not been initialized as a vault.
    #[error("vault database is not initialized")]
    NotInitialized,
    /// The database was already initialized and cannot be created again.
    #[error("vault database is already initialized")]
    AlreadyInitialized,
    /// The database schema is newer than this build understands.
    #[error("unsupported vault schema version {0}")]
    UnsupportedSchema(u32),
    /// The applied migration does not match the compiled schema.
    #[error("vault migration {0} does not match the compiled schema")]
    MigrationMismatch(u32),
    /// The linked SQLCipher version or configuration is not supported.
    #[error("unsupported SQLCipher build: {0}")]
    UnsupportedSqlCipher(String),
    /// The database row or its metadata is malformed.
    #[error("vault database is corrupted")]
    Corrupted,
    /// The database belongs to a different vault identifier.
    #[error("vault identifier mismatch")]
    VaultMismatch,
    /// The vault identifier is empty, too long, or contains the AAD separator.
    #[error("invalid vault identifier")]
    InvalidVaultId,
    /// The database file is missing or cannot be opened.
    #[error("vault database is unavailable")]
    Unavailable,
    /// The requested item does not exist.
    #[error("vault item was not found")]
    NotFound,
    /// Another connection holds a lock needed by a maintenance operation.
    #[error("vault database is busy")]
    Busy,
    /// The write raced a newer revision or violated a uniqueness constraint.
    #[error("vault revision conflict")]
    Conflict,
    /// The envelope does not match the row it was stored on.
    #[error("invalid vault item payload")]
    InvalidPayload,
    /// The linked SQLite library is plain SQLite rather than SQLCipher.
    #[error("SQLCipher support is not available")]
    SqlCipherUnavailable,
    /// The archive is malformed, truncated, or failed authentication.
    ///
    /// This is deliberately one variant so a wrong password, a wrong secret
    /// key, and a tampered archive are indistinguishable to the caller.
    #[error("invalid or corrupted backup archive")]
    InvalidArchive,
    /// The archive declares a header version this build does not understand.
    #[error("unsupported backup archive version {0}")]
    UnsupportedArchiveVersion(u16),
    /// The supplied credentials do not match the archive's derivation mode.
    #[error("backup archive requires a different credential type")]
    ArchiveModeMismatch,
    /// Import requires an empty target vault in v1; merging is not supported.
    #[error("backup import target vault is not empty")]
    ArchiveTargetNotEmpty,
    /// The operating system refused an I/O operation.
    #[error("vault storage I/O failed")]
    Io(#[from] std::io::Error),
    /// Cryptographic failure while preparing or opening an envelope.
    #[error(transparent)]
    Crypto(#[from] otter_crypto::CryptoError),
    /// The envelope failed vault-level validation.
    #[error(transparent)]
    Vault(#[from] otter_vault::VaultError),
    /// The underlying database rejected an operation.
    #[error("vault database operation failed")]
    Database(#[source] rusqlite::Error),
}

impl From<rusqlite::Error> for StorageError {
    fn from(error: rusqlite::Error) -> Self {
        match &error {
            rusqlite::Error::SqliteFailure(code, _) => match code.code {
                rusqlite::ErrorCode::NotADatabase => Self::InvalidKey,
                rusqlite::ErrorCode::DatabaseCorrupt => Self::Corrupted,
                rusqlite::ErrorCode::ConstraintViolation => Self::Conflict,
                rusqlite::ErrorCode::CannotOpen => Self::Unavailable,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                    Self::Busy
                }
                _ => Self::Database(error),
            },
            _ => Self::Database(error),
        }
    }
}

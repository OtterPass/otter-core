//! Encrypted SQLite vault persistence, migrations, `.otterbak` archive codec, and importers.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![forbid(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_debug_implementations)]

mod backup;
mod error;
mod store;

pub use backup::{
    export_archive, export_archive_portable, export_archive_with_iterations, import_manifest,
    import_manifest_with_limits, inspect_archive, inspect_archive_with_limits, read_archive,
    read_archive_with_limits, restore_archive, restore_archive_with_limits, ArchiveCredentials,
    ArchiveLimits, ArchiveMode, BackupItem, BackupManifest, ImportReport, PortableBackupConsent,
    MAX_BACKUP_ITEMS, MAX_BACKUP_MANIFEST_BYTES,
};
pub use error::StorageError;
pub use otter_crypto::{DerivedKey, SecretKey};
pub use otter_vault::{CryptoError, ItemEnvelope, ItemId, ItemMetadata, VaultItem};
pub use store::{MigrationInfo, StoreTransaction, VaultStore};

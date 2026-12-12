//! Encrypted SQLite vault persistence, migrations, `.otterbak` archive codec, and importers.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![forbid(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_debug_implementations)]

mod error;
mod store;

pub use error::StorageError;
pub use otter_vault::{CryptoError, ItemEnvelope, ItemId, ItemMetadata, VaultItem};
pub use store::{MigrationInfo, StoreTransaction, VaultStore};

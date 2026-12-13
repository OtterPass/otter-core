//! `.otterbak` v1 encrypted archive export, read, and restore.
//!
//! The on-disk format is pinned in `specs/04-storage.md`: a 64-byte outer
//! header followed by an `AES-256-GCM-STREAM` section whose plaintext is the
//! canonical JSON manifest. Headers are validated before any KDF work, and
//! authentication failures collapse into one error so a wrong password, a
//! wrong secret key, and a tampered archive are indistinguishable.
//!
//! Export destinations are renamed into place and replace any existing file.
//! Callers must never pass the live vault database or one of its sidecars;
//! [`VaultStore`] intentionally does not expose its path, so the host owns
//! that check.

use std::{
    collections::HashSet,
    fmt,
    fs::File,
    io::{self, BufReader, Cursor, Read, Write},
    marker::PhantomData,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use otter_crypto::{
    derive_backup_key_2skd, derive_backup_key_portable, open_stream, seal_stream, CryptoError,
    DerivedKey, SecretKey, ARGON2_BACKUP_ITERATIONS, ARGON2_BACKUP_MEMORY_KIB,
    ARGON2_BACKUP_PARALLELISM, DEFAULT_PBKDF2_ITERATIONS, MAX_BACKUP_PBKDF2_ITERATIONS,
    MIN_PBKDF2_ITERATIONS, SALT_LEN,
};
use otter_vault::{ItemEnvelope, ItemId, ItemMetadata, VaultItem};
use serde::{de::Visitor, Deserialize, Deserializer, Serialize};
use tempfile::NamedTempFile;
use zeroize::{Zeroize, Zeroizing};

use crate::{store::MAX_VAULT_ID_LEN, StorageError, VaultStore};

const MAGIC: &[u8; 4] = b"OTTR";
const HEADER_VERSION: u16 = 1;
const HEADER_LEN: usize = 64;
const FLAGS: u16 = 0;
const MODE_2SKD: u8 = 1;
const KDF_PBKDF2: u8 = 1;
const MODE_PORTABLE: u8 = 2;
const KDF_ARGON2ID: u8 = 2;
const ARCHIVE_AAD: &[u8] = b"otter:backup";
const STREAM_SALT_LEN: usize = 16;
const COMMITMENT_LEN: usize = 32;
const GCM_TAG_LEN: usize = 16;
const MIN_ARCHIVE_LEN: u64 =
    HEADER_LEN as u64 + STREAM_SALT_LEN as u64 + COMMITMENT_LEN as u64 + 4 + GCM_TAG_LEN as u64;

/// Default maximum accepted plaintext manifest size (1 GiB).
pub const MAX_BACKUP_MANIFEST_BYTES: u64 = 1 << 30;
/// Default maximum accepted number of items in one manifest.
pub const MAX_BACKUP_ITEMS: usize = 1_000_000;

/// Resource ceilings applied while reading or importing an archive.
///
/// The defaults are the `specs/04-storage.md` values. Lowering them is always
/// safe; raising them is a deliberate memory-versus-capability trade-off by the
/// host application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// Maximum decrypted manifest bytes.
    pub max_manifest_bytes: u64,
    /// Maximum item rows in the manifest.
    pub max_items: usize,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_manifest_bytes: MAX_BACKUP_MANIFEST_BYTES,
            max_items: MAX_BACKUP_ITEMS,
        }
    }
}

impl ArchiveLimits {
    fn checked(self) -> Result<Self, StorageError> {
        if self.max_manifest_bytes == 0 || self.max_items == 0 {
            return Err(StorageError::InvalidArchive);
        }
        Ok(self)
    }
}

/// Derivation mode declared by an archive header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveMode {
    /// Master password plus the 128-bit `OT1` secret key.
    TwoSecretKey,
    /// A single passphrase protected only by Argon2id.
    PortablePassphrase,
}

/// Explicit acknowledgement that a portable archive is offline-guessable.
///
/// Portable archives are protected by one secret instead of two. The writer
/// API requires this token so a caller cannot select portable mode through a
/// boolean default or an accidental fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortableBackupConsent(());

impl PortableBackupConsent {
    /// Returns the consent token for an explicitly requested portable backup.
    #[must_use]
    pub fn explicitly_allow_offline_guessable_backup() -> Self {
        Self(())
    }
}

/// Credentials supplied when reading an archive.
#[derive(Clone, Copy)]
pub enum ArchiveCredentials<'a> {
    /// Master password plus the `OT1` secret key for a `2SKD` archive.
    PasswordAndSecretKey {
        /// Master password, NFKC-normalized by the KDF.
        password: &'a str,
        /// The user's `OT1` secret key.
        secret_key: &'a SecretKey,
    },
    /// Single passphrase for a portable archive.
    PortablePassphrase {
        /// Recovery passphrase, NFKC-normalized by the KDF.
        passphrase: &'a str,
    },
}

impl fmt::Debug for ArchiveCredentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = match self {
            Self::PasswordAndSecretKey { .. } => "password-and-secret-key",
            Self::PortablePassphrase { .. } => "portable-passphrase",
        };
        f.debug_struct("ArchiveCredentials")
            .field("mode", &mode)
            .finish_non_exhaustive()
    }
}

/// One item row in an archive manifest.
///
/// Live items carry a payload; tombstones carry `None` and keep only the
/// metadata needed to reason about deletions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupItem {
    /// Opaque item identifier.
    pub item_id: ItemId,
    /// Monotonic item revision.
    pub revision: u64,
    /// Last update time, Unix milliseconds.
    pub updated_at_ms: u64,
    /// Soft-delete timestamp, Unix milliseconds.
    pub deleted_at_ms: Option<u64>,
    /// Decrypted payload, or `None` for a tombstone.
    pub item: Option<VaultItem>,
}

/// Authenticated plaintext manifest of an `.otterbak` archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawManifest")]
pub struct BackupManifest {
    /// Always `otter.backup`.
    pub format: String,
    /// Format version; always `1`.
    pub version: u16,
    /// Identifier of the vault this snapshot came from.
    pub vault_id: String,
    /// Snapshot creation time, Unix milliseconds.
    pub created_at_ms: u64,
    /// Item rows, canonically sorted by `item_id` on write.
    pub items: Vec<BackupItem>,
}

impl BackupManifest {
    /// Required manifest format marker.
    pub const FORMAT: &'static str = "otter.backup";
    /// Supported manifest format version.
    pub const VERSION: u16 = 1;

    /// Re-validates every manifest invariant using the default archive limits.
    ///
    /// Deserialization already performs this validation; callers that mutate a
    /// manifest in memory must call it before exporting or importing.
    pub fn validate(&self) -> Result<(), StorageError> {
        self.validate_with_limits(ArchiveLimits::default())
    }

    /// Re-validates every manifest invariant using explicit resource limits.
    pub fn validate_with_limits(&self, limits: ArchiveLimits) -> Result<(), StorageError> {
        let limits = limits.checked()?;
        if self.format != Self::FORMAT {
            return Err(StorageError::InvalidArchive);
        }
        if self.version != Self::VERSION {
            return Err(StorageError::UnsupportedArchiveVersion(self.version));
        }
        if self.vault_id.is_empty()
            || self.vault_id.len() > MAX_VAULT_ID_LEN
            || self.vault_id.contains(':')
            || self.vault_id.contains('\0')
        {
            return Err(StorageError::InvalidArchive);
        }
        if self.items.len() > limits.max_items {
            return Err(StorageError::InvalidArchive);
        }

        let max_storage_time = i64::MAX as u64;
        let mut seen = HashSet::with_capacity(self.items.len());
        for row in &self.items {
            if row.revision == 0
                || row.revision > max_storage_time
                || row.updated_at_ms > max_storage_time
                || row
                    .deleted_at_ms
                    .is_some_and(|value| value > max_storage_time)
                || !seen.insert(row.item_id)
            {
                return Err(StorageError::InvalidArchive);
            }
            match (&row.item, row.deleted_at_ms) {
                (Some(item), None) if item.is_valid(row.revision) => {}
                (None, Some(_)) => {}
                _ => return Err(StorageError::InvalidArchive),
            }
        }
        Ok(())
    }
}

/// Outcome of importing a manifest into an empty vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportReport {
    /// Live items re-encrypted into the target vault.
    pub imported: usize,
    /// Tombstones dropped because a restore into an empty vault has nothing
    /// to delete.
    pub tombstones_skipped: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    format: String,
    version: u16,
    vault_id: String,
    created_at_ms: u64,
    items: Vec<RawItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawItem {
    item_id: ItemId,
    revision: u64,
    updated_at_ms: u64,
    #[serde(default)]
    deleted_at_ms: Maybe<u64>,
    #[serde(default)]
    item: Maybe<VaultItem>,
}

/// Distinguishes a missing field from an explicit JSON `null`.
enum Maybe<T> {
    Missing,
    Null,
    Value(T),
}

impl<T> Default for Maybe<T> {
    fn default() -> Self {
        Self::Missing
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Maybe<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct MaybeVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for MaybeVisitor<T> {
            type Value = Maybe<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("null or a value")
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(Maybe::Null)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Maybe::Null)
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                T::deserialize(deserializer).map(Maybe::Value)
            }
        }

        deserializer.deserialize_option(MaybeVisitor(PhantomData))
    }
}

impl TryFrom<RawManifest> for BackupManifest {
    type Error = StorageError;

    fn try_from(raw: RawManifest) -> Result<Self, Self::Error> {
        let items = raw
            .items
            .into_iter()
            .map(BackupItem::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let manifest = Self {
            format: raw.format,
            version: raw.version,
            vault_id: raw.vault_id,
            created_at_ms: raw.created_at_ms,
            items,
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

impl TryFrom<RawItem> for BackupItem {
    type Error = StorageError;

    fn try_from(raw: RawItem) -> Result<Self, Self::Error> {
        let deleted_at_ms = match raw.deleted_at_ms {
            Maybe::Missing => return Err(StorageError::InvalidArchive),
            Maybe::Null => None,
            Maybe::Value(value) => Some(value),
        };
        let item = match raw.item {
            Maybe::Missing => return Err(StorageError::InvalidArchive),
            Maybe::Null => None,
            Maybe::Value(value) => Some(value),
        };
        Ok(Self {
            item_id: raw.item_id,
            revision: raw.revision,
            updated_at_ms: raw.updated_at_ms,
            deleted_at_ms,
            item,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ArchiveHeader {
    mode: ArchiveMode,
    salt: [u8; SALT_LEN],
    plaintext_len: u64,
    pbkdf2_iterations: u32,
}

impl ArchiveHeader {
    fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..4].copy_from_slice(MAGIC);
        out[4..6].copy_from_slice(&HEADER_VERSION.to_be_bytes());
        out[6..8].copy_from_slice(&(HEADER_LEN as u16).to_be_bytes());
        match self.mode {
            ArchiveMode::TwoSecretKey => {
                out[8] = MODE_2SKD;
                out[9] = KDF_PBKDF2;
                out[12..16].copy_from_slice(&self.pbkdf2_iterations.to_be_bytes());
            }
            ArchiveMode::PortablePassphrase => {
                out[8] = MODE_PORTABLE;
                out[9] = KDF_ARGON2ID;
                out[12..16].copy_from_slice(&ARGON2_BACKUP_MEMORY_KIB.to_be_bytes());
                out[16..20].copy_from_slice(&ARGON2_BACKUP_ITERATIONS.to_be_bytes());
                out[20..24].copy_from_slice(&ARGON2_BACKUP_PARALLELISM.to_be_bytes());
            }
        }
        out[24..40].copy_from_slice(&self.salt);
        out[40..48].copy_from_slice(&self.plaintext_len.to_be_bytes());
        out
    }

    fn decode(bytes: &[u8; HEADER_LEN], limits: ArchiveLimits) -> Result<Self, StorageError> {
        if &bytes[..4] != MAGIC {
            return Err(StorageError::InvalidArchive);
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != HEADER_VERSION {
            return Err(StorageError::UnsupportedArchiveVersion(version));
        }
        if u16::from_be_bytes([bytes[6], bytes[7]]) as usize != HEADER_LEN {
            return Err(StorageError::InvalidArchive);
        }

        let mode = bytes[8];
        let kdf = bytes[9];
        let flags = u16::from_be_bytes([bytes[10], bytes[11]]);
        if flags != FLAGS || bytes[48..64].iter().any(|byte| *byte != 0) {
            return Err(StorageError::InvalidArchive);
        }

        let param1 = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let param2 = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let param3 = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[24..40]);
        if salt.iter().all(|byte| *byte == 0) {
            return Err(StorageError::InvalidArchive);
        }

        let plaintext_len = u64::from_be_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if plaintext_len == 0 || plaintext_len > limits.max_manifest_bytes {
            return Err(StorageError::InvalidArchive);
        }

        match (mode, kdf) {
            (MODE_2SKD, KDF_PBKDF2)
                if param2 == 0
                    && param3 == 0
                    && (MIN_PBKDF2_ITERATIONS..=MAX_BACKUP_PBKDF2_ITERATIONS).contains(&param1) =>
            {
                Ok(Self {
                    mode: ArchiveMode::TwoSecretKey,
                    salt,
                    plaintext_len,
                    pbkdf2_iterations: param1,
                })
            }
            (MODE_PORTABLE, KDF_ARGON2ID)
                if param1 == ARGON2_BACKUP_MEMORY_KIB
                    && param2 == ARGON2_BACKUP_ITERATIONS
                    && param3 == ARGON2_BACKUP_PARALLELISM =>
            {
                Ok(Self {
                    mode: ArchiveMode::PortablePassphrase,
                    salt,
                    plaintext_len,
                    pbkdf2_iterations: 0,
                })
            }
            _ => Err(StorageError::InvalidArchive),
        }
    }
}

enum WriteKey<'a> {
    TwoSecretKey {
        password: &'a str,
        secret_key: &'a SecretKey,
        iterations: u32,
    },
    PortablePassphrase {
        passphrase: &'a str,
    },
}

impl WriteKey<'_> {
    fn mode(&self) -> ArchiveMode {
        match self {
            Self::TwoSecretKey { .. } => ArchiveMode::TwoSecretKey,
            Self::PortablePassphrase { .. } => ArchiveMode::PortablePassphrase,
        }
    }

    fn derive(&self, salt: &[u8; SALT_LEN]) -> Result<DerivedKey, CryptoError> {
        match self {
            Self::TwoSecretKey {
                password,
                secret_key,
                iterations,
            } => derive_backup_key_2skd(password, secret_key, salt, *iterations),
            Self::PortablePassphrase { passphrase } => derive_backup_key_portable(passphrase, salt),
        }
    }
}

/// Exports a vault as a `2SKD` `.otterbak` archive protected by the master
/// password and the `OT1` secret key.
pub fn export_archive(
    store: &VaultStore,
    item_seal_key: &DerivedKey,
    password: &str,
    secret_key: &SecretKey,
    destination: impl AsRef<Path>,
) -> Result<(), StorageError> {
    export_archive_with_iterations(
        store,
        item_seal_key,
        password,
        secret_key,
        DEFAULT_PBKDF2_ITERATIONS,
        destination,
    )
}

/// Exports a `2SKD` archive with an explicit PBKDF2 iteration count.
///
/// The count must be within the range accepted by readers
/// (`600_000..=10_000_000`). Prefer [`export_archive`] unless a user-selected
/// work factor needs to be preserved.
pub fn export_archive_with_iterations(
    store: &VaultStore,
    item_seal_key: &DerivedKey,
    password: &str,
    secret_key: &SecretKey,
    iterations: u32,
    destination: impl AsRef<Path>,
) -> Result<(), StorageError> {
    if !(MIN_PBKDF2_ITERATIONS..=MAX_BACKUP_PBKDF2_ITERATIONS).contains(&iterations) {
        return Err(StorageError::Crypto(CryptoError::InvalidInput));
    }
    let manifest = build_manifest(store, item_seal_key, now_ms())?;
    let salt = random_salt()?;
    write_archive(
        &manifest,
        &WriteKey::TwoSecretKey {
            password,
            secret_key,
            iterations,
        },
        salt,
        destination,
    )
}

/// Exports a vault as a portable `.otterbak` archive protected by one
/// passphrase.
///
/// The [`PortableBackupConsent`] token makes the weaker security model an
/// explicit caller decision.
pub fn export_archive_portable(
    store: &VaultStore,
    item_seal_key: &DerivedKey,
    passphrase: &str,
    consent: PortableBackupConsent,
    destination: impl AsRef<Path>,
) -> Result<(), StorageError> {
    let PortableBackupConsent(()) = consent;
    let manifest = build_manifest(store, item_seal_key, now_ms())?;
    let salt = random_salt()?;
    write_archive(
        &manifest,
        &WriteKey::PortablePassphrase { passphrase },
        salt,
        destination,
    )
}

/// Reads the validated outer header of an archive and returns its mode.
///
/// This performs no KDF work and authenticates nothing. It exists so a UI can
/// ask for the right credential type before attempting a decrypt.
pub fn inspect_archive(source: impl AsRef<Path>) -> Result<ArchiveMode, StorageError> {
    inspect_archive_with_limits(source, ArchiveLimits::default())
}

/// Reads an archive header under explicit resource limits.
pub fn inspect_archive_with_limits(
    source: impl AsRef<Path>,
    limits: ArchiveLimits,
) -> Result<ArchiveMode, StorageError> {
    let limits = limits.checked()?;
    let file = File::open(source)?;
    if file.metadata()?.len() < MIN_ARCHIVE_LEN {
        return Err(StorageError::InvalidArchive);
    }
    let mut reader = BufReader::new(file);
    let mut header_bytes = [0u8; HEADER_LEN];
    reader
        .read_exact(&mut header_bytes)
        .map_err(|_| StorageError::InvalidArchive)?;
    ArchiveHeader::decode(&header_bytes, limits).map(|header| header.mode)
}

/// Reads and authenticates an `.otterbak` archive without importing it.
pub fn read_archive(
    source: impl AsRef<Path>,
    credentials: ArchiveCredentials<'_>,
) -> Result<BackupManifest, StorageError> {
    read_archive_with_limits(source, credentials, ArchiveLimits::default())
}

/// Reads an archive with explicit manifest-size and item-count limits.
pub fn read_archive_with_limits(
    source: impl AsRef<Path>,
    credentials: ArchiveCredentials<'_>,
    limits: ArchiveLimits,
) -> Result<BackupManifest, StorageError> {
    let limits = limits.checked()?;
    let file = File::open(source)?;
    if file.metadata()?.len() < MIN_ARCHIVE_LEN {
        return Err(StorageError::InvalidArchive);
    }

    let mut reader = BufReader::new(file);
    let mut header_bytes = [0u8; HEADER_LEN];
    reader
        .read_exact(&mut header_bytes)
        .map_err(|_| StorageError::InvalidArchive)?;
    let header = ArchiveHeader::decode(&header_bytes, limits)?;

    let archive_key = match (header.mode, credentials) {
        (
            ArchiveMode::TwoSecretKey,
            ArchiveCredentials::PasswordAndSecretKey {
                password,
                secret_key,
            },
        ) => derive_backup_key_2skd(password, secret_key, &header.salt, header.pbkdf2_iterations)?,
        (
            ArchiveMode::PortablePassphrase,
            ArchiveCredentials::PortablePassphrase { passphrase },
        ) => derive_backup_key_portable(passphrase, &header.salt)?,
        _ => return Err(StorageError::ArchiveModeMismatch),
    };

    let mut plaintext = ZeroizingWriter::new(header.plaintext_len);
    open_stream(&archive_key, &mut reader, &mut plaintext, ARCHIVE_AAD)
        .map_err(|_| StorageError::InvalidArchive)?;
    if plaintext.len_u64() != header.plaintext_len {
        return Err(StorageError::InvalidArchive);
    }

    let plaintext = plaintext.into_inner();
    let manifest: BackupManifest =
        serde_json::from_slice(plaintext.as_slice()).map_err(|_| StorageError::InvalidArchive)?;
    manifest.validate_with_limits(limits)?;
    Ok(manifest)
}

/// Imports every live item from `manifest` into an empty vault.
///
/// Tombstones are counted but not inserted: restoring into an empty vault has
/// nothing to delete, and v1 deliberately does not merge archives into
/// non-empty vaults.
pub fn import_manifest(
    store: &mut VaultStore,
    item_seal_key: &DerivedKey,
    manifest: &BackupManifest,
) -> Result<ImportReport, StorageError> {
    import_manifest_with_limits(store, item_seal_key, manifest, ArchiveLimits::default())
}

/// Imports a manifest under explicit item-count limits.
pub fn import_manifest_with_limits(
    store: &mut VaultStore,
    item_seal_key: &DerivedKey,
    manifest: &BackupManifest,
    limits: ArchiveLimits,
) -> Result<ImportReport, StorageError> {
    manifest.validate_with_limits(limits)?;
    let vault_id = store.vault_id().to_owned();
    let mut imported = 0usize;
    let mut tombstones_skipped = 0usize;

    store.transaction(|tx| {
        if !tx.list_envelopes()?.is_empty() {
            return Err(StorageError::ArchiveTargetNotEmpty);
        }
        for row in &manifest.items {
            match &row.item {
                None => tombstones_skipped += 1,
                Some(item) => {
                    let metadata = ItemMetadata {
                        item_id: row.item_id,
                        revision: row.revision,
                        updated_at_ms: row.updated_at_ms,
                        deleted_at_ms: None,
                    };
                    let envelope = ItemEnvelope::seal(item_seal_key, &vault_id, metadata, item)?;
                    tx.insert(&envelope)?;
                    imported += 1;
                }
            }
        }
        Ok(())
    })?;

    Ok(ImportReport {
        imported,
        tombstones_skipped,
    })
}

/// Reads an archive and imports it into an empty vault in one call.
pub fn restore_archive(
    store: &mut VaultStore,
    item_seal_key: &DerivedKey,
    source: impl AsRef<Path>,
    credentials: ArchiveCredentials<'_>,
) -> Result<ImportReport, StorageError> {
    restore_archive_with_limits(
        store,
        item_seal_key,
        source,
        credentials,
        ArchiveLimits::default(),
    )
}

/// Reads and imports an archive under explicit resource limits.
pub fn restore_archive_with_limits(
    store: &mut VaultStore,
    item_seal_key: &DerivedKey,
    source: impl AsRef<Path>,
    credentials: ArchiveCredentials<'_>,
    limits: ArchiveLimits,
) -> Result<ImportReport, StorageError> {
    let manifest = read_archive_with_limits(source, credentials, limits)?;
    import_manifest_with_limits(store, item_seal_key, &manifest, limits)
}

fn build_manifest(
    store: &VaultStore,
    item_seal_key: &DerivedKey,
    created_at_ms: u64,
) -> Result<BackupManifest, StorageError> {
    let mut items = Vec::new();
    for envelope in store.list_envelopes()? {
        let item = if envelope.deleted_at_ms.is_some() {
            None
        } else {
            Some(envelope.open(
                item_seal_key,
                store.vault_id(),
                envelope.item_id,
                envelope.revision,
            )?)
        };
        items.push(BackupItem {
            item_id: envelope.item_id,
            revision: envelope.revision,
            updated_at_ms: envelope.updated_at_ms,
            deleted_at_ms: envelope.deleted_at_ms,
            item,
        });
    }
    items.sort_by_key(|row| *row.item_id.as_uuid().as_bytes());

    let manifest = BackupManifest {
        format: BackupManifest::FORMAT.to_owned(),
        version: BackupManifest::VERSION,
        vault_id: store.vault_id().to_owned(),
        created_at_ms,
        items,
    };
    manifest.validate()?;
    Ok(manifest)
}

fn write_archive(
    manifest: &BackupManifest,
    key: &WriteKey<'_>,
    salt: [u8; SALT_LEN],
    destination: impl AsRef<Path>,
) -> Result<(), StorageError> {
    manifest.validate()?;
    let plaintext = serialize_manifest(manifest)?;
    let plaintext_len = u64::try_from(plaintext.len()).map_err(|_| StorageError::InvalidArchive)?;
    let header = ArchiveHeader {
        mode: key.mode(),
        salt,
        plaintext_len,
        pbkdf2_iterations: match key {
            WriteKey::TwoSecretKey { iterations, .. } => *iterations,
            WriteKey::PortablePassphrase { .. } => 0,
        },
    };
    let archive_key = key.derive(&salt)?;

    let destination = destination.as_ref();
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(&header.encode())?;
    seal_stream(
        &archive_key,
        Cursor::new(plaintext.as_slice()),
        &mut temp,
        ARCHIVE_AAD,
    )?;
    temp.as_file().sync_all()?;
    temp.persist(destination)
        .map_err(|error| StorageError::Io(error.error))?;
    Ok(())
}

fn serialize_manifest(manifest: &BackupManifest) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    let mut writer = ZeroizingWriter::new(MAX_BACKUP_MANIFEST_BYTES);
    serde_json::to_writer(&mut writer, manifest).map_err(|_| StorageError::InvalidArchive)?;
    Ok(writer.into_inner())
}

fn random_salt() -> Result<[u8; SALT_LEN], StorageError> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| StorageError::Crypto(CryptoError::OperationFailed))?;
    if salt.iter().all(|byte| *byte == 0) {
        return Err(StorageError::Crypto(CryptoError::OperationFailed));
    }
    Ok(salt)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

/// JSON writer that wipes its old allocation whenever the buffer grows and
/// never exceeds a caller-supplied byte ceiling.
struct ZeroizingWriter {
    buffer: Zeroizing<Vec<u8>>,
    limit: u64,
}

impl ZeroizingWriter {
    fn new(limit: u64) -> Self {
        let reserve = usize::try_from(limit.min(64 * 1024)).unwrap_or(0);
        Self {
            buffer: Zeroizing::new(Vec::with_capacity(reserve)),
            limit,
        }
    }

    fn len_u64(&self) -> u64 {
        u64::try_from(self.buffer.len()).unwrap_or(u64::MAX)
    }

    fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.buffer
    }
}

impl io::Write for ZeroizingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let needed =
            self.buffer.len().checked_add(bytes.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::OutOfMemory, "buffer length overflow")
            })?;
        let needed_u64 = u64::try_from(needed)
            .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "buffer length overflow"))?;
        if needed_u64 > self.limit {
            return Err(io::Error::other("backup manifest limit exceeded"));
        }
        if self.buffer.capacity() < needed {
            let doubled = self.buffer.capacity().saturating_mul(2);
            let capacity = needed.max(doubled).max(64);
            let mut grown = Vec::with_capacity(capacity);
            grown.extend_from_slice(self.buffer.as_slice());
            let mut old = std::mem::take(&mut *self.buffer);
            old.zeroize();
            *self.buffer = grown;
        }
        self.buffer.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use otter_crypto::KEY_LEN;
    use otter_vault::{HistoryEntry, ItemPayload, SecretString, SecureNoteItem};
    use proptest::prelude::*;
    use tempfile::tempdir;

    use super::*;

    const VAULT_A: &str = "vault-01945000-0000-7000-8000-000000000001";
    const VAULT_B: &str = "vault-01945000-0000-7000-8000-000000000002";
    const PASSWORD: &str = "correct horse battery staple";
    const PASS_OT1: &str = "OT1-008J4C-T4ANK7-F24SNA-XWSQFE-ZWP";
    const TEST_SALT: [u8; SALT_LEN] = [0x5A; SALT_LEN];
    const CREATED_AT_MS: u64 = 1_760_000_000_000;

    fn item_seal_key() -> DerivedKey {
        DerivedKey::from_bytes([0x42; KEY_LEN]).unwrap()
    }

    fn secret_key() -> SecretKey {
        SecretKey::parse_ot1(PASS_OT1).unwrap()
    }

    fn note(title: &str) -> VaultItem {
        VaultItem::new(ItemPayload::SecureNote(SecureNoteItem {
            title: title.to_owned(),
            body: SecretString::new("secret body"),
            protected_fields: Vec::new(),
        }))
    }

    fn item_id(value: &str) -> ItemId {
        ItemId::parse(value).unwrap()
    }

    fn create_store(path: &Path, vault_id: &str) -> VaultStore {
        VaultStore::create(
            path,
            &DerivedKey::from_bytes([0x24; KEY_LEN]).unwrap(),
            vault_id,
        )
        .unwrap()
    }

    fn insert_item(store: &mut VaultStore, id: ItemId, revision: u64, title: &str) {
        let envelope = ItemEnvelope::seal(
            &item_seal_key(),
            store.vault_id(),
            ItemMetadata {
                item_id: id,
                revision,
                updated_at_ms: CREATED_AT_MS - 1_000,
                deleted_at_ms: None,
            },
            &note(title),
        )
        .unwrap();
        store.insert(&envelope).unwrap();
    }

    fn insert_tombstone(store: &mut VaultStore, id: ItemId) {
        let envelope = ItemEnvelope::seal(
            &item_seal_key(),
            store.vault_id(),
            ItemMetadata {
                item_id: id,
                revision: 2,
                updated_at_ms: CREATED_AT_MS - 2_000,
                deleted_at_ms: Some(CREATED_AT_MS - 1_500),
            },
            &note("deleted"),
        )
        .unwrap();
        store.insert(&envelope).unwrap();
    }

    fn export_to(store: &VaultStore, credentials: &WriteKey<'_>, destination: &Path) {
        let manifest = build_manifest(store, &item_seal_key(), CREATED_AT_MS).unwrap();
        write_archive(&manifest, credentials, TEST_SALT, destination).unwrap();
    }

    fn two_secret(secret_key: &SecretKey) -> WriteKey<'_> {
        WriteKey::TwoSecretKey {
            password: PASSWORD,
            secret_key,
            iterations: DEFAULT_PBKDF2_ITERATIONS,
        }
    }

    fn read_with_password(path: &Path) -> Result<BackupManifest, StorageError> {
        read_archive(
            path,
            ArchiveCredentials::PasswordAndSecretKey {
                password: PASSWORD,
                secret_key: &secret_key(),
            },
        )
    }

    #[test]
    fn archive_round_trips_live_items_and_tombstones() {
        let dir = tempdir().unwrap();
        let source_path = dir.path().join("source.db");
        let mut source = create_store(&source_path, VAULT_A);
        let live = item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab");
        let deleted = item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ac");
        insert_item(&mut source, live, 3, "Recovery codes");
        insert_tombstone(&mut source, deleted);

        let archive_path = dir.path().join("vault.otterbak");
        export_to(&source, &two_secret(&secret_key()), &archive_path);

        let manifest = read_with_password(&archive_path).unwrap();
        assert_eq!(manifest.format, BackupManifest::FORMAT);
        assert_eq!(manifest.version, 1);
        assert_eq!(manifest.vault_id, VAULT_A);
        assert_eq!(manifest.created_at_ms, CREATED_AT_MS);
        assert_eq!(manifest.items.len(), 2);
        assert_eq!(manifest.items[0].item_id, live);
        assert_eq!(
            manifest.items[0].item.as_ref(),
            Some(&note("Recovery codes"))
        );
        assert_eq!(manifest.items[1].item_id, deleted);
        assert_eq!(manifest.items[1].deleted_at_ms, Some(CREATED_AT_MS - 1_500));
        assert!(manifest.items[1].item.is_none());

        let target_path = dir.path().join("target.db");
        let mut target = create_store(&target_path, VAULT_B);
        let report = import_manifest(&mut target, &item_seal_key(), &manifest).unwrap();
        assert_eq!(
            report,
            ImportReport {
                imported: 1,
                tombstones_skipped: 1
            }
        );
        assert_eq!(
            target.open_item(&item_seal_key(), live).unwrap(),
            note("Recovery codes")
        );
        assert_eq!(target.list_envelopes().unwrap().len(), 1);
    }

    #[test]
    fn archive_header_encodes_the_pinned_layout() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = create_store(&db_path, VAULT_A);
        insert_item(
            &mut store,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab"),
            1,
            "one",
        );
        let archive_path = dir.path().join("vault.otterbak");
        export_to(&store, &two_secret(&secret_key()), &archive_path);
        let bytes = fs::read(&archive_path).unwrap();

        assert_eq!(&bytes[..4], b"OTTR");
        assert_eq!(u16::from_be_bytes([bytes[4], bytes[5]]), 1);
        assert_eq!(u16::from_be_bytes([bytes[6], bytes[7]]), 64);
        assert_eq!(bytes[8], MODE_2SKD);
        assert_eq!(bytes[9], KDF_PBKDF2);
        assert_eq!(u16::from_be_bytes([bytes[10], bytes[11]]), 0);
        assert_eq!(
            u32::from_be_bytes(bytes[12..16].try_into().unwrap()),
            DEFAULT_PBKDF2_ITERATIONS
        );
        assert_eq!(u32::from_be_bytes(bytes[16..20].try_into().unwrap()), 0);
        assert_eq!(u32::from_be_bytes(bytes[20..24].try_into().unwrap()), 0);
        assert_eq!(&bytes[24..40], &TEST_SALT);
        assert!(bytes[48..64].iter().all(|byte| *byte == 0));

        let manifest = read_with_password(&archive_path).unwrap();
        let plaintext = serde_json::to_vec(&manifest).unwrap();
        assert_eq!(
            u64::from_be_bytes(bytes[40..48].try_into().unwrap()),
            plaintext.len() as u64
        );
    }

    #[test]
    fn non_ascii_passwords_are_nfkc_normalized() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = create_store(&db_path, VAULT_A);
        insert_item(
            &mut store,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab"),
            1,
            "one",
        );
        let archive_path = dir.path().join("vault.otterbak");
        let composed = "otter-café-correct-horse";
        let decomposed = "otter-cafe\u{301}-correct-horse";
        let sk = secret_key();
        let key = WriteKey::TwoSecretKey {
            password: composed,
            secret_key: &sk,
            iterations: DEFAULT_PBKDF2_ITERATIONS,
        };
        export_to(&store, &key, &archive_path);

        let manifest = read_archive(
            &archive_path,
            ArchiveCredentials::PasswordAndSecretKey {
                password: decomposed,
                secret_key: &secret_key(),
            },
        )
        .unwrap();
        assert_eq!(manifest.items.len(), 1);
    }

    #[test]
    fn portable_archive_round_trips_and_rejects_wrong_credential_type() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = create_store(&db_path, VAULT_A);
        insert_item(
            &mut store,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab"),
            1,
            "portable",
        );
        let archive_path = dir.path().join("portable.otterbak");
        let key = WriteKey::PortablePassphrase {
            passphrase: "single recovery secret",
        };
        export_to(&store, &key, &archive_path);

        let bytes = fs::read(&archive_path).unwrap();
        assert_eq!(bytes[8], MODE_PORTABLE);
        assert_eq!(bytes[9], KDF_ARGON2ID);
        assert_eq!(
            u32::from_be_bytes(bytes[12..16].try_into().unwrap()),
            ARGON2_BACKUP_MEMORY_KIB
        );
        assert_eq!(
            u32::from_be_bytes(bytes[16..20].try_into().unwrap()),
            ARGON2_BACKUP_ITERATIONS
        );
        assert_eq!(
            u32::from_be_bytes(bytes[20..24].try_into().unwrap()),
            ARGON2_BACKUP_PARALLELISM
        );

        let manifest = read_archive(
            &archive_path,
            ArchiveCredentials::PortablePassphrase {
                passphrase: "single recovery secret",
            },
        )
        .unwrap();
        assert_eq!(manifest.items.len(), 1);

        assert!(matches!(
            read_with_password(&archive_path),
            Err(StorageError::ArchiveModeMismatch)
        ));
        assert!(matches!(
            read_archive(
                &archive_path,
                ArchiveCredentials::PortablePassphrase {
                    passphrase: "wrong"
                },
            ),
            Err(StorageError::InvalidArchive)
        ));
    }

    #[test]
    fn wrong_password_and_wrong_secret_key_are_indistinguishable() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = create_store(&db_path, VAULT_A);
        insert_item(
            &mut store,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab"),
            1,
            "one",
        );
        let archive_path = dir.path().join("vault.otterbak");
        export_to(&store, &two_secret(&secret_key()), &archive_path);

        let wrong_password = read_archive(
            &archive_path,
            ArchiveCredentials::PasswordAndSecretKey {
                password: "wrong password",
                secret_key: &secret_key(),
            },
        );
        let other_key = SecretKey::from_bytes([0x11; 16]).unwrap();
        let wrong_secret = read_archive(
            &archive_path,
            ArchiveCredentials::PasswordAndSecretKey {
                password: PASSWORD,
                secret_key: &other_key,
            },
        );
        assert!(matches!(wrong_password, Err(StorageError::InvalidArchive)));
        assert!(matches!(wrong_secret, Err(StorageError::InvalidArchive)));
        assert_eq!(
            format!("{:?}", wrong_password.unwrap_err()),
            format!("{:?}", wrong_secret.unwrap_err())
        );
    }

    #[test]
    fn tampered_headers_ciphertexts_and_lengths_are_rejected() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = create_store(&db_path, VAULT_A);
        insert_item(
            &mut store,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab"),
            1,
            "one",
        );
        let archive_path = dir.path().join("vault.otterbak");
        export_to(&store, &two_secret(&secret_key()), &archive_path);
        let original = fs::read(&archive_path).unwrap();

        let assert_rejected = |mut bytes: Vec<u8>| {
            let path = dir.path().join("tampered.otterbak");
            fs::write(&path, &mut bytes).unwrap();
            let result = read_with_password(&path);
            assert!(
                matches!(result, Err(StorageError::InvalidArchive)),
                "unexpected result: {result:?}"
            );
        };

        let mut bad_salt = original.clone();
        bad_salt[24] ^= 0x01;
        assert_rejected(bad_salt);

        let mut bad_iterations = original.clone();
        bad_iterations[12..16].copy_from_slice(&700_000u32.to_be_bytes());
        assert_rejected(bad_iterations);

        let mut bad_flags = original.clone();
        bad_flags[10] = 0x01;
        assert_rejected(bad_flags);

        let mut bad_reserved = original.clone();
        bad_reserved[63] = 0x01;
        assert_rejected(bad_reserved);

        let mut bad_length = original.clone();
        let len = u64::from_be_bytes(bad_length[40..48].try_into().unwrap());
        bad_length[40..48].copy_from_slice(&(len + 1).to_be_bytes());
        assert_rejected(bad_length);

        let mut bad_ciphertext = original.clone();
        let last = bad_ciphertext.len() - 1;
        bad_ciphertext[last] ^= 0x01;
        assert_rejected(bad_ciphertext);

        let truncated = original[..original.len() - 1].to_vec();
        assert_rejected(truncated);

        let mut appended = original.clone();
        appended.extend_from_slice(b"junk");
        assert_rejected(appended);

        let mut bad_version = original.clone();
        bad_version[4..6].copy_from_slice(&2u16.to_be_bytes());
        let path = dir.path().join("version.otterbak");
        fs::write(&path, bad_version).unwrap();
        assert!(matches!(
            read_with_password(&path),
            Err(StorageError::UnsupportedArchiveVersion(2))
        ));
    }

    #[test]
    fn import_requires_an_empty_target_and_does_not_merge() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = create_store(&db_path, VAULT_A);
        insert_item(
            &mut store,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab"),
            1,
            "one",
        );
        let archive_path = dir.path().join("vault.otterbak");
        export_to(&store, &two_secret(&secret_key()), &archive_path);
        let manifest = read_with_password(&archive_path).unwrap();

        let target_path = dir.path().join("target.db");
        let mut target = create_store(&target_path, VAULT_B);
        import_manifest(&mut target, &item_seal_key(), &manifest).unwrap();
        assert!(matches!(
            import_manifest(&mut target, &item_seal_key(), &manifest),
            Err(StorageError::ArchiveTargetNotEmpty)
        ));
    }

    #[test]
    fn manifest_rejects_missing_nullable_fields_and_bad_rows() {
        let base = r#"{
            "format":"otter.backup",
            "version":1,
            "vault_id":"vault-01945000-0000-7000-8000-000000000001",
            "created_at_ms":1,
            "items":[{
                "item_id":"018f3c1e-7a2b-7c4d-8e9f-0123456789ab",
                "revision":1,
                "updated_at_ms":1,
                "deleted_at_ms":1,
                "item":null
            }]
        }"#;
        assert!(serde_json::from_str::<BackupManifest>(base).is_ok());

        let missing_deleted = base.replace("\"deleted_at_ms\":1,", "");
        assert!(serde_json::from_str::<BackupManifest>(&missing_deleted).is_err());

        let missing_item = base.replace(",\n                \"item\":null", "");
        assert!(serde_json::from_str::<BackupManifest>(&missing_item).is_err());

        let unknown = base.replace("\"created_at_ms\":1,", "\"created_at_ms\":1,\"extra\":0,");
        assert!(serde_json::from_str::<BackupManifest>(&unknown).is_err());

        let tombstone_without_delete_time =
            base.replace("\"deleted_at_ms\":1,", "\"deleted_at_ms\":null,");
        assert!(serde_json::from_str::<BackupManifest>(&tombstone_without_delete_time).is_err());

        let duplicate = base.replace(
            "\"items\":[{",
            "\"items\":[{\"item_id\":\"018f3c1e-7a2b-7c4d-8e9f-0123456789ab\",\"revision\":2,\"updated_at_ms\":2,\"deleted_at_ms\":1,\"item\":null},{",
        );
        assert!(serde_json::from_str::<BackupManifest>(&duplicate).is_err());

        let unknown_nested_payload = base.replace(
            "\"deleted_at_ms\":1,\n                \"item\":null",
            "\"deleted_at_ms\":null,\n                \"item\":{\"payload\":{\"type\":\"secure_note\",\"title\":\"t\",\"body\":\"b\",\"protected_fields\":[],\"extra\":1},\"history\":[]}",
        );
        assert!(serde_json::from_str::<BackupManifest>(&unknown_nested_payload).is_err());
    }

    #[test]
    fn export_is_canonical_and_sorted_by_item_id() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = create_store(&db_path, VAULT_A);
        insert_item(
            &mut store,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ac"),
            1,
            "z",
        );
        insert_item(
            &mut store,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab"),
            1,
            "a",
        );
        let archive_path = dir.path().join("vault.otterbak");
        export_to(&store, &two_secret(&secret_key()), &archive_path);

        let bytes = fs::read(&archive_path).unwrap();
        let manifest = read_with_password(&archive_path).unwrap();
        assert_eq!(
            manifest.items[0].item_id,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab")
        );
        assert_eq!(
            manifest.items[1].item_id,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ac")
        );

        // Canonical JSON is compact: no insignificant whitespace.
        let plaintext = serde_json::to_vec(&manifest).unwrap();
        assert!(!plaintext.contains(&b'\n'));
        assert_eq!(
            u64::from_be_bytes(bytes[40..48].try_into().unwrap()),
            plaintext.len() as u64
        );

        // The archive never contains manifest plaintext.
        assert!(!bytes
            .windows(b"secret body".len())
            .any(|window| window == b"secret body"));
        assert!(!bytes
            .windows(b"\"format\"".len())
            .any(|window| window == b"\"format\""));
    }

    #[test]
    fn exported_archive_is_owner_only() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = create_store(&db_path, VAULT_A);
        insert_item(
            &mut store,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab"),
            1,
            "one",
        );
        let archive_path = dir.path().join("vault.otterbak");
        export_to(&store, &two_secret(&secret_key()), &archive_path);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&archive_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn manifest_validation_rejects_unsorted_history_and_bad_versions() {
        let mut manifest = BackupManifest {
            format: BackupManifest::FORMAT.to_owned(),
            version: 1,
            vault_id: VAULT_A.to_owned(),
            created_at_ms: 1,
            items: Vec::new(),
        };
        assert!(manifest.validate().is_ok());

        manifest.version = 2;
        assert!(matches!(
            manifest.validate(),
            Err(StorageError::UnsupportedArchiveVersion(2))
        ));
        manifest.version = 1;
        manifest.format = "other".to_owned();
        assert!(matches!(
            manifest.validate(),
            Err(StorageError::InvalidArchive)
        ));

        manifest.format = BackupManifest::FORMAT.to_owned();
        manifest.vault_id = "vault:bad".to_owned();
        assert!(matches!(
            manifest.validate(),
            Err(StorageError::InvalidArchive)
        ));

        manifest.vault_id = VAULT_A.to_owned();
        manifest.items.push(BackupItem {
            item_id: item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab"),
            revision: 1,
            updated_at_ms: 1,
            deleted_at_ms: None,
            item: Some(note("one")),
        });
        assert!(manifest.validate().is_ok());

        manifest.items[0]
            .item
            .as_mut()
            .unwrap()
            .history
            .push(HistoryEntry {
                revision: 1,
                updated_at_ms: 1,
                payload: note("old").payload,
            });
        assert!(matches!(
            manifest.validate(),
            Err(StorageError::InvalidArchive)
        ));

        manifest.items[0].item.as_mut().unwrap().history.clear();
        manifest.items[0].revision = 0;
        assert!(matches!(
            manifest.validate(),
            Err(StorageError::InvalidArchive)
        ));

        manifest.items[0].revision = u64::MAX;
        assert!(matches!(
            manifest.validate(),
            Err(StorageError::InvalidArchive)
        ));
        manifest.items[0].revision = 1;

        manifest.items[0].updated_at_ms = u64::MAX;
        assert!(matches!(
            manifest.validate(),
            Err(StorageError::InvalidArchive)
        ));
        manifest.items[0].updated_at_ms = 1;

        manifest.items[0].item = None;
        manifest.items[0].deleted_at_ms = Some(u64::MAX);
        assert!(matches!(
            manifest.validate(),
            Err(StorageError::InvalidArchive)
        ));
    }

    #[test]
    fn public_export_and_restore_api_round_trips() {
        let dir = tempdir().unwrap();
        let source_path = dir.path().join("source.db");
        let mut source = create_store(&source_path, VAULT_A);
        let id = item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab");
        insert_item(&mut source, id, 1, "public api");
        let sk = secret_key();

        let archive_path = dir.path().join("vault.otterbak");
        export_archive(&source, &item_seal_key(), PASSWORD, &sk, &archive_path).unwrap();
        assert_eq!(
            inspect_archive(&archive_path).unwrap(),
            ArchiveMode::TwoSecretKey
        );
        let manifest = read_archive(
            &archive_path,
            ArchiveCredentials::PasswordAndSecretKey {
                password: PASSWORD,
                secret_key: &sk,
            },
        )
        .unwrap();
        assert_eq!(manifest.items.len(), 1);

        let target_path = dir.path().join("target.db");
        let mut target = create_store(&target_path, VAULT_B);
        let report = restore_archive(
            &mut target,
            &item_seal_key(),
            &archive_path,
            ArchiveCredentials::PasswordAndSecretKey {
                password: PASSWORD,
                secret_key: &sk,
            },
        )
        .unwrap();
        assert_eq!(report.imported, 1);
        assert_eq!(
            target.open_item(&item_seal_key(), id).unwrap(),
            note("public api")
        );

        let portable_path = dir.path().join("portable.otterbak");
        export_archive_portable(
            &source,
            &item_seal_key(),
            "portable passphrase",
            PortableBackupConsent::explicitly_allow_offline_guessable_backup(),
            &portable_path,
        )
        .unwrap();
        assert_eq!(
            inspect_archive(&portable_path).unwrap(),
            ArchiveMode::PortablePassphrase
        );
        let portable = read_archive(
            &portable_path,
            ArchiveCredentials::PortablePassphrase {
                passphrase: "portable passphrase",
            },
        )
        .unwrap();
        assert_eq!(portable.items.len(), 1);
    }

    #[test]
    fn archive_limits_are_enforced_before_and_after_decryption() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = create_store(&db_path, VAULT_A);
        insert_item(
            &mut store,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab"),
            1,
            "one",
        );
        insert_item(
            &mut store,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ac"),
            1,
            "two",
        );
        let archive_path = dir.path().join("vault.otterbak");
        export_to(&store, &two_secret(&secret_key()), &archive_path);
        let sk = secret_key();
        let credentials = ArchiveCredentials::PasswordAndSecretKey {
            password: PASSWORD,
            secret_key: &sk,
        };

        assert!(matches!(
            inspect_archive_with_limits(
                &archive_path,
                ArchiveLimits {
                    max_manifest_bytes: 16,
                    max_items: 10,
                },
            ),
            Err(StorageError::InvalidArchive)
        ));
        assert!(matches!(
            read_archive_with_limits(
                &archive_path,
                credentials,
                ArchiveLimits {
                    max_manifest_bytes: MAX_BACKUP_MANIFEST_BYTES,
                    max_items: 1,
                },
            ),
            Err(StorageError::InvalidArchive)
        ));
        let manifest = read_archive_with_limits(
            &archive_path,
            credentials,
            ArchiveLimits {
                max_manifest_bytes: MAX_BACKUP_MANIFEST_BYTES,
                max_items: 2,
            },
        )
        .unwrap();

        let target_path = dir.path().join("target.db");
        let mut target = create_store(&target_path, VAULT_B);
        assert!(matches!(
            import_manifest_with_limits(
                &mut target,
                &item_seal_key(),
                &manifest,
                ArchiveLimits {
                    max_manifest_bytes: MAX_BACKUP_MANIFEST_BYTES,
                    max_items: 1,
                },
            ),
            Err(StorageError::InvalidArchive)
        ));
        assert!(matches!(
            import_manifest_with_limits(
                &mut target,
                &item_seal_key(),
                &manifest,
                ArchiveLimits {
                    max_manifest_bytes: 0,
                    max_items: 1,
                },
            ),
            Err(StorageError::InvalidArchive)
        ));
        assert!(target.list_envelopes().unwrap().is_empty());
    }

    #[test]
    fn explicit_pbkdf2_iterations_round_trip() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut store = create_store(&db_path, VAULT_A);
        insert_item(
            &mut store,
            item_id("018f3c1e-7a2b-7c4d-8e9f-0123456789ab"),
            1,
            "iterations",
        );
        let sk = secret_key();
        let archive_path = dir.path().join("cost.otterbak");
        export_archive_with_iterations(
            &store,
            &item_seal_key(),
            PASSWORD,
            &sk,
            600_000,
            &archive_path,
        )
        .unwrap();
        let bytes = fs::read(&archive_path).unwrap();
        assert_eq!(
            u32::from_be_bytes(bytes[12..16].try_into().unwrap()),
            600_000
        );
        assert_eq!(
            read_archive(
                &archive_path,
                ArchiveCredentials::PasswordAndSecretKey {
                    password: PASSWORD,
                    secret_key: &sk,
                },
            )
            .unwrap()
            .items
            .len(),
            1
        );

        let bad_path = dir.path().join("weak.otterbak");
        assert!(matches!(
            export_archive_with_iterations(
                &store,
                &item_seal_key(),
                PASSWORD,
                &sk,
                599_999,
                &bad_path,
            ),
            Err(StorageError::Crypto(CryptoError::InvalidInput))
        ));
        assert!(!bad_path.exists());
    }

    proptest! {
        #[test]
        fn arbitrary_header_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 64..=64)) {
            let mut header = [0u8; HEADER_LEN];
            header.copy_from_slice(&bytes);
            let _ = ArchiveHeader::decode(&header, ArchiveLimits::default());
        }

        #[test]
        fn arbitrary_manifest_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let _ = serde_json::from_slice::<BackupManifest>(&bytes);
        }
    }
}

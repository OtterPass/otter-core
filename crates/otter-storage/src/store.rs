//! SQLCipher-backed vault store with a forward-only, checksummed migration ledger.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use otter_crypto::DerivedKey;
use otter_vault::{ItemEnvelope, ItemId, ItemMetadata, VaultItem};
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use zeroize::Zeroizing;

use crate::error::StorageError;

const SCHEMA_VERSION: u32 = 1;
const SQLCIPHER_MAJOR: u32 = 4;
const CIPHER_PAGE_SIZE: i64 = 4096;
const CIPHER_HMAC: &str = "HMAC_SHA512";
const CIPHER_PROVIDER: &str = "libtomcrypt";
/// `PRAGMA application_id` marker: ASCII `OTTR`.
const APPLICATION_ID: i64 = 0x4f54_5452;

const MIGRATION_1: &str = include_str!("../migrations/0001-initial.sql");

struct Migration {
    version: u32,
    name: &'static str,
    sql: &'static str,
}

const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "initial",
    sql: MIGRATION_1,
}];

/// One applied schema migration, for diagnostics and audit.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MigrationInfo {
    /// Monotonic schema version.
    pub version: u32,
    /// Stable migration name.
    pub name: String,
    /// Time the migration was applied, Unix milliseconds.
    pub applied_at_ms: u64,
}

/// An open, keyed vault database.
///
/// The database key is used only while opening the connection and is never
/// retained by the store. Every item row keeps the encrypted envelope plus the
/// plaintext metadata required for indexing and sync.
///
/// SQLCipher page encryption and its per-page HMAC protect the whole file at
/// rest. The item envelope independently authenticates the payload and binds
/// `vault_id`, `item_id`, and `revision` through its AAD. Timestamps and
/// tombstones are not part of that AAD; SQLCipher authenticates them at rest,
/// and the sync layer must authenticate them before trusting a remote row.
pub struct VaultStore {
    conn: Connection,
    vault_id: String,
}

impl fmt::Debug for VaultStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultStore")
            .field("vault_id", &self.vault_id)
            .finish_non_exhaustive()
    }
}

impl VaultStore {
    /// Creates a new vault database and initializes the schema.
    ///
    /// Fails if the file already contains an initialized vault. On Unix the
    /// database and its sidecar files are restricted to the owner (`0600`).
    pub fn create(
        path: impl AsRef<Path>,
        local_db_key: &DerivedKey,
        vault_id: &str,
    ) -> Result<Self, StorageError> {
        let path = path.as_ref();
        validate_vault_id(vault_id)?;
        // Create the file owner-only before SQLite writes anything into it, and
        // tighten an existing leftover file. Sidecars are tightened after the
        // schema is live; the containing directory remains the real boundary.
        prepare_private_file(path)?;
        let mut conn = open_connection(path, true)?;
        key_connection(&conn, local_db_key)?;
        configure_connection(&conn)?;

        if schema_version(&conn)? != 0 {
            return Err(StorageError::AlreadyInitialized);
        }
        if application_id(&conn)? != 0 {
            return Err(StorageError::AlreadyInitialized);
        }
        let objects: i64 =
            conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))?;
        if objects != 0 {
            return Err(StorageError::AlreadyInitialized);
        }
        // The schema, its ledger row, and the vault identity commit together,
        // so a crash cannot leave a database that is neither uninitialized nor
        // openable.
        migrate(&mut conn, Some(vault_id))?;
        restrict_permissions(path)?;

        Ok(Self {
            conn,
            vault_id: vault_id.to_owned(),
        })
    }

    /// Opens an existing vault database, applying any pending migrations.
    pub fn open(
        path: impl AsRef<Path>,
        local_db_key: &DerivedKey,
        vault_id: &str,
    ) -> Result<Self, StorageError> {
        validate_vault_id(vault_id)?;
        let mut conn = open_connection(path.as_ref(), false)?;
        key_connection(&conn, local_db_key)?;
        configure_connection(&conn)?;

        let version = schema_version(&conn)?;
        if version == 0 {
            return Err(StorageError::NotInitialized);
        }
        if application_id(&conn)? != APPLICATION_ID {
            return Err(StorageError::NotInitialized);
        }
        if version > SCHEMA_VERSION {
            return Err(StorageError::UnsupportedSchema(version));
        }

        // Verify identity before migrating. Opening another vault's database
        // with the wrong identifier must not mutate it, even by a pending
        // migration that would otherwise succeed.
        require_table(&conn, "otter_meta")?;
        require_table(&conn, "otter_migrations")?;
        require_table(&conn, "items")?;
        let stored: Option<String> = conn
            .query_row(
                "SELECT value FROM otter_meta WHERE key = 'vault_id'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match stored {
            Some(stored) if stored == vault_id => {}
            Some(_) => return Err(StorageError::VaultMismatch),
            None => return Err(StorageError::Corrupted),
        }
        migrate(&mut conn, None)?;

        Ok(Self {
            conn,
            vault_id: vault_id.to_owned(),
        })
    }

    /// Returns the vault identifier this store was opened with.
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Returns the current schema version.
    pub fn schema_version(&self) -> Result<u32, StorageError> {
        schema_version(&self.conn)
    }

    /// Returns the applied migration ledger.
    pub fn applied_migrations(&self) -> Result<Vec<MigrationInfo>, StorageError> {
        Ok(read_applied_migrations(&self.conn)?
            .into_iter()
            .map(|row| MigrationInfo {
                version: row.version,
                name: row.name,
                applied_at_ms: row.applied_at_ms,
            })
            .collect())
    }

    /// Inserts a new item envelope.
    ///
    /// Returns [`StorageError::Conflict`] if the item already exists.
    pub fn insert(&mut self, envelope: &ItemEnvelope) -> Result<(), StorageError> {
        insert_envelope(&self.conn, envelope)
    }

    /// Replaces an existing envelope if its stored revision still matches
    /// `expected_revision`.
    ///
    /// The new revision must be strictly greater than the expected one, so a
    /// stale writer cannot roll an item backwards.
    pub fn update(
        &mut self,
        envelope: &ItemEnvelope,
        expected_revision: u64,
    ) -> Result<(), StorageError> {
        update_envelope(&self.conn, envelope, expected_revision)
    }

    /// Runs several writes in one transaction.
    ///
    /// Returning an error from the closure rolls the whole transaction back.
    pub fn transaction<T>(
        &mut self,
        operation: impl FnOnce(&StoreTransaction<'_>) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let store_tx = StoreTransaction {
            tx,
            vault_id: &self.vault_id,
        };
        let value = operation(&store_tx)?;
        store_tx.commit()?;
        Ok(value)
    }

    /// Fetches one encrypted envelope without decrypting the payload.
    pub fn get_envelope(&self, item_id: ItemId) -> Result<Option<ItemEnvelope>, StorageError> {
        get_envelope(&self.conn, item_id)
    }

    /// Fetches the plaintext metadata for one item without decrypting it.
    pub fn get_metadata(&self, item_id: ItemId) -> Result<Option<ItemMetadata>, StorageError> {
        get_metadata(&self.conn, item_id)
    }

    /// Lists row metadata for every item, including soft-deleted tombstones.
    ///
    /// No payload is decrypted.
    pub fn list_metadata(&self) -> Result<Vec<ItemMetadata>, StorageError> {
        list_metadata(&self.conn)
    }

    /// Lists every stored envelope, including soft-deleted tombstones.
    ///
    /// Returns the rows in stable `item_id` order. Nothing is decrypted; this is
    /// the bulk form of [`VaultStore::get_envelope`] for sync snapshots and
    /// archive export.
    pub fn list_envelopes(&self) -> Result<Vec<ItemEnvelope>, StorageError> {
        list_envelopes(&self.conn)
    }

    /// Decrypts one item, binding the envelope to the row identity that stored
    /// it (`item_id` and `revision`).
    pub fn open_item(
        &self,
        item_seal_key: &DerivedKey,
        item_id: ItemId,
    ) -> Result<VaultItem, StorageError> {
        let envelope = self.get_envelope(item_id)?.ok_or(StorageError::NotFound)?;
        Ok(envelope.open(item_seal_key, &self.vault_id, item_id, envelope.revision)?)
    }

    /// Rewrites every page under a new database key.
    ///
    /// Used when the master password or keyslot salt changes and therefore the
    /// derived `LocalDbKey` changes. The store stays usable with the new key.
    pub fn rekey(&mut self, new_local_db_key: &DerivedKey) -> Result<(), StorageError> {
        checkpoint_wal(&self.conn)?;

        let pragma = raw_key_pragma("rekey", new_local_db_key)?;
        self.conn.execute_batch(&pragma)?;

        // Force a page read so a failed rekey is detected before returning.
        self.conn
            .query_row("SELECT count(*) FROM sqlite_master", [], |row| {
                row.get::<_, i64>(0)
            })?;
        Ok(())
    }

    /// Verifies every SQLCipher page HMAC and the SQLite B-tree structure.
    ///
    /// The write-ahead log is checkpointed first so the scan covers every frame.
    /// This reads the whole database and is intended for unlock-time or
    /// periodic checks, not for every query. A concurrent reader that prevents
    /// the checkpoint yields [`StorageError::Busy`].
    pub fn verify_integrity(&mut self) -> Result<(), StorageError> {
        checkpoint_wal(&self.conn)?;

        let mut statement = self.conn.prepare("PRAGMA cipher_integrity_check")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let problem: String = row.get(0)?;
            if !problem.is_empty() {
                return Err(StorageError::Corrupted);
            }
        }

        let quick_check: String = self
            .conn
            .query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if !quick_check.eq_ignore_ascii_case("ok") {
            return Err(StorageError::Corrupted);
        }
        Ok(())
    }
}

/// Write operations available inside [`VaultStore::transaction`].
pub struct StoreTransaction<'a> {
    tx: Transaction<'a>,
    vault_id: &'a str,
}

impl fmt::Debug for StoreTransaction<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoreTransaction")
    }
}

impl StoreTransaction<'_> {
    /// Inserts a new envelope inside the transaction.
    pub fn insert(&self, envelope: &ItemEnvelope) -> Result<(), StorageError> {
        insert_envelope(&self.tx, envelope)
    }

    /// Replaces an envelope inside the transaction with revision checking.
    pub fn update(
        &self,
        envelope: &ItemEnvelope,
        expected_revision: u64,
    ) -> Result<(), StorageError> {
        update_envelope(&self.tx, envelope, expected_revision)
    }

    /// Reads an envelope inside the transaction, including uncommitted writes.
    pub fn get_envelope(&self, item_id: ItemId) -> Result<Option<ItemEnvelope>, StorageError> {
        get_envelope(&self.tx, item_id)
    }

    /// Reads plaintext row metadata inside the transaction.
    pub fn get_metadata(&self, item_id: ItemId) -> Result<Option<ItemMetadata>, StorageError> {
        get_metadata(&self.tx, item_id)
    }

    /// Lists row metadata inside the transaction, including uncommitted writes.
    pub fn list_metadata(&self) -> Result<Vec<ItemMetadata>, StorageError> {
        list_metadata(&self.tx)
    }

    /// Lists envelopes inside the transaction, including uncommitted writes.
    pub fn list_envelopes(&self) -> Result<Vec<ItemEnvelope>, StorageError> {
        list_envelopes(&self.tx)
    }

    /// Decrypts one item inside the transaction.
    pub fn open_item(
        &self,
        item_seal_key: &DerivedKey,
        item_id: ItemId,
    ) -> Result<VaultItem, StorageError> {
        let envelope = get_envelope(&self.tx, item_id)?.ok_or(StorageError::NotFound)?;
        Ok(envelope.open(item_seal_key, self.vault_id, item_id, envelope.revision)?)
    }

    fn commit(self) -> Result<(), StorageError> {
        self.tx.commit().map_err(StorageError::from)
    }
}

pub(crate) const MAX_VAULT_ID_LEN: usize = 128;

fn validate_vault_id(vault_id: &str) -> Result<(), StorageError> {
    if vault_id.is_empty()
        || vault_id.len() > MAX_VAULT_ID_LEN
        || vault_id.contains(':')
        || vault_id.contains('\0')
    {
        return Err(StorageError::InvalidVaultId);
    }
    Ok(())
}

fn open_connection(path: &Path, create: bool) -> Result<Connection, StorageError> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    Ok(conn)
}

fn raw_key_pragma(
    pragma: &str,
    local_db_key: &DerivedKey,
) -> Result<Zeroizing<String>, StorageError> {
    let key_hex = local_db_key.expose_read(|bytes| Zeroizing::new(hex::encode(bytes)))?;
    let mut sql = Zeroizing::new(String::with_capacity(96));
    sql.push_str("PRAGMA ");
    sql.push_str(pragma);
    sql.push_str(" = \"x'");
    sql.push_str(key_hex.as_str());
    sql.push_str("'\";");
    Ok(sql)
}

fn key_connection(conn: &Connection, local_db_key: &DerivedKey) -> Result<(), StorageError> {
    // Must be enabled before keying so SQLCipher wipes its internal buffers.
    conn.pragma_update(None, "cipher_memory_security", "ON")?;

    let pragma = raw_key_pragma("key", local_db_key)?;
    conn.execute_batch(&pragma)?;

    let cipher_version: Option<String> = conn
        .query_row("PRAGMA cipher_version", [], |row| row.get(0))
        .optional()?;
    let cipher_version = cipher_version
        .filter(|version| !version.is_empty())
        .ok_or(StorageError::SqlCipherUnavailable)?;
    let major = cipher_version
        .split('.')
        .next()
        .and_then(|part| part.parse::<u32>().ok())
        .ok_or_else(|| StorageError::UnsupportedSqlCipher(cipher_version.clone()))?;
    if major != SQLCIPHER_MAJOR {
        return Err(StorageError::UnsupportedSqlCipher(cipher_version));
    }

    // A wrong key is only detected when a page is actually read.
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    })?;

    let hmac: String = conn.query_row("PRAGMA cipher_hmac_algorithm", [], |row| row.get(0))?;
    if hmac != CIPHER_HMAC {
        return Err(StorageError::UnsupportedSqlCipher(format!(
            "{cipher_version} ({hmac})"
        )));
    }
    let page_size: String = conn.query_row("PRAGMA cipher_page_size", [], |row| row.get(0))?;
    let page_size: i64 = page_size
        .parse()
        .map_err(|_| StorageError::UnsupportedSqlCipher(cipher_version.clone()))?;
    if page_size != CIPHER_PAGE_SIZE {
        return Err(StorageError::UnsupportedSqlCipher(format!(
            "{cipher_version} (page size {page_size})"
        )));
    }
    let provider: String = conn.query_row("PRAGMA cipher_provider", [], |row| row.get(0))?;
    if provider != CIPHER_PROVIDER {
        return Err(StorageError::UnsupportedSqlCipher(format!(
            "{cipher_version} (provider {provider})"
        )));
    }
    let plaintext_header: String =
        conn.query_row("PRAGMA cipher_plaintext_header_size", [], |row| row.get(0))?;
    if plaintext_header != "0" {
        return Err(StorageError::UnsupportedSqlCipher(format!(
            "{cipher_version} (plaintext header {plaintext_header})"
        )));
    }
    let memory_security: String =
        conn.query_row("PRAGMA cipher_memory_security", [], |row| row.get(0))?;
    if memory_security != "1" {
        return Err(StorageError::UnsupportedSqlCipher(format!(
            "{cipher_version} (memory security disabled)"
        )));
    }
    Ok(())
}

fn configure_connection(conn: &Connection) -> Result<(), StorageError> {
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "secure_delete", "ON")?;
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    conn.pragma_update(None, "defensive", "ON")?;
    conn.pragma_update(None, "cell_size_check", "ON")?;
    conn.pragma_update(None, "mmap_size", 0)?;
    conn.pragma_update(None, "journal_size_limit", 64 * 1024 * 1024)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;

    let journal_mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    if !journal_mode.eq_ignore_ascii_case("wal") && !journal_mode.eq_ignore_ascii_case("memory") {
        return Err(StorageError::Corrupted);
    }
    Ok(())
}

fn schema_version(conn: &Connection) -> Result<u32, StorageError> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    u32::try_from(version).map_err(|_| StorageError::Corrupted)
}

fn application_id(conn: &Connection) -> Result<i64, StorageError> {
    Ok(conn.query_row("PRAGMA application_id", [], |row| row.get(0))?)
}

fn require_table(conn: &Connection, name: &str) -> Result<(), StorageError> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1
         )",
        [name],
        |row| row.get(0),
    )?;
    if !exists {
        return Err(StorageError::Corrupted);
    }
    Ok(())
}

fn checkpoint_wal(conn: &Connection) -> Result<(), StorageError> {
    let journal_mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Ok(());
    }
    let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
    if busy != 0 {
        return Err(StorageError::Busy);
    }
    Ok(())
}

struct AppliedMigration {
    version: u32,
    name: String,
    checksum: Vec<u8>,
    applied_at_ms: u64,
}

fn read_applied_migrations(conn: &Connection) -> Result<Vec<AppliedMigration>, StorageError> {
    let mut statement = conn.prepare(
        "SELECT version, name, checksum, applied_at_ms
         FROM otter_migrations ORDER BY version",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;

    let mut migrations = Vec::new();
    for row in rows {
        let (version, name, checksum, applied_at_ms) = row?;
        migrations.push(AppliedMigration {
            version: u32::try_from(version).map_err(|_| StorageError::Corrupted)?,
            name,
            checksum,
            applied_at_ms: to_u64(applied_at_ms)?,
        });
    }
    Ok(migrations)
}

fn migrate(conn: &mut Connection, init_vault_id: Option<&str>) -> Result<(), StorageError> {
    let mut version = schema_version(conn)?;
    if version > SCHEMA_VERSION {
        return Err(StorageError::UnsupportedSchema(version));
    }
    if init_vault_id.is_some() && version != 0 {
        return Err(StorageError::AlreadyInitialized);
    }

    if version > 0 {
        require_table(conn, "otter_migrations")?;
        let applied = read_applied_migrations(conn)?;
        if applied.len() != version as usize {
            return Err(StorageError::Corrupted);
        }
        for migration in MIGRATIONS.iter().take(version as usize) {
            let row = applied
                .get((migration.version - 1) as usize)
                .ok_or(StorageError::Corrupted)?;
            if row.version != migration.version {
                return Err(StorageError::Corrupted);
            }
            if row.name != migration.name
                || row.checksum.as_slice() != migration_checksum(migration.sql).as_bytes()
            {
                return Err(StorageError::MigrationMismatch(migration.version));
            }
        }
    }

    while version < SCHEMA_VERSION {
        let migration = MIGRATIONS
            .get(version as usize)
            .ok_or(StorageError::Corrupted)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(migration.sql)?;
        if let Some(vault_id) = init_vault_id {
            if migration.version != 1 {
                return Err(StorageError::Corrupted);
            }
            tx.execute(
                "INSERT INTO otter_meta (key, value) VALUES ('vault_id', ?1)",
                [vault_id],
            )?;
        }
        tx.execute(
            "INSERT INTO otter_migrations (version, name, checksum, applied_at_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                i64::from(migration.version),
                migration.name,
                migration_checksum(migration.sql).as_bytes().to_vec(),
                now_ms(),
            ],
        )?;
        tx.pragma_update(None, "user_version", i64::from(version + 1))?;
        tx.commit()?;
        version += 1;
    }
    Ok(())
}

fn migration_checksum(sql: &str) -> blake3::Hash {
    blake3::hash(sql.as_bytes())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

fn to_i64(value: u64) -> Result<i64, StorageError> {
    i64::try_from(value).map_err(|_| StorageError::InvalidPayload)
}

fn to_u64(value: i64) -> Result<u64, StorageError> {
    u64::try_from(value).map_err(|_| StorageError::Corrupted)
}

#[cfg(unix)]
fn prepare_private_file(path: &Path) -> Result<(), StorageError> {
    use std::io::ErrorKind;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if path == Path::new(":memory:") {
        return Ok(());
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let metadata = std::fs::metadata(path)?;
            if !metadata.is_file() {
                return Ok(());
            }
            let mut permissions = metadata.permissions();
            permissions.set_mode(0o600);
            std::fs::set_permissions(path, permissions)?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(not(unix))]
fn prepare_private_file(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<(), StorageError> {
    use std::os::unix::fs::PermissionsExt;

    if path == Path::new(":memory:") {
        return Ok(());
    }
    for target in sidecar_paths(path) {
        let metadata = match std::fs::metadata(&target) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if !metadata.is_file() {
            continue;
        }
        let mut permissions = metadata.permissions();
        permissions.set_mode(0o600);
        std::fs::set_permissions(&target, permissions)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}

fn sidecar_paths(path: &Path) -> Vec<PathBuf> {
    let mut paths = vec![path.to_path_buf()];
    for suffix in ["-wal", "-shm"] {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        paths.push(PathBuf::from(os));
    }
    paths
}

fn insert_envelope(conn: &Connection, envelope: &ItemEnvelope) -> Result<(), StorageError> {
    let row = EncodedRow::from_envelope(envelope)?;
    conn.execute(
        "INSERT INTO items (
            item_id, revision, updated_at_ms, deleted_at_ms,
            nonce, commitment, ciphertext
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            row.item_id,
            row.revision,
            row.updated_at_ms,
            row.deleted_at_ms,
            row.nonce,
            row.commitment,
            row.ciphertext,
        ],
    )?;
    Ok(())
}

fn update_envelope(
    conn: &Connection,
    envelope: &ItemEnvelope,
    expected_revision: u64,
) -> Result<(), StorageError> {
    if envelope.revision <= expected_revision {
        return Err(StorageError::InvalidPayload);
    }
    let row = EncodedRow::from_envelope(envelope)?;
    let expected_revision = to_i64(expected_revision)?;
    let changed = conn.execute(
        "UPDATE items SET
            revision = ?2,
            updated_at_ms = ?3,
            deleted_at_ms = ?4,
            nonce = ?5,
            commitment = ?6,
            ciphertext = ?7
         WHERE item_id = ?1 AND revision = ?8",
        params![
            row.item_id,
            row.revision,
            row.updated_at_ms,
            row.deleted_at_ms,
            row.nonce,
            row.commitment,
            row.ciphertext,
            expected_revision,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }

    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM items WHERE item_id = ?1)",
        [&row.item_id],
        |row| row.get(0),
    )?;
    Err(if exists {
        StorageError::Conflict
    } else {
        StorageError::NotFound
    })
}

fn get_envelope(conn: &Connection, item_id: ItemId) -> Result<Option<ItemEnvelope>, StorageError> {
    let raw = conn
        .query_row(
            "SELECT item_id, revision, updated_at_ms, deleted_at_ms,
                    nonce, commitment, ciphertext
             FROM items WHERE item_id = ?1",
            [item_id.to_string()],
            RawRow::from_row,
        )
        .optional()?;
    raw.map(RawRow::into_envelope).transpose()
}

fn get_metadata(conn: &Connection, item_id: ItemId) -> Result<Option<ItemMetadata>, StorageError> {
    let row = conn
        .query_row(
            "SELECT revision, updated_at_ms, deleted_at_ms
             FROM items WHERE item_id = ?1",
            [item_id.to_string()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            },
        )
        .optional()?;
    row.map(|(revision, updated_at_ms, deleted_at_ms)| {
        Ok(ItemMetadata {
            item_id,
            revision: to_u64(revision)?,
            updated_at_ms: to_u64(updated_at_ms)?,
            deleted_at_ms: deleted_at_ms.map(to_u64).transpose()?,
        })
    })
    .transpose()
}

fn list_metadata(conn: &Connection) -> Result<Vec<ItemMetadata>, StorageError> {
    let mut statement = conn.prepare(
        "SELECT item_id, revision, updated_at_ms, deleted_at_ms
         FROM items ORDER BY item_id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, Option<i64>>(3)?,
        ))
    })?;

    let mut metadata = Vec::new();
    for row in rows {
        let (item_id, revision, updated_at_ms, deleted_at_ms) = row?;
        metadata.push(ItemMetadata {
            item_id: ItemId::parse(&item_id).map_err(|_| StorageError::Corrupted)?,
            revision: to_u64(revision)?,
            updated_at_ms: to_u64(updated_at_ms)?,
            deleted_at_ms: deleted_at_ms.map(to_u64).transpose()?,
        });
    }
    Ok(metadata)
}

fn list_envelopes(conn: &Connection) -> Result<Vec<ItemEnvelope>, StorageError> {
    let mut statement = conn.prepare(
        "SELECT item_id, revision, updated_at_ms, deleted_at_ms,
                nonce, commitment, ciphertext
         FROM items ORDER BY item_id",
    )?;
    let rows = statement.query_map([], RawRow::from_row)?;
    let mut envelopes = Vec::new();
    for row in rows {
        envelopes.push(row?.into_envelope()?);
    }
    Ok(envelopes)
}

struct EncodedRow {
    item_id: String,
    revision: i64,
    updated_at_ms: i64,
    deleted_at_ms: Option<i64>,
    nonce: Vec<u8>,
    commitment: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl EncodedRow {
    fn from_envelope(envelope: &ItemEnvelope) -> Result<Self, StorageError> {
        if envelope.ciphertext.len() < 16 {
            return Err(StorageError::InvalidPayload);
        }
        Ok(Self {
            item_id: envelope.item_id.to_string(),
            revision: to_i64(envelope.revision)?,
            updated_at_ms: to_i64(envelope.updated_at_ms)?,
            deleted_at_ms: envelope.deleted_at_ms.map(to_i64).transpose()?,
            nonce: envelope.nonce.to_vec(),
            commitment: envelope.commitment.to_vec(),
            ciphertext: envelope.ciphertext.clone(),
        })
    }
}

type RawTuple = (String, i64, i64, Option<i64>, Vec<u8>, Vec<u8>, Vec<u8>);

struct RawRow(RawTuple);

impl RawRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
        )))
    }

    fn into_envelope(self) -> Result<ItemEnvelope, StorageError> {
        let (item_id, revision, updated_at_ms, deleted_at_ms, nonce, commitment, ciphertext) =
            self.0;
        Ok(ItemEnvelope {
            item_id: ItemId::parse(&item_id).map_err(|_| StorageError::Corrupted)?,
            revision: to_u64(revision)?,
            updated_at_ms: to_u64(updated_at_ms)?,
            deleted_at_ms: deleted_at_ms.map(to_u64).transpose()?,
            nonce: nonce.try_into().map_err(|_| StorageError::Corrupted)?,
            commitment: commitment.try_into().map_err(|_| StorageError::Corrupted)?,
            ciphertext,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use otter_vault::{ItemPayload, LoginItem, SecretString};
    use proptest::prelude::*;

    use super::*;

    const VAULT_ID: &str = "vault-01945000-0000-7000-8000-000000000001";

    fn db_key(byte: u8) -> DerivedKey {
        DerivedKey::from_bytes([byte; 32]).unwrap()
    }

    fn item_id() -> ItemId {
        ItemId::parse("018f3c1e-7a2b-7c4d-8e9f-0123456789ab").unwrap()
    }

    fn second_item_id() -> ItemId {
        ItemId::parse("018f3c1e-7a2b-7c4d-8e9f-0123456789ac").unwrap()
    }

    fn item(secret: &str) -> VaultItem {
        VaultItem::new(ItemPayload::Login(LoginItem {
            title: "Example".to_owned(),
            urls: vec!["https://example.com".to_owned()],
            username: "person@example.com".to_owned(),
            password: SecretString::new(secret),
            totp: None,
            passkeys: Vec::new(),
            recovery_codes: Vec::new(),
            custom_fields: Vec::new(),
            notes: SecretString::new("private note"),
        }))
    }

    fn metadata(revision: u64) -> ItemMetadata {
        ItemMetadata {
            item_id: item_id(),
            revision,
            updated_at_ms: 1_700_000_000_000,
            deleted_at_ms: None,
        }
    }

    fn seal(revision: u64, secret: &str) -> ItemEnvelope {
        seal_with_metadata(metadata(revision), secret)
    }

    fn seal_with_metadata(metadata: ItemMetadata, secret: &str) -> ItemEnvelope {
        ItemEnvelope::seal(&db_key(0x42), VAULT_ID, metadata, &item(secret)).unwrap()
    }

    fn seal_second(revision: u64) -> ItemEnvelope {
        ItemEnvelope::seal(
            &db_key(0x42),
            VAULT_ID,
            ItemMetadata {
                item_id: second_item_id(),
                ..metadata(revision)
            },
            &item("second"),
        )
        .unwrap()
    }

    #[test]
    fn creates_reopens_and_reads_an_item() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let envelope = seal(1, "hunter2");

        {
            let mut store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
            store.insert(&envelope).unwrap();
            assert_eq!(store.vault_id(), VAULT_ID);
            assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
            store.verify_integrity().unwrap();
        }

        let mut store = VaultStore::open(&path, &db_key(0x42), VAULT_ID).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        assert_eq!(store.list_metadata().unwrap(), vec![metadata(1)]);
        assert_eq!(store.get_metadata(item_id()).unwrap(), Some(metadata(1)));
        assert!(store.get_metadata(second_item_id()).unwrap().is_none());
        assert_eq!(store.get_envelope(item_id()).unwrap().unwrap(), envelope);
        assert_eq!(
            store.open_item(&db_key(0x42), item_id()).unwrap(),
            item("hunter2")
        );
        assert_eq!(store.list_envelopes().unwrap(), vec![envelope]);
        store.verify_integrity().unwrap();
    }

    #[test]
    fn wrong_database_key_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        {
            let mut store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
            store.insert(&seal(1, "hunter2")).unwrap();
        }

        assert!(matches!(
            VaultStore::open(&path, &db_key(0x24), VAULT_ID),
            Err(StorageError::InvalidKey)
        ));
    }

    #[test]
    fn plain_sqlite_database_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("CREATE TABLE notes (body TEXT);")
                .unwrap();
        }

        assert!(matches!(
            VaultStore::open(&path, &db_key(0x42), VAULT_ID),
            Err(StorageError::InvalidKey)
        ));
        assert!(matches!(
            VaultStore::create(&path, &db_key(0x42), VAULT_ID),
            Err(StorageError::InvalidKey)
        ));
    }

    #[test]
    fn database_file_is_encrypted_at_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        {
            let mut store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
            store.insert(&seal(1, "AtRestCanary")).unwrap();
        }

        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.starts_with(b"SQLite format 3\0"));
        assert!(!contains(&bytes, b"AtRestCanary"));
        assert!(!contains(&bytes, item_id().to_string().as_bytes()));
    }

    #[test]
    fn wal_pages_are_encrypted_at_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let wal_path = sidecar_paths(&path).remove(1);
        let mut store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
        store
            .conn
            .pragma_update(None, "wal_autocheckpoint", 0)
            .unwrap();
        for revision in 1..=8 {
            let id = ItemId::generate().unwrap();
            store
                .insert(&seal_with_metadata(
                    ItemMetadata {
                        item_id: id,
                        revision,
                        updated_at_ms: 1_700_000_000_000 + revision,
                        deleted_at_ms: None,
                    },
                    "WalCanary",
                ))
                .unwrap();
        }

        let bytes = std::fs::read(&wal_path).unwrap();
        assert!(!bytes.is_empty());
        assert!(!contains(&bytes, b"WalCanary"));
    }

    #[cfg(unix)]
    #[test]
    fn database_permissions_are_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
        drop(store);

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn missing_database_is_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            VaultStore::open(dir.path().join("missing.db"), &db_key(0x42), VAULT_ID),
            Err(StorageError::Unavailable)
        ));
    }

    #[test]
    fn duplicate_insert_and_stale_update_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();

        store.insert(&seal(1, "one")).unwrap();
        assert!(matches!(
            store.insert(&seal(2, "duplicate")),
            Err(StorageError::Conflict)
        ));

        store.update(&seal(2, "two"), 1).unwrap();
        assert!(matches!(
            store.update(&seal(3, "stale"), 1),
            Err(StorageError::Conflict)
        ));
        assert!(matches!(
            store.update(&seal(2, "backwards"), 2),
            Err(StorageError::InvalidPayload)
        ));
        store.update(&seal(3, "three"), 2).unwrap();
    }

    #[test]
    fn transactions_commit_and_roll_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();

        store
            .transaction(|tx| {
                tx.insert(&seal(1, "one"))?;
                tx.insert(&seal_second(1))?;
                assert!(tx.get_envelope(second_item_id())?.is_some());
                assert_eq!(tx.list_metadata()?.len(), 2);
                assert_eq!(tx.list_envelopes()?.len(), 2);
                Ok(())
            })
            .unwrap();
        assert_eq!(store.list_metadata().unwrap().len(), 2);
        let listed = store.list_envelopes().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].item_id, item_id());
        assert_eq!(listed[1].item_id, second_item_id());

        let result: Result<(), StorageError> = store.transaction(|tx| {
            tx.insert(&seal_with_metadata(
                ItemMetadata {
                    item_id: ItemId::parse("018f3c1e-7a2b-7c4d-8e9f-0123456789ad").unwrap(),
                    ..metadata(1)
                },
                "rolled back",
            ))?;
            Err(StorageError::InvalidPayload)
        });
        assert!(result.is_err());
        assert_eq!(store.list_metadata().unwrap().len(), 2);
    }

    #[test]
    fn rekey_rotates_the_database_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let envelope = seal(1, "hunter2");
        {
            let mut store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
            store.insert(&envelope).unwrap();
            store.rekey(&db_key(0x24)).unwrap();
            assert_eq!(
                store.open_item(&db_key(0x42), item_id()).unwrap(),
                item("hunter2")
            );
        }

        assert!(matches!(
            VaultStore::open(&path, &db_key(0x42), VAULT_ID),
            Err(StorageError::InvalidKey)
        ));
        let store = VaultStore::open(&path, &db_key(0x24), VAULT_ID).unwrap();
        assert_eq!(
            store.open_item(&db_key(0x42), item_id()).unwrap(),
            item("hunter2")
        );
    }

    #[test]
    fn migration_ledger_is_complete_and_checksummed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        {
            let store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
            let applied = store.applied_migrations().unwrap();
            assert_eq!(applied.len(), 1);
            assert_eq!(applied[0].version, 1);
            assert_eq!(applied[0].name, "initial");
            assert!(applied[0].applied_at_ms > 0);
        }

        let store = VaultStore::open(&path, &db_key(0x42), VAULT_ID).unwrap();
        store
            .conn
            .execute("UPDATE otter_migrations SET checksum = ?1", [vec![0u8; 32]])
            .unwrap();
        drop(store);

        assert!(matches!(
            VaultStore::open(&path, &db_key(0x42), VAULT_ID),
            Err(StorageError::MigrationMismatch(1))
        ));
    }

    #[test]
    fn missing_or_future_migration_state_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.db");
        let future = dir.path().join("future.db");

        {
            let store = VaultStore::create(&missing, &db_key(0x42), VAULT_ID).unwrap();
            store
                .conn
                .execute("DELETE FROM otter_migrations", [])
                .unwrap();
        }
        assert!(matches!(
            VaultStore::open(&missing, &db_key(0x42), VAULT_ID),
            Err(StorageError::Corrupted)
        ));

        {
            let store = VaultStore::create(&future, &db_key(0x42), VAULT_ID).unwrap();
            store.conn.pragma_update(None, "user_version", 99).unwrap();
        }
        assert!(matches!(
            VaultStore::open(&future, &db_key(0x42), VAULT_ID),
            Err(StorageError::UnsupportedSchema(99))
        ));
    }

    #[test]
    fn migration_1_sql_is_frozen() {
        // Releasing a schema means this file is immutable. A change requires a
        // new migration and a new frozen hash, never an edit to 0001.
        assert_eq!(
            migration_checksum(MIGRATION_1).to_hex().as_str(),
            "c6e73a961d8d21792e1c51f9a69224be6b69c21f3386f167fd42c7789be8f390"
        );
    }

    #[test]
    fn missing_schema_tables_are_corruption() {
        let dir = tempfile::tempdir().unwrap();
        for table in ["otter_meta", "otter_migrations", "items"] {
            let path = dir.path().join(format!("{table}.db"));
            {
                let store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
                store
                    .conn
                    .execute(&format!("DROP TABLE {table}"), [])
                    .unwrap();
            }
            assert!(matches!(
                VaultStore::open(&path, &db_key(0x42), VAULT_ID),
                Err(StorageError::Corrupted)
            ));
        }
    }

    #[test]
    fn missing_item_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
        let missing = ItemId::generate().unwrap();

        assert!(matches!(store.get_envelope(missing), Ok(None)));
        assert!(matches!(
            store.open_item(&db_key(0x42), missing),
            Err(StorageError::NotFound)
        ));
        assert!(matches!(
            store.update(&seal(2, "missing"), 1),
            Err(StorageError::NotFound)
        ));
    }

    #[test]
    fn tampered_row_ciphertext_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
        store.insert(&seal(1, "hunter2")).unwrap();

        let mut ciphertext: Vec<u8> = store
            .conn
            .query_row(
                "SELECT ciphertext FROM items WHERE item_id = ?1",
                [item_id().to_string()],
                |row| row.get(0),
            )
            .unwrap();
        ciphertext[0] ^= 0x01;
        store
            .conn
            .execute(
                "UPDATE items SET ciphertext = ?2 WHERE item_id = ?1",
                params![item_id().to_string(), ciphertext],
            )
            .unwrap();

        assert!(matches!(
            store.open_item(&db_key(0x42), item_id()),
            Err(StorageError::Vault(_))
        ));
    }

    #[test]
    fn sqlcipher_settings_are_pinned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();

        let hmac: String = store
            .conn
            .query_row("PRAGMA cipher_hmac_algorithm", [], |row| row.get(0))
            .unwrap();
        let page_size: i64 = store
            .conn
            .query_row("PRAGMA cipher_page_size", [], |row| row.get::<_, String>(0))
            .unwrap()
            .parse()
            .unwrap();
        let provider: String = store
            .conn
            .query_row("PRAGMA cipher_provider", [], |row| row.get(0))
            .unwrap();
        let plaintext_header: String = store
            .conn
            .query_row("PRAGMA cipher_plaintext_header_size", [], |row| row.get(0))
            .unwrap();
        let memory_security: String = store
            .conn
            .query_row("PRAGMA cipher_memory_security", [], |row| row.get(0))
            .unwrap();
        let application_id: i64 = store
            .conn
            .query_row("PRAGMA application_id", [], |row| row.get(0))
            .unwrap();
        let secure_delete: i64 = store
            .conn
            .query_row("PRAGMA secure_delete", [], |row| row.get(0))
            .unwrap();
        let temp_store: i64 = store
            .conn
            .query_row("PRAGMA temp_store", [], |row| row.get(0))
            .unwrap();
        assert_eq!(hmac, CIPHER_HMAC);
        assert_eq!(page_size, CIPHER_PAGE_SIZE);
        assert_eq!(provider, CIPHER_PROVIDER);
        assert_eq!(plaintext_header, "0");
        assert_eq!(memory_security, "1");
        assert_eq!(application_id, APPLICATION_ID);
        assert_eq!(secure_delete, 1);
        assert_eq!(temp_store, 2);
    }

    #[test]
    fn foreign_sqlcipher_database_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("foreign.db");
        {
            let conn = Connection::open(&path).unwrap();
            let key_hex = hex::encode([0x42u8; 32]);
            conn.execute_batch(&format!("PRAGMA key = \"x'{key_hex}'\";"))
                .unwrap();
            conn.execute_batch(
                "CREATE TABLE foreign_data (id INTEGER PRIMARY KEY);
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        }

        assert!(matches!(
            VaultStore::open(&path, &db_key(0x42), VAULT_ID),
            Err(StorageError::NotInitialized)
        ));
        assert!(matches!(
            VaultStore::create(&path, &db_key(0x42), VAULT_ID),
            Err(StorageError::AlreadyInitialized)
        ));

        // A foreign SQLCipher file that still reports user_version 0 must not be
        // adopted either: `create` requires an empty schema.
        let unversioned = dir.path().join("foreign-unversioned.db");
        {
            let conn = Connection::open(&unversioned).unwrap();
            let key_hex = hex::encode([0x42u8; 32]);
            conn.execute_batch(&format!("PRAGMA key = \"x'{key_hex}'\";"))
                .unwrap();
            conn.execute_batch("CREATE TABLE foreign_data (id INTEGER PRIMARY KEY);")
                .unwrap();
        }
        assert!(matches!(
            VaultStore::create(&unversioned, &db_key(0x42), VAULT_ID),
            Err(StorageError::AlreadyInitialized)
        ));
    }

    #[test]
    fn verify_integrity_detects_a_corrupt_page() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        {
            let mut store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
            store.insert(&seal(1, "hunter2")).unwrap();
            store
                .conn
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }

        let mut bytes = std::fs::read(&path).unwrap();
        let page_size = CIPHER_PAGE_SIZE as usize;
        let page_count = bytes.len() / page_size;
        assert!(page_count >= 2, "database must have more than one page");
        // Flip a byte in the last page, away from the SQLite header and schema
        // that opening reads. SQLCipher must reject the page HMAC.
        let offset = (page_count - 1) * page_size + 200;
        bytes[offset] ^= 0x01;
        std::fs::write(&path, &bytes).unwrap();

        let mut store = VaultStore::open(&path, &db_key(0x42), VAULT_ID).unwrap();
        assert!(matches!(
            store.verify_integrity(),
            Err(StorageError::Corrupted)
        ));
    }

    #[test]
    fn envelope_is_bound_to_vault_and_row_identity() {
        let dir = tempfile::tempdir().unwrap();
        let mut store =
            VaultStore::create(dir.path().join("vault.db"), &db_key(0x42), VAULT_ID).unwrap();
        let mut other = VaultStore::create(
            dir.path().join("other.db"),
            &db_key(0x42),
            "vault-01945000-0000-7000-8000-000000000002",
        )
        .unwrap();

        // A valid envelope sealed for one vault must not open in another.
        other.insert(&seal(1, "hunter2")).unwrap();
        assert!(matches!(
            other.open_item(&db_key(0x42), item_id()),
            Err(StorageError::Vault(_))
        ));

        // Rewriting the stored revision breaks the AAD identity check.
        store.insert(&seal(1, "hunter2")).unwrap();
        store
            .conn
            .execute(
                "UPDATE items SET revision = 2 WHERE item_id = ?1",
                [item_id().to_string()],
            )
            .unwrap();
        assert!(matches!(
            store.open_item(&db_key(0x42), item_id()),
            Err(StorageError::Vault(_))
        ));
    }

    #[test]
    fn out_of_range_metadata_and_short_ciphertext_are_invalid_payload() {
        let dir = tempfile::tempdir().unwrap();
        let mut store =
            VaultStore::create(dir.path().join("vault.db"), &db_key(0x42), VAULT_ID).unwrap();

        let mut envelope = seal(1, "hunter2");
        envelope.revision = u64::MAX;
        assert!(matches!(
            store.insert(&envelope),
            Err(StorageError::InvalidPayload)
        ));

        let mut envelope = seal(1, "hunter2");
        envelope.updated_at_ms = u64::MAX;
        assert!(matches!(
            store.insert(&envelope),
            Err(StorageError::InvalidPayload)
        ));

        let mut envelope = seal(1, "hunter2");
        envelope.ciphertext.truncate(15);
        assert!(matches!(
            store.insert(&envelope),
            Err(StorageError::InvalidPayload)
        ));
    }

    #[test]
    fn malformed_rows_are_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
        store
            .conn
            .execute(
                "INSERT INTO items (
                    item_id, revision, updated_at_ms, deleted_at_ms,
                    nonce, commitment, ciphertext
                 ) VALUES (?1, 1, 1, NULL, ?2, ?3, ?4)",
                params!["not-a-uuid", vec![0u8; 12], vec![0u8; 32], vec![0u8; 16]],
            )
            .unwrap();

        assert!(matches!(
            store.list_metadata(),
            Err(StorageError::Corrupted)
        ));
    }

    #[test]
    fn vault_id_mismatch_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();

        assert!(matches!(
            VaultStore::open(
                &path,
                &db_key(0x42),
                "vault-01945000-0000-7000-8000-000000000002"
            ),
            Err(StorageError::VaultMismatch)
        ));
    }

    #[test]
    fn create_twice_is_rejected_and_open_without_create_is_not_initialized() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let empty = dir.path().join("empty.db");
        VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
        Connection::open(&empty).unwrap();

        assert!(matches!(
            VaultStore::create(&path, &db_key(0x42), VAULT_ID),
            Err(StorageError::AlreadyInitialized)
        ));
        assert!(matches!(
            VaultStore::open(&empty, &db_key(0x42), VAULT_ID),
            Err(StorageError::NotInitialized)
        ));
    }

    #[test]
    fn tombstone_metadata_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut store = VaultStore::create(&path, &db_key(0x42), VAULT_ID).unwrap();
        store.insert(&seal(1, "hunter2")).unwrap();

        let tombstone = seal_with_metadata(
            ItemMetadata {
                deleted_at_ms: Some(1_700_000_100_000),
                ..metadata(2)
            },
            "hunter2",
        );
        store.update(&tombstone, 1).unwrap();

        let metadata = store.list_metadata().unwrap().remove(0);
        assert_eq!(metadata.revision, 2);
        assert_eq!(metadata.deleted_at_ms, Some(1_700_000_100_000));
        assert_eq!(
            store.open_item(&db_key(0x42), item_id()).unwrap(),
            item("hunter2")
        );
    }

    #[test]
    fn invalid_vault_ids_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        for vault_id in ["", "vault:one", "vault\0one"] {
            assert!(matches!(
                VaultStore::create(&path, &db_key(0x42), vault_id),
                Err(StorageError::InvalidVaultId)
            ));
        }
    }

    proptest! {
        #[test]
        fn metadata_timestamps_round_trip(
            updated in 0u64..=(i64::MAX as u64),
            deleted in proptest::option::of(0u64..=(i64::MAX as u64)),
        ) {
            let mut store = VaultStore::create(":memory:", &db_key(0x42), VAULT_ID).unwrap();
            let metadata = ItemMetadata {
                item_id: item_id(),
                revision: 1,
                updated_at_ms: updated,
                deleted_at_ms: deleted,
            };
            store.insert(&seal_with_metadata(metadata, "hunter2")).unwrap();
            prop_assert_eq!(store.list_metadata().unwrap(), vec![metadata]);
        }

        #[test]
        fn arbitrary_ciphertext_round_trips(
            ciphertext in proptest::collection::vec(any::<u8>(), 16..2048),
        ) {
            let mut store = VaultStore::create(":memory:", &db_key(0x42), VAULT_ID).unwrap();
            let mut envelope = seal(1, "hunter2");
            envelope.ciphertext = ciphertext;
            store.insert(&envelope).unwrap();
            prop_assert_eq!(store.get_envelope(item_id()).unwrap(), Some(envelope));
        }
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }
}

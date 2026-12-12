# Storage design

`otter-storage` owns encrypted vault persistence. This document records the
storage contract: key flow, SQLCipher configuration, schema, migrations, failure
behaviour, and the tests that hold it together.

Specifications remain authoritative. This document explains how the
implementation meets `specs/04-storage.md` and where a spec decision is still
pending.

## Threat model in one paragraph

The database file, its WAL, and its shared-memory index must reveal nothing to an
offline observer. SQLCipher encrypts and authenticates every page with
`AES-256-CBC` and `HMAC-SHA512` under a 32-byte key that is never stored beside
the database. Inside that file, every item payload is separately sealed with
`KC-AES-256-GCM`, so a synced row remains confidential and authenticated even
after it leaves SQLCipher. An attacker who can rewrite storage rows without the
database key must fail. An attacker with the key is outside the storage
boundary; the envelope AAD, the migration ledger, and the host application's
device protections bound the damage they can do quietly.

## Key flow

```text
Master Password + OT1 Secret Key
        │  2SKD (PBKDF2-HMAC-SHA256 + HKDF-SHA256)
        ▼
    MasterKeys
        │  HKDF-Expand(info = "otter:sqlcipher-key")
        ▼
    LocalDbKey (32 bytes)
        │  raw SQLCipher key, no passphrase KDF
        ▼
    PRAGMA key = "x'<64 hex>'"
```

`VaultStore` never retains `LocalDbKey`. The key is exposed inside
`DerivedKey::expose_read`, encoded into a `Zeroizing<String>`, used for the
`PRAGMA`, and dropped. SQLCipher copies the key into its own protected heap; this
is unavoidable, so `PRAGMA cipher_memory_security = ON` is set before keying and
SQLCipher wipes its allocations when they are freed.

No passphrase ever reaches SQLCipher. The raw-key form matters:

- SQLCipher's own PBKDF2 is skipped, so the database key is exactly the HKDF
  output from the vault key hierarchy.
- A database copied to another machine cannot be opened with a guessed password;
  the attacker would need the Master Password and the `OT1` Secret Key.
- Rotating the Master Password or keyslot salt changes `LocalDbKey`, so
  `VaultStore::rekey` must rewrite the database under the new key.

## SQLCipher build

The crate does not link a system SQLite or SQLCipher. `build.rs` compiles the
`sqlcipher-src` amalgamation with `SQLCIPHER_CRYPTO_LIBTOMCRYPT`, then compiles
every LibTomCrypt translation unit into the same static archive.

| Component | Version | License |
|-----------|---------|---------|
| SQLCipher | 4.21.0 | BSD-3-Clause |
| SQLite | 3.54.1 | Public domain |
| LibTomCrypt | 1.18.2 | Public domain / WTFPL |
| `sqlcipher-src` crate | 421.0.0 | MIT |

No OpenSSL crate or system OpenSSL library is used. `deny.toml` continues to ban
`openssl` and `openssl-sys`. The `blessing` and `WTFPL` license identifiers are
accepted only through a crate-scoped exception for the bundled native sources;
see [`SUPPLY-CHAIN.md`](SUPPLY-CHAIN.md).

Compile-time choices:

- `SQLITE_HAS_CODEC` and `SQLCIPHER_CRYPTO_LIBTOMCRYPT` enable the codec.
- `SQLITE_EXTRA_INIT=sqlcipher_extra_init` installs the provider before any page
  is touched.
- `SQLITE_TEMP_STORE=2` keeps temporary tables in memory.
- `SQLITE_DEFAULT_FOREIGN_KEYS=1` makes the schema contract hold even if a
  future connection forgets the pragma.
- `SQLITE_USE_URI` is deliberately not defined and connections do not pass
  `SQLITE_OPEN_URI`, so a path is always a filesystem path and never a URI with
  query parameters.
- `SQLCIPHER_OMIT_LOG`, `SQLCIPHER_OMIT_LOG_DEVICE`, and
  `SQLCIPHER_OMIT_DEFAULT_LOGGING` remove SQLCipher's stderr diagnostics. A
  password manager should not print database internals, even HMAC failures.
- `SQLITE_THREADSAFE=1` is required by SQLCipher. The Rust handle uses
  `SQLITE_OPEN_NO_MUTEX`; do not share one `VaultStore` across threads.

## Pinned runtime settings

Every connection is opened read/write with a 5-second busy timeout and then
verified before any vault code runs.

| Check | Required value | Failure |
|-------|----------------|---------|
| `PRAGMA cipher_version` | present, major version `4` | `SqlCipherUnavailable` / `UnsupportedSqlCipher` |
| `PRAGMA cipher_provider` | `libtomcrypt` | `UnsupportedSqlCipher` |
| `PRAGMA cipher_hmac_algorithm` | `HMAC_SHA512` | `UnsupportedSqlCipher` |
| `PRAGMA cipher_page_size` | `4096` | `UnsupportedSqlCipher` |
| `PRAGMA cipher_plaintext_header_size` | `0` | `UnsupportedSqlCipher` |
| `PRAGMA cipher_memory_security` | reports `1` | `UnsupportedSqlCipher` |
| page read after keying | succeeds | `InvalidKey` |
| `PRAGMA journal_mode` | `wal` (or `memory` for `:memory:`) | `Corrupted` |

The `cipher_version` check fails closed if the linked library is plain SQLite or
an unknown future major version. The provider, HMAC, page-size, plaintext-header,
and memory-security checks prevent a build that silently compiled a different
SQLCipher configuration; the provider check in particular fails if a future build
ever links SQLCipher against OpenSSL instead of LibTomCrypt.

The busy timeout is 5 seconds. Connections are read/write; SQLite's own file
locking still arbitrates between processes, but hosts should keep one writer.

Operational pragmas:

| Pragma | Value | Why |
|--------|-------|-----|
| `cipher_memory_security` | `ON` | wipe freed SQLCipher buffers |
| `foreign_keys` | `ON` | schema invariants |
| `secure_delete` | `ON` | overwrite deleted cell content |
| `trusted_schema` | `OFF` | block schema-defined function abuse |
| `defensive` | `ON` | disable dangerous SQL features |
| `cell_size_check` | `ON` | detect malformed b-tree cells |
| `mmap_size` | `0` | keep page cache under SQLCipher's codec |
| `journal_size_limit` | `64 MiB` | bound WAL growth |
| `temp_store` | `MEMORY` | keep transient tables out of files |
| `journal_mode` | `WAL` | crash-safe concurrent readers |
| `synchronous` | `FULL` | durability over throughput |

## Files and permissions

A vault path usually owns three files:

```text
vault.db         SQLCipher database
vault.db-wal     encrypted write-ahead log
vault.db-shm     shared-memory index (no page content)
```

`VaultStore::create` creates a fresh database with mode `0600` on Unix before
SQLite writes any page, tightens an existing file to `0600`, and restricts the
database and any existing sidecars again after the schema is live. The host
application must still protect the containing directory, because SQLite may
recreate a deleted sidecar using the process umask. The recommended rule is a
private vault directory (`0700`) and a restrictive process umask.

Do not place the database on a network filesystem. SQLite locking and WAL assume
local POSIX semantics.

## Schema

Schema version 1:

```sql
otter_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)

otter_migrations(
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum BLOB NOT NULL CHECK(length(checksum) = 32),
    applied_at_ms INTEGER NOT NULL
)

items(
    item_id TEXT PRIMARY KEY,
    revision INTEGER NOT NULL CHECK(revision >= 0),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    deleted_at_ms INTEGER,
    nonce BLOB NOT NULL CHECK(length(nonce) = 12),
    commitment BLOB NOT NULL CHECK(length(commitment) = 32),
    ciphertext BLOB NOT NULL CHECK(length(ciphertext) >= 16)
)
```

`otter_meta` currently stores `vault_id`. `otter_migrations` records the applied
schema, its BLAKE3 checksum, and the application time. `items` stores exactly the
plaintext metadata named by `specs/03-data-model.md`; the payload and its
bounded history live inside `ciphertext`.

The database header carries `PRAGMA application_id = 0x4F545452` (ASCII `OTTR`).
`open` rejects a SQLCipher file with a different marker, so a database from
another application that happens to use the same key and schema version is not
mistaken for an Otter vault.

All tables are `STRICT` and `WITHOUT ROWID`, so SQLite enforces the declared
types and rejects a malformed row before Rust sees it. BLOB length checks mean a
truncated nonce, commitment, or ciphertext cannot enter the table through SQL.

## Migrations

Migrations are SQL files under `crates/otter-storage/migrations/`, embedded with
`include_str!` and applied in order. Each migration runs in its own immediate
transaction together with its ledger row and the `PRAGMA user_version` bump. A
crash cannot leave a migration half-applied. `create` commits the initial schema,
the first ledger row, the `user_version` bump, and the `vault_id` row in a single
transaction, so a crash cannot produce a database that is neither uninitialized
nor openable. `create` also refuses any keyed database that already contains a
schema object, even when `user_version` is still zero, so it cannot adopt a
foreign SQLCipher file.

On every open:

1. `user_version` is read. Zero means "not initialized" and returns
   `NotInitialized`.
2. `application_id` must equal `0x4F545452`; another SQLCipher file is also
   `NotInitialized`.
3. A `user_version` greater than the compiled version is rejected as
   `UnsupportedSchema`.
4. `otter_meta`, `otter_migrations`, and `items` must exist; a missing table is
   `Corrupted`.
5. The stored `vault_id` is read and compared to the caller's identifier before
   any migration runs. A mismatch is `VaultMismatch`, and a missing row is
   `Corrupted`; neither case applies a migration or writes a schema object.
6. The ledger row count must equal `user_version`, and every applied migration's
   name and BLAKE3 checksum must match the compiled SQL. A mismatch is
   `MigrationMismatch` and the database is not opened.
7. Pending migrations are applied in immediate transactions.

Checksums catch the dangerous case where a database was written by one build and
opened by another with edited migration SQL. They do not replace code review:
changing a released migration requires a new migration, never an edit to an old
one. A unit test pins the BLAKE3 hash of `0001-initial.sql`, so an accidental
edit fails even on a fresh database that has no ledger yet.

`VaultStore::applied_migrations` exposes the ledger for diagnostics and support
bundles. It contains no item data.

## Item writes

- `insert` writes one envelope. A duplicate `item_id` is `Conflict`. Revisions
  and timestamps that do not fit SQLite's signed 64-bit integers, and a
  ciphertext shorter than the 16-byte GCM tag, are `InvalidPayload` before SQL
  runs.
- `update(envelope, expected_revision)` performs a compare-and-swap on
  `(item_id, revision)`. A stale writer gets `Conflict`; a missing item gets
  `NotFound`; a non-increasing revision is `InvalidPayload` before SQL runs.
- `transaction` groups writes in an immediate transaction so importers and
  multi-item edits are atomic. Inside the closure, reads see uncommitted writes;
  returning an error rolls back every write.
- `get_metadata` reads one row's four plaintext columns; `list_metadata` does the
  same for every row. Neither decrypts.
- `get_envelope` returns one row without decrypting; `list_envelopes` returns all
  rows in `item_id` order for sync snapshots and archive export.
- `open_item` fetches the row and calls `ItemEnvelope::open` with the row's own
  `item_id` and `revision`. A complete envelope copied onto another row fails the
  AAD or the explicit identity check; an envelope sealed for another vault fails
  the vault identity in the AAD.

`updated_at_ms` and `deleted_at_ms` are not part of the mandated item AAD. They
are authenticated at rest by SQLCipher's page HMAC, but a party who can present a
different row with a valid database key could change them. Sync must authenticate
timestamps and tombstones independently; this is tracked in
[`OtterPass/specs#1`](https://github.com/OtterPass/specs/issues/1).

## Rekeying

`VaultStore::rekey` checkpoints the WAL, issues `PRAGMA rekey = "x'<new hex>'"`,
and forces a page read. Use it when:

- the Master Password changes and therefore `LocalDbKey` changes,
- a keyslot salt or KDF parameter change alters `master_seed`,
- the host rotates its device-wrapped database key.

The operation rewrites every page. Treat it as a maintenance action: no other
connections, a charged battery, and a backup (once `.otterbak` lands in #12).
A failed rekey leaves the original key in place; a successful one invalidates the
old key immediately.

## Integrity verification

`VaultStore::verify_integrity` checkpoints the write-ahead log, then runs:

1. `PRAGMA cipher_integrity_check` — every page HMAC.
2. `PRAGMA quick_check` — SQLite b-tree structure.

This is a full scan, intended for unlock-time or periodic checks, not for every
query. A concurrent reader that prevents the checkpoint yields
`StorageError::Busy`. A corrupt page or malformed b-tree returns `Corrupted`.
Envelope-level tampering is caught earlier by `open_item` and returns the vault
error.

## Failure model

| Condition | Error |
|-----------|-------|
| wrong `LocalDbKey` / plaintext SQLite file | `InvalidKey` |
| plain SQLite library linked | `SqlCipherUnavailable` |
| SQLCipher major version or cipher defaults differ | `UnsupportedSqlCipher` |
| file missing / cannot open | `Unavailable` |
| existing file is not an initialized vault | `NotInitialized` |
| `create` on an initialized vault | `AlreadyInitialized` |
| `create` on a keyed database with any existing schema object | `AlreadyInitialized` |
| schema newer than this build | `UnsupportedSchema` |
| migration SQL differs from the ledger | `MigrationMismatch` |
| malformed row, b-tree, ledger count, or missing schema table | `Corrupted` |
| database belongs to another vault id | `VaultMismatch` |
| SQLCipher file without the Otter application marker | `NotInitialized` |
| duplicate insert / stale update | `Conflict` |
| maintenance checkpoint blocked by another connection | `Busy` |
| missing item | `NotFound` |
| envelope identity mismatch, invalid revision/timestamp, or short ciphertext | `InvalidPayload` |
| SQLCipher or SQLite I/O failure | `Io` / `Database` |

`Database` keeps the `rusqlite::Error` as a source for local logs but its display
text is generic. Nothing in `StorageError` includes the database key, plaintext,
or SQL parameters.

## Test matrix

The unit suite covers:

- create, reopen, and read every metadata field;
- single-row and bulk metadata/envelope reads;
- wrong key, plaintext SQLite database, foreign SQLCipher database (versioned
  and unversioned), missing file, and missing key material;
- encrypted main database, encrypted WAL, and `0600` permissions before and
  after creation;
- turn-on of every pinned SQLCipher setting, including provider and memory
  security;
- migration ledger completeness, checksum mismatch, frozen migration SQL, missing
  rows, missing schema tables, and future schema;
- duplicate insert, stale update, backwards revision, and missing item;
- out-of-range revisions/timestamps and undersized ciphertext as
  `InvalidPayload`;
- transaction commit, read-your-writes through every read method, stable
  ordering, and rollback;
- rekey with old-key rejection and new-key access;
- tombstone round-trip and metadata listing order;
- cross-vault envelope rejection and row-revision tampering;
- tampered ciphertext inside a valid SQLCipher row and a corrupted page detected
  by `verify_integrity`;
- malformed row identifiers and BLOB lengths;
- property tests for `u64` timestamps and arbitrary ciphertext blobs.

`cargo test -p otter-storage` runs the suite. CI also runs clippy, rustdoc,
workspace tests, `cargo-deny`, and the coverage gate, which exercises this crate.

## Deliberate limits

- No archive export/import yet; that is #12.
- No CSV/Bitwarden importer yet; that is #13.
- No multi-process coordinator. One `VaultStore` per process; SQLite provides
  file locking, but the host should not open the same vault from two app
  instances.
- No background compaction or page vacuum. `VACUUM` would need a rekey-safe
  maintenance API and a backup story first.
- The database key lives in SQLCipher's heap while the connection is open. The
  process hardening in `otter-crypto` (`mlock`, `MADV_DONTDUMP`, core-dump
  suppression) is the layer that protects it; storage does not duplicate it.

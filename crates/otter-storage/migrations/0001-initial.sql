CREATE TABLE otter_meta (
    key   TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE otter_migrations (
    version       INTEGER PRIMARY KEY NOT NULL,
    name          TEXT NOT NULL,
    checksum      BLOB NOT NULL CHECK (length(checksum) = 32),
    applied_at_ms INTEGER NOT NULL CHECK (applied_at_ms >= 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE items (
    item_id       TEXT PRIMARY KEY NOT NULL,
    revision      INTEGER NOT NULL CHECK (revision >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0),
    deleted_at_ms INTEGER CHECK (deleted_at_ms IS NULL OR deleted_at_ms >= 0),
    nonce         BLOB NOT NULL CHECK (length(nonce) = 12),
    commitment    BLOB NOT NULL CHECK (length(commitment) = 32),
    ciphertext    BLOB NOT NULL CHECK (length(ciphertext) >= 16)
) STRICT, WITHOUT ROWID;

CREATE INDEX items_updated_at_ms ON items(updated_at_ms);

PRAGMA application_id = 0x4F545452;

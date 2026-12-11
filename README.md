# otter-core

Shared zero-knowledge Rust workspace powering all OtterPass clients (`otter-android`, `otter-desktop`) and sync logic.

## Crates

- [`crates/otter-crypto`](crates/otter-crypto) — 2SKD (`PBKDF2-HMAC-SHA256` + `128-bit` Secret Key + `HKDF-SHA256`), `AES-256-GCM`, and `zeroize` memory protection
- [`crates/otter-vault`](crates/otter-vault) — Vault item domain registry, keyslot envelopes, TOTP, password generators, and search matching
- [`crates/otter-storage`](crates/otter-storage) — Encrypted SQLite persistence, migrations, `.otterbak` archive codec, and `1PUX`/CSV/JSON importers
- [`crates/otter-sync-client`](crates/otter-sync-client) — Offline-first sync queue, revision reconciliation, and wire DTOs
- [`crates/otter-ffi`](crates/otter-ffi) — UniFFI language bindings for Android (Kotlin) and Apple (Swift)

## Commands

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Specifications live in [`OtterPass/specs`](https://github.com/OtterPass/specs).

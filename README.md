# otter-core

Shared zero-knowledge Rust workspace powering all Otter clients and sync logic.

## Status

`v0.1.0` (December 2026) is the first public preview. It ships the hardened
cryptographic foundation; the vault, storage, sync, and FFI layers are being built
for the `v0.2.0` milestone.

| Crate | State | Scope |
|-------|-------|-------|
| [`otter-crypto`](crates/otter-crypto) | **Implemented** | 2SKD, keyslots, `KC-AES-256-GCM`, `STREAM`, Shamir, Merkle, OPAQUE, PQ pairing, passkey signing, guarded memory |
| [`otter-vault`](crates/otter-vault) | **In progress** | Typed item registry, encrypted item envelopes, bounded encrypted history |
| [`otter-storage`](crates/otter-storage) | **In progress** | SQLCipher persistence, checksummed migrations, `.otterbak` v1 archives; CSV/Bitwarden importers next |
| [`otter-sync-client`](crates/otter-sync-client) | **Planned** | Offline-first sync queue, revision reconciliation, wire DTOs |
| [`otter-ffi`](crates/otter-ffi) | **Planned** | UniFFI bindings for Android (Kotlin) and Apple (Swift) |

The next milestone is the
[`v0.2.0` local vault vertical slice](https://github.com/OtterPass/otter-core/milestone/1):
create a vault, add a login, lock, unlock, search, and read a TOTP code.

## Crates

- [`crates/otter-crypto`](crates/otter-crypto) — 2SKD (`PBKDF2-HMAC-SHA256` + `128-bit` Secret Key + `HKDF-SHA256`), `AES-256-GCM`, and `zeroize` memory protection
- [`crates/otter-vault`](crates/otter-vault) — Vault item domain registry and per-item encrypted envelopes
- [`crates/otter-storage`](crates/otter-storage) — SQLCipher persistence, checksummed migrations, item CRUD, and encrypted `.otterbak` v1 archives; CSV/Bitwarden importers follow
- [`crates/otter-sync-client`](crates/otter-sync-client) — Offline-first sync queue, revision reconciliation, and wire DTOs *(planned)*
- [`crates/otter-ffi`](crates/otter-ffi) — UniFFI language bindings for Android (Kotlin) and Apple (Swift) *(planned)*

## Commands

```bash
make verify        # fmt + clippy + tests + docs + miri
make repro         # two clean hardened builds, bit-for-bit comparison
make formal        # TLA+ model check + Tamarin 2SKD proof
```

## Assurance

- [`docs/ASSURANCE.md`](docs/ASSURANCE.md) — claims, threat model, and the gates
  behind each one.
- [`docs/UNSAFE.md`](docs/UNSAFE.md) — audited `unsafe` inventory.
- [`docs/STORAGE.md`](docs/STORAGE.md) — SQLCipher configuration, schema,
  migration ledger, key rotation, and the storage failure model.
- [`docs/SUPPLY-CHAIN.md`](docs/SUPPLY-CHAIN.md) — pinning, SBOM, provenance, and
  release verification.
- [`SECURITY.md`](SECURITY.md) — vulnerability disclosure.

Releases are attested with SLSA build provenance and a CycloneDX SBOM. The
[`v0.1.0` release](https://github.com/OtterPass/otter-core/releases/tag/v0.1.0)
is a crypto-core preview, not a usable vault yet. Verify a downloaded bundle with
`sha256sum -c SHA256SUMS` and
`gh attestation verify <artifact> --repo OtterPass/otter-core`.

Specifications live in [`OtterPass/specs`](https://github.com/OtterPass/specs).

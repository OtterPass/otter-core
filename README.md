# otter-core

Shared zero-knowledge Rust workspace powering all Otter clients and sync logic.

## Crates

- [`crates/otter-crypto`](crates/otter-crypto) — 2SKD (`PBKDF2-HMAC-SHA256` + `128-bit` Secret Key + `HKDF-SHA256`), `AES-256-GCM`, and `zeroize` memory protection
- [`crates/otter-vault`](crates/otter-vault) — Vault item domain registry, keyslot envelopes, TOTP, password generators, and search matching
- [`crates/otter-storage`](crates/otter-storage) — Encrypted SQLite persistence, migrations, `.otterbak` archive codec, and `1PUX`/CSV/JSON importers
- [`crates/otter-sync-client`](crates/otter-sync-client) — Offline-first sync queue, revision reconciliation, and wire DTOs
- [`crates/otter-ffi`](crates/otter-ffi) — UniFFI language bindings for Android (Kotlin) and Apple (Swift)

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
- [`docs/SUPPLY-CHAIN.md`](docs/SUPPLY-CHAIN.md) — pinning, SBOM, provenance, and
  release verification.
- [`SECURITY.md`](SECURITY.md) — vulnerability disclosure.

Releases are attested with SLSA build provenance and a CycloneDX SBOM. Verify a
downloaded bundle with `sha256sum -c SHA256SUMS` and
`gh attestation verify <artifact> --repo OtterPass/otter-core`.

Specifications live in [`OtterPass/specs`](https://github.com/OtterPass/specs).

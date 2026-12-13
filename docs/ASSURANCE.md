# otter-core Assurance Case

This document is the map of what `otter-core` claims, what it does not claim, and
which automated gates stand behind each claim. `specs/` remains the authority for
wire formats and cryptographic contracts; this file covers implementation assurance.

## Claims

| # | Claim | Primary mechanisms |
|---|-------|--------------------|
| C1 | Secret bytes do not linger in ordinary heap/stack memory | `GuardedSecret`, `LockedPageBuf`, `Zeroizing`, volatile zeroization + compiler fences |
| C2 | Secrets resist accidental disclosure through diagnostics | redacted `Debug` impls, non-leaking `CryptoError`, no secret-bearing `Display` |
| C3 | Crypto constructions bind every context they authenticate | CMT-4 commitments, STREAM per-chunk AAD, Merkle leaf-count binding, domain-separated HKDF labels |
| C4 | Untrusted input cannot cause memory unsafety or panics | no `unsafe` outside audited modules, fuzzing, property tests, malformed-input totality tests |
| C5 | Unlock material resists offline guessing and cross-vault reuse | 2SKD (PBKDF2 + Secret Key), per-vault/keyslot salts, Argon2id portable KDF |
| C6 | Verification is continuous, not one-shot | vectors + proptest + fuzz + Miri + ASan/TSan + mutation testing + coverage gate |
| C7 | The dependency graph and release inputs are locked, reviewable, and reproducible | `Cargo.lock`, `cargo-deny`, RustSec audit, SHA-pinned actions, pinned toolchain, SBOM + provenance, independent rebuild comparison |
| C8 | Timing does not branch on secret data in the audited primitives | constant-time equality, branchless GF(32)/GF(256) arithmetic, no secret-indexed lookup tables |
| C9 | The vault database and archives are confidential and authenticated at rest, and schema changes are auditable | SQLCipher AES-256-CBC + HMAC-SHA512 with a pinned LibTomCrypt provider and plaintext header of zero, raw `LocalDbKey` (no SQLCipher KDF), BLAKE3-checksummed migration ledger with a frozen schema hash, `application_id` marker, `.otterbak` v1 with a pinned 64-byte header and `AES-256-GCM-STREAM`, WAL/AT-rest/archive tamper tests |

## Threat model

Assets: Master Password, 128-bit Secret Key, MUK/DEK/subkeys, OPAQUE state, vault
plaintext, audit ledger.

**In scope.**

- A local process or user-level attacker reading process memory, core dumps, swap, or
  forked children.
- A malicious or compromised sync server replaying, rolling back, reordering, or
  splicing ciphertexts.
- Offline attackers who obtain vault blobs or backups.
- Untrusted input through parsers (OT1/OT1S, keyslot frames, stream frames, Merkle
  proofs, OPAQUE messages, PQ bundles).
- Supply-chain compromise through crates or GitHub Actions.

**Out of scope (explicit non-goals).**

- Root/administrator or kernel-level attackers; hardware attestation; cold-boot and
  DMA attacks; speculative-execution side channels.
- Formal verification of the cryptographic constructions. The formal models under
  `formal/` are design evidence, not a proof of the Rust implementation.
- Side-channel certification. The timing harness is statistical evidence, not a
  constant-time proof.
- Enterprise RBAC, multi-user semantics, telemetry — out of scope by manifesto.

## Layered gates

### 1. Type and memory layer

- `GuardedSecret` places secrets on dedicated pages with `PROT_NONE` guard pages,
  `mlock`/`MADV_DONTDUMP`/`MADV_WIPEONFORK` where available (`docs/UNSAFE.md`).
- `LockedPageBuf` keeps KDF/stream scratch space out of the general allocator.
- `GuardedSecret` recovers from mutex poisoning after a panic inside a read window.
- All four non-crypto crates `forbid(unsafe_code)`.
- `clippy::undocumented_unsafe_blocks` is denied workspace-wide.

### 2. Construction layer

- 2SKD combines PBKDF2-HMAC-SHA256 (>= 600k) with a 128-bit Secret Key via HKDF-SHA256,
  salted by `vault_id || keyslot_id`.
- CMT-4 key-committing AES-256-GCM binds `(key, nonce, aad_len, aad, tag)` before
  decryption.
- STREAM uses a 128-bit per-stream salt, a committed header, and index/finality-bound
  chunk AAD.
- Merkle trees use RFC 6962 odd-node promotion and bind `leaf_count` into the root,
  preventing CVE-2012-2459-style duplication.
- Shamir GF(256) uses branchless multiplication and Fermat inversion (no lookup
  tables); duplicate/mixed-threshold shares are rejected.
- OPAQUE uses Ristretto255 + TripleDH and returns session/export keys only through
  `GuardedSecret`.
- PQ pairing combines X25519 and ML-KEM-768 through HKDF with a transcript digest and
  a six-digit SAS.
- SQLCipher encrypts every page under `LocalDbKey`; item envelopes independently
  bind `(vault_id, item_id, revision)`, so a row copied to another item or vault
  fails even when the database key is present.
- `.otterbak` archives use a domain-separated 2SKD or fixed Argon2id derivation,
  a 64-byte header validated before KDF work, and `AES-256-GCM-STREAM` with
  `b"otter:backup"` as the base AAD. The manifest length is checked against the
  decrypted byte count, and every plaintext write goes through a zeroizing,
  size-limited buffer.
- Schema changes are SQL files with BLAKE3 ledger checksums; a unit test freezes
  the released migration hash.

### 3. Verification layer

| Gate | Command | What it catches |
|------|---------|-----------------|
| Frozen vectors | `cargo test --test crypto_vectors` | Cross-platform byte drift |
| Storage suite | `cargo test -p otter-storage` | At-rest encryption, key mismatch, migration checksums, row/AAD binding, corrupt pages, `.otterbak` round-trip/tamper/wrong-secret/import rules |
| Property tests | `cargo test --test proptest_crypto` | Malleability, binding, domain separation, subset recovery |
| Hardening tests | `cargo test --test hardening` | Debug leaks, panic/poison, zeroization, malformed input, empty AAD |
| Fault injection | `cargo test --features fault-injection --test fault_injection` | `mmap`/`mprotect`/`mlock` failure rollback and recovery |
| Miri | `make miri` | Undefined behaviour in pure logic + fallback state machine |
| ASan / TSan | `make sanitizers` | Heap misuse, data races in the guarded-secret path |
| Fuzzing | `make fuzz`, nightly workflow | Parser panics and memory errors on arbitrary bytes |
| Mutation testing | weekly `cargo-mutants` | Tests that do not actually constrain the code |
| Coverage | CI `--fail-under-lines 80` | Unexercised error paths |
| Timing harness | `cargo test --release --test timing` (ignored by default) | Large secret-dependent timing deltas |
| TLA+ sync model | `make tla` | Client rollback, forked views, lost writes, convergence |
| Tamarin 2SKD model | `make tamarin` | Two-factor isolation, SyncAuthRoot domain separation |
| Reproducible build | `make repro` | Nondeterministic artifacts, path/time leakage |
| Workflow audit | `actionlint`, `zizmor` | Unpinned actions, injection, excessive permissions |
| rustfmt / clippy / rustdoc | `make verify` | Style, lint, and documentation drift |

### 4. Supply-chain layer

- `Cargo.lock` committed; every CI build passes `--locked`; the Rust toolchain is
  pinned to 1.90.0 by `rust-toolchain.toml` and installed explicitly in CI.
- `cargo-deny` enforces an allowlisted license set, forbids wildcard deps and
  `openssl`/`openssl-sys`, and rejects unknown registries/git sources.
- RustSec audit runs on every push/PR; Dependabot groups weekly updates.
- Every GitHub Action is pinned to a full commit SHA and checked by `zizmor`
  (auditor persona) and `actionlint`; build tools and formal tools are pinned to
  exact versions, and downloaded formal binaries are SHA-256 verified.
- Releases are built with the `hardened` profile (`fat` LTO, one codegen unit,
  `panic=abort`, overflow checks), attested with SLSA build provenance and a
  CycloneDX SBOM attestation, and shipped with a CycloneDX SBOM and SHA-256
  manifest. Release builds use no compiler cache.
- Two independent CI runners rebuild the FFI artifacts from clean state and
  diff-check SHA-256 digests; `make repro` performs the same check locally.
  See [`SUPPLY-CHAIN.md`](SUPPLY-CHAIN.md).

## Residual risks and open work

1. **Timing evidence is statistical.** CI runners are noisy; the timing harness is
   advisory and run on dedicated hardware where possible.
2. **Memory hardening is best-effort.** `mlock` and `madvise` can fail or be ignored;
   the design must not depend on them for correctness.
3. **Panic policy.** The default release profile unwinds; only the `hardened` profile
   aborts. FFI callers must be prepared for panics until the FFI layer installs an
   unwind barrier.
4. **Formal models trail the implementation.** The TLA+ sync model and the Tamarin
   2SKD model are machine-checked; the OPAQUE and PQ Tamarin models are written and
   parse but their full proofs are pending a supported Tamarin/Maude environment in
   CI. No model is connected to the Rust code by a refinement proof.
5. **Mutation score is currently informational.** The weekly job is advisory until a
   baseline score is established.
6. **Reproducibility is self-attested.** The CI comparison proves that independent
   runners using the pinned inputs produce identical bytes; it does not yet include
   an external rebuilder or a vendored, network-free build.

## Reproducing the case

```bash
make verify        # fmt + clippy + tests + docs + miri
make sanitizers    # ASan + TSan
make fuzz          # short local fuzz pass
make coverage      # llvm-cov with an 80% line gate
make mutants       # mutation testing (slow)
make audit deny    # RustSec advisories + license/source policy
make repro         # two clean hardened builds, bit-for-bit comparison
make formal        # TLA+ model check + Tamarin 2SKD proof
```

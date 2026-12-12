# Supply-chain and release integrity

`specs/` defines the wire formats and cryptographic contracts. This document
defines how the Rust implementation is built, pinned, audited, and shipped. It is
part of the assurance case in [`ASSURANCE.md`](ASSURANCE.md).

## Trust boundaries

**In scope.**

- A dependency resolving to a different version or source than the reviewed
  lockfile.
- A GitHub Action tag moving to different code after review.
- A build tool silently upgrading between runs.
- A release artifact being replaced, rebuilt from different inputs, or produced
  with a different toolchain.
- Accidental leakage of build paths, hostnames, or timestamps into shipped
  binaries.

**Out of scope (explicit non-goals).**

- Compromise of crates.io, GitHub, Sigstore, or the Rust release infrastructure
  itself. The controls here detect and bound the blast radius; they cannot make
  those services trustworthy.
- A compromised runner, maintainer account, or signing identity. GitHub OIDC
  binds an attestation to a workflow and repository, not to a person.
- Hermetic rebuilds with vendored sources. The build trusts the crates.io
  registry after `Cargo.lock` digest verification by Cargo.
- Independent third-party rebuilders. Reproducibility is currently checked by
  this repository's own CI; external attestations are a future step.

## Pinned inputs

| Input | Pin | Enforcement |
|-------|-----|-------------|
| Rust compiler | `1.90.0` in `rust-toolchain.toml` | CI installs the same version; MSRV job checks 1.90 |
| Nightly compiler (Miri, sanitizers, fuzz) | `nightly-2026-12-01` | Explicit `toolchain:` input in workflows |
| Rust dependencies | `Cargo.lock` | Every workspace build passes `--locked` |
| Fuzzing dependencies | `crates/otter-crypto/fuzz/Cargo.lock` | Committed; Dependabot watches the separate fuzz workspace |
| GitHub Actions | Full 40-character commit SHA + version comment | `zizmor` rejects unpinned uses; Dependabot updates the SHAs |
| Build tools | Exact versions in `.github/workflows/*.yml` | `taiki-e/install-action` installs the pinned release |
| TLA+ tools | v1.7.4 + SHA-256 in `formal/run-tlc.sh` | Jar is verified before TLC runs |
| Tamarin / Maude | 1.12.0 / 3.4 + SHA-256 in `.github/workflows/formal.yml` | Downloads are verified before use |
| Runner image | `ubuntu-24.04` | No floating `-latest` runner labels |

Pinned developer tools:

| Tool | Version | Used by |
|------|---------|---------|
| `cargo-llvm-cov` | 0.9.4 | coverage gate |
| `cargo-deny` | 0.22.3 | advisory/license/source gate |
| `cargo-audit` | 0.23.0 | RustSec advisory gate |
| `cargo-fuzz` | 0.13.2 | PR and nightly fuzzing |
| `cargo-mutants` | 27.1.0 | weekly mutation testing |
| `cargo-semver-checks` | 0.52.0 | advisory PR API check |
| `cargo-cyclonedx` | 0.5.10 | release SBOM |
| `actionlint` | 1.7.12 | workflow lint |
| `zizmor` | 1.33.1 | workflow security audit |

GitHub Actions pinning is enforced twice: every `uses:` is a commit SHA, and the
`workflows` CI job runs `zizmor --persona=auditor`, which fails on an unpinned or
otherwise suspect action reference. Dependabot's `github-actions` ecosystem keeps
the pins current.

## Dependency governance

`deny.toml` runs on every push and pull request:

- vulnerabilities and yanked crates are denied;
- licenses must be on the allowlist;
- wildcard requirements and `openssl`/`openssl-sys` are denied;
- unknown registries and git sources are denied.

RustSec advisory data is fetched by the audit job. Dependabot groups ordinary
updates to keep review load bounded; security updates remain separate and are
expected to land quickly. Every dependency update runs the full CI fortress,
including Miri, sanitizers, fault injection, and the proptest suite.

### Bundled native storage stack

SQLCipher is compiled from the `sqlcipher-src` amalgamation rather than linked
from the host. `otter-storage/build.rs` builds SQLCipher 4.21.0 (SQLite 3.54.1)
with LibTomCrypt 1.18.2 and enables `SQLCIPHER_CRYPTO_LIBTOMCRYPT`, so the build
does not depend on OpenSSL in any form and the `openssl`/`openssl-sys` ban stays
intact.

The license expression for `sqlcipher-src` contains SQLite's public-domain
"blessing" and LibTomCrypt's WTFPL option. `deny.toml` accepts both through a
crate-scoped `licenses.exceptions` entry for `sqlcipher-src`; the general
allowlist does not grant them to any other dependency. The SQLCipher and
LibTomCrypt sources are pinned by `Cargo.lock` through the `sqlcipher-src`
checksum, and `docs/STORAGE.md` records the compile-time defines and runtime
configuration.

`RUSTSEC-2026-0459` (SQLite page-cache disclosure) does not apply: it affects
SQLite before 3.54.0, while this build carries 3.54.1. `libsqlite3-sys` 0.39.0
was the first release to bundle SQLite 3.54.0; this workspace uses `libsqlite3-sys`
0.41.0 and provides the SQLCipher library from `sqlcipher-src` 421.0.0.

### Accepted advisories

`cargo-deny` denies unlisted advisories. Two are explicitly accepted, with the
reason recorded in `deny.toml`; both are upstream-constrained transitive
dependencies of `opaque-ke` 4.0.1.

| Advisory | Crate | Why accepted | Exit condition |
|----------|-------|--------------|----------------|
| RUSTSEC-2026-0387 | `crypto-bigint` 0.5.5 | Pulled by `elliptic-curve` 0.13.8. Otter's Ristretto255 OPRF performs secret-scalar inversion and group arithmetic through `curve25519-dalek`'s constant-time `Scalar`, not through the affected `crypto-bigint` routines. The fixed 0.7.x line is API-incompatible with `elliptic-curve` 0.13. | `opaque-ke` releases a stable version backed by `elliptic-curve` 0.14 / `crypto-bigint` 0.7. |
| RUSTSEC-2026-0620 | `curve25519-dalek` 4.1.3 | Only the AVX-512 backend is affected. Release and CI builds use stable Rust 1.90.0 with no `curve25519_dalek_backend` cfg, no `target-cpu=native`, and no AVX-512 target features; the serial/simd backends are unaffected. The fixed 4.2.0 release is yanked. | A non-yanked `curve25519-dalek` release outside the affected backend configuration, or `opaque-ke` lifts its `^4` constraint. |

The `cargo-deny` gate and the RustSec audit job carry the same two accepted IDs;
keep them in sync. The weekly audit surfaces any new advisory, including a change
that makes one of these ignores stale. Removing an ignore is part of the
dependency-update PR that resolves it; do not leave an ignore in place without the
matching rationale.

## Release pipeline

`.github/workflows/release.yml` runs only for `v*` tags. It targets the
`release` GitHub environment, which should be configured with required reviewers
so tag publishing needs a second pair of eyes.

1. Check out the tag and install the pinned 1.90.0 toolchain.
2. Set `SOURCE_DATE_EPOCH` to the tagged commit timestamp.
3. Build `otter-ffi` with the `hardened` profile (`fat` LTO, one codegen unit,
   `panic=abort`, overflow checks, debuginfo stripped) with workspace paths
   remapped to `/otter`. Release builds never restore a compiler cache.
4. Generate a CycloneDX 1.5 SBOM for every workspace crate with
   `cargo-cyclonedx` 0.5.10. This step clears `SOURCE_DATE_EPOCH` because
   cargo-cyclonedx omits the required `serialNumber` in reproducible mode; the
   FFI binaries remain epoch-pinned, and the SBOM is a report, not a build
   artifact.
5. Bundle the static and shared FFI libraries, `Cargo.lock`, `LICENSE`,
   `README.md`, and the SBOMs, then write `SHA256SUMS`.
6. Create a SLSA build-provenance attestation for every file under `dist/` and a
   CycloneDX SBOM attestation for the FFI artifacts, both signed through GitHub
   OIDC/Sigstore.
7. Upload the bundle and attach it to the GitHub release.

The SBOM is generated from `Cargo.lock` + `cargo metadata`, so it records the
exact dependency graph, versions, licenses, and registry checksums that were
resolved for the release. It does not describe the byte-level contents of the
compiled binary; the provenance attestation and `SHA256SUMS` cover the binary.

## Verifying a release

```bash
gh release download vX.Y.Z --repo OtterPass/otter-core
cd <downloaded-directory>

# 1. Check the manifest.
sha256sum -c SHA256SUMS

# 2. Verify that this workflow built these bytes.
gh attestation verify libotter_ffi.so \
  --repo OtterPass/otter-core \
  --signer-workflow OtterPass/otter-core/.github/workflows/release.yml

# 3. Verify the SBOM attestation for the FFI artifacts.
gh attestation verify libotter_ffi.so \
  --repo OtterPass/otter-core \
  --signer-workflow OtterPass/otter-core/.github/workflows/release.yml \
  --predicate-type https://cyclonedx.org/bom
```

The SBOM is the attestation predicate; the signed subject is the FFI library, so
verify the library rather than the `.cdx.json` file itself.

Verification fails if the artifact digest differs, if the attestation was issued
for another repository or workflow, or if the signing certificate chain cannot be
validated. Pin the expected repository and signer workflow; do not verify with
`--owner` alone.

## Reproducibility

`scripts/repro-build.sh` builds the hardened FFI artifacts twice from clean
target directories and compares their SHA-256 digests:

```bash
make repro          # two clean builds, fail on mismatch
scripts/repro-build.sh first   # one clean build, print checksums
```

The recipe disables incremental compilation, remaps the absolute workspace path to
`/otter` and the Cargo registry path to `/cargo/registry`, and fixes
`SOURCE_DATE_EPOCH`. The pinned compiler and locked dependencies supply the rest.

The weekly `reproducible.yml` workflow goes one step further: two independent
`ubuntu-24.04` runners each perform a double clean build, then a compare job
diff-checks the checksums across runners. A mismatch fails the workflow. The
release job uses the same environment knobs, so a reproducible-build failure is a
release-blocking signal rather than a cosmetic report.

## Updating a pin

- **Rust dependencies:** let Dependabot open the PR; review `Cargo.lock`, run
  `make verify`, and merge only with green CI.
- **GitHub Actions:** Dependabot updates both the SHA and the version comment.
  Never replace a SHA with a tag. To pin manually:

  ```bash
  git ls-remote https://github.com/<owner>/<repo> 'refs/tags/vX.Y.Z^{}' 'refs/tags/vX.Y.Z'
  ```

  Use the commit SHA (`^{}` peel) and keep the `# vX.Y.Z` comment.
- **Build tools:** bump the `tool: name@version` inputs in the workflow and the
  table above in the same commit.
- **Formal tools:** bump the URL, version, and SHA-256 together in
  `formal/run-tlc.sh` or `.github/workflows/formal.yml`, then rerun the models.

## Release checklist

- [ ] `make verify` green on the release commit.
- [ ] `make formal` green, or the documented OPAQUE/PQ limitation is recorded.
- [ ] `make repro` green locally on the release host.
- [ ] `cargo deny check` green.
- [ ] CI `release` inputs reviewed: toolchain, tool versions, action SHAs.
- [ ] Tag is signed and matches the reviewed commit.
- [ ] Post-release: download the bundle, run `sha256sum -c SHA256SUMS`, and verify
      both attestations with the commands above.

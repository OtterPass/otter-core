# Formal models

`specs/` remains the source of truth for the wire formats. This directory contains
machine-readable models of the protocol-level claims those specs make. The models are
deliberately small: they isolate the state machine, the key agreement, and the
authentication/binding structure, and they assume the underlying primitives
(PBKDF2, HKDF, AES-GCM, BLAKE3, X25519, ML-KEM) provide their standard security
properties.

| Model | Tool | What it checks |
|-------|------|----------------|
| `tla/OtterSync.tla` | TLC | Sync clients never roll back, fork, or lose an acknowledged write; fair clients converge. |
| `tamarin/2skd.spthy` | Tamarin | Two-factor unlock, password/secret-key compromise isolation, SyncAuthRoot domain separation. |
| `tamarin/opaque_ake.spthy` | Tamarin | OPAQUE TripleDH session-key secrecy, forward secrecy, mutual authentication, password-record privacy. |
| `tamarin/pq_hybrid.spthy` | Tamarin | Hybrid X25519 + ML-KEM pairing: key secrecy under compromise of either half, SAS agreement and session binding. |

## Current machine-checked results

Run on 2026-12-11 with Temurin Java 21.0.13, `tla2tools.jar` (latest release),
Tamarin 1.12.0, and Maude 3.4.

### TLA+ (`formal/run-tlc.sh`)

- Safety: **no error**, 7,444 states generated, 1,927 distinct, depth 8.
  Invariants: `TypeOK`, `Consistency`, `NoRollback`, `NoDroppedWrite`,
  `NoForkedView`, `ViewsBounded`, `VisibleItemsAreReal`, `NoDuplicateItems`.
- Liveness: **no error**, 1,927 distinct states, `Convergence` verified with fair
  scheduling of `Sync`.

### Tamarin (`formal/run-tamarin.sh`)

`tamarin/2skd.spthy` — all six lemmas **verified**:

```
DEK_secrecy                      verified (4 steps)
DEK_secrecy_password_revealed    verified (6 steps)
DEK_secrecy_secret_key_revealed  verified (5 steps)
DEK_secrecy_sync_auth_revealed   verified (5 steps)
MUK_secrecy                      verified (4 steps)
MUK_and_SyncAuth_are_distinct    verified (1 steps)
```

`tamarin/opaque_ake.spthy` and `tamarin/pq_hybrid.spthy` **parse, translate, and pass
Tamarin's derivation checks**, but their full `--prove` runs did not terminate within
ten minutes on the development machine used for this commit. The bottleneck is
Tamarin's Diffie-Hellman precomputation under the locally available Maude builds, not
a reported counterexample. The CI `formal` job runs them with a longer timeout and
`continue-on-error: true`; treat them as design evidence until a run reports
`verified` for every lemma. This is intentionally not claimed as a proof.

## Running

```bash
formal/run-tlc.sh                 # safety + liveness
formal/run-tamarin.sh             # 2SKD (always)
TAMARIN_FULL=1 formal/run-tamarin.sh   # also OPAQUE + PQ (can be slow)
```

`formal/run-tlc.sh` downloads `tla2tools.jar` into `formal/tools/` when needed.
Tamarin and Maude must be installed separately; Tamarin verifies the Maude version at
startup. Set `TAMARIN_PROVER`, `TAMARIN_TIMEOUT`, `TLA2TOOLS_JAR`, `JAVA`, or
`TLC_WORKERS` to override.

## Modeling assumptions and non-goals

- **Perfect cryptography.** Hash, KDF, AEAD, DH, and KEM operations are modeled as
  their ideal symbolic counterparts. The models do not prove the computational
  security of those primitives; they prove that the protocol composes them correctly.
- **2SKD abstraction.** `muk5`/`sync5` are free one-way functions over the two
  factors, with distinct labels. This captures "both factors required" and domain
  separation, not the details of PBKDF2 or XOR.
- **Low-entropy passwords.** A symbolic `RevealPW` means "the attacker guessed or
  otherwise obtained the password". Offline guessing cost, rate limiting, and the
  real password distribution are outside the model.
- **OPAQUE OPRF.** The OPRF is abstracted as an ideal aPAKE secret. The AKE and
  enrollment layer is modeled; the OPRF construction is covered by RFC 9807's proofs
  rather than by this file.
- **ML-KEM decapsulation.** The PQ model matches the ciphertext
  `kem_enc(kem_pk(isk), ss)` against the initiator's encapsulation key, which is the
  symbolic content of IND-CCA decapsulation. Implicit rejection for malformed
  ciphertexts is exercised by the Rust property tests.
- **QR bundle is out-of-band.** In `pq_hybrid.spthy` the responder consumes
  `!InitiatorBundle(...)`, reflecting that the initiator's bundle arrives via the
  scanned QR code, not an untrusted network input. The response path is still fully
  attacker-controlled, so SAS agreement and session binding are meaningful.
- **No implementation refinement.** The TLA+ model is not connected to the Rust code
  by a refinement proof. It checks the design of the sync state machine; the Rust
  tests and property suite check the implementation.

## Spec map

| Spec | Model |
|------|-------|
| `01-cryptography.md` §3–4 (2SKD, keyslots, domain separation) | `tamarin/2skd.spthy` |
| `01-cryptography.md` §2 (Shamir) | exercised by `cargo test --test proptest_crypto` and `miri_smoke` |
| `06-sync-integrity.md` (Merkle proofs, revisions, rollback) | `tla/OtterSync.tla` |
| `06-sync-integrity.md` (OPAQUE) | `tamarin/opaque_ake.spthy` |
| `06-sync-integrity.md` (PQ hybrid QR pairing) | `tamarin/pq_hybrid.spthy` |

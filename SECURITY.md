# Security policy

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability.

Use GitHub's private vulnerability reporting on
[`OtterPass/otter-core`](https://github.com/OtterPass/otter-core/security/advisories/new),
or contact the maintainers through the security contact listed in the repository
profile. Include:

- the affected crate, version, and commit;
- a description of the impact and the attacker model;
- a minimal reproduction or proof of concept;
- whether the issue is already public.

We aim to acknowledge reports within three business days, agree on a disclosure
timeline, and credit reporters unless they prefer otherwise.

## Scope

Security-relevant areas include the cryptographic primitives and framing in
`otter-crypto`, memory handling (`GuardedSecret`, `LockedPageBuf`), parser
totality, sync verification, and the release pipeline. See
[`docs/ASSURANCE.md`](docs/ASSURANCE.md) for the claims and
[`docs/SUPPLY-CHAIN.md`](docs/SUPPLY-CHAIN.md) for release integrity.

## Supported versions

`otter-core` is pre-1.0. Security fixes land on `main` and are included in the
next tagged release; there are no long-lived maintenance branches yet.

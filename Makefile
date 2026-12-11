# Local assurance harness. CI runs the same gates; this file keeps them one command away.
# Bare `cargo` honours rust-toolchain.toml (1.90.0); CI uses the same pin.
CARGO ?= cargo
NIGHTLY ?= cargo +nightly

.PHONY: verify fmt clippy test msrv docs miri sanitizers fuzz coverage mutants audit deny repro sbom formal tla tamarin clean

verify: fmt clippy test docs miri

fmt:
	$(CARGO) fmt --all -- --check

clippy:
	$(CARGO) clippy --workspace --all-targets -- -D warnings

test:
	$(CARGO) test --workspace

msrv:
	cargo +1.90.0 check --workspace --all-targets

docs:
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace --no-deps

miri:
	MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check" \
		$(NIGHTLY) miri test -p otter-crypto --lib
	MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check" \
		$(NIGHTLY) miri test -p otter-crypto --test miri_smoke

sanitizers:
	RUSTFLAGS="-Zsanitizer=address" $(NIGHTLY) test -Zbuild-std \
		--target x86_64-unknown-linux-gnu -p otter-crypto --test hardening
	RUSTFLAGS="-Zsanitizer=thread" $(NIGHTLY) test -Zbuild-std \
		--target x86_64-unknown-linux-gnu -p otter-crypto --test hardening \
		guarded_secret_serializes_heavy_thread_contention

fuzz:
	cd crates/otter-crypto/fuzz && cargo +nightly fuzz run fuzz_ot1 -- -max_total_time=60
	cd crates/otter-crypto/fuzz && cargo +nightly fuzz run fuzz_ot1s -- -max_total_time=60
	cd crates/otter-crypto/fuzz && cargo +nightly fuzz run fuzz_kc_aead -- -max_total_time=60
	cd crates/otter-crypto/fuzz && cargo +nightly fuzz run fuzz_stream -- -max_total_time=60

coverage:
	$(CARGO) llvm-cov --workspace --lcov --output-path lcov.info
	$(CARGO) llvm-cov report --fail-under-lines 80

mutants:
	$(CARGO) mutants --package otter-crypto --timeout 240 --jobs 2 --output mutants.out

audit:
	$(CARGO) audit

deny:
	$(CARGO) deny check

repro:
	./scripts/repro-build.sh

sbom:
	$(CARGO) cyclonedx --format json --spec-version 1.5 --describe crate --all

formal: tla tamarin

tla:
	cd formal && ./run-tlc.sh

tamarin:
	cd formal && ./run-tamarin.sh

clean:
	cargo clean

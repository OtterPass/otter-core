#!/usr/bin/env bash
# Build the hardened FFI artifacts from clean target directories and compare
# their SHA-256 digests. The recipe matches .github/workflows/reproducible.yml.
#
#   scripts/repro-build.sh first   # one clean build, print checksums
#   scripts/repro-build.sh both    # two clean builds, fail if they differ
#
# Reproducibility knobs:
#   - the toolchain is pinned by rust-toolchain.toml (1.90.0)
#   - incremental compilation is disabled
#   - absolute workspace paths are remapped out of the binary
#   - SOURCE_DATE_EPOCH is fixed (override it when a build script needs it)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:-both}"
WORK="${REPRO_WORKDIR:-$ROOT/target/repro}"
CARGO_BIN="${CARGO:-cargo}"

case "$MODE" in
    first | both) ;;
    *)
        echo "usage: $0 [first|both]" >&2
        exit 2
        ;;
esac

export CARGO_INCREMENTAL=0
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=$ROOT=/otter --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry=/cargo/registry"

build() {
    local name="$1"
    local dir="$WORK/$name"
    local out

    rm -rf "$dir"
    echo "== building otter-ffi (hardened) in $dir" >&2
    CARGO_TARGET_DIR="$dir" "$CARGO_BIN" build \
        --package otter-ffi --profile hardened --locked

    out="$dir/hardened"
    for artifact in libotter_ffi.a libotter_ffi.so; do
        if [[ ! -f "$out/$artifact" ]]; then
            echo "error: expected artifact missing: $out/$artifact" >&2
            exit 1
        fi
    done
    (cd "$out" && sha256sum libotter_ffi.a libotter_ffi.so)
}

mkdir -p "$WORK"

build first >"$WORK/first.sha256"
cat "$WORK/first.sha256"

if [[ "$MODE" == both ]]; then
    build second >"$WORK/second.sha256"
    if ! diff -u "$WORK/first.sha256" "$WORK/second.sha256"; then
        echo "error: hardened artifacts are not reproducible" >&2
        exit 1
    fi
    echo "reproducible: two clean builds match" >&2
fi

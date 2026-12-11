#!/usr/bin/env bash
# Model-check the Otter sync state machine with TLC.
#
# Requires Java 17+ and either a pre-downloaded TLA2TOOLS_JAR or network access
# to the pinned TLA+ tools release. The jar is verified with SHA-256 before use.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="${TLA2TOOLS_VERSION:-v1.7.4}"
DEFAULT_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
SHA256="${TLA2TOOLS_SHA256:-$DEFAULT_SHA256}"
JAR="${TLA2TOOLS_JAR:-$ROOT/tools/tla2tools-$VERSION.jar}"
JAVA="${JAVA:-java}"
WORKERS="${TLC_WORKERS:-4}"

if ! command -v "$JAVA" >/dev/null 2>&1; then
    echo "error: Java is required to run TLC" >&2
    exit 127
fi

if ! command -v sha256sum >/dev/null 2>&1; then
    echo "error: sha256sum is required to verify tla2tools.jar" >&2
    exit 127
fi

if [[ ! -f "$JAR" ]]; then
    echo "downloading tla2tools.jar $VERSION -> $JAR"
    mkdir -p "$(dirname "$JAR")"
    tmp="$(mktemp "$JAR.XXXXXX")"
    trap 'rm -f "$tmp"' EXIT
    curl -fsSL -o "$tmp" \
        "https://github.com/tlaplus/tlaplus/releases/download/$VERSION/tla2tools.jar"
    echo "$SHA256  $tmp" | sha256sum -c -
    mv "$tmp" "$JAR"
    trap - EXIT
fi

echo "$SHA256  $JAR" | sha256sum -c -

cd "$ROOT/tla"

echo "== safety: consistency, no rollback, no forked views, no dropped writes"
"$JAVA" -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
    -workers "$WORKERS" -nowarning \
    -config OtterSync.cfg OtterSync.tla

echo "== liveness: fair clients converge on the relay tip"
"$JAVA" -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
    -workers "$WORKERS" -nowarning -lncheck final \
    -config OtterSyncLive.cfg OtterSync.tla

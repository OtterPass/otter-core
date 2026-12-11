#!/usr/bin/env bash
# Model-check the Otter sync state machine with TLC.
#
# Requires Java 17+ and either TLA2TOOLS_JAR or network access to download the
# latest tla2tools.jar into formal/tools/.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JAR="${TLA2TOOLS_JAR:-$ROOT/tools/tla2tools.jar}"
JAVA="${JAVA:-java}"
WORKERS="${TLC_WORKERS:-4}"

if ! command -v "$JAVA" >/dev/null 2>&1; then
    echo "error: Java is required to run TLC" >&2
    exit 127
fi

if [[ ! -f "$JAR" ]]; then
    echo "downloading tla2tools.jar -> $JAR"
    mkdir -p "$(dirname "$JAR")"
    curl -fsSL -o "$JAR" \
        https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar
fi

cd "$ROOT/tla"

echo "== safety: consistency, no rollback, no forked views, no dropped writes"
"$JAVA" -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
    -workers "$WORKERS" -nowarning \
    -config OtterSync.cfg OtterSync.tla

echo "== liveness: fair clients converge on the relay tip"
"$JAVA" -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
    -workers "$WORKERS" -nowarning -lncheck final \
    -config OtterSyncLive.cfg OtterSync.tla

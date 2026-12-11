#!/usr/bin/env bash
# Prove the symbolic protocol models with Tamarin.
#
# The 2SKD model is small and is always proved. The OPAQUE and PQ models use
# the Diffie-Hellman builtin; their precomputation can be very expensive on
# some Tamarin/Maude builds, so they are opt-in:
#
#   TAMARIN_FULL=1 formal/run-tamarin.sh
#
# Requirements: tamarin-prover (tested with 1.12.0) and a compatible Maude
# (3.2.2 - 3.4). Tamarin checks the Maude version itself.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TAMARIN="${TAMARIN_PROVER:-tamarin-prover}"
TIMEOUT="${TAMARIN_TIMEOUT:-900}"

if ! command -v "$TAMARIN" >/dev/null 2>&1; then
    echo "error: tamarin-prover not found; set TAMARIN_PROVER" >&2
    exit 127
fi

cd "$ROOT/tamarin"

prove() {
    local file="$1"
    echo "== proving $file"
    timeout "$TIMEOUT" "$TAMARIN" --prove "$file"
}

prove 2skd.spthy

if [[ "${TAMARIN_FULL:-0}" == "1" ]]; then
    prove opaque_ake.spthy
    prove pq_hybrid.spthy
else
    echo "skipping OPAQUE/PQ (set TAMARIN_FULL=1 to prove the DH models)"
fi

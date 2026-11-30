#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Source-only Python cross-checks run on the actor's host. Chain tests run
# inside the role-owned container, with a private oracle and a fixed RPC relay.
case "${1:-all}" in
    source)
        shift
        case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) exit 2 ;; esac
        export BB="${BB:-$PWD/node_modules/@aztec-foundation/bb.js/build/$arch-linux/bb}"
        export NATIVE_BB="$BB" NATIVE_PXE_THREADS="${NATIVE_PXE_THREADS:-1}"
        export NODE_OPTIONS="--import=$PWD/tests/native_vitest_preload.mjs --import=$PWD/scripts/lib/native_actor_preload.mjs"
        exec node node_modules/vitest/vitest.mjs run tests/source tests/witness "$@"
        ;;
    chain)
        shift
        : "${AZTEC_NODE_URL:?Set AZTEC_NODE_URL to the prepared real-proof local network}"
        exec scripts/run_native_actor.sh --node "$AZTEC_NODE_URL" -- \
            node "$PWD/node_modules/vitest/vitest.mjs" run tests/sandbox tests/accept_and_open.test.ts \
            tests/terminal_release.test.ts tests/native_pxe_simulator.test.ts "$@"
        ;;
    all)
        "$0" source
        exec "$0" chain
        ;;
    *) echo "Usage: test_native.sh [source|chain|all]" >&2; exit 2 ;;
esac

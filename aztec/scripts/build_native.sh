#!/usr/bin/env bash
# Compile with the approved native Noir compiler, then use the matching Aztec CLI
# to derive per-function VKs, postprocess the contract and generate TS bindings.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
target=${1:?Usage: build_native.sh circuit|contract|registry_contract}
shift
case "$target" in circuit|contract|registry_contract) ;; *) exit 2 ;; esac
nargo=$(command -v "${NARGO:-nargo}")
nargo=$(realpath "$nargo")
pin() { node -p 'require("./native-toolchain.json").linux[process.arch][process.argv[1]]' "$1"; }
check_binary() {
    local path=$1 expected=$2
    printf '%s  %s\n' "$expected" "$path" | sha256sum --check --status || {
        echo "Native toolchain hash mismatch for $path" >&2
        exit 2
    }
}
check_binary "$nargo" "$(pin nargo)"
python3 scripts/check_noir_sources.py "$target" --before-compile
(cd "$target" && "$nargo" compile "$@")
python3 scripts/check_noir_sources.py "$target"
python3 scripts/normalize_noir_paths.py "$target/target" --root "$root"
if [[ "$target" == circuit ]]; then exit 0; fi
case "$(uname -m)" in x86_64) platform=amd64-linux ;; aarch64|arm64) platform=arm64-linux ;; *) exit 2 ;; esac
bb="node_modules/@aztec-foundation/bb.js/build/$platform/bb"
check_binary "$root/$bb" "$(pin bb)"
image=$(node -p 'require("./native-toolchain.json").image')
crs=${CRS_PATH:-$HOME/.bb-crs}
test -d "$crs" || { echo "Set CRS_PATH to the local Barretenberg CRS directory" >&2; exit 2; }
docker run --rm --network=none --user "$(id -u):$(id -g)" \
    -v "$root:/workspace/aztec" -v "$root/node_modules:/workspace/aztec/node_modules:ro" \
    -v "$nargo:/tools/nargo:ro" -v "$crs:/crs:ro" \
    -w "/workspace/aztec/$target" -e NARGO=/tools/nargo -e CRS_PATH=/crs \
    -e BB="/workspace/aztec/$bb" -e BB_BINARY_PATH="/workspace/aztec/$bb" -e HARDWARE_CONCURRENCY="${HARDWARE_CONCURRENCY:-4}" \
    --entrypoint sh "$image" -ec '
        cli=/workspace/aztec/scripts/build_contract.mjs
        export NODE_OPTIONS=--import=/workspace/aztec/scripts/lib/disable_wasm.mjs
        node "$cli" compile
        node "$cli" codegen target -o artifacts
    '

#!/usr/bin/env bash
set -euo pipefail
# Run one role-owned actor in a private network and PID namespace. The host
# relay can reach only the specified node; Noir's oracle loopback never leaves
# the container. Secrets and wallet state remain in the mounted workspace.
usage() { printf '%s\n' 'Usage: run_native_actor.sh --node http://HOST:PORT [--wallet-lock FILE] -- command [args...]' 'Use {AZTEC_NODE_URL} as a command argument for the container-local node proxy.' >&2; exit 2; }
[[ ${1:-} == --node && -n ${2:-} ]] || usage
node_url=$2
shift 2
wallet_lock=
if [[ ${1:-} == --wallet-lock ]]; then
    [[ -n ${2:-} ]] || usage
    wallet_lock=$2
    shift 2
fi
[[ ${1:-} == -- && $# -ge 2 ]] || usage
shift
: "${NATIVE_PXE_THREADS:=1}"
: "${NATIVE_ACTOR_IMAGE:=azteclabs/aztec:6.0.0@sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d}"
[[ "$NATIVE_ACTOR_IMAGE" == "azteclabs/aztec:6.0.0@sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d" ]] || { printf '%s\n' 'Unexpected native actor image digest' >&2; exit 1; }
: "${NATIVE_ACTOR_CRS_DIR:=$HOME/.bb-crs}"
: "${NATIVE_ACTOR_NODE:=$(command -v node || :)}"
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
aztec_dir=$(cd -- "$script_dir/.." && pwd -P)
case "$(uname -m)" in
    x86_64) arch=x64; bb_platform=amd64-linux; actor_platform=linux/amd64 ;;
    aarch64|arm64) arch=arm64; bb_platform=arm64-linux; actor_platform=linux/arm64 ;;
    *) printf '%s\n' 'Unsupported native actor architecture' >&2; exit 1 ;;
esac
: "${NATIVE_NOIR_EXECUTE:=${NOIR_EXECUTE:-$(command -v noir-execute || :)}}"
: "${NATIVE_BB:=$aztec_dir/node_modules/@aztec-foundation/bb.js/build/$bb_platform/bb}"
[[ -n "$NATIVE_NOIR_EXECUTE" ]] || { printf '%s\n' 'Set NATIVE_NOIR_EXECUTE to the pinned rc.3 binary' >&2; exit 1; }
NATIVE_NOIR_EXECUTE_SHA256=$(node -p 'const m=require(process.argv[1]); m.linux[process.argv[2]]["noir-execute"]' "$aztec_dir/native-toolchain.json" "$arch")
NATIVE_BB_SHA256=$(node -p 'const m=require(process.argv[1]); m.linux[process.argv[2]].bb' "$aztec_dir/native-toolchain.json" "$arch")
export NATIVE_NOIR_EXECUTE_SHA256 NATIVE_BB_SHA256 NATIVE_PXE_THREADS
work_dir=$(realpath -e -- "${AZTEC_TSX_WORKDIR:-$aztec_dir}")
[[ -d "$work_dir" ]] || { printf '%s\n' 'Actor work directory does not exist' >&2; exit 1; }
if [[ -n $wallet_lock ]]; then
    [[ $(dirname -- "$wallet_lock") == "$work_dir" && $(basename -- "$wallet_lock") != . && $(basename -- "$wallet_lock") != .. && ! -L $wallet_lock && ( ! -e $wallet_lock || -f $wallet_lock ) ]] || { printf '%s\n' 'Wallet lock must be a regular file in the actor work directory' >&2; exit 1; }
fi
[[ -n "$NATIVE_ACTOR_NODE" ]] || { printf '%s\n' 'Set NATIVE_ACTOR_NODE to the package-owned Node v24.15.0' >&2; exit 1; }
node_path=$(realpath -e -- "$NATIVE_ACTOR_NODE")
[[ -f "$node_path" && -x "$node_path" ]] || { printf '%s\n' 'Native actor Node must be an executable file' >&2; exit 1; }
if [[ $arch == arm64 ]]; then
    [[ $(sha256sum -- "$node_path" | cut -d' ' -f1) == d0b9f94a9771bba3c30a54f0aee622fa0bee37be684cc1df6da2d3448606d98d ]] || { printf '%s\n' 'ARM64 actor Node SHA-256 mismatch' >&2; exit 1; }
fi
[[ $("$node_path" --version) == v24.15.0 ]] || { printf '%s\n' 'Native actor requires Node v24.15.0' >&2; exit 1; }
noir_path=$(realpath -e -- "$NATIVE_NOIR_EXECUTE")
bb_path=$(realpath -e -- "$NATIVE_BB")
crs_dir=$(realpath -e -- "$NATIVE_ACTOR_CRS_DIR")
[[ $(sha256sum -- "$noir_path" | cut -d' ' -f1) == "$NATIVE_NOIR_EXECUTE_SHA256" ]] || { printf '%s\n' 'Native noir-execute SHA-256 mismatch' >&2; exit 1; }
[[ $(sha256sum -- "$bb_path" | cut -d' ' -f1) == "$NATIVE_BB_SHA256" ]] || { printf '%s\n' 'Native bb SHA-256 mismatch' >&2; exit 1; }
relay_dir=$(mktemp -d "${TMPDIR:-/tmp}/native-pxe-relay.XXXXXXXX")
chmod 700 "$relay_dir"
relay_pids=()
cleanup() {
    for relay_pid in "${relay_pids[@]}"; do kill "$relay_pid" 2>/dev/null || :; wait "$relay_pid" 2>/dev/null || :; done
    rm -rf -- "$relay_dir"
}
trap cleanup EXIT INT TERM
anvil_url=${ANVIL_RPC_URL:-}
args=("$@")
for ((i=0; i<${#args[@]}; i++)); do
    if [[ ${args[i]} == --l1-rpc-url && $((i+1)) -lt ${#args[@]} ]]; then anvil_url=${args[i+1]}; fi
done
start_relay() {
    local name=$1 url=$2 relay_pid
    node "$script_dir/lib/native_actor_host_relay.mjs" "$relay_dir/$name.sock" "$url" &
    relay_pid=$!
    relay_pids+=("$relay_pid")
    for _ in {1..100}; do
        [[ -S "$relay_dir/$name.sock" ]] && return
        kill -0 "$relay_pid" 2>/dev/null || { wait "$relay_pid"; exit 1; }
        sleep 0.05
    done
    printf '%s\n' "$name relay failed to start" >&2
    exit 1
}
start_relay node "$node_url"
[[ -z $anvil_url ]] || start_relay anvil "$anvil_url"
actor_args=()
for arg in "$@"; do
    if [[ "$arg" == "$node_url" ]]; then actor_args+=("{AZTEC_NODE_URL}")
    elif [[ -n $anvil_url && "$arg" == "$anvil_url" ]]; then actor_args+=("{ANVIL_RPC_URL}")
    else actor_args+=("$arg"); fi
done
actor_env=()
for name in RUN_ID ANVIL_PRIVATE_KEY AZTEC_FEE_PAYMENT_MODE TX_MEASUREMENT TX_MEASUREMENT_OUT TX_MEASUREMENT_SCENARIO_ID TX_MEASUREMENT_ATTEMPT_ID TX_MEASUREMENT_LEASE_ID TX_MEASUREMENT_PXE_HOST TX_MEASUREMENT_GAS_SIM TX_MEASUREMENT_SIM_TIMEOUT_MS RULES_CID MAX_TRANSITIONS ACCEPTANCE_WINDOW CHALLENGE_WINDOW ACCEPT_OPEN_PROOF_BUDGET_MS ACCEPT_OPEN_BLOCK_TIME_MS ACCEPT_OPEN_TX_BLOCKS ACCEPT_OPEN_SAFETY_BLOCKS; do
    [[ -v $name ]] && actor_env+=(--env "$name")
done
[[ -z $anvil_url ]] || actor_env+=(--env "NATIVE_ACTOR_ANVIL_URL=$anvil_url")
extra_mounts=()
scoped_mount() {
    local path
    path=$(realpath -e -- "$1") &&
        [[ -d $path && ! -L $1 && $path == "$1" && $path != / && $path != /tmp &&
           $(stat -c %u -- "$path") == "$(id -u)" && "$aztec_dir/" != "$path/"* ]]
}
external_root=
if [[ -n ${AZTEC_TSX_EXTERNAL_ROOT:-} ]]; then
    scoped_mount "$AZTEC_TSX_EXTERNAL_ROOT" || { printf '%s\n' 'External actor root must be a canonical role-owned directory outside the source tree ancestors' >&2; exit 1; }
    external_root=$AZTEC_TSX_EXTERNAL_ROOT
fi
action_dir=
if [[ -n ${AZTEC_TSX_ACTION_DIR:-} ]]; then
    scoped_mount "$AZTEC_TSX_ACTION_DIR" || { printf '%s\n' 'Actor action directory must be a canonical role-owned directory outside the source tree ancestors' >&2; exit 1; }
    action_dir=$AZTEC_TSX_ACTION_DIR
fi
case "$work_dir/" in
    "$aztec_dir/"*) ;;
    *)
        if [[ -z $external_root ]]; then
            # The established actor workdir is RUN/aztec_runtime_state; the
            # same role owns RUN and its adjacent proof/manifest files.
            if [[ $(basename -- "$work_dir") == aztec_runtime_state ]]; then external_root=$(dirname -- "$work_dir"); else external_root=$work_dir; fi
        fi
        [[ "$work_dir/" == "$external_root/"* && $external_root != / && $external_root != /tmp && $(stat -c %u -- "$external_root") == "$(id -u)" ]] || { printf '%s\n' 'Actor workdir must be inside a scoped role-owned directory' >&2; exit 1; }
        ;;
esac
if [[ -n $external_root ]]; then
    case "$aztec_dir/" in "$external_root/"*) printf '%s\n' 'External actor root cannot encompass the source tree' >&2; exit 1 ;; esac
    extra_mounts+=(--mount "type=bind,src=$external_root,dst=$external_root")
fi
if [[ -n $action_dir && ( -z $external_root || "$action_dir/" != "$external_root/"* ) ]]; then
    extra_mounts+=(--mount "type=bind,src=$action_dir,dst=$action_dir")
fi
already_mounted() {
    [[ "$1/" == "$aztec_dir/"* ||
       ( -n $external_root && "$1/" == "$external_root/"* ) ||
       ( -n $action_dir && "$1/" == "$action_dir/"* ) ]]
}
# The provider and harness pass application arguments in the actor spec.
# Inspect them for input mounts without adding them to the container command.
input_args=("${args[@]}")
if [[ -n $action_dir && ${args[1]} == */actor_runtime/run_actor.mjs ]]; then
    "$node_path" -e '
        const spec = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"));
        if (spec.schema !== "lease_acceptance_actor/v1" || !Array.isArray(spec.args) ||
            spec.args.some(arg => typeof arg !== "string" || arg.includes("\0"))) {
            throw Error("Invalid native actor spec arguments");
        }
        const args = [...spec.args];
        for (const [flag, path] of Object.entries(spec.staged_outputs ?? {})) {
            args[args.indexOf(flag) + 1] = path;
        }
        for (const arg of args) process.stdout.write(arg + "\0");
    ' "${args[2]}" > "$relay_dir/input-args"
    mapfile -d '' -t input_args < "$relay_dir/input-args"
    rm -- "$relay_dir/input-args"
fi
# Explicit inputs outside the mounted trees are mounted individually read-only.
# Private witness parent metadata is preserved separately below.
explicit_whitelist=0
for ((i=0; i<${#input_args[@]}; i++)); do
    flag=${input_args[i]}
    case $flag in
        --device-cert|--registration-witness|--device-reg-vk|--manifest|--private-state|--proof|--bundle|--registration-bundle|--context|--circuit|--vk-whitelist|--opening-authorization|--opening-package|--opening-request|--receipt0-ready|--open-accepted-notice|--receipt-store-jsonl|--attestation-evidence|--comms-private-key|--coordinator-tls-cert|--prc-terms)
            (( i + 1 < ${#input_args[@]} )) || { printf '%s\n' 'Missing actor file argument' >&2; exit 1; }
            [[ $flag != --vk-whitelist ]] || explicit_whitelist=1
            actor_file=${input_args[++i]}
            if [[ $actor_file != /* ]]; then actor_file=$work_dir/$actor_file; fi
            # Let the actor report a missing ordinary input itself. The
            # admission files have strict file/parent checks below.
            if [[ ! -e $actor_file && ! -L $actor_file && $flag != --device-cert && $flag != --registration-witness && $flag != --device-reg-vk ]]; then continue; fi
            [[ -f $actor_file && ! -L $actor_file ]] || { printf '%s\n' 'Actor input must be a regular non-symlink file' >&2; exit 1; }
            actor_file=$(realpath -e -- "$actor_file")
            mount_source=$actor_file
            if [[ $flag == --registration-witness ]]; then
                witness_dir=$(dirname -- "$actor_file")
                [[ -d $witness_dir && ! -L $witness_dir && $(realpath -e -- "$witness_dir") == "$witness_dir" && $(stat -c %a -- "$actor_file") == 600 && $(stat -c %u -- "$actor_file") == "$(id -u)" ]] || { printf '%s\n' 'Invalid private witness file or directory' >&2; exit 1; }
                root_witness=0
                for arg in "${input_args[@]}"; do [[ $arg != --root-owned-witness-directory ]] || root_witness=1; done
                if [[ $root_witness == 1 ]]; then
                    [[ $(stat -c %a:%u:%g -- "$witness_dir") == 711:0:0 ]] || { printf '%s\n' 'Private witness parent must be root:root mode 0711' >&2; exit 1; }
                else
                    [[ $(stat -c %a:%u -- "$witness_dir") == "700:$(id -u)" ]] || { printf '%s\n' 'Private witness parent must be role-owned mode 0700' >&2; exit 1; }
                fi
                # Preserve parent metadata for the unchanged admission validator;
                # readonly is sufficient for both parent policies.
                mount_source=$witness_dir
            fi
            already_mounted "$mount_source" || extra_mounts+=(--mount "type=bind,src=$mount_source,dst=$mount_source,readonly")
            ;;
    esac
done
# AZTEC_VK_WHITELIST_PATH follows the --vk-whitelist rule: relative to the work
# directory, a regular non-symlink file, mounted read-only unless it already
# lies in a mounted tree. A set but missing file is refused here, so funding
# never silently falls back to another whitelist.
if [[ $explicit_whitelist == 0 && -v AZTEC_VK_WHITELIST_PATH ]]; then
    vk_whitelist=$AZTEC_VK_WHITELIST_PATH
    [[ -n $vk_whitelist ]] || { printf '%s\n' 'AZTEC_VK_WHITELIST_PATH is empty' >&2; exit 1; }
    if [[ $vk_whitelist != /* ]]; then vk_whitelist=$work_dir/$vk_whitelist; fi
    [[ -e $vk_whitelist || -L $vk_whitelist ]] || { printf '%s\n' 'AZTEC_VK_WHITELIST_PATH does not exist' >&2; exit 1; }
    [[ -f $vk_whitelist && ! -L $vk_whitelist ]] || { printf '%s\n' 'AZTEC_VK_WHITELIST_PATH must be a regular non-symlink file' >&2; exit 1; }
    vk_whitelist=$(realpath -e -- "$vk_whitelist")
    already_mounted "$vk_whitelist" || extra_mounts+=(--mount "type=bind,src=$vk_whitelist,dst=$vk_whitelist,readonly")
    actor_env+=(--env "AZTEC_VK_WHITELIST_PATH=$vk_whitelist")
fi
# LEASE_ACCEPTANCE_AZTEC_DIR may only name the mounted actor source tree.
if [[ -v LEASE_ACCEPTANCE_AZTEC_DIR ]]; then
    lease_aztec_dir=$(realpath -e -- "$LEASE_ACCEPTANCE_AZTEC_DIR" 2>/dev/null) || { printf '%s\n' 'LEASE_ACCEPTANCE_AZTEC_DIR does not exist' >&2; exit 1; }
    case "$lease_aztec_dir" in
        "$aztec_dir"|"$aztec_dir/"*) actor_env+=(--env "LEASE_ACCEPTANCE_AZTEC_DIR=$lease_aztec_dir") ;;
        *) printf '%s\n' 'LEASE_ACCEPTANCE_AZTEC_DIR must be inside the actor source tree' >&2; exit 1 ;;
    esac
fi
# Proof actors default to AZTEC_CIRCUIT_TARGET_DIR/<circuit>.json; without the
# variable they read circuit/target under the container workdir, which does not
# exist. Forward the canonical directory so the actor reads the same bytes as
# the host. It must lie in a tree that is already mounted (the release or the
# role-owned run root); no mount is added for it, and any other existing
# directory is refused. A missing one is forwarded unchanged, so the actor
# reports it.
if [[ -n ${AZTEC_CIRCUIT_TARGET_DIR:-} ]]; then
    circuit_dir=$AZTEC_CIRCUIT_TARGET_DIR
    if [[ -e $circuit_dir ]]; then
        circuit_dir=$(realpath -e -- "$circuit_dir")
        [[ -d $circuit_dir ]] || { printf '%s\n' 'AZTEC_CIRCUIT_TARGET_DIR must be a directory' >&2; exit 1; }
        already_mounted "$circuit_dir" || { printf '%s\n' 'AZTEC_CIRCUIT_TARGET_DIR must be inside the actor source or role run tree' >&2; exit 1; }
    fi
    actor_env+=(--env "AZTEC_CIRCUIT_TARGET_DIR=$circuit_dir")
fi
host_local=$(node --input-type=module -e 'import {networkInterfaces} from "node:os"; const u=new URL(process.argv[1]); const host=u.hostname.replace(/^\[|\]$/g, ""); const local=new Set(["localhost", "127.0.0.1", "::1", ...Object.values(networkInterfaces()).flat().filter(Boolean).map(x=>x.address)]); process.stdout.write(u.protocol==="http:" && local.has(host) ? "1" : "0");' "$node_url")
for arg in "$@"; do
    if [[ "$arg" == */bootstrap_native_local.ts && "$host_local" != 1 ]]; then
        printf '%s\n' 'Fixture bootstrap target is not a host-owned local endpoint' >&2
        exit 1
    fi
done
actor_env+=(--env "NATIVE_ACTOR_ORIGINAL_NODE_URL=$node_url" --env "NATIVE_ACTOR_NODE_IS_HOST_LOCAL=$host_local")
# Keep the proxy as PID 1 so it can forward signals while holding the lock.
actor_entrypoint=node
container_args=("$script_dir/lib/native_actor_proxy.mjs" /run/native-pxe -- "${actor_args[@]}")
if [[ -n $wallet_lock ]]; then
    actor_entrypoint=/usr/bin/flock
    container_args=(-F -x -w 300 -- "$wallet_lock" node "${container_args[@]}")
fi
docker_argv=(docker run --rm --interactive --platform "$actor_platform" --network none --cap-drop ALL --security-opt no-new-privileges
    --user "$(id -u):$(id -g)" --workdir "$work_dir"
    --mount "type=bind,src=$aztec_dir,dst=$aztec_dir" "${extra_mounts[@]}"
    --mount "type=bind,src=$relay_dir,dst=/run/native-pxe"
    --mount "type=bind,src=$crs_dir,dst=/run/native-pxe-crs,readonly"
    --mount "type=bind,src=$node_path,dst=/run/node,readonly"
    --mount "type=bind,src=$noir_path,dst=/run/native-noir-execute,readonly"
    --mount "type=bind,src=$bb_path,dst=/run/native-bb,readonly"
    --env "PATH=/run:/opt/foundry/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" --env LD_PRELOAD=
    --env NATIVE_NOIR_EXECUTE=/run/native-noir-execute --env NATIVE_NOIR_EXECUTE_SHA256
    --env NATIVE_BB=/run/native-bb --env NATIVE_BB_SHA256 --env NATIVE_PXE_THREADS --env CRS_PATH=/run/native-pxe-crs
    --env NOIR_EXECUTE=/run/native-noir-execute --env BB=/run/native-bb --env BB_BINARY_PATH=/run/native-bb "${actor_env[@]}"
    --entrypoint "$actor_entrypoint" "$NATIVE_ACTOR_IMAGE" "${container_args[@]}")
# Test hook: after every check above, print the exact argv (one NUL-terminated
# argument each) instead of starting a container.
if [[ ${NATIVE_ACTOR_PRINT_ARGV:-} == 1 ]]; then
    printf '%s\0' "${docker_argv[@]}"
    exit 0
fi
"${docker_argv[@]}"

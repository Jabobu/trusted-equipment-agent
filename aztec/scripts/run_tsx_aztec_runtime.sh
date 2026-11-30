#!/usr/bin/env bash
set -euo pipefail

IMAGE="${AZTEC_DOCKER_IMAGE:-azteclabs/aztec:6.0.0@sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AZTEC_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$AZTEC_DIR/.." && pwd)"
TSX_WORKDIR="${AZTEC_TSX_WORKDIR:-$AZTEC_DIR}"
EXTERNAL_ROOT="${AZTEC_TSX_EXTERNAL_ROOT:-}"
DOCKER_NETWORK="${AZTEC_TSX_DOCKER_NETWORK:-host}"
case "$(uname -m)" in
  x86_64) BB_PLATFORM="amd64-linux" ;;
  aarch64|arm64) BB_PLATFORM="arm64-linux" ;;
  *) echo "unsupported host architecture for bundled bb.js: $(uname -m)" >&2; exit 2 ;;
esac
DEFAULT_DOCKER_BB="$AZTEC_DIR/node_modules/@aztec-foundation/bb.js/build/$BB_PLATFORM/bb"

wallet_lock=()
if [[ ${1:-} == --wallet-lock ]]; then
  [[ $# -ge 3 && -n ${2:-} ]] || { echo '--wallet-lock requires a file and a script' >&2; exit 2; }
  wallet_lock=(--wallet-lock "$2")
  shift 2
fi
if [ "$#" -lt 1 ]; then
  cat >&2 <<'USAGE'
Usage:
  scripts/run_tsx_aztec_runtime.sh [--wallet-lock FILE] <tsx-script> [args...]

Runs an Aztec TypeScript script natively when this host can load Aztec's native
module. Falls back to the pinned Docker runtime when host glibc/libstdc++ is too
old. Run from anywhere inside this checkout.
USAGE
  exit 2
fi

if [ ! -d "$TSX_WORKDIR" ]; then
  echo "AZTEC_TSX_WORKDIR does not exist or is not a directory: $TSX_WORKDIR" >&2
  exit 2
fi
case "$DOCKER_NETWORK" in
  host|none) ;;
  *) echo "AZTEC_TSX_DOCKER_NETWORK must be host or none" >&2; exit 2 ;;
esac
if [ -n "$EXTERNAL_ROOT" ]; then
  case "$EXTERNAL_ROOT" in
    /*) ;;
    *) echo "AZTEC_TSX_EXTERNAL_ROOT must be absolute" >&2; exit 2 ;;
  esac
  if [ ! -d "$EXTERNAL_ROOT" ] || [ -L "$EXTERNAL_ROOT" ]; then
    echo "AZTEC_TSX_EXTERNAL_ROOT must be a regular non-symlink directory" >&2
    exit 2
  fi
fi

SCRIPT_ARG="$1"
shift
case "$SCRIPT_ARG" in
  /*) ;;
  *)
    if [ -f "$AZTEC_DIR/$SCRIPT_ARG" ]; then
      SCRIPT_ARG="$AZTEC_DIR/$SCRIPT_ARG"
    fi
    ;;
esac

# Every lifecycle actor that can create a wallet runs in a role-owned network
# and PID namespace. Proof-only generators retain the native host path below.
case "$SCRIPT_ARG" in
  */apps/cell/distributed_bootstrap_deploy.ts|*/apps/cell/distributed_cell_accept_open.ts|*/apps/cell/distributed_cell_dispute.ts|*/apps/cell/distributed_cell_terminal_release.ts|*/apps/cell/distributed_complete_registration.ts|*/apps/cell/coordinator_channel_initialization.ts|\
  */apps/client/distributed_client_prepare.ts|*/apps/client/distributed_client_confirm_open.ts|*/apps/client/distributed_client_unopened_recovery.ts|*/apps/client/distributed_client_close_finalize.ts|*/apps/client/distributed_client_init_deposit.ts|*/apps/client/distributed_client_zero_work_close.ts|*/apps/client/distributed_client_zero_work_finalize.ts|\
  */apps/neutral/coordinator_open_status_provider.ts|*/apps/neutral/direct_fee_juice_preflight.ts|*/apps/neutral/distributed_publish_contract_classes.ts|\
  */scripts/full_demo.ts|*/scripts/lab_advance_acceptance_deadline.ts|*/scripts/bootstrap_native_local.ts)
    actor_node=${AZTEC_NODE_URL:-http://127.0.0.1:8080}
    actor_args=("$@")
    for ((i=0; i<${#actor_args[@]}; i++)); do
      if [[ ${actor_args[i]} == --node && $((i + 1)) -lt ${#actor_args[@]} ]]; then actor_node=${actor_args[i+1]}; fi
    done
    exec "$SCRIPT_DIR/run_native_actor.sh" --node "$actor_node" "${wallet_lock[@]}" -- node "$SCRIPT_ARG" "$@"
    ;;
esac
if (( ${#wallet_lock[@]} )); then
  echo '--wallet-lock requires a native actor container' >&2
  exit 2
fi

# These processes access the role host or the coordinator device.
# Keep them on the host; mounting hardware or host networking into a proof
# container would violate the actor boundary.
case "$SCRIPT_ARG" in
  */apps/cell/distributed_cell_opening_package.ts|*/apps/cell/capture_registration_commitment.ts|*/apps/client/distributed_client_authorize_open.ts|*/scripts/registry_indexer.ts)
    [[ "$DOCKER_NETWORK" != none ]] || { echo 'Host-only command cannot run with AZTEC_TSX_DOCKER_NETWORK=none' >&2; exit 1; }
    cd "$TSX_WORKDIR"
    NODE_OPTIONS="--import=$SCRIPT_DIR/lib/disable_wasm.mjs" exec node "$SCRIPT_ARG" "$@"
    ;;
esac

can_load_aztec_native() {
  command -v node >/dev/null 2>&1 || return 1
  [ -r "$AZTEC_DIR/node_modules/typescript/lib/typescript.js" ] || return 1
  (
    cd "$AZTEC_DIR"
    # ESM eval prevents bb.js from seeing the CommonJS eval __dirname=".",
    # which makes its package-root search loop forever. Allow 60 seconds for
    # native module startup on resource-constrained ARM64 devices.
    NODE_OPTIONS="--import=$SCRIPT_DIR/lib/disable_wasm.mjs" timeout --signal=KILL 60s node --input-type=module -e "import('@aztec-labs/native').then(() => process.exit(0), () => process.exit(1))" \
      >/dev/null 2>&1
  ) >/dev/null 2>&1
}

if [ "$DOCKER_NETWORK" != "none" ] && can_load_aztec_native; then
  echo "AZTEC_TSX_RUNTIME=native" >&2
  cd "$TSX_WORKDIR"
  NODE_OPTIONS="--import=$SCRIPT_DIR/lib/disable_wasm.mjs" exec node "$SCRIPT_ARG" "$@"
fi

[[ "$IMAGE" == "azteclabs/aztec:6.0.0@sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d" ]] || { echo 'Unpinned standalone proof image' >&2; exit 1; }
echo "AZTEC_TSX_RUNTIME=docker image=$IMAGE" >&2
exec "$SCRIPT_DIR/run_native_standalone_container.sh" "$SCRIPT_ARG" "$@"

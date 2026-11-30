#!/usr/bin/env bash
set -euo pipefail

AZTEC_DIR="${AZTEC_DIR:-${JETSON_AZTEC_DIR:-/opt/manufacturing-cell/aztec}}"
NODE_URL="${AZTEC_NODE_URL:-http://127.0.0.1:8080}"
RUN_ID="${RUN_ID:-}"
OUT_PATH=""
PRIVATE_STATE_OUT=""
DEPLOY_MANIFEST=0
TEE_HELPER="${TEE_HELPER:-/opt/manufacturing-cell/bin/tee_helper}"
TEE_HELPER_MODE="sudo-n"
WALLET_ALIAS=""
JETSON_PROOF_BACKEND="${JETSON_PROOF_BACKEND:-native-unix-socket}"
JETSON_PROOF_THREADS="${JETSON_PROOF_THREADS:-6}"
JETSON_AZTEC_RUNTIME_STATE_DIR="${JETSON_AZTEC_RUNTIME_STATE_DIR:-}"
DEVICE_REG_VK_PUBLIC="${DEVICE_REG_VK_PUBLIC:-}"
DEVICE_ADMISSION_CERT="${DEVICE_ADMISSION_CERT:-}"
REGISTRATION_WITNESS="${REGISTRATION_WITNESS:-}"
ROOT_OWNED_WITNESS_DIRECTORY=0

usage() {
  cat <<'EOF'
Usage:
  apps/cell/cell_live_registration.sh --run-id RUN_ID [options]

Runs on the Jetson. Validates an externally provisioned atomic admission
certificate and separate private witness, captures one address-bound 442-byte
registration attestation plus TA commitment statement, generates the
device_reg proof, and registers the cell. Raw ECID never leaves secure world.

Options:
  --run-id ID          Coordination run id. Required unless RUN_ID is set.
  --node URL           Aztec node/sandbox URL. Default: http://127.0.0.1:8080
  --aztec-dir PATH     Cell aztec checkout. Default: JETSON_AZTEC_DIR or /opt/manufacturing-cell/aztec
  --out PATH           Public manifest output path when --deploy-manifest is used.
  --private-state-out P Jetson-local public commitment/PXE locator state.
  --wallet-alias NAME Persistent Jetson cell wallet alias for Aztec account state.
  --runtime-state-dir P Jetson-writable Aztec PXE/wallet runtime-state directory.
                      Default: JETSON_AZTEC_RUNTIME_STATE_DIR, or
                      AZTEC_DIR/distributed_signoff/RUN_ID/aztec_runtime_state.
  --device-reg-vk P  Public device_reg VK descriptor. Default:
                      AZTEC_DIR/data/device_reg_vk_public.json.
  --device-cert P    Externally provisioned public OEM certificate. Required.
  --registration-witness P
                      Matching target-private mode-0600 blind witness. Required.
  --root-owned-witness-directory
                      Require the D4 root:root mode-0711 witness parent.
                      Omit only for an actor-owned mode-0700 parent.
  --tee-helper PATH  Default: /opt/manufacturing-cell/bin/tee_helper.
  --no-sudo          Call tee_helper directly instead of sudo -n tee_helper.
  --sudo-stdin       Read sudo password from stdin for each tee_helper call.
  --deploy-manifest    Required: run the address-bound registration sequence.
  --help               Show this help.

Proof backend envs:
  JETSON_PROOF_BACKEND native-unix-socket | native-shared-memory.
                       Default: native-unix-socket.
  JETSON_PROOF_THREADS Positive integer. Default: 6.
EOF
}

validate_proof_backend() {
  case "$JETSON_PROOF_BACKEND" in
    native) JETSON_PROOF_BACKEND="native-unix-socket" ;;
    native-unix-socket|native-shared-memory) ;;
    *)
      echo "JETSON_PROOF_BACKEND must be native-unix-socket or native-shared-memory (WASM is prohibited)" >&2
      exit 2
      ;;
  esac
}

validate_proof_threads() {
  if ! [[ "$JETSON_PROOF_THREADS" =~ ^[1-9][0-9]*$ ]]; then
    echo "JETSON_PROOF_THREADS must be a positive integer" >&2
    exit 2
  fi
}

declare -A SEEN_OPTIONS=()
while [[ $# -gt 0 ]]; do
  if [[ -n "${SEEN_OPTIONS[$1]+x}" ]]; then
    echo "duplicate argument: $1" >&2
    exit 2
  fi
  SEEN_OPTIONS["$1"]=1
  case "$1" in
    --run-id)
      RUN_ID="${2:?missing --run-id value}"
      shift 2
      ;;
    --node)
      NODE_URL="${2:?missing --node value}"
      shift 2
      ;;
    --aztec-dir)
      AZTEC_DIR="${2:?missing --aztec-dir value}"
      shift 2
      ;;
    --out)
      OUT_PATH="${2:?missing --out value}"
      shift 2
      ;;
    --private-state-out)
      PRIVATE_STATE_OUT="${2:?missing --private-state-out value}"
      shift 2
      ;;
    --wallet-alias)
      WALLET_ALIAS="${2:?missing --wallet-alias value}"
      shift 2
      ;;
    --runtime-state-dir)
      JETSON_AZTEC_RUNTIME_STATE_DIR="${2:?missing --runtime-state-dir value}"
      shift 2
      ;;
    --device-reg-vk)
      DEVICE_REG_VK_PUBLIC="${2:?missing --device-reg-vk value}"
      shift 2
      ;;
    --device-cert)
      DEVICE_ADMISSION_CERT="${2:?missing --device-cert value}"
      shift 2
      ;;
    --registration-witness)
      REGISTRATION_WITNESS="${2:?missing --registration-witness value}"
      shift 2
      ;;
    --root-owned-witness-directory)
      ROOT_OWNED_WITNESS_DIRECTORY=1
      shift
      ;;
    --tee-helper)
      TEE_HELPER="${2:?missing --tee-helper value}"
      shift 2
      ;;
    --no-sudo)
      TEE_HELPER_MODE="none"
      shift
      ;;
    --sudo-stdin)
      TEE_HELPER_MODE="sudo-stdin"
      shift
      ;;
    --deploy-manifest)
      DEPLOY_MANIFEST=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$RUN_ID" ]]; then
  echo "RUN_ID is required. Pass --run-id or export RUN_ID." >&2
  exit 2
fi

if [[ "$DEPLOY_MANIFEST" -ne 1 ]]; then
  echo "--deploy-manifest is required: secure registration proofs bind the deployed registry address" >&2
  exit 2
fi

validate_proof_backend
validate_proof_threads

if [[ ! -d "$AZTEC_DIR" ]]; then
  echo "Aztec checkout not found: $AZTEC_DIR" >&2
  exit 1
fi

cd "$AZTEC_DIR"
AZTEC_CIRCUIT_TARGET_DIR="${AZTEC_CIRCUIT_TARGET_DIR:-${AZTEC_DIR}/circuit/target}"
export AZTEC_CIRCUIT_TARGET_DIR

if [[ ! -f scripts/lib/disable_wasm.mjs || ! -x scripts/run_tsx_aztec_runtime.sh ]]; then
  echo "Missing guarded native runtime launcher in $AZTEC_DIR" >&2
  exit 1
fi

if [[ ! -f "$AZTEC_CIRCUIT_TARGET_DIR/device_reg.json" ]]; then
  echo "Missing $AZTEC_CIRCUIT_TARGET_DIR/device_reg.json. Compile circuits before registration." >&2
  exit 1
fi

if [[ -z "$DEVICE_REG_VK_PUBLIC" ]]; then
  DEVICE_REG_VK_PUBLIC="$AZTEC_DIR/data/device_reg_vk_public.json"
fi
if [[ ! -f "$DEVICE_REG_VK_PUBLIC" ]]; then
  echo "Missing public device_reg VK descriptor: $DEVICE_REG_VK_PUBLIC" >&2
  exit 1
fi
if [[ ! -f "$AZTEC_DIR/scripts/validate_device_reg_vk_public.ts" ]]; then
  echo "Missing public device_reg VK validator in $AZTEC_DIR/scripts" >&2
  exit 1
fi
if [[ ! -f "$AZTEC_DIR/scripts/validate_device_admission_artifacts.ts" ]]; then
  echo "Missing device admission artifact validator in $AZTEC_DIR/scripts" >&2
  exit 1
fi
if [[ -z "$DEVICE_ADMISSION_CERT" ]]; then
  echo "--device-cert is required; live registration cannot mint OEM trust material" >&2
  exit 2
fi
if [[ -z "$REGISTRATION_WITNESS" ]]; then
  echo "--registration-witness is required; the private blind must be provisioned separately" >&2
  exit 2
fi
case "$DEVICE_ADMISSION_CERT" in
  /*) ;;
  *) echo "--device-cert must be an absolute target path" >&2; exit 2 ;;
esac
case "$REGISTRATION_WITNESS" in
  /*) ;;
  *) echo "--registration-witness must be an absolute target-private path" >&2; exit 2 ;;
esac
case "$REGISTRATION_WITNESS" in
  "$AZTEC_DIR"|"$AZTEC_DIR"/*)
    echo "--registration-witness must be outside the public Aztec package tree" >&2
    exit 2
    ;;
esac

echo "0. Validating public device_reg VK descriptor"
node --import "$AZTEC_DIR/scripts/lib/disable_wasm.mjs" scripts/validate_device_reg_vk_public.ts \
  --artifact "$DEVICE_REG_VK_PUBLIC" \
  --circuit "$AZTEC_CIRCUIT_TARGET_DIR/device_reg.json"

ADMISSION_DIRECTORY_POLICY_ARGS=()
if [[ "$ROOT_OWNED_WITNESS_DIRECTORY" -eq 1 ]]; then
  ADMISSION_DIRECTORY_POLICY_ARGS=(--root-owned-witness-directory)
fi

echo "0a. Validating externally provisioned admission artifacts"
node --import "$AZTEC_DIR/scripts/lib/disable_wasm.mjs" scripts/validate_device_admission_artifacts.ts \
  --device-cert "$DEVICE_ADMISSION_CERT" \
  --registration-witness "$REGISTRATION_WITNESS" \
  "${ADMISSION_DIRECTORY_POLICY_ARGS[@]}"

if [[ -z "$JETSON_AZTEC_RUNTIME_STATE_DIR" ]]; then
  JETSON_AZTEC_RUNTIME_STATE_DIR="${AZTEC_DIR}/distributed_signoff/${RUN_ID}/aztec_runtime_state"
fi

if [[ -z "$OUT_PATH" ]]; then
  OUT_PATH="${AZTEC_DIR}/distributed_signoff/${RUN_ID}/deployment_manifest.json"
fi
RUN_DIR="$(dirname "$OUT_PATH")"
mkdir -p "$RUN_DIR" "$JETSON_AZTEC_RUNTIME_STATE_DIR/data"
RUN_DIR="$(realpath -e -- "$RUN_DIR")"
OUT_PATH="$RUN_DIR/$(basename -- "$OUT_PATH")"
JETSON_AZTEC_RUNTIME_STATE_DIR="$(realpath -e -- "$JETSON_AZTEC_RUNTIME_STATE_DIR")"
CONTEXT_PATH="${RUN_DIR}/registration_context.json"
COMMITMENT_PATH="${RUN_DIR}/registration_commitment_statement.json"
LIVE_BUNDLE="$JETSON_AZTEC_RUNTIME_STATE_DIR/data/live_device_bundle.json"
REG_PROOF="$JETSON_AZTEC_RUNTIME_STATE_DIR/data/reg_proof.json"
if [[ ! -w "$JETSON_AZTEC_RUNTIME_STATE_DIR" ]]; then
  echo "Aztec runtime-state directory is not writable: $JETSON_AZTEC_RUNTIME_STATE_DIR" >&2
  exit 1
fi

WALLET_ALIAS_ARGS=()
if [[ -n "$WALLET_ALIAS" ]]; then
  WALLET_ALIAS_ARGS=(--wallet-alias "$WALLET_ALIAS")
fi
TEE_MODE_ARGS=()
case "$TEE_HELPER_MODE" in
  none) TEE_MODE_ARGS=(--no-sudo) ;;
  sudo-stdin) TEE_MODE_ARGS=(--sudo-stdin) ;;
esac

echo "1. Deploying address-bound DeviceRegistry on Jetson"
(
  cd "$JETSON_AZTEC_RUNTIME_STATE_DIR"
  AZTEC_NODE_URL="$NODE_URL" RUN_ID="$RUN_ID" \
    AZTEC_TSX_WORKDIR="$JETSON_AZTEC_RUNTIME_STATE_DIR" "$AZTEC_DIR/scripts/run_tsx_aztec_runtime.sh" "$AZTEC_DIR/apps/cell/distributed_bootstrap_deploy.ts" \
      --node "$NODE_URL" \
      --run-id "$RUN_ID" \
      --device-cert "$DEVICE_ADMISSION_CERT" \
      --registration-witness "$REGISTRATION_WITNESS" \
      "${ADMISSION_DIRECTORY_POLICY_ARGS[@]}" \
      --circuit "$AZTEC_CIRCUIT_TARGET_DIR/device_reg.json" \
      --device-reg-vk "$DEVICE_REG_VK_PUBLIC" \
      --context-out "$CONTEXT_PATH" \
      "${WALLET_ALIAS_ARGS[@]}"
)

if ! CELL_OPERATOR="$(node \
  --import "$AZTEC_DIR/scripts/lib/disable_wasm.mjs" \
  "$AZTEC_DIR/apps/cell/derive_registration_context_operator.ts" "$CONTEXT_PATH")"; then
  echo "Failed to derive the wallet-backed Cell operator from the registration context" >&2
  exit 1
fi
if [[ ! "$CELL_OPERATOR" =~ ^0x[0-9a-f]{64}$ ]]; then
  echo "Derived Cell operator is not one canonical field" >&2
  exit 1
fi

echo "2. Capturing atomic registration evidence and TA commitment statement"
node --import "$AZTEC_DIR/scripts/lib/disable_wasm.mjs" apps/cell/capture_registration_commitment.ts \
  --context "$CONTEXT_PATH" \
  --out "$COMMITMENT_PATH" \
  --tee-helper "$TEE_HELPER" \
  "${TEE_MODE_ARGS[@]}"

echo "3. Generating address-bound device_reg proof on Jetson"
(
  cd "$JETSON_AZTEC_RUNTIME_STATE_DIR"
  node --import "$AZTEC_DIR/scripts/lib/disable_wasm.mjs" "$AZTEC_DIR/apps/cell/generate_reg_proof.ts" \
    --backend "$JETSON_PROOF_BACKEND" \
    --threads "$JETSON_PROOF_THREADS" \
    --device-cert "$DEVICE_ADMISSION_CERT" \
    --registration-witness "$REGISTRATION_WITNESS" \
    "${ADMISSION_DIRECTORY_POLICY_ARGS[@]}" \
    --cell-operator "$CELL_OPERATOR" \
    --commitment-artifact "$COMMITMENT_PATH"
)

echo "4. Assembling live registration bundle on Jetson"
node --import "$AZTEC_DIR/scripts/lib/disable_wasm.mjs" "$AZTEC_DIR/apps/cell/assemble_registration_bundle.ts" \
  --device-cert "$DEVICE_ADMISSION_CERT" --proof "$REG_PROOF" --out "$LIVE_BUNDLE"

PRIVATE_STATE_ARGS=()
if [[ -n "$PRIVATE_STATE_OUT" ]]; then
  PRIVATE_STATE_ARGS=(--private-state-out "$PRIVATE_STATE_OUT")
fi
echo "5. Registering the proved TA commitment in DeviceRegistry"
(
  cd "$JETSON_AZTEC_RUNTIME_STATE_DIR"
  AZTEC_NODE_URL="$NODE_URL" RUN_ID="$RUN_ID" \
    AZTEC_TSX_WORKDIR="$JETSON_AZTEC_RUNTIME_STATE_DIR" "$AZTEC_DIR/scripts/run_tsx_aztec_runtime.sh" "$AZTEC_DIR/apps/cell/distributed_complete_registration.ts" \
      --context "$CONTEXT_PATH" \
      --bundle "$LIVE_BUNDLE" \
      --vk-whitelist "$AZTEC_DIR/data/vk_whitelist.json" \
      "${PRIVATE_STATE_ARGS[@]}" \
      --out "$OUT_PATH"
)

echo "JETSON_LIVE_REGISTRATION_READY"
echo "RUN_ID=$RUN_ID"
echo "AZTEC_DIR=$AZTEC_DIR"
echo "NODE_URL=$NODE_URL"
echo "LIVE_BUNDLE=$LIVE_BUNDLE"
echo "AZTEC_RUNTIME_STATE_DIR=$JETSON_AZTEC_RUNTIME_STATE_DIR"
if [[ "$DEPLOY_MANIFEST" -eq 1 ]]; then
  echo "DEPLOYMENT_MANIFEST=$OUT_PATH"
  if [[ -n "$PRIVATE_STATE_OUT" ]]; then
    echo "CELL_PRIVATE_STATE=$PRIVATE_STATE_OUT"
  else
    echo "CELL_PRIVATE_STATE=$(dirname "$OUT_PATH")/cell_private_state.json"
  fi
fi

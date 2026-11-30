#!/usr/bin/env bash
set -euo pipefail
# Native proof-tool fallback only. No host network or host-wide temporary mount.
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
aztec_dir=$(cd -- "$script_dir/.." && pwd -P)
image=azteclabs/aztec:6.0.0@sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d
case "$(uname -m)" in
  x86_64) actor_platform=linux/amd64; bb_platform=amd64-linux; native_arch=x64 ;;
  aarch64|arm64) actor_platform=linux/arm64; bb_platform=arm64-linux; native_arch=arm64 ;;
  *) printf '%s\n' 'Unsupported native proof platform' >&2; exit 1 ;;
esac
work_dir=$(realpath -e -- "${AZTEC_TSX_WORKDIR:-$aztec_dir}")
[[ -d $work_dir ]] || { printf '%s\n' 'Proof workdir must exist' >&2; exit 1; }
external_root=
if [[ -n ${AZTEC_TSX_EXTERNAL_ROOT:-} ]]; then
  external_root=$(realpath -e -- "$AZTEC_TSX_EXTERNAL_ROOT")
  [[ -d $external_root && ! -L $AZTEC_TSX_EXTERNAL_ROOT && $external_root == "$AZTEC_TSX_EXTERNAL_ROOT" ]] || { printf '%s\n' 'Invalid external proof root' >&2; exit 1; }
fi
case "$work_dir/" in
  "$aztec_dir/"*) ;;
  *)
    if [[ -z $external_root ]]; then
      if [[ $(basename -- "$work_dir") == aztec_runtime_state ]]; then external_root=$(dirname -- "$work_dir"); else external_root=$work_dir; fi
    fi
    [[ "$work_dir/" == "$external_root/"* ]] || { printf '%s\n' 'Proof workdir outside role-owned root' >&2; exit 1; }
    ;;
esac
mounts=(--mount "type=bind,src=$aztec_dir,dst=$aztec_dir")
if [[ -n $external_root ]]; then
  [[ $external_root != / && $external_root != /tmp && $(stat -c %u -- "$external_root") == "$(id -u)" ]] || { printf '%s\n' 'External proof root must be scoped and role-owned' >&2; exit 1; }
  case "$aztec_dir/" in "$external_root/"*) printf '%s\n' 'External proof root cannot encompass the source tree' >&2; exit 1 ;; esac
  mounts+=(--mount "type=bind,src=$external_root,dst=$external_root")
fi
declare -A readonly_mounts=()
args=("$@")
root_witness=0
for arg in "${args[@]}"; do [[ $arg != --root-owned-witness-directory ]] || root_witness=1; done
for ((i=0; i<${#args[@]}; i++)); do
  case ${args[i]} in
    --capture|--registration-bundle|--commitment-artifact|--profile|--certificate|--vk-artifact|--device-cert|--device-reg-vk|--registration-witness|--manifest|--private-state|--proof|--bundle|--context|--circuit|--vk-whitelist|--opening-authorization|--opening-package|--opening-request|--receipt0-ready|--open-accepted-notice|--receipt-store-jsonl|--attestation-evidence)
      (( i + 1 < ${#args[@]} )) || { printf '%s\n' 'Missing proof input argument' >&2; exit 1; }
      input=${args[i+1]}
      [[ $input == /* ]] || input=$work_dir/$input
      [[ -e $input ]] || continue
      [[ -f $input && ! -L $input ]] || { printf '%s\n' 'Proof input must be a regular non-symlink file' >&2; exit 1; }
      input=$(realpath -e -- "$input")
      mount_source=$input
      if [[ ${args[i]} == --registration-witness ]]; then
        witness_dir=$(dirname -- "$input")
        [[ -d $witness_dir && ! -L $witness_dir && $(stat -c %a:%u -- "$input") == "600:$(id -u)" ]] || { printf '%s\n' 'Invalid private witness file or parent' >&2; exit 1; }
        if [[ $root_witness == 1 ]]; then
          [[ $(stat -c %a:%u:%g -- "$witness_dir") == 711:0:0 ]] || { printf '%s\n' 'Private witness parent must be root:root mode 0711' >&2; exit 1; }
        else
          [[ $(stat -c %a:%u -- "$witness_dir") == "700:$(id -u)" ]] || { printf '%s\n' 'Private witness parent must be role-owned mode 0700' >&2; exit 1; }
        fi
        mount_source=$witness_dir
      fi
      case "$mount_source" in
        "$aztec_dir"|"$aztec_dir/"*|"${external_root:-/__no_external_root__}"|"${external_root:-/__no_external_root__}/"*) ;;
        *) if [[ -z ${readonly_mounts[$mount_source]+present} ]]; then
             mounts+=(--mount "type=bind,src=$mount_source,dst=$mount_source,readonly")
             readonly_mounts["$mount_source"]=1
           fi ;;
      esac
      ;;
  esac
done
for name in AZTEC_CIRCUIT_TARGET_DIR AZTEC_VK_WHITELIST_PATH; do
  value=${!name:-}
  [[ -n $value ]] || continue
  resolved=$(realpath -e -- "$value")
  case "$resolved" in
    "$aztec_dir"|"$aztec_dir/"*|"${external_root:-/__no_external_root__}"|"${external_root:-/__no_external_root__}/"*) ;;
    *) [[ $resolved != / && $resolved != /tmp ]] || { printf '%s\n' 'Unscoped proof input' >&2; exit 1; }
       if [[ -z ${readonly_mounts[$resolved]+present} ]]; then
         mounts+=(--mount "type=bind,src=$resolved,dst=$resolved,readonly")
         readonly_mounts["$resolved"]=1
       fi ;;
  esac
done
crs_dir=$(realpath -e -- "${NATIVE_ACTOR_CRS_DIR:-$HOME/.bb-crs}")
mounts+=(--mount "type=bind,src=$crs_dir,dst=/run/native-proof-crs,readonly")
noir_pin=$(node -p 'const m=require(process.argv[1]); m.linux[process.argv[2]]["noir-execute"]' "$aztec_dir/native-toolchain.json" "$native_arch")
bb_pin=$(node -p 'const m=require(process.argv[1]); m.linux[process.argv[2]].bb' "$aztec_dir/native-toolchain.json" "$native_arch")
[[ -z ${NATIVE_NOIR_EXECUTE_SHA256:-} || $NATIVE_NOIR_EXECUTE_SHA256 == "$noir_pin" ]] || { printf '%s\n' 'Explicit native Noir pin differs from toolchain manifest' >&2; exit 1; }
[[ -z ${NATIVE_BB_SHA256:-} || $NATIVE_BB_SHA256 == "$bb_pin" ]] || { printf '%s\n' 'Explicit native bb pin differs from toolchain manifest' >&2; exit 1; }
requested_noir=${NATIVE_NOIR_EXECUTE:-${NOIR_EXECUTE:-}}
noir=/usr/src/labs-aztec-toolchain/bin/noir-execute
if [[ -n $requested_noir ]]; then
  if [[ $requested_noir != */* ]]; then requested_noir=$(command -v "$requested_noir") || { printf '%s\n' 'Explicit native noir-execute is missing' >&2; exit 1; }; fi
  requested_noir=$(realpath -e -- "$requested_noir") || { printf '%s\n' 'Explicit native noir-execute is missing' >&2; exit 1; }
  [[ $(sha256sum -- "$requested_noir" | cut -d' ' -f1) == "$noir_pin" ]] || { printf '%s\n' 'Explicit native noir-execute SHA-256 mismatch' >&2; exit 1; }
  mounts+=(--mount "type=bind,src=$requested_noir,dst=/run/native-proof-noir,readonly")
  noir=/run/native-proof-noir
fi
requested_node=${NATIVE_ACTOR_NODE:-$(command -v node || :)}
[[ -n $requested_node ]] || { printf '%s\n' 'Package-owned Node v24.15.0 is missing' >&2; exit 1; }
requested_node=$(realpath -e -- "$requested_node")
[[ -f $requested_node && -x $requested_node ]] || { printf '%s\n' 'Native proof Node must be executable' >&2; exit 1; }
if [[ $native_arch == arm64 ]]; then
  [[ $(sha256sum -- "$requested_node" | cut -d' ' -f1) == d0b9f94a9771bba3c30a54f0aee622fa0bee37be684cc1df6da2d3448606d98d ]] || { printf '%s\n' 'ARM64 native proof Node SHA-256 mismatch' >&2; exit 1; }
fi
[[ $("$requested_node" --version) == v24.15.0 ]] || { printf '%s\n' 'Native proof Node must be v24.15.0' >&2; exit 1; }
mounts+=(--mount "type=bind,src=$requested_node,dst=/run/node,readonly")
requested_bb=${NATIVE_BB:-${BB:-${BB_BINARY_PATH:-${AZTEC_DOCKER_BB:-}}}}
if [[ -z $requested_bb ]]; then requested_bb=$aztec_dir/node_modules/@aztec-foundation/bb.js/build/$bb_platform/bb; fi
if [[ $requested_bb != */* ]]; then requested_bb=$(command -v "$requested_bb") || { printf '%s\n' 'Explicit native bb is missing' >&2; exit 1; }; fi
requested_bb=$(realpath -e -- "$requested_bb") || { printf '%s\n' 'Native bb is missing' >&2; exit 1; }
[[ $(sha256sum -- "$requested_bb" | cut -d' ' -f1) == "$bb_pin" ]] || { printf '%s\n' 'Native bb SHA-256 mismatch' >&2; exit 1; }
mounts+=(--mount "type=bind,src=$requested_bb,dst=/run/native-proof-bb,readonly")
bb=/run/native-proof-bb
proof_env=()
for name in RUN_ID AZTEC_FEE_PAYMENT_MODE TX_MEASUREMENT TX_MEASUREMENT_OUT TX_MEASUREMENT_SCENARIO_ID TX_MEASUREMENT_ATTEMPT_ID TX_MEASUREMENT_LEASE_ID TX_MEASUREMENT_PXE_HOST TX_MEASUREMENT_GAS_SIM TX_MEASUREMENT_SIM_TIMEOUT_MS AZTEC_CIRCUIT_TARGET_DIR AZTEC_VK_WHITELIST_PATH JETSON_PROOF_BACKEND JETSON_PROOF_THREADS; do
  [[ -v $name ]] && proof_env+=(--env "$name")
done
exec docker run --rm --interactive --platform "$actor_platform" --network none --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" --workdir "$work_dir" "${mounts[@]}" \
  --env "PATH=/run:/opt/foundry/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" --env LD_PRELOAD= \
  --env "NODE_OPTIONS=--import=$script_dir/lib/disable_wasm.mjs" \
  --env "NOIR_EXECUTE=$noir" --env "NATIVE_NOIR_EXECUTE=$noir" \
  --env "BB=$bb" --env "BB_BINARY_PATH=$bb" --env "NATIVE_BB=$bb" --env CRS_PATH=/run/native-proof-crs \
  "${proof_env[@]}" --entrypoint node "$image" "$@"

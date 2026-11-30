#!/usr/bin/env bash
# Compile three unsigned ARM test ELFs using only public synthetic input keys.
# Never invoke TA signing, device access, installation or commissioning.
set -euo pipefail
: "${TA_DEV_KIT_DIR:?OP-TEE export kit required}"
: "${PRC_SCENE_DIR:?Pinned published PRC scene checkout required}"
: "${CROSS_COMPILE:?ARM compiler prefix required}"
python=${PRC_TEST_PYTHON:-python3}
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../../../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/lease-arm-build.XXXXXXXX")
cd "$root"
"$python" - "$work" <<'PY'
from pathlib import Path
import sys
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
# Publicly disclosed test-only scalars; never production secret inputs.
for scalar,name in ((71,'evidence'),(72,'command')):
    key=ec.derive_private_key(scalar,ec.SECP256R1()).public_key()
    (Path(sys.argv[1])/(name+'.der')).write_bytes(key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))
PY
"$python" -B -m runtime.prc.lease_policy --scene "$PRC_SCENE_DIR" \
  --controller-public-der "$work/evidence.der" --command-public-der "$work/command.der" --output "$work/policy"
uuid=877663a7-e7d8-4e3d-82f9-0c1b078f3075
for mode in production key-commission state-commission; do
  extra=("PRC_POLICY_DIR=$work/policy")
  case $mode in
    key-commission) extra+=(PRC_KEY_COMMISSION_PROFILE=1);;
    state-commission) extra+=(PRC_STATE_COMMISSION_PROFILE=1);;
  esac
  make -C runtime/cell/tee/ta "$work/$mode/$uuid.elf" "O=$work/$mode" \
    "TA_DEV_KIT_DIR=$TA_DEV_KIT_DIR" "CROSS_COMPILE=$CROSS_COMPILE" \
    TA_SIGN_KEY=/nonexistent/unsigned-only SIGN_ENC=false -j2 "${extra[@]}"
  # The SDK compiles this object separately: inspecting dispatcher flags or
  # preprocessing our header alone would miss a broken profile propagation.
  "${CROSS_COMPILE}objcopy" --dump-section ".ta_head=$work/$mode/ta-head.bin" \
    "$work/$mode/user_ta_header.o"
  "$python" - "$mode" "$work/$mode/ta-head.bin" <<'PYFLAGS'
import struct, sys
from pathlib import Path
mode = sys.argv[1]
observed = struct.unpack_from('<I', Path(sys.argv[2]).read_bytes(), 20)[0]
expected = {'production': 0x14, 'key-commission': 0x04,
            'state-commission': 0x04}[mode]
if observed != expected:
    raise SystemExit(f'{mode}: actual TA flags {observed:#x}, expected {expected:#x}')
print(f'COMPILED_TA_FLAGS_OK {mode} {observed:#x}')
PYFLAGS
done
for args in 'PRC_KEY_COMMISSION_PROFILE=1 PRC_STATE_COMMISSION_PROFILE=1' \
  'PRC_KEY_COMMISSION_PROFILE=2' 'PRC_INTEGRATED_PROFILE=0' 'PRC_LAB_MODE=commission'; do
  # These static words are only build flags, with no untrusted shell input.
  read -r -a flags <<< "$args"
  if make -n -C runtime/cell/tee/ta "TA_DEV_KIT_DIR=$TA_DEV_KIT_DIR" "PRC_POLICY_DIR=$work/policy" "${flags[@]}" >/dev/null 2>&1; then
    printf 'FAIL: conflicting build flags accepted: %s\n' "$args" >&2; exit 1
  fi
done
if make -n -C runtime/cell/tee/ta "TA_DEV_KIT_DIR=$TA_DEV_KIT_DIR" >/dev/null 2>&1; then
  printf 'FAIL: build without PRC_POLICY_DIR accepted\n' >&2; exit 1
fi
printf 'Synthetic public policy and unsigned ELF hashes:\n'
sha256sum "$work"/*.der "$work/policy/prc_policy.h" "$work/policy/policy.json" "$work"/*/"$uuid.elf"
printf 'SDK and compiler input hashes:\n'
sha256sum "$TA_DEV_KIT_DIR/include/tee_internal_api.h" "$TA_DEV_KIT_DIR/mk/ta_dev_kit.mk" "${CROSS_COMPILE}gcc"
printf 'Retained build directory: %s\n' "$work"

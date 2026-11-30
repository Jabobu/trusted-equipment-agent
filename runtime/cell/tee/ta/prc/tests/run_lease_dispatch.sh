#!/usr/bin/env bash
# Disposable host-only emulator; no production TA signing or hardware access.
set -euo pipefail
: "${TA_DEV_KIT_DIR:?OP-TEE export kit required}"
: "${PRC_SCENE_DIR:?Pinned published PRC scene checkout required}"
python=${PRC_TEST_PYTHON:-python3}
openssl_include=${OPENSSL_INCLUDE_DIR:-/home/linuxbrew/.linuxbrew/include}
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../../../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/lease-dispatch.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$root"
"$python" - "$work" <<'PY'
from pathlib import Path
import sys
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
for scalar,name in ((71,'evidence'),(72,'command')):
    key=ec.derive_private_key(scalar,ec.SECP256R1()).public_key()
    (Path(sys.argv[1])/(name+'.der')).write_bytes(key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))
PY
"$python" -B -m runtime.prc.lease_policy --scene "$PRC_SCENE_DIR" \
  --controller-public-der "$work/evidence.der" --command-public-der "$work/command.der" --output "$work/policy"
# One emulated image per build profile, from the same sources as sub.mk
# (attest.c needs the attestation PTA and is left out).
build_image() {
  local output=$1; shift
  cc -shared -fPIC -std=c11 -O0 -g -Wno-deprecated-declarations -Wl,-Bsymbolic "$@" \
    -I"$work/policy" -Iruntime/cell/tee/ta/prc/include -Iruntime/cell/tee/ta/include \
    -I"$openssl_include" -idirafter "$TA_DEV_KIT_DIR/include" \
    runtime/cell/tee/ta/lease_execution_ta.c runtime/cell/tee/ta/receipt.c runtime/cell/tee/ta/crypto.c \
    runtime/cell/tee/ta/salt.c runtime/cell/tee/ta/poseidon2_bn254.c \
    runtime/cell/tee/ta/prc/prc_ta.c runtime/cell/tee/ta/prc/prc_cbor.c runtime/cell/tee/ta/prc/prc_crypto.c \
    runtime/cell/tee/ta/prc/prc_state.c runtime/cell/tee/ta/prc/prc_lease_auth.c \
    runtime/cell/tee/ta/prc/prc_lease_binding.c runtime/cell/tee/ta/prc/prc_lease_session.c \
    runtime/cell/tee/ta/prc/tests/lease_tee_emulator.c -Wl,-l:libcrypto.so.3 -o "$output"
}
build_image "$work/ta.so"
build_image "$work/key-commission.so" -DPRC_KEY_COMMISSION_PROFILE
build_image "$work/state-commission.so" -DPRC_STATE_COMMISSION_PROFILE
PRC_POLICY_DIR="$work/policy" PRC_EMULATOR_SO="$work/ta.so" "$python" runtime/cell/tee/ta/prc/tests/test_lease_dispatch.py
# Blank device: key-commission, then state-commission, then production.
PRC_POLICY_DIR="$work/policy" PRC_EMULATOR_SO="$work/ta.so" \
  PRC_KEY_COMMISSION_SO="$work/key-commission.so" PRC_STATE_COMMISSION_SO="$work/state-commission.so" \
  "$python" runtime/cell/tee/ta/prc/tests/test_commission_dispatch.py

# Optional independent full actor trace over real loopback TLS. Chain import and
# OPEN observations remain labelled fixtures; all TA and client checks are real.
if [[ ${PRC_LEASE_ACTOR_TLS_TEST:-0} == 1 ]]; then
  PRC_POLICY_DIR="$work/policy" PRC_EMULATOR_SO="$work/ta.so" "$python" runtime/cell/tee/ta/prc/tests/lease_actor_tls.py
fi

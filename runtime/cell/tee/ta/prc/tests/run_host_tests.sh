#!/usr/bin/env bash
# Synthetic tests exercise the Lease Execution TA's parser/state/key/dispatch
# logic as built for the device, with mocked storage, not real OP-TEE.
set -euo pipefail
: "${TA_DEV_KIT_DIR:?Set TA_DEV_KIT_DIR to an OP-TEE export kit}"
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
ta=$(cd -- "$root/.." && pwd)
out=$(mktemp -d "${TMPDIR:-/tmp}/prc-host-tests.XXXXXXXX")
trap 'rm -rf -- "$out"' EXIT
cc=${CC:-cc}
common=(-std=c11 -O2 -Wall -Wextra -Werror -DPRC_TEST_ONLY_POLICY -I"$root/include" -I"$root/tests/policy"
        -I"$ta/include" -I"$TA_DEV_KIT_DIR/include")
"$cc" -std=c11 -O2 -Wall -Wextra -Werror -I"$root/include" "$root/prc_cbor.c" "$root/tests/test_cbor.c" -o "$out/cbor"
"$out/cbor"
"$cc" "${common[@]}" "$root/prc_state.c" "$root/tests/test_state.c" -o "$out/state"
"$out/state"
# Key creation exists only in the key-commissioning image.
"$cc" "${common[@]}" -DPRC_KEY_COMMISSION_PROFILE -ffunction-sections -fdata-sections -Wl,--gc-sections \
  "$root/prc_crypto.c" "$root/tests/test_key.c" -o "$out/key"
"$out/key"
mkdir -p "$out/production-policy"
cat > "$out/production-policy/prc_policy.h" <<'POLICY'
#include <stdint.h>
static const uint8_t PRC_POLICY_COMMAND_XY[64] = {
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1
};
POLICY
"$cc" -std=c11 -O2 -Wall -Wextra -Werror \
  -I"$out/production-policy" -I"$root/include" -I"$TA_DEV_KIT_DIR/include" \
  -ffunction-sections -fdata-sections -Wl,--gc-sections "$root/prc_crypto.c" "$root/tests/test_integrated_key.c" -o "$out/production-key"
"$out/production-key"
"$cc" "${common[@]}" -ffunction-sections -fdata-sections -Wl,--gc-sections \
  "$root/prc_ta.c" "$root/prc_cbor.c" "$root/prc_state.c" "$root/tests/test_policy_state.c" -o "$out/policy-state"
"$out/policy-state"
mkdir -p "$out/mutated"
for bound in COMMAND REPORT CONTEXT; do
  cp "$root/include/prc_ta.h" "$out/mutated/prc_ta.h"
  sed -i "s/^#define PRC_${bound}_MAX [0-9]*u$/#define PRC_${bound}_MAX 1u/" "$out/mutated/prc_ta.h"
  if "$cc" -I"$out/mutated" "${common[@]}" -c "$root/prc_ta.c" -o "$out/mutated.o" 2>"$out/mutated.log"; then
    printf 'FAIL: mismatched %s limit compiled\n' "$bound" >&2; exit 1
  fi
  grep -q 'policy bound mismatch' "$out/mutated.log" || { cat "$out/mutated.log" >&2; exit 1; }
done
# Receipt-key and salt creation are compiled only into the key-commission image.
creators='crypto_commission_receipt_key crypto_receipt_key_require_absent salt_commission salt_require_absent'
for profile in production key-commission state-commission; do
  flags=()
  case $profile in
    key-commission) flags=(-DPRC_KEY_COMMISSION_PROFILE);;
    state-commission) flags=(-DPRC_STATE_COMMISSION_PROFILE);;
  esac
  for unit in crypto salt; do
    "$cc" -std=c11 -O2 -Wall -Wextra -Werror "${flags[@]}" -I"$ta/include" -I"$TA_DEV_KIT_DIR/include" \
      -c "$ta/$unit.c" -o "$out/$profile-$unit.o"
  done
  defined=$(nm --defined-only "$out/$profile-crypto.o" "$out/$profile-salt.o" | awk '{print $3}')
  for symbol in $creators; do
    if grep -qx "$symbol" <<<"$defined"; then found=1; else found=0; fi
    if [[ $profile == key-commission && $found == 0 || $profile != key-commission && $found == 1 ]]; then
      printf 'FAIL: %s in the %s image: defined=%s\n' "$symbol" "$profile" "$found" >&2; exit 1
    fi
  done
done
printf 'PASS: bounded CBOR, fail-closed state/key, policy-state rejection and policy-bound build rejection (mocked storage); receipt-key and salt creation only in the key-commission image\n'

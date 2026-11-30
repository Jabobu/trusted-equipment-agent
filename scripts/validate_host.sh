#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"
PYTHON=${PYTHON:-python3}
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$repo"
# Portable protocol and source tests only; no device or ROS calls.
# The device-registration VK checks read the generated inputs (aztec/README.md)
# and use the locked bb, or DEVICE_REG_VK_BB if set.
for required in aztec/circuit/target/device_reg.json aztec/data/device_reg_vk_public.json; do
 [[ -f "$required" ]] || { echo "Missing generated input: $required (see aztec/README.md)" >&2; exit 2; }
done
"$PYTHON" scripts/validate_surface.py
"$PYTHON" -m pytest -q -p no:cacheprovider \
 protocol/opening protocol/receipts protocol/abort protocol/setup tests/source_guards

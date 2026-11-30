#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"
PYTHON=${PYTHON:-python3}
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$repo"
: "${PRC_SCENE_DIR:?Set PRC_SCENE_DIR to the approved clean scene checkout}"
: "${PRC_TEST_MANIFEST:?Set PRC_TEST_MANIFEST to the independently approved release manifest}"
[[ -d "$PRC_SCENE_DIR" && -f "$PRC_TEST_MANIFEST" ]] || { echo 'Scene/manifest path missing' >&2; exit 2; }
export PRC_SCENE_DIR PRC_TEST_MANIFEST
# Required PRC prerequisites are checked before any suite; no silent skip.
./scripts/validate_host.sh
./scripts/validate_prc.sh

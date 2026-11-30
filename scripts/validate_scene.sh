#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"
PYTHON=${PYTHON:-python3}
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$repo"
: "${PRC_SCENE_DIR:?Set PRC_SCENE_DIR to the approved scene checkout}"
: "${PRC_TEST_MANIFEST:?Set PRC_TEST_MANIFEST to the independently approved release manifest}"
"$PYTHON" -B -m runtime.prc.setup --scene "$PRC_SCENE_DIR" --manifest "$PRC_TEST_MANIFEST" --source-only
[[ -x "$PRC_SCENE_DIR/tools/validate_host.sh" ]] || { echo 'Scene host validator missing' >&2; exit 2; }
# This delegates scene unit tests only; Isaac/ROS/hardware remain separate.
validation_cache=$(mktemp -d "${TMPDIR:-/tmp}/prc-scene-import-cache.XXXXXX")
trap 'rm -rf -- "$validation_cache"' EXIT
# Never execute a retained pyc or an ambient pytest plugin while delegating.
export PYTHONPYCACHEPREFIX="$validation_cache" PYTEST_DISABLE_PLUGIN_AUTOLOAD=1
unset PYTEST_ADDOPTS PYTEST_PLUGINS
"$PRC_SCENE_DIR/tools/validate_host.sh"

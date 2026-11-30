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
# Host cryptographic/parser/contract tests, using disposable synthetic keys.
"$PYTHON" -B - <<'PYTEST'
import sys, unittest
suite = unittest.defaultTestLoader.discover('runtime/prc', pattern='test_*.py', top_level_dir='.')
result = unittest.TextTestRunner(verbosity=2).run(suite)
if result.testsRun == 0 or result.skipped:
    raise SystemExit('PRC validation incomplete: zero tests or skipped required tests')
raise SystemExit(0 if result.wasSuccessful() else 1)
PYTEST

#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"
PYTHON=${PYTHON:-python3}
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$repo"
# pytest.ini selects the host-only tests from the retained source.
"$PYTHON" -B scripts/validate_surface.py
"$PYTHON" -m pytest -q -p no:cacheprovider

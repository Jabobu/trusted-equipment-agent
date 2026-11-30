#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${LOCAL_V6_STACK_PYTHON:-python3}" "$SCRIPT_DIR/local_v6_persistent_stack.py" "$@"

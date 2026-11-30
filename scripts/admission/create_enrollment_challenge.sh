#!/usr/bin/env bash
set -euo pipefail

umask 077

OUT_DIR=""

usage() {
  cat <<'EOF'
Usage:
  create_enrollment_challenge.sh --out-dir PATH

Creates one offline-authority enrollment challenge request in a fresh private
directory. The challenge is never printed; only the request path and SHA-256
are reported. Transfer the mode-0600 request confidentially to the Cell.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir) OUT_DIR="${2:?missing --out-dir value}"; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$OUT_DIR" ]] || { echo "--out-dir is required" >&2; exit 2; }
[[ "$OUT_DIR" == /* ]] || { echo "--out-dir must be absolute" >&2; exit 2; }
[[ ! -e "$OUT_DIR" && ! -L "$OUT_DIR" ]] || {
  echo "--out-dir must be fresh and absent" >&2; exit 1;
}
command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }

SESSION_ID="$(openssl rand -hex 16)"
ZERO_CHALLENGE="$(printf '00%.0s' {1..32})"
while :; do
  CHALLENGE="$(openssl rand -hex 32)"
  [[ "$CHALLENGE" != "$ZERO_CHALLENGE" ]] && break
done
[[ "$SESSION_ID" =~ ^[0-9a-f]{32}$ && "$CHALLENGE" =~ ^[0-9a-f]{64}$ ]] || {
  echo "failed to create enrollment session material" >&2; exit 1;
}

install -d -m 0700 "$OUT_DIR"
REQUEST_PATH="$OUT_DIR/enrollment_challenge_request.json"
SESSION_ID="$SESSION_ID" CHALLENGE="$CHALLENGE" REQUEST_PATH="$REQUEST_PATH" python3 - <<'PY'
import json
import os
from pathlib import Path

request = {
    "schema_version": "lab_oem_enrollment_challenge/v1",
    "session_id": os.environ["SESSION_ID"],
    "challenge_hex": os.environ["CHALLENGE"],
}
Path(os.environ["REQUEST_PATH"]).write_text(
    json.dumps(request, indent=2) + "\n",
    encoding="utf-8",
)
PY
chmod 0600 "$REQUEST_PATH"

printf 'LAB_OEM_ENROLLMENT_CHALLENGE_READY\n'
printf 'REQUEST_PATH=%s\n' "$REQUEST_PATH"
printf 'REQUEST_SHA256=%s\n' "$(sha256sum "$REQUEST_PATH" | awk '{print $1}')"
printf 'PRIVATE_VALUES_LOGGED=false\n'

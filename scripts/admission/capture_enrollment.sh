#!/usr/bin/env bash
set -euo pipefail

umask 077

OUT_DIR=""
TEE_HELPER=""
TEE_MODE=""
SUDO_PASSWORD=""
CHALLENGE_REQUEST=""

usage() {
  cat <<'EOF'
Usage:
  capture_enrollment.sh --out-dir PATH --tee-helper PATH \
    --challenge-request PATH MODE

Modes (exactly one is required):
  --no-sudo             Call tee_helper directly.
  --sudo-noninteractive Call sudo -n tee_helper.
  --sudo-stdin          Read one sudo password line from stdin.

Consumes one offline-authority challenge request unchanged and captures one
442-byte enrollment-purpose PlatformAttestationV1 object. Raw ECID is consumed
only inside secure world and is never returned or stored. The output directory
must be fresh, private, absolute, and outside the public Aztec package tree.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir) OUT_DIR="${2:?missing --out-dir value}"; shift 2 ;;
    --tee-helper) TEE_HELPER="${2:?missing --tee-helper value}"; shift 2 ;;
    --challenge-request) CHALLENGE_REQUEST="${2:?missing --challenge-request value}"; shift 2 ;;
    --no-sudo)
      [[ -z "$TEE_MODE" ]] || { echo "exactly one tee-helper mode is required" >&2; exit 2; }
      TEE_MODE="direct"; shift ;;
    --sudo-noninteractive)
      [[ -z "$TEE_MODE" ]] || { echo "exactly one tee-helper mode is required" >&2; exit 2; }
      TEE_MODE="sudo-n"; shift ;;
    --sudo-stdin)
      [[ -z "$TEE_MODE" ]] || { echo "exactly one tee-helper mode is required" >&2; exit 2; }
      TEE_MODE="sudo-stdin"; shift ;;
    --help|-h) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$OUT_DIR" ]] || { echo "--out-dir is required" >&2; exit 2; }
[[ -n "$TEE_HELPER" ]] || { echo "--tee-helper is required" >&2; exit 2; }
[[ -n "$CHALLENGE_REQUEST" ]] || { echo "--challenge-request is required" >&2; exit 2; }
[[ -n "$TEE_MODE" ]] || { echo "exactly one tee-helper mode is required" >&2; exit 2; }
[[ "$OUT_DIR" == /* ]] || { echo "--out-dir must be absolute" >&2; exit 2; }
[[ "$TEE_HELPER" == /* ]] || { echo "--tee-helper must be absolute" >&2; exit 2; }
[[ "$CHALLENGE_REQUEST" == /* ]] || { echo "--challenge-request must be absolute" >&2; exit 2; }
case "$OUT_DIR" in
  /opt/manufacturing-cell/aztec|/opt/manufacturing-cell/aztec/*)
    echo "--out-dir must be outside the public Aztec package tree" >&2; exit 2 ;;
esac
[[ ! -e "$OUT_DIR" && ! -L "$OUT_DIR" ]] || {
  echo "--out-dir must be fresh and absent" >&2; exit 1;
}
[[ -f "$TEE_HELPER" && -x "$TEE_HELPER" && ! -L "$TEE_HELPER" ]] || {
  echo "--tee-helper must be a regular executable non-symlink file" >&2; exit 1;
}
[[ -f "$CHALLENGE_REQUEST" && ! -L "$CHALLENGE_REQUEST" ]] || {
  echo "--challenge-request must be a regular non-symlink file" >&2; exit 1;
}
[[ "$(stat -c '%a' "$CHALLENGE_REQUEST")" == "600" ]] || {
  echo "--challenge-request mode must be 0600" >&2; exit 1;
}
[[ "$(stat -c '%u' "$CHALLENGE_REQUEST")" == "$(id -u)" ]] || {
  echo "--challenge-request must be owned by the capture actor" >&2; exit 1;
}
command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }

if [[ "$TEE_MODE" == "sudo-stdin" ]]; then
  IFS= read -r SUDO_PASSWORD
  [[ -n "$SUDO_PASSWORD" ]] || { echo "sudo password input is empty" >&2; exit 1; }
fi

run_tee_helper_hex() {
  local output
  case "$TEE_MODE" in
    direct) output="$("$TEE_HELPER" "$@" | tr -d '[:space:]')" ;;
    sudo-n) output="$(sudo -n "$TEE_HELPER" "$@" | tr -d '[:space:]')" ;;
    sudo-stdin)
      output="$(printf '%s\n' "$SUDO_PASSWORD" | sudo -S -p '' "$TEE_HELPER" "$@" | tr -d '[:space:]')" ;;
  esac
  printf '%s\n' "$output"
}

mapfile -t REQUEST_FIELDS < <(CHALLENGE_REQUEST="$CHALLENGE_REQUEST" python3 - <<'PY'
import json
import os
from pathlib import Path

request = json.loads(Path(os.environ["CHALLENGE_REQUEST"]).read_text(encoding="utf-8"))
if set(request) != {"schema_version", "session_id", "challenge_hex"}:
    raise SystemExit("challenge request contains unknown or missing fields")
if request["schema_version"] != "lab_oem_enrollment_challenge/v1":
    raise SystemExit("challenge request schema mismatch")
session = request["session_id"]
challenge = request["challenge_hex"]
if not isinstance(session, str) or len(session) != 32 or any(c not in "0123456789abcdef" for c in session):
    raise SystemExit("challenge request session ID must be 16-byte lowercase hex")
if not isinstance(challenge, str) or len(challenge) != 64 or any(c not in "0123456789abcdef" for c in challenge):
    raise SystemExit("challenge request challenge must be 32-byte lowercase hex")
if challenge == "00" * 32:
    raise SystemExit("challenge request challenge must be nonzero")
print(session)
print(challenge)
PY
)
[[ "${#REQUEST_FIELDS[@]}" -eq 2 ]] || { echo "invalid challenge request" >&2; exit 1; }
SESSION_ID="${REQUEST_FIELDS[0]}"
CHALLENGE="${REQUEST_FIELDS[1]}"
EVIDENCE="$(run_tee_helper_hex attest enrollment "$CHALLENGE")"
[[ "$EVIDENCE" =~ ^[0-9a-f]{884}$ ]] || {
  echo "tee_helper returned malformed 442-byte atomic evidence" >&2; exit 1;
}

install -d -m 0700 "$OUT_DIR"
CAPTURE_PATH="$OUT_DIR/atomic_enrollment_capture.json"
SESSION_ID="$SESSION_ID" CHALLENGE="$CHALLENGE" EVIDENCE="$EVIDENCE" CAPTURE_PATH="$CAPTURE_PATH" python3 - <<'PY'
import json
import os
from pathlib import Path

capture = {
    "schema_version": "lab_oem_atomic_enrollment_capture/v1",
    "source": "jetson-local-atomic-enrollment-v1",
    "session_id": os.environ["SESSION_ID"],
    "challenge_hex": os.environ["CHALLENGE"],
    "evidence_hex": os.environ["EVIDENCE"],
}
Path(os.environ["CAPTURE_PATH"]).write_text(
    json.dumps(capture, indent=2) + "\n",
    encoding="utf-8",
)
PY
chmod 0600 "$CAPTURE_PATH"

printf 'LAB_OEM_ENROLLMENT_CAPTURE_READY\n'
printf 'OUTPUT_DIR=%s\n' "$OUT_DIR"
printf 'ATTESTATION_CAPTURE=%s\n' "$CAPTURE_PATH"
printf 'ATTESTATION_CAPTURE_SHA256=%s\n' "$(sha256sum "$CAPTURE_PATH" | awk '{print $1}')"
printf 'ATTESTATION_PROFILE=platform_attestation_v1\n'
printf 'PRIVATE_VALUES_LOGGED=false\n'

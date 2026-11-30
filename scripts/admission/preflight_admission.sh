#!/bin/sh
set -eu

usage()
{
	cat >&2 <<'EOF'
Usage:
  preflight_admission.sh --external-root PATH --output-root PATH \
    --challenge-sha256 HEX --capture-sha256 HEX \
    --policy-sha256 HEX --provenance-sha256 HEX

Read-only preflight for a separately approved recoverable offline D3
ceremony. It validates accepted input hashes and the private output root. It
creates no transaction, authority material, credential, witness, manifest,
or replay record. Run the TypeScript read-only inspector after this preflight
to classify any existing deterministic ceremony or transaction directory.
EOF
}

fail()
{
	echo "LAB_OEM_D3_PREFLIGHT_FAILED: $*" >&2
	exit 1
}

external_root=
output_root=
challenge_sha256=
capture_sha256=
policy_sha256=
provenance_sha256=

while [ "$#" -gt 0 ]; do
	case "$1" in
	--external-root) external_root=${2-}; shift 2 ;;
	--output-root) output_root=${2-}; shift 2 ;;
	--challenge-sha256) challenge_sha256=${2-}; shift 2 ;;
	--capture-sha256) capture_sha256=${2-}; shift 2 ;;
	--policy-sha256) policy_sha256=${2-}; shift 2 ;;
	--provenance-sha256) provenance_sha256=${2-}; shift 2 ;;
	-h|--help) usage; exit 0 ;;
	*) usage; fail "unknown or incomplete argument: $1" ;;
	esac
done

[ -n "$external_root" ] || fail "--external-root is required"
[ -n "$output_root" ] || fail "--output-root is required"
for path in "$external_root" "$output_root"; do
	case "$path" in
	/*) ;;
	*) fail "external and output roots must be absolute" ;;
	esac
done

for digest in "$challenge_sha256" "$capture_sha256" "$policy_sha256" \
	"$provenance_sha256"; do
	case "$digest" in
	*[!0-9a-f]*|'') fail "all expected SHA-256 values must be lowercase hex" ;;
	esac
	[ "${#digest}" -eq 64 ] || fail "all expected SHA-256 values must be 32 bytes"
done

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
root=$(readlink -f -- "$external_root")
ceremonies=$(readlink -f -- "$output_root")
[ "$root" = "$external_root" ] || fail "external root must be canonical and non-symlinked"
[ "$ceremonies" = "$output_root" ] || fail "output root must be canonical and non-symlinked"
case "$root/" in
/tmp/*) fail "durable D3 input root must not be under /tmp" ;;
"$repo_root"/*) fail "D3 input root must be outside the repository" ;;
esac
case "$ceremonies/" in
/tmp/*) fail "durable D3 output root must not be under /tmp" ;;
"$repo_root"/*) fail "D3 output root must be outside the repository" ;;
esac

actor_uid=$(id -u)

require_dir()
{
	path=$1
	label=$2
	[ ! -L "$path" ] || fail "$label must not be a symlink"
	[ -d "$path" ] || fail "$label must be an existing directory"
	[ "$(stat -c '%u' -- "$path")" = "$actor_uid" ] || \
		fail "$label must be owned by the ceremony actor"
	[ "$(stat -c '%a' -- "$path")" = 700 ] || fail "$label mode must be 0700"
}

require_file()
{
	path=$1
	mode=$2
	expected=$3
	label=$4
	[ ! -L "$path" ] || fail "$label must not be a symlink"
	[ -f "$path" ] || fail "$label must be an existing regular file"
	[ "$(stat -c '%u' -- "$path")" = "$actor_uid" ] || \
		fail "$label must be owned by the ceremony actor"
	[ "$(stat -c '%a' -- "$path")" = "$mode" ] || fail "$label mode must be 0$mode"
	actual=$(sha256sum -- "$path" | awk '{print $1}')
	[ "$actual" = "$expected" ] || fail "$label SHA-256 mismatch"
}

challenge="$root/challenge/enrollment_challenge_request.json"
capture="$root/enrollment/atomic_enrollment_capture.json"
policy="$root/policy/lab_oem_enrollment_policy.v1.json"
provenance="$root/policy/lab_oem_enrollment_policy_provenance.v1.json"

for directory in "$root" "$root/challenge" "$root/enrollment" "$root/policy" \
	"$ceremonies"; do
	require_dir "$directory" "$directory"
done

require_file "$challenge" 600 "$challenge_sha256" "challenge request"
require_file "$capture" 600 "$capture_sha256" "atomic enrollment capture"
require_file "$policy" 644 "$policy_sha256" "accepted enrollment policy"
require_file "$provenance" 600 "$provenance_sha256" "accepted policy provenance"

entry_count=$(find "$ceremonies" -mindepth 1 -maxdepth 1 -printf '.' | wc -c | tr -d '[:space:]')
[ "$entry_count" -eq 0 ] || \
	fail "ceremony output root must be exactly empty before initial D3"
echo "LAB_OEM_D3_PREFLIGHT_INPUTS_VALID"
echo "CHALLENGE_REQUEST_SHA256=$challenge_sha256"
echo "CAPTURE_SHA256=$capture_sha256"
echo "POLICY_SHA256=$policy_sha256"
echo "PROVENANCE_SHA256=$provenance_sha256"
echo "OUTPUT_ROOT_ENTRY_COUNT=$entry_count"
echo "READ_ONLY_INSPECTOR_REQUIRED=true"
echo "AUTHORITY_MATERIAL_CREATED=false"
echo "TRANSACTION_CREATED=false"
echo "PRIVATE_VALUES_LOGGED=false"

#!/bin/bash
# Template for generate-install-ta.py; never run this unrendered template.
# Generated one-shot installation consumes the exact reviewed archive on stdin.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
readonly stage='@@stage_dir@@'
readonly expected_host='@@hostname@@'
readonly transaction_id='@@transaction_id@@'
readonly dir="$stage/$transaction_id"
readonly loader=/usr/lib/optee_armtz
readonly uuid=877663a7-e7d8-4e3d-82f9-0c1b078f3075
readonly boot='@@boot_id@@'
readonly old='@@old_ta_sha256@@'
readonly new='@@new_ta_sha256@@'
readonly installer='@@installer_sha256@@'
readonly state_result='@@state_result_sha256@@'
readonly key_identity='@@key_identity_sha256@@'
readonly archive='@@archive_sha256@@'
readonly helper='@@helper_sha256@@'
fail() { echo "STOP: $*; preserve transaction and do not retry automatically" >&2; exit 1; }
case "$boot" in @@*) fail 'unrendered install template' ;; esac
[ "$(id -u)" = 0 ] && [ "$(hostname)" = "$expected_host" ] || fail 'wrong host or user'
[ "$(stat -c '%U:%G:%a' "$stage")" = root:root:700 ] || fail 'unsafe stage'
[ "$(cat /proc/sys/kernel/random/boot_id)" = "$boot" ] || fail 'unexpected boot'
legacy_enabled=$(systemctl is-enabled manufacturing-coordinator.service 2>/dev/null || true)
case "$legacy_enabled" in ''|masked|not-found) ;; *) fail 'legacy service unmasked' ;; esac
legacy_active=$(systemctl is-active manufacturing-coordinator.service 2>/dev/null || true)
case "$legacy_active" in ''|inactive|unknown) ;; *) fail 'legacy service active' ;; esac
[ ! -e "$loader/aa367178-8779-4966-9a9e-4fca276485c4.ta" ] || fail 'dedicated TA returned'
[ "$(sha256sum "$loader/$uuid.ta" | cut -d' ' -f1)" = "$old" ] || fail 'previous TA mismatch'
[ "$(sha256sum "$stage/installer.py" | cut -d' ' -f1)" = "$installer" ] || fail 'installer mismatch'
[ "$(sha256sum "$stage/state/create.out" | cut -d' ' -f1)" = "$state_result" ] || fail 'state result mismatch'
[ "$(sha256sum "$stage/state/identity.xy" | cut -d' ' -f1)" = "$key_identity" ] || fail 'key identity mismatch'
command -v fuser >/dev/null || fail 'fuser unavailable'
holders=$(fuser /dev/tee0 2>/dev/null) && rc=0 || rc=$?
[ "$rc" = 1 ] && [ -z "$holders" ] || fail 'TEE client or scan error'
[ ! -e "$dir" ] || fail 'production transaction already attempted'
mkdir -m700 "$dir"
cat > "$dir/input.tar"
sync -f "$dir/input.tar"
[ "$(sha256sum "$dir/input.tar" | cut -d' ' -f1)" = "$archive" ] || fail 'archive mismatch'
contents=$(tar -tf "$dir/input.tar") || fail 'archive read failed'
[ "$contents" = "$(printf 'production.ta\ntee_helper')" ] || fail 'unexpected archive entries'
tar -xf "$dir/input.tar" -C "$dir" --no-same-owner --no-same-permissions
[ -f "$dir/production.ta" ] && [ ! -L "$dir/production.ta" ] || fail 'unsafe TA'
[ -f "$dir/tee_helper" ] && [ ! -L "$dir/tee_helper" ] || fail 'unsafe helper'
[ "$(sha256sum "$dir/production.ta" | cut -d' ' -f1)" = "$new" ] || fail 'production TA mismatch'
[ "$(sha256sum "$dir/tee_helper" | cut -d' ' -f1)" = "$helper" ] || fail 'helper mismatch'
chmod 600 "$dir/production.ta"
chmod 700 "$dir/tee_helper"
sync -f "$dir/production.ta"
sync -f "$dir/tee_helper"
sync -f "$dir"
python3 "$stage/installer.py" --action activate --staged-ta "$dir/production.ta" --expected-sha256 "$new" --expected-previous-sha256 "$old" --transaction-id "$transaction_id"
python3 "$stage/installer.py" --action inspect --expected-sha256 "$new" --expected-previous-sha256 "$old" --transaction-id "$transaction_id"
echo 'PRODUCTION_FILE_INSTALLED: no TA invocation; planned reboot and fresh measured enrollment remain required'

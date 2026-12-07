#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../.." && pwd -P)
test_dir=$(mktemp -d "$repo/.s1-lock.XXXXXXXX")
trap 'rm -rf -- "$test_dir"' EXIT

touch "$test_dir/tee0"
cat > "$test_dir/ta_lock_test.c" <<'C'
#include "ta_lock.h"
int main(void) { return ta_lock(); }
C
"${CC:-cc}" -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror \
    "-DTA_LOCK_PATH=\"$test_dir/tee0\"" -I"$repo/runtime/cell/tee/host" \
    "$test_dir/ta_lock_test.c" -o "$test_dir/ta_lock_test"
exec 9>"$test_dir/tee0"
flock -x 9
start=$SECONDS
"$test_dir/ta_lock_test" 2>"$test_dir/timeout.log" &
lock_pid=$!
sleep 1
kill -0 "$lock_pid"
rc=0
wait "$lock_pid" || rc=$?
[[ $rc == 75 && $((SECONDS - start)) -ge 9 && $((SECONDS - start)) -le 15 ]]
[[ $(cat "$test_dir/timeout.log") == 'TA lock timed out after 10 seconds' ]]
"$test_dir/ta_lock_test" &
lock_pid=$!
sleep 1
kill -0 "$lock_pid"
flock -u 9
wait "$lock_pid"
TA_LOCK_PATH="$test_dir/ignored" "$test_dir/ta_lock_test"
printf '%s\n' 'PASS: TA lock waits, times out with exit 75, and succeeds after release'

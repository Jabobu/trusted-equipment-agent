#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../.." && pwd -P)
test_dir=$(mktemp -d "$repo/.s1-lock.XXXXXXXX")
holder_pid=
cleanup() {
    touch "$test_dir/release"
    if [[ -n $holder_pid ]]; then kill "$holder_pid" 2>/dev/null || :; fi
    rm -rf -- "$test_dir"
}
trap cleanup EXIT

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

mkdir -p "$test_dir/bin" "$test_dir/crs" "$test_dir/wallet dir"
printf '%s\n' 'mock native tool' > "$test_dir/tool"
cat > "$test_dir/bin/node" <<'NODE'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
    --version) printf '%s\n' 'v24.15.0' ;;
    -p) sha256sum "$NATIVE_BB" | cut -d' ' -f1 ;;
    --input-type=module) printf 0 ;;
    */native_actor_proxy.mjs)
        touch "$TEST_ACTOR_READY"
        while [[ ! -e $TEST_ACTOR_RELEASE ]]; do sleep 0.05; done
        ;;
    *) printf 'unexpected test node arguments: %s\n' "$*" >&2; exit 1 ;;
esac
NODE
chmod +x "$test_dir/bin/node"
docker() { printf '%s\0' "$@" > "$TEST_DOCKER_ARGS"; }
uname() { if [[ ${1:-} == -m ]]; then printf '%s\n' x86_64; else command uname "$@"; fi; }
export -f docker uname
export PATH="$test_dir/bin:$PATH" NATIVE_ACTOR_NODE="$test_dir/bin/node" NATIVE_NOIR_EXECUTE="$test_dir/tool"
export NATIVE_BB="$test_dir/tool" NATIVE_ACTOR_CRS_DIR="$test_dir/crs" AZTEC_TSX_WORKDIR="$test_dir/wallet dir"
export AZTEC_TSX_EXTERNAL_ROOT="$test_dir" TMPDIR="$repo" TEST_DOCKER_ARGS="$test_dir/docker-args"
export TEST_ACTOR_READY="$test_dir/ready" TEST_ACTOR_RELEASE="$test_dir/release"
export TEST_SCRIPT_DIR="$repo/aztec/scripts" TEST_NATIVE_ACTOR="$test_dir/run_native_actor.sh"
unset ANVIL_RPC_URL
grep -Fq 'start_relay node "$node_url"' "$TEST_SCRIPT_DIR/run_native_actor.sh"
sed -e 's|^script_dir=.*|script_dir=$TEST_SCRIPT_DIR|' \
    -e 's|^start_relay node "$node_url"$|: # The host test does not start a relay.|' \
    "$TEST_SCRIPT_DIR/run_native_actor.sh" > "$TEST_NATIVE_ACTOR"
chmod +x "$TEST_NATIVE_ACTOR"
sed -e 's|^SCRIPT_DIR=.*|SCRIPT_DIR=$TEST_SCRIPT_DIR|' \
    -e 's|exec "$SCRIPT_DIR/run_native_actor.sh"|exec "$TEST_NATIVE_ACTOR"|' \
    "$TEST_SCRIPT_DIR/run_tsx_aztec_runtime.sh" > "$test_dir/run_tsx_aztec_runtime.sh"
wallet_lock="$AZTEC_TSX_WORKDIR/.wallet.lock"

check_command() {
    local expected=$1 i entry=-1
    mapfile -d '' -t captured < "$TEST_DOCKER_ARGS"
    for i in "${!captured[@]}"; do
        if [[ ${captured[i]} == --entrypoint ]]; then entry=$i; break; fi
    done
    (( entry >= 0 ))
    if [[ $expected == locked ]]; then
        [[ ${captured[entry+1]} == /usr/bin/flock && ${captured[entry+3]} == -F && \
           ${captured[entry+4]} == -x && ${captured[entry+5]} == -w && \
           ${captured[entry+6]} == 300 && ${captured[entry+7]} == -- && \
           ${captured[entry+8]} == "$wallet_lock" && ${captured[entry+9]} == node && \
           ${captured[entry+10]} == */native_actor_proxy.mjs ]]
    else
        [[ ${captured[entry+1]} == node && ${captured[entry+3]} == */native_actor_proxy.mjs ]]
    fi
}

bash "$TEST_NATIVE_ACTOR" --node http://test.invalid:8080 -- node actor.js
check_command unlocked
bash "$TEST_NATIVE_ACTOR" --node http://test.invalid:8080 --wallet-lock "$wallet_lock" -- node actor.js
check_command locked
entry=0
while [[ ${captured[entry]} != --entrypoint ]]; do ((entry+=1)); done
(
    "${captured[entry+1]}" "${captured[@]:entry+3}" &
    printf '%s\n' "$!" > "$test_dir/holder.pid"
)
holder_pid=$(cat "$test_dir/holder.pid")
for _ in {1..100}; do [[ -e $TEST_ACTOR_READY ]] && break; sleep 0.05; done
[[ -e $TEST_ACTOR_READY ]]
if flock -n "$wallet_lock" true; then
    printf '%s\n' 'wallet lock was released while the actor was alive' >&2
    exit 1
fi
touch "$TEST_ACTOR_RELEASE"
for _ in {1..100}; do flock -n "$wallet_lock" true && break; sleep 0.05; done
flock -n "$wallet_lock" true
holder_pid=

bash "$test_dir/run_tsx_aztec_runtime.sh" --wallet-lock "$wallet_lock" \
    "$repo/aztec/apps/neutral/coordinator_open_status_provider.ts" --node http://test.invalid:8080
check_command locked
bash "$test_dir/run_tsx_aztec_runtime.sh" --wallet-lock "$wallet_lock" \
    "$repo/aztec/apps/cell/coordinator_channel_initialization.ts" --node http://test.invalid:8080
check_command locked
bash "$test_dir/run_tsx_aztec_runtime.sh" \
    "$repo/aztec/apps/neutral/coordinator_open_status_provider.ts" --node http://test.invalid:8080
check_command unlocked
if bash "$TEST_NATIVE_ACTOR" --node http://test.invalid:8080 --wallet-lock "$test_dir/wrong.lock" -- node actor.js 2>/dev/null; then
    printf '%s\n' 'wallet lock outside the work directory was accepted' >&2
    exit 1
fi
if bash "$test_dir/run_tsx_aztec_runtime.sh" --wallet-lock "$wallet_lock" \
    "$repo/aztec/apps/cell/distributed_cell_opening_package.ts" 2>/dev/null; then
    printf '%s\n' 'wallet lock was silently ignored by a host actor' >&2
    exit 1
fi
printf '%s\n' 'PASS: wallet entrypoint and coordinator flag forwarding; lock survives its launcher'

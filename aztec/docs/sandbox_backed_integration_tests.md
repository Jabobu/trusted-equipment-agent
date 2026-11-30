# Native v6 local-network acceptance

Use a new, disposable chain and fixture wallets. Build the circuit targets and
bindings and generate the registration bundle and VK whitelist as described
in [the build guide](../README.md). Keep those inputs on the actor host.

From the repository root, prepare the public genesis addresses. Set
`LOCAL_V6_STACK_HOST` to the local bridge address reachable by the test
containers. Use the matching Anvil binary and host Node runtime specified
by the stack preflight. The local node must report `realProofs: true`.

```bash
mkdir -p results/native-v6
(cd aztec && scripts/run_tsx_aztec_runtime.sh scripts/bootstrap_native_local.ts --addresses) \
  > results/native-v6/genesis-addresses.json
export LOCAL_V6_GENESIS_ADDRESSES_FILE="$PWD/results/native-v6/genesis-addresses.json"
source lab/infra/server_stack/activate_local_v6.sh
lab/infra/server_stack/local_v6_stack.sh start
lab/infra/server_stack/local_v6_stack.sh status
```

Use the Aztec RPC address from the status report. The normal v6 CLI uses a
WASM wallet to bootstrap its test accounts and selects mock transaction
verification on its default local network. This stack invokes the pinned
local-node implementation with real verification, disables the bundled
wallet setup and funds the public fixture addresses at genesis. Settlement
of rollup epochs on this disposable network uses the upstream local-network
mechanism. Gate B exercises verification of the client transaction proofs.

From `aztec/`, run the account bootstrap through the isolated native actor.
The actor opens its Noir oracle on private loopback and forwards node traffic
through an owner-only Unix socket. The proof check requires a fresh genesis.

```bash
export NOIR_EXECUTE=$(command -v noir-execute)
export AZTEC_NODE_URL="http://${LOCAL_V6_STACK_HOST}:18080"
export NATIVE_PXE_THREADS=4
scripts/run_native_actor.sh --node "$AZTEC_NODE_URL" -- \
  node "$PWD/scripts/bootstrap_native_local.ts" --node '{AZTEC_NODE_URL}' --check-proof
yarn test:chain
```

The source and standalone witness suites run separately on the host using
`yarn test:source`. Set
`OPENING_TEST_PYTHON` to the pinned project Python for the cross-language
checks. The mined registry mirror and privacy assertions run in
`tests/sandbox/device_registry.test.ts`. The older registry indexer scaffold
is a pre-existing skipped case. Preserve test summaries, failed attempts,
artifact identities and the node's transaction-verification setting with
the stage record. To stop the test services while retaining their state,
run `lab/infra/server_stack/local_v6_stack.sh stop` from the repository root.

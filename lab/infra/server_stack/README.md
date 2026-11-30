# Operator-configured local Aztec infrastructure

`local_v6_stack.sh` creates a new, disposable local rollup on startup; the
reproduction procedure and the `aztec_chain` suite use it. It
cannot resume an existing chain: upstream redeploys L1 contracts and resets
node databases when the rollup address changes. The entry point rejects nonempty or unsafe prior data directories before starting; preserve earlier generations and do
not migrate or restart them through that entry point.

The separate `local_v6_persistent_stack.sh` is the guarded persistent v6 chain
that `lab up` resumes (`lab/lease_acceptance/boundaries/chain_stack.py`). It records the L1 deployment and a durable restart journal, pins
the image, native binaries, complete source set, genesis and endpoint settings,
and uses a generation-bound disk blob store. Its pinned Forge wrapper serializes
the initial L1 broadcast once to avoid out-of-order Anvil nonces; it does not
retry a partial or ambiguous deployment. It refuses legacy or dirty
state, mismatched L1 or database identity, concurrent ownership, and automatic
reset. Independent review and isolated restart validation are required before
using it for a funded run. Once reviewed, configure it with the pinned v6
runtime, a new empty state root and explicit physical service address:

```sh
export LOCAL_V6_PERSISTENT_STACK_HOST=<explicit-host-service-IPv4>
export LOCAL_V6_PERSISTENT_STACK_STATE_ROOT=<new-empty-state-root>
export LOCAL_V6_PERSISTENT_NODE_ROOT=<pinned-node-24.15-root>
export LOCAL_V6_GENESIS_ADDRESSES_FILE=<reviewed-public-genesis-list>
lab/infra/server_stack/local_v6_persistent_stack.sh start
lab/infra/server_stack/local_v6_persistent_stack.sh status
lab/infra/server_stack/local_v6_persistent_stack.sh stop
```

The state root is a child of the checkout's `results/runtime`, of `/tmp`, or an
explicitly configured external root (`LOCAL_V6_PERSISTENT_STACK_EXTERNAL_ROOT=1`):
an absolute path without symlinks, never the home directory or a directory
containing the checkout, inside a tree owned and writable only by this user
(the role layout uses `<workstation root>/data/chain/stack`). `lab init-chain`
uses this path for the first start of a new generation and stops it cleanly;
`lab up` only resumes (`lab/lease_acceptance/boundaries/chain_stack.py`).

Each generation records its layout. Existing generations
(`local_v6_persistent_generation/v1`) keep the hash-bound entry point
`local_network_v6_persistent.mjs` and its internal forge mount
`/opt/stage-e-serial-forge`: the node binds those bytes and paths into the
journal `sourceSha`, so neither may change for them. New generations
(`local_v6_persistent_generation/v2`) use `local_network_v6_persistent_node.mjs`,
`/opt/local-v6-serial-forge` and the `local-v6-generation` label. A resume
compares every pin except the host launcher's own implementation hashes, which
stay recorded in the generation.

Use the same pins and configuration to resume after a clean stop. A failed or
interrupted startup/stop can leave a deliberately dirty journal or owner lock;
preserve it and inspect manually rather than deleting it or retrying. Do not
stop Anvil if the guarded node fails to record a clean stop. The local L1
rollup verifier remains a lab mock and epoch settlement is synthetic.

For the active v6 host, select Node 24.15.0 and run
`source lab/infra/server_stack/activate_local_v6.sh` after preparing the exact
locked dependency tree. `dependencies-v6.json` binds the current package/lock,
all package metadata and direct v6 dependencies, and the verifier rejects an
old runtime, changed package metadata, duplicate versions or old runtime scopes.
Native proving assets are checked separately by the mandatory proving preflight.
The exact Docker image also pins its own Node and native BB/NAPI assets.

Generate the public genesis address list with the native bootstrap CLI before
starting the infrastructure; it contains the deterministic local test-account
and SponsoredFPC addresses, not private witnesses or keys:

```sh
cd aztec
bash scripts/run_tsx_aztec_runtime.sh scripts/bootstrap_native_local.ts --addresses > /tmp/v6-addresses.json
cd ..
export LOCAL_V6_STACK_HOST=<explicit-host-service-IPv4>
export LOCAL_V6_GENESIS_ADDRESSES_FILE=/tmp/v6-addresses.json
export LOCAL_V6_STACK_STATE_ROOT=/tmp/lease-v6-fresh-generation
lab/infra/server_stack/local_v6_stack.sh start
lab/infra/server_stack/local_v6_stack.sh status
```

The isolated defaults are Anvil 18545 and node 18080. The node
runs the exact `azteclabs/aztec:6.0.0` image by immutable digest, using
`local_network_v6.mjs` to call the upstream service API with `realProofs: true`
and `testAccounts: false`. The stock v6 local-network CLI discards the
`realProofs` override; setting an environment variable or CLI flag cannot prove
that verification is active. Readiness checks actual `node_getNodeInfo` and
reject `realProofs != true`.

Disabling built-in account bootstrap prevents its default EmbeddedWallet from
running a WASM witness path. The direct entry point prefunds the supplied
addresses at genesis, initializes native BB backends before upstream imports,
and exposes the upstream public RPC schemas. Run the native actor bootstrap
against the ready node to register/deploy funded test accounts and the FPC.
Infrastructure readiness alone is not proof/transaction acceptance. The
upstream local AutomineSequencer's synthetic epoch settlement is distinct from
real transaction proof verification. The upstream local L1 deployment also
uses `realVerifier: false`; no real L1 rollup/epoch proof is claimed here.

Retain each state root and its failures. A changed genesis address list or image
requires a fresh root. See [`docs/INSTALL.md`](../../../docs/INSTALL.md) and [`docs/REPRODUCE.md`](../../../docs/REPRODUCE.md) for current deployment and local-network scope.

The guarded node also disables every WebAssembly module/instance constructor
and compile/instantiate entry point before SDK imports. The pinned upstream
import graph eagerly loads Noir ABI WASM and a P2P noise cipher even when their
execution paths are unused; the local entry point replaces those imports with
exports that reject every call and fixes `p2pEnabled: false`. It supplies no
alternate execution/proof implementation through those hooks. Initial eager
WASM failures were retained as diagnostics; the import-only guarded check then
passed with `NATIVE_V6_NODE_IMPORTS_OK_WASM_DISABLED`.

Node 24's built-in fetch also needs a WASM HTTP parser; the direct entry point
loads the reviewed native HTTP client transport before SDK calls. The canonical
guarded startup and retained predecessor outcomes are recorded in
`integration/native-v6-lifecycle/native-node-startup.json`.

Generation metadata fingerprints `local_network_v6.mjs` and the HTTP transport as well as image and
prefund configuration, and readiness rejects a stale source/configuration.
Changing the node source requires a fresh generation for acceptance. The
historical v6 local-network helper cannot resume prior transaction state; a
matching generation metadata file alone does not prove chain persistence.

## Boundary Rule

The server is infrastructure only. It must not own client, cell, device,
admission, or receipt-signing keys.

The reset boundary is deliberately narrower than the repository: only the
resolved state root may be removed, and it must be a strict child of
`results/runtime` or `/tmp` for tests. An external state root is never reset,
and the persistent launcher has no reset at all. Source, results, credentials, Jetson
state, and the remote server are outside the implementation's mutation
surface.

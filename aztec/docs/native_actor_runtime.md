# Native Aztec v6 actor runtime

Wallet and PXE operations run through `scripts/run_native_actor.sh`. The runner
selects the host's `linux/amd64` or `linux/arm64` image variant from the pinned
multi-architecture image in `native-toolchain.json`, and checks both native
executables against the architecture-specific hashes in that file before
starting the actor. The Noir executable must be installed on the role host;
set `NATIVE_NOIR_EXECUTE` (or `NOIR_EXECUTE`) to its absolute path. The default
bb path is the matching `@aztec-foundation/bb.js` native binary. Set
`NATIVE_PXE_THREADS` to choose the native prover thread count; its default is 1.

The actor uses a private PID namespace and `--network=none`. A host-side Unix
socket forwards to the selected Aztec node; an optional fixed relay forwards
`ANVIL_RPC_URL`. The isolated actor's private oracle RPC is
therefore reachable only inside its own network namespace. The actor starts a
process-wide WebAssembly guard before SDK imports and fails if the node reports
`realProofs` other than true. The prover has no automatic WASM fallback.

For a wallet-based TypeScript actor, use the standard launcher:

```sh
NATIVE_NOIR_EXECUTE=/absolute/path/to/noir-execute \
NATIVE_PXE_THREADS=1 \
AZTEC_TSX_WORKDIR=/absolute/path/to/role-run/aztec_runtime_state \
scripts/run_tsx_aztec_runtime.sh apps/client/distributed_client_prepare.ts \
  --node http://NODE:PORT [other arguments]
```

The launcher passes the actor through the isolated runtime and substitutes a
local proxy for the `--node` URL. The runtime state directory must exist. If it
is named `aztec_runtime_state`, its role-owned run parent is mounted so the
actor can access that run's adjacent artifacts. Set `AZTEC_TSX_EXTERNAL_ROOT`
to a separate canonical, role-owned directory when other run files must be
available; the entire host `/tmp`, the repository parent, and host networking
are not mounted. Explicit external actor input files, including prior-run manifests and proofs,
are mounted individually read-only. Standard input is passed through without a
TTY for the existing coordinator key import. The private registration witness is exposed through its
validated, read-only parent so its 0600 file and 0700 actor-owned or 0711
root-owned directory protections remain visible to the existing validator.

For an isolated command which does not use the TypeScript launcher, use:

```sh
NATIVE_NOIR_EXECUTE=/absolute/path/to/noir-execute \
scripts/run_native_actor.sh --node http://NODE:PORT -- \
  node /absolute/path/to/script.ts --node '{AZTEC_NODE_URL}'
```

The actor replaces the literal `{AZTEC_NODE_URL}` argument with its local node
proxy. An explicitly configured `ANVIL_RPC_URL` is likewise relayed. The runner
rejects unsupported HTTPS relay URLs rather than silently changing their
transport.

The guarded x86-64 local-network bootstrap was exercised with real transaction
proofs, a changed-Chonk rejection, and mined valid transactions. This does not
establish the full lifecycle or a real Jetson campaign. ARM64 binary/image
availability is pinned separately; an on-device actor run remains to be
verified. The pinned local-network helper deploys the L1 rollup with a mock L1
verifier even when the node's transaction RPC verifies real Chonk proofs;
those are different verification boundaries.

Proof-only commands use the same launcher. If the local native module is
unavailable, `run_native_standalone_container.sh` uses the pinned matching
image without network access or a host-wide temporary mount. It mounts the
role-owned run directory and explicitly supplied inputs, with private witness
parent protections preserved. Explicit native binary paths are checked against
the toolchain manifest and fail if missing or mismatched. TA capture and
opening-package creation stay on the role host, where their existing helper
and secure-device access are available.

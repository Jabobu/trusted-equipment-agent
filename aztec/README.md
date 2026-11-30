# Aztec build and tests

This workspace implements device registration, lease opening, receipt-based
settlement, and terminal release. The [root README](../README.md) describes
how to run the complete Client/Cell lifecycle.

## Toolchain and rebuild

Use Aztec and Barretenberg 6.0.0, Noir 1.0.0-rc.3, host Node 24.15.0 and
Yarn 1.22.22. The pinned actor and CLI image contains Node 24.22.1.
[Native toolchain pins](native-toolchain.json) identify the upstream releases,
image, and Linux x86-64 and ARM64 binary checksums. Obtain `nargo` and
`noir-execute` from the matching official [Noir release](https://github.com/noir-lang/noir/releases/tag/v1.0.0-rc.3).
Use the `bb` executable supplied by the locked `@aztec-foundation/bb.js` package.
Each actor keeps its private inputs and generated witness on its own host.

From `aztec/`, with the approved compiler and executor on PATH and a prepared
local Barretenberg CRS directory:

```sh
yarn install --frozen-lockfile
yarn compile:circuit
yarn ccc
yarn ccc:reg
export NOIR_EXECUTE=$(command -v noir-execute)
case "$(uname -m)" in x86_64) bb_arch=amd64-linux ;; aarch64|arm64) bb_arch=arm64-linux ;; *) exit 2 ;; esac
export BB="$PWD/node_modules/@aztec-foundation/bb.js/build/$bb_arch/bb"
yarn vk-tree
python3 ../scripts/generate_device_reg_vk_public.py --bb "$BB"
yarn data:test-bundle
yarn data:open
yarn data:release
yarn data:receipt-only
```

The compiler resolves Aztec.nr and the standard Token from the same tagged
node source tree because Token uses a relative Aztec.nr dependency. The
recursive verifier comes from the protocol/prover repository at the matching
tag. The contract build uses native `bb aztec_process` via the pinned CLI.

The four externally verified statements are ZK UltraHonk with the
`noir-recursive` target. An Aztec private transaction enclosing one of these
statements has a separate Chonk proof. Regenerate contracts, addresses, VKs,
authorization roots and address-bound fixtures together. The commissioned
device bundle has its own exact-hash and admission gates. Compiling locally
creates no commissioning authorization.

## Test suites

From `aztec/`, after building the artifacts:

```sh
yarn test:source
```

Set `OPENING_TEST_PYTHON` to the repository's virtual-environment Python for
the cross-language checks. These suites use local fixtures and mocked chain
interfaces. For transactions against a running sandbox, follow the
[sandbox integration guide](docs/sandbox_backed_integration_tests.md).
[The test index](tests/README.md) explains the suite boundaries.

## Workspace

- `circuit/`: receipt, opening, registration, and terminal-release circuits.
- `contract/` and `registry_contract/`: Aztec contracts.
- `apps/cell/`, `apps/client/`, and `apps/neutral/`: actor entrypoints;
  `package.json` lists their Yarn aliases.
- `apps/admission_authority/`: offline admission authority tooling.
- `scripts/lib/`: shared proof, artifact, and chain verification helpers.

Generated targets, bindings, proofs, wallet/PXE stores, and `data/` outputs
stay local. The committed package manifest requires exact generated hashes;
commissioning a v6 bundle requires a separately reviewed device package.

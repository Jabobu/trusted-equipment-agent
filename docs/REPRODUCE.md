# Reproducing the V1 software and results

This is a single reproduction procedure: **Parts 1–4** require no Jetson or GPU and verify the circuits, contracts, protocol, runtime, TA emulator, and disposable local Aztec network on a Linux x86-64 or ARM64 host with the pinned tools. **Part 5 (optional)** adds a commissioned Jetson Orin Nano and an NVIDIA Isaac Sim workstation to run the full end-to-end lease acceptance campaign. **Both parts use simulated actuation.**

Every machine-specific path lives in one site file outside the checkout; keep test logs and dependency identities with your results.

The eight `.bin` files under `integration/prc-receipt-settlement/abort-replay/` are pre-existing test fixtures generated with synthetic keys. See the [fixture README](../integration/prc-receipt-settlement/abort-replay/README.md) and [SHA-256 inventory](../integration/prc-receipt-settlement/abort-replay/SHA256SUMS).

## 1. Pinned dependencies and acquisition routes

Use a clean Linux x86-64 or ARM64 host for the public build and test tools. Stage downloads and tools outside the source checkout. Keep the upstream release references, integrity checks and installed versions with the build record.

| Component | Acquisition and verification |
| --- | --- |
| Foundry / Anvil | Download the GNU/Linux amd64 or arm64 archive for [Foundry v1.4.1](https://github.com/foundry-rs/foundry/releases/tag/v1.4.1). Verify the archive against its release SHA-256 and Foundry's [build attestation](https://github.com/foundry-rs/foundry/security) before extraction. Put `anvil` on `PATH`, confirm `anvil --version` reports 1.4.1 (commit `cf77460`), and set `chain.anvil_binary` for a persistent lab site. The tested Linux x86-64 Anvil binary SHA-256 is `bffff16e087003cb510e8fcdbc7db644f343e652fb68fe9eaff6d6875e602c73`. |
| Node.js / Yarn | From the [Node v24.15.0 release](https://nodejs.org/dist/v24.15.0/), select `node-v24.15.0-linux-x64.tar.xz` or `node-v24.15.0-linux-arm64.tar.xz`. Verify the signed `SHASUMS256.txt` using the [Node release keys](https://github.com/nodejs/release-keys), then verify the selected archive with `sha256sum`. Add its `bin/` to `PATH`. Verify the [Yarn 1.22.22 release](https://github.com/yarnpkg/yarn/releases/tag/v1.22.22) tarball with its detached signature and the [Yarn signing key](https://classic.yarnpkg.com/en/docs/install), then put its `bin/` on `PATH`. Confirm `node --version` and `yarn --version`. |
| Noir | Download the matching Linux GNU architecture archive from [Noir v1.0.0-rc.3](https://github.com/noir-lang/noir/releases/tag/v1.0.0-rc.3). Check the archive, `nargo` and `noir-execute` SHA-256 values against [the native toolchain pins](../aztec/native-toolchain.json) and put both binaries on `PATH`. The pins also list the source identities of the compiler and circuit dependencies. |
| Aztec and Barretenberg | Install Aztec 6.0.0's native Node packages and the platform-specific `bb` from [the frozen Yarn lock](../aztec/yarn.lock) as in §2. The [native toolchain pins](../aztec/native-toolchain.json) give both binary checksums and the Docker Hub OCI index for the 6.0.0 CLI, node and proof runtime. Pull the appropriate digest-bound platform before compiling. |
| Docker | For the ARM64 cell, download [Docker 29.1.3 static for aarch64](https://download.docker.com/linux/static/stable/aarch64/docker-29.1.3.tgz) and check the extracted CLI SHA-256 against `PINS["bin/docker"]` in [the inventory tool](../runtime/cell/installer/jetson_package_inventory.py). For the Linux workstation, follow Docker's [signed Engine package route](https://docs.docker.com/engine/install/ubuntu/) or use its architecture-matched, independently checksum-verified static release. |
| Python | Put CPython 3.11 or newer (tested: 3.14) first on `PATH` as `python3`. `suites-env setup` (§3) creates its venvs from that interpreter and refuses older versions; some locked wheels have no build for Python 3.10. On the workstation build the host suites and PRC scene venvs with `suites-env setup`, which checks the [suites](../lab/lease_acceptance/environments/suites.lock) and [scene](../lab/lease_acceptance/environments/scene.lock) lock hashes. [Development](../requirements-dev.txt) and [PRC](../requirements-prc.txt) requirements specify versions for lightweight host tests. Install the hash-locked [customer requirements](../requirements-customer.txt) on Linux x86-64 and build with the hash-locked [provider requirements](../requirements-provider.txt) on Linux ARM64 as described in §7. |
| Protected robot controller (PRC) | Clone the published scene at the commit and Git tree in [`controller_dependency`](../integration/prc/dependencies.json). Verify the checkout and the SHA-256 of the pinned files, including the ROS 2 `prc_interfaces` IDL, as in §2. See §9 for the native workstation environment. |
| Host C build tools and OpenSSL headers | `gcc`, `make` and the OpenSSL 3 development headers (for example Debian/Ubuntu `libssl-dev`, giving `OPENSSL_INCLUDE_DIR=/usr/include`) for the `ta_host` and `ta_lease` checks. |
| Jetson build inputs and Isaac Sim | Use §8 for NVIDIA Jetson Linux R36.5, its AArch64 cross-compiler, OP-TEE and TF-A, and the no-hardware TA development kit (`TA_DEV_KIT_DIR`) that the host suites need. Use §9 for Isaac Sim 6.0.0 and ROS 2 Jazzy. |

### Pull the pinned Aztec runtime

Use `linux/amd64` on an x86-64 workstation and `linux/arm64` on an ARM64 host. The Docker pull selects and verifies the child manifest from the pinned OCI index. On ARM64, check that the child advertised by the registry also matches `aztec_image_arm64_manifest` in the [runtime pins](../runtime/cell/installer/jetson_package_runtime.json).

```sh
AZTEC_IMAGE=$(python3 -c 'import json; print(json.load(open("aztec/native-toolchain.json"))["image"])')
docker manifest inspect "$AZTEC_IMAGE"   # review the selected platform's child digest
docker pull --platform linux/amd64 "$AZTEC_IMAGE"  # use linux/arm64 on ARM64
docker image inspect --format '{{.Os}}/{{.Architecture}}' "$AZTEC_IMAGE"
```

Use the scoped daemon socket for the cell pull. Confirm `linux/arm64` on the cell and `linux/amd64` on the x86-64 workstation.

## 2. Clone and rebuild generated inputs

From a clean checkout of this repository, acquire the published scene into a separate directory:

```sh
export PRC_SCENE_DIR=/absolute/prc-scene
git clone https://github.com/Jabobu/protected-robot-controller-sim "$PRC_SCENE_DIR"
git -C "$PRC_SCENE_DIR" checkout --detach def2dfcffed402d544969be35442a4e795e08523
```

Confirm a clean scene worktree and tree `19536bc626df55176aeb98f13d49ce420658424c` with `git status --porcelain` and `git rev-parse 'HEAD^{tree}'` in the scene checkout. Run [`validate_scene.sh`](../scripts/validate_scene.sh) with the locked scene environment from §3 to check the pinned files and scene tests. The ARM64 stager in §6 verifies the Git and file pins before staging any IDL.

### Install the locked `bb` and prepare the CRS before compiling

From `aztec/`, install the dependencies and resolve the platform's executable as in the [Aztec build guide](../aztec/README.md). Keep the pinned Node, Yarn and Noir toolchain on `PATH`.

```sh
cd aztec
yarn install --frozen-lockfile
export NOIR_EXECUTE="$(command -v noir-execute)"
case "$(uname -m)" in
  x86_64) bb_arch=amd64-linux; tool_arch=x64 ;;
  aarch64|arm64) bb_arch=arm64-linux; tool_arch=arm64 ;;
  *) echo "unsupported arch" >&2; exit 2 ;;
esac
export BB="$PWD/node_modules/@aztec-foundation/bb.js/build/$bb_arch/bb"
bb_sha=$(python3 -c 'import json,sys; print(json.load(open("native-toolchain.json"))["linux"][sys.argv[1]]["bb"])' "$tool_arch")
printf '%s  %s
' "$bb_sha" "$BB" | sha256sum -c -
node ../lab/infra/server_stack/verify_local_v6_dependencies.mjs --compact
```

The Barretenberg 6.0.0 build uses the BN254 and Grumpkin files below. Fetch the exact Aztec CRS byte ranges into a new directory outside the checkout, and verify every file **before** the first circuit compile. Use the same verified directory for native actors and read-only build mounts.

```sh
umask 077
export CRS_PATH=/absolute/new-bb-crs
export NATIVE_ACTOR_CRS_DIR="$CRS_PATH"
(
  set -eu
  mkdir "$CRS_PATH"
  cd "$CRS_PATH"
  base=https://crs.aztec-cdn.foundation
  curl -fsSL --range 0-134217791 "$base/g1.dat" -o bn254_g1.dat
  curl -fsSL --range 0-127 "$base/g2.dat" -o bn254_g2.dat
  curl -fsSL --range 0-4194367 "$base/grumpkin_g1.dat" -o grumpkin_g1.flat.dat
  curl -fsSL --range 0-4194303 "$base/grumpkin_g1_v2.dat" -o grumpkin_g1_v2.flat.dat
  printf '%s' 65536 > grumpkin_size
  sha256sum -c <<'SHA256'
ea6069e3563ad79f186d1c0088499309cbdaeb54254346760ffec7fe15ae49cd  bn254_g1.dat
01797bfc4de5a96f0e516a9ea4537d18786dc30cb991aca4274c95822b69c32f  bn254_g2.dat
8df01ac0f564db0b52857d37b363b8f8042cd1d886f8d8fd2677375a6290e870  grumpkin_g1.flat.dat
64236c9455e75aeea77a94587ea607eed2e978d2609a421d66bf10bb9698b8fd  grumpkin_g1_v2.flat.dat
0f255ec16482c343fd099ba9668863778be40dc166a6856b1d470e0bc97cc6fd  grumpkin_size
SHA256
)
```

Proceed after the checksum command succeeds. Barretenberg manages its own `crs.lock`; leave the lock to the prover. With the same environment, run the build from `aztec/`:

```sh
yarn compile:circuit
yarn ccc
yarn ccc:reg
yarn vk-tree
python3 ../scripts/generate_device_reg_vk_public.py --bb "$BB"
yarn data:test-bundle
yarn data:open
yarn data:release
yarn data:receipt-only
cd ..
```

## 3. Create the minimal site file and run all host tests (no hardware)

Create an owner-only scratch results directory and a minimal `SITE.json` outside the checkout:

```sh
mkdir -m 700 /absolute/new-scratch-results
```

```json
{
  "repository": "/absolute/clean-checkout",
  "results_root": "/absolute/new-scratch-results",
  "workstation": {},
  "jetson": {},
  "chain": {},
  "controller": {},
  "suites": {
    "env": {
      "PRC_SCENE_DIR": "/absolute/prc-scene",
      "PRC_TEST_MANIFEST": "/absolute/clean-checkout/integration/prc/dependencies.json",
      "AZTEC_TEST_NODE_MODULES": "/absolute/clean-checkout/aztec/node_modules"
    },
    "path_prepend": ["/absolute/node-v24.15.0/bin", "/absolute/noir-1.0.0-rc.3"]
  }
}
```

Create the hash-locked Python environments (`suites` and `scene`):

```sh
python3 -m lab.lease_acceptance --site /absolute/SITE.json suites-env setup
```

Now run the host verification suites from the repository root (set `SUITES_PYTHON=/absolute/new-scratch-results/suite-envs/suites/bin/python` and `SCENE_BIN=/absolute/new-scratch-results/suite-envs/scene/bin`):

```sh
export PYTHON="$SUITES_PYTHON"
export PRC_SCENE_DIR=/absolute/prc-scene
export PRC_TEST_MANIFEST="$PWD/integration/prc/dependencies.json"
export AZTEC_TEST_NODE_MODULES="$PWD/aztec/node_modules"
export DEVICE_REG_VK_BB="$BB"

# 1. Surface links, syntax, protocol, source guards, VK derivation, and PRC host tests
./scripts/validate_public.sh

# 2. Pinned scene verification and manifest hash check
PATH="$SCENE_BIN:$PATH" ./scripts/validate_scene.sh
"$PYTHON" scripts/check_prc_manifest.py

# 3. Full Python regression suite and provider/harness Node tests
PYTHONDONTWRITEBYTECODE=1 "$PYTHON" -m pytest -p no:cacheprovider -q \
  lab/lease_acceptance/tests tests/source_guards runtime/cell/provider \
  runtime/cell/coordinator runtime/client protocol runtime/cell/installer
node --test runtime/cell/provider/test_chain_read.mjs runtime/cell/provider/test_guards.mjs
node --test lab/lease_acceptance/tests/test_capture.mjs

# 4. Aztec TypeScript check, source/witness tests, and native standalone UltraHonk proofs
(cd aztec && ./node_modules/.bin/tsc --noEmit)
(cd aztec && OPENING_TEST_PYTHON="$PYTHON" bash scripts/test_native.sh source)
(cd aztec && bash scripts/run_tsx_aztec_runtime.sh tests/native_standalone_smoke.ts)
```

Optional host checks with additional local packages:

- **Customer HTTPS / RFC 9421 tests** (create a venv from [`requirements-customer.txt`](../requirements-customer.txt)):

  ```sh
  PYTHONDONTWRITEBYTECODE=1 /path/to/customer-python -m unittest \
    runtime.cell.provider.test_api_https_unittest \
    runtime.client.customer.test_https_unittest \
    runtime.client.customer.test_multi_customer_unittest
  ```

- **Lease Execution TA host & GP-emulator suites** (requires `TA_DEV_KIT_DIR` and OpenSSL headers `OPENSSL_INCLUDE_DIR`):

  ```sh
  TA_DEV_KIT_DIR=/absolute/export-ta_arm64 runtime/cell/tee/ta/prc/tests/run_host_tests.sh
  TA_DEV_KIT_DIR=/absolute/export-ta_arm64 OPENSSL_INCLUDE_DIR=/usr/include \
    "$PYTHON" runtime/cell/tee/ta/prc/tests/test_lease_auth.py
  TA_DEV_KIT_DIR=/absolute/export-ta_arm64 OPENSSL_INCLUDE_DIR=/usr/include \
    PRC_TEST_PYTHON="$PYTHON" runtime/cell/tee/ta/prc/tests/run_lease_dispatch.sh
  ```

## 4. Disposable local Aztec network (`aztec_chain`, no hardware)

Run the contract lifecycle, privacy, opening, dispute, and terminal-release suites against a fresh disposable local Aztec v6 network (`realProofs: true`). Set `LOCAL_V6_STACK_HOST` to a specific **non-loopback** host IPv4 address reachable from Docker containers (for example your host's LAN or bridge address; `local_v6_stack.sh` refuses `127.0.0.1` and `0.0.0.0`):

```sh
umask 077
CHAIN_SCRATCH=/absolute/new-repro-chain
mkdir "$CHAIN_SCRATCH"
export LOCAL_V6_STACK_EXTERNAL_ROOT=1   # the state root below is outside the checkout and /tmp
export LOCAL_V6_STACK_HOST=HOST_NON_LOOPBACK_IPV4
export LOCAL_V6_GENESIS_ADDRESSES_FILE="$CHAIN_SCRATCH/genesis-addresses.json"
export LOCAL_V6_STACK_STATE_ROOT="$CHAIN_SCRATCH/generation"
export NATIVE_NOIR_EXECUTE="$(command -v noir-execute)"
export NATIVE_PXE_THREADS=4
(cd aztec && scripts/run_tsx_aztec_runtime.sh scripts/bootstrap_native_local.ts --addresses) \
  > "$LOCAL_V6_GENESIS_ADDRESSES_FILE"
source lab/infra/server_stack/activate_local_v6.sh
lab/infra/server_stack/local_v6_stack.sh start
lab/infra/server_stack/local_v6_stack.sh status   # require ready and real_proofs
export AZTEC_NODE_URL="http://${LOCAL_V6_STACK_HOST}:18080"
(cd aztec && scripts/run_tsx_aztec_runtime.sh scripts/bootstrap_native_local.ts \
  --node "$AZTEC_NODE_URL" --check-proof)
```

To record the chain suite result, set the disposable node URL, Noir executable path and thread count in `suites.env`, then follow the [clean-machine verification steps](../README.md#clean-machine-verification). You can also run the chain suite directly with the following command.

```sh
(cd aztec && bash scripts/test_native.sh chain)
```

With the disposable node ready and `AZTEC_NODE_URL` still set, run the two installer diagnostics from the checkout root. The preflight checks that the pinned Node runtime refuses WebAssembly and missing or mismatched native binaries. The wallet check reads node information, opens an ephemeral wallet inside the isolated actor container, then closes it.

```sh
AZTEC_DIR="$PWD/aztec" node --import "$PWD/aztec/scripts/lib/disable_wasm.mjs" \
  runtime/cell/installer/jetson_package_preflight.mjs
AZTEC_TSX_WORKDIR="$PWD/aztec/scripts" bash aztec/scripts/run_native_actor.sh \
  --node "$AZTEC_NODE_URL" -- node - \
  < runtime/cell/installer/jetson_package_wallet_smoke.mjs
```

Expect `NATIVE_NEGATIVES_PASS` from the preflight and both `NODE_READ_OK` and `NATIVE_WALLET_INIT_OK` from the wallet check.

After the run, stop the disposable chain and verify the stack is stopped.

```sh
lab/infra/server_stack/local_v6_stack.sh stop
lab/infra/server_stack/local_v6_stack.sh status
```

Never point `aztec_chain` at a persistent lab node holding real cell registrations; the harness enforces this guard automatically.

## 5. Hardware acceptance campaign (optional)

When a commissioned Jetson Orin Nano ([`device-setup/README.md`](../device-setup/README.md)) and an Isaac Sim 6.0.0 / ROS 2 Jazzy workstation are available:

1. Complete the fresh cell installation and readiness checks in [`docs/INSTALL.md`](INSTALL.md).
2. Expand `site.json` using all boundary keys in [`lab/config/lease_acceptance/site.example.json`](../lab/config/lease_acceptance/site.example.json) and verify `python3 -m lab.lease_acceptance --site /path/to/site.json doctor`.
3. Bring up the lab services (add `--measure` to capture per-operation latency subspans, transaction proving, RPC-submit, and client-observed confirmation timings, and before/after Jetson resource snapshots):

   ```sh
   python3 -m lab.lease_acceptance --site /path/to/site.json services up --measure
   ```

4. Plan, approve (for the clean commit), and run each campaign scenario (including `scope_enforcement` and all fault/recovery cases listed in [`docs/TESTING.md`](TESTING.md)):

   ```sh
   python3 -m lab.lease_acceptance --site /path/to/site.json plan normal_paid_lifecycle
   python3 -m lab.lease_acceptance --site /path/to/site.json approve normal_paid_lifecycle --reviewer NAME
   python3 -m lab.lease_acceptance --site /path/to/site.json run normal_paid_lifecycle --live --measure
   ```

5. Inspect the collected evidence map and measurement summaries (both read-only):

   ```sh
   python3 -m lab.lease_acceptance --site /path/to/site.json evidence
   python3 -m lab.lease_acceptance --site /path/to/site.json measurements
   python3 -m lab.lease_acceptance --site /path/to/site.json replay /path/to/results/SCENARIO/RUN_ID
   ```

6. Run the read-only privacy check (`privacy_data_map`) across the repository, workstation run records, and Jetson egress paths ([`docs/specs/PRIVACY_CHECK.md`](specs/PRIVACY_CHECK.md)).

## 6. ARM64 coordinator image (offline locked build)

On an isolated Linux ARM64 builder, use the site's scoped Docker daemon from the [device setup guide](../device-setup/README.md#3-host-boot-configuration). Acquire the base image before building. Check the OCI index in [the APT lock](../docker/arm64-apt.lock.json) and its selected `linux/arm64/v8` manifest, `sha256:1db94fb5490d0a9c5485e27624c9cf26206c6ff4b26136291628ce8de14f7a6c`.

```sh
export DOCKER_HOST=unix:///run/lease-scoped-docker/docker.sock
ROS_BASE='ros:jazzy-ros-base@sha256:8eed0a4669bbf43ee331878a4c39bd8ebddea8e3312a58b4fae8edb14526b617'
docker manifest inspect "$ROS_BASE"  # check the linux/arm64/v8 child digest
docker pull --platform linux/arm64 "$ROS_BASE"
docker image inspect --format '{{.Os}}/{{.Architecture}}' "$ROS_BASE"
```

Install the Ubuntu archive keyring through a trusted Ubuntu package source. The [context stager](../docker/stage_prc_context.py) checks signed `InRelease` files from the [Noble snapshot 20261106T100000Z](https://snapshot.ubuntu.com/ubuntu/20261106T100000Z/) with `gpgv`, requiring archive signer `F6ECB3762474EDA9D21B7022871920D1991BC93C`. It checks the signed size and SHA-256 of the ARM64 `Packages.xz` indexes for `main` and `universe` in `noble`, `noble-updates`, `noble-security` and `noble-backports`. It matches the indexes and the APT lock to four `.deb` files (`python3-pip-whl`, `python3-setuptools-whl`, `python3.12-venv`, `python3-venv`) and checks the filenames, sizes and SHA-256 of all twelve PyPI wheels in [the wheel lock](../docker/arm64-wheels.lock.json). ROS and the inherited system dependencies come from the pinned base.

```sh
PRC_CONTEXT=/absolute/new-prc-build-context
python3 docker/stage_prc_context.py --scene "$PRC_SCENE_DIR" --output "$PRC_CONTEXT"
python3 docker/stage_prc_context.py --verify-context "$PRC_CONTEXT"
docker build --network=none --pull=false --platform linux/arm64 \
  -f "$PRC_CONTEXT/PRC.Dockerfile" -t prc-coordinator:local "$PRC_CONTEXT"
docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' prc-coordinator:local
```

To stage from previously acquired files on a disconnected builder, use `--offline --debs-dir DIR --wheels-dir DIR --apt-mirror DIR` with the same `--scene` and a new `--output`. The mirror must contain the snapshot's original `dists/<suite>/InRelease` and `<component>/binary-arm64/Packages.xz` paths under each suite. If needed, pass `--keyring PATH` for the trusted Ubuntu archive keyring. The build receives only the recipe, verified packages, pinned scene IDL and context manifest. Keep the context outside both checkouts.

The [Dockerfile](../docker/PRC.Dockerfile) installs local packages, builds `prc_interfaces` and finishes with `PRC_IMAGE_CONTENTS_OK`. Its verifier checks the installed package versions, dependency closure, `pip check`, and the actual ROS and COSE imports. The locked `certvalidator 0.11.1` and `oscrypto 1.3.0` satisfy PyCOSE's declared dependencies. PRC does not use either package. On Noble, importing `certvalidator` triggers oscrypto's version-regex limit with OpenSSL 3.0.13 `libcrypto.so.3`, so the verifier checks the module's location without executing it.

Record the context digest, recipe and lock digests, base index and platform manifest, build log, and observed local image ID and platform in the private build receipt. Pin the inspected ID and `linux/arm64` in `jetson.coordinator.image_id` and `jetson.coordinator.image_platform`. Repeat those observations for independent builds.

## 7. Python environments and clean ARM64 dependency inventory

Use Linux x86-64 CPython 3.14 for the customer runtime and the matching PyPI wheels. Use the PyPI file matching each requirement's SHA-256 and stage only binary wheels in a separate wheelhouse.

```sh
python3.14 -m venv /absolute/customer-venv
CUSTOMER_PYTHON=/absolute/customer-venv/bin/python
"$CUSTOMER_PYTHON" -m pip download --only-binary=:all: --no-deps --require-hashes \
  -r requirements-customer.txt --dest /absolute/customer-wheelhouse
"$CUSTOMER_PYTHON" -m pip install --no-index --find-links /absolute/customer-wheelhouse \
  --no-deps --require-hashes -r requirements-customer.txt
```

Acquire the Linux ARM64 CPython 3.10 provider wheels on an isolated builder matching the Jetson, then build the Python site from the verified wheelhouse. The builder can also unpack a reviewed ARM64 wheelhouse on the workstation.

```sh
python3.10 -m pip download --only-binary=:all: --no-deps --require-hashes \
  -r requirements-provider.txt --dest /absolute/arm64-provider-wheelhouse
python3 runtime/cell/installer/provider_site.py --requirements requirements-provider.txt \
  --wheelhouse /absolute/arm64-provider-wheelhouse --output /absolute/new-provider-site
```

Check for `status: built` and retain `PROVENANCE.json` with its requirements and wheel hashes. The source packager includes the built provider site and inventories each file in its source manifest.

On Linux ARM64, build the Aztec inputs and install its frozen dependencies as in §2. In a new directory stage exactly this dependency tree from those verified builds and downloads:

```text
dependencies/
  bin/
    docker
    node
  noir/
    noir-execute
    nargo
  source/
    aztec/
      package.json
      yarn.lock
      data/vk_whitelist.json
      circuit/target/receipt_base_cosig_receipt_only.json
      node_modules/
```

Copy the complete ARM64 `node_modules/` tree with modes and relative symlinks preserved (for example `cp -a`). Retain the executables' modes and the generated inputs from the same checkout. Keep the provider site, wheelhouses, CRS, release source, build context and wallets outside this tree. The inventory records file and directory modes, relative symlinks and file digests, so retain the original modes when reassembling an existing candidate.

```sh
DEPS_ROOT=/absolute/dependencies
DEPS_MANIFEST=/absolute/dependency-manifest.json
python3 runtime/cell/installer/jetson_package_inventory.py capture \
  --root "$DEPS_ROOT" --manifest "$DEPS_MANIFEST"
python3 runtime/cell/installer/jetson_package_inventory.py verify \
  --root "$DEPS_ROOT" --manifest "$DEPS_MANIFEST"
sha256sum "$DEPS_MANIFEST"
```

Expect `CAPTURE_OK` and `VERIFY_OK` with the same entry count. Omit `--source-commit` so the dependency manifest contains only the schema and content entries. Record the frozen commit and tree in the separate build receipt.

## 8. Jetson Linux, OP-TEE and ARM64 helper builds

Use the **36.5.2** BSP and BSP Sources downloads from the [NVIDIA Jetson Linux release](https://developer.nvidia.com/embedded/jetson-linux-r3652). Verify the driver package against NVIDIA's release checksums and SHA-256 `752326264c5e16826d3044a78e59ae06109467d37705143b94e664c91a471f47`. Verify the outer `public_sources.tbz2` SHA-256 `4347a718e828edebee0d776d2110870d02a1d5766665d06c0abd3f325b1801d5`. Obtain and use the BSP and binary firmware under the Software License Agreement on the release page. Preserve the corresponding notices for the open-source components.

Download NVIDIA's hosted AArch64 cross-compiler for a Linux x86-64 build host from [`aarch64--glibc--stable-2022.08-1.tar.bz2`](https://developer.nvidia.com/downloads/embedded/l4t/r36_release_v3.0/toolchain/aarch64--glibc--stable-2022.08-1.tar.bz2). NVIDIA publishes no checksum for it. Verify the tested SHA-256 `8af54f268c462b2d0737df8789b5e35db03a2d1ecbec90e20948f66f9244fcdd` before extraction. Then confirm that `bin/aarch64-buildroot-linux-gnu-gcc --version` reports `(Buildroot 2022.08) 11.3.0` and that `bin/pkg-config` exists.

Do not substitute Bootlin's toolchain of the same name. That tarball has a different GCC build, which produces helpers that differ from the reviewed ones. It also has no `bin/pkg-config`, which `optee_src_build.sh` requires.

```sh
NV_TOOLCHAIN=/absolute/nvidia-toolchain/aarch64--glibc--stable-2022.08-1
echo "8af54f268c462b2d0737df8789b5e35db03a2d1ecbec90e20948f66f9244fcdd  aarch64--glibc--stable-2022.08-1.tar.bz2" | sha256sum -c
mkdir -p /absolute/nvidia-toolchain
tar -xjf aarch64--glibc--stable-2022.08-1.tar.bz2 -C /absolute/nvidia-toolchain
"$NV_TOOLCHAIN/bin/aarch64-buildroot-linux-gnu-gcc" --version | head -1
test -x "$NV_TOOLCHAIN/bin/pkg-config"
```

Extract `nvidia-jetson-optee-source.tbz2` from the release's `public_sources.tbz2` into a pristine directory. The R36.5 [NVIDIA OP-TEE build instructions](https://docs.nvidia.com/jetson/archives/r36.5/DeveloperGuide/SD/Security/OpTee.html) and the archive's `atf_and_optee_README.txt` identify the matching Trusted Firmware-A (TF-A), OP-TEE OS and `optee_client` build inputs. Use the release-matched sources and `optee_os` revision `0eced3cd13e02d49a8025ba51645d5fe93452219`. [`core_build_prepare.py`](../runtime/cell/installer/core_build_prepare.py) checks the archive, source tree, NVIDIA build scripts and stock TOS inputs before creating the new build directory. Pass the outer public sources archive as `--source-archive` and the directory containing `optee/` and `optee_src_build.sh` as `--pristine`. Follow the [blank-board build procedure](../device-setup/flash/README.md#2-prepare-the-isolated-build-tree). That procedure retains the verified stock TF-A secure monitor and device tree.

### TA development kit and `optee_client` export (no hardware)

The host TA suites (`ta_host`, `ta_lease`) need `TA_DEV_KIT_DIR`, and the helper builds need the `optee_client` export. Both come from one OP-TEE build in a tree prepared by `core_build_prepare.py`. This step needs no board and flashes nothing.

1. Extract the driver package. It yields `Linux_for_Tegra/`.
2. Extract `nvidia-jetson-optee-source.tbz2` from `public_sources.tbz2` into a pristine directory.
3. Prepare the tree, then run NVIDIA's build script in it:

```sh
python3 runtime/cell/installer/core_build_prepare.py \
  --repo "$PWD" --pristine /absolute/nvidia-optee-pristine \
  --bsp /absolute/Linux_for_Tegra \
  --source-archive /absolute/public_sources.tbz2 \
  --output /absolute/new-core-build        # expect CORE_PREPARATION_OK
cd /absolute/new-core-build
export CROSS_COMPILE_AARCH64_PATH="$NV_TOOLCHAIN"
export UEFI_STMM_PATH=/absolute/Linux_for_Tegra/bootloader/standalonemm_optee_t234.bin
CORE_ONLY=1 ./optee_src_build.sh -p t234   # expect CORE_LINK_COMPLETE
cd -
```

The build gives you two exports:

- `TA_DEV_KIT_DIR=/absolute/new-core-build/optee/build/t234/export-ta_arm64`;
- the `optee_client` export, at `/absolute/new-core-build/optee/install/t234/usr`.

Set `TA_DEV_KIT_DIR` in `suites.env` (§3).

### Normal-world helpers

Set `OPTEE_CLIENT_EXPORT` to the `optee_client` export. It contains `include/tee_client_api.h` and the ARM64 `lib/libteec.so`. Use its headers and library for both normal-world helpers:

```sh
HELPER_OUT=/absolute/new-helper-build
export CROSS_COMPILE="$NV_TOOLCHAIN/bin/aarch64-buildroot-linux-gnu-"
export OPTEE_CLIENT_EXPORT=/absolute/new-core-build/optee/install/t234/usr
make -C runtime/cell/tee/host O="$HELPER_OUT" "$HELPER_OUT/tee_helper"
make -C runtime/cell/tee/host -f Makefile.prc O="$HELPER_OUT" lease
readelf -h "$HELPER_OUT/tee_helper" "$HELPER_OUT/prc_lease_helper"
readelf -d "$HELPER_OUT/tee_helper" "$HELPER_OUT/prc_lease_helper" | grep NEEDED
sha256sum "$HELPER_OUT/tee_helper" "$HELPER_OUT/prc_lease_helper"
```

Confirm AArch64 ELF64 files and the expected `libteec` dependency. On the commissioned target, use the matching Jetson Linux `libteec` from the BSP's `nv_tegra/nv_optee.tbz2`, check its resolved file and SHA-256 against the reviewed runtime inputs, and set `jetson.coordinator.libteec` to that file. Keep the commissioned core, boot firmware and signed TA on an existing device. For blank-board builds and host TA test headers, use the matching `export-ta_arm64` and the [device setup build commands](../device-setup/README.md#4-build-the-ta-profiles-and-host-helpers).

## 9. Native Isaac Sim and ROS 2 workstation

Download Isaac Sim **6.0.0** for Linux x86-64 from the [NVIDIA download page](https://docs.isaacsim.omniverse.nvidia.com/6.0.0/installation/download.html). Check NVIDIA's published MD5 (`40ec5248271a0c2e7bc03f1ae725ca4c`) and verify the Linux x86-64 archive SHA-256 (`ec89264fc3251f385130cb60cd3d3f356f5e4f7454f3adecdfe1ee958e14d56b`). Record the SHA-256 in the build receipt. Follow [NVIDIA's workstation installation](https://docs.isaacsim.omniverse.nvidia.com/6.0.0/installation/install_workstation.html) on a supported NVIDIA GPU workstation. Obtain Omniverse Kit, models and textures under the applicable NVIDIA Additional Software and Materials License. Review NVIDIA's terms for redistribution and third-party service use before distributing those components. [Isaac Sim license terms](https://docs.isaacsim.omniverse.nvidia.com/6.0.0/common/license-faq.html)

Use the verified scene checkout's `docs/ROS2_RUNBOOK.md`, section “Existing Isaac Sim installation”. Install the scene's `docker/requirements.lock` with `--require-hashes` into a new dependency directory using Isaac's `python.sh` (CPython 3.12). Fetch the scene model with `tools/fetch_scene_model.py` and verify it against the pinned `artifacts/model_manifest.json`. Build the pinned `ros2/prc_interfaces` IDL into a new workspace with `tools/build_ros2_native.sh`, using ROS 2 Jazzy and `colcon` from the signed ROS packages or the runbook's commit-checked, Pixi-locked NVIDIA Jazzy workspace. Record the resolved ROS and Python versions.

Run the runbook's `tools/run_ros2_native.sh example normal` with the native Isaac Python, built ROS prefix and locked dependencies. Configure `controller.isaac_python`, `controller.prc_ros_prefix` and `controller.python_path` at their final paths. During installation, `controller-runtime --write PATH` verifies the actual native runtime identity, Isaac version, Python version and strict PRC codec probe in that final environment. [Controller files](INSTALL.md#controller-files)

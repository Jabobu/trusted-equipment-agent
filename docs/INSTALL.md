# Installing and operating a V1 cell

This guide covers a **fresh V1 installation** on a Jetson Orin Nano that has already completed first-time device setup ([`device-setup/README.md`](../device-setup/README.md)), plus day-to-day operation through the `lease-acceptance` CLI.

> **Scope.** V1 supports fresh installations only. Never copy private keys, site files, wallets, or runtime stores into a release package or public repository. Keep private directories mode `0700` and secret files mode `0600` under the owning service user.

## 1. Prerequisites

Before starting a fresh install, confirm:

1. **Device setup complete:** custom OP-TEE core on slot A, production Lease Execution TA (`877663a7-e7d8-4e3d-82f9-0c1b078f3075`) installed and probed, `/dev/tee0` ACL granted, scoped Docker daemon running with the pinned `azteclabs/aztec:6.0.0` image loaded ([`device-setup/README.md`](../device-setup/README.md)).
2. **Rebuilt artifacts ready:** circuits, contracts, and VKs built from this checkout ([`docs/REPRODUCE.md`](REPRODUCE.md)), plus the ARM64 `tee_helper` and `prc_lease_helper` binaries built for the Jetson.
3. **Admission ceremony complete:** public device certificate and private registration witness generated offline for the installed signed TA ([`device-setup/README.md`](../device-setup/README.md#6-offline-admission-ceremony-and-deviceregistry-registration)).
4. **Workstation ready:** pinned Aztec node and Anvil stack, customer runtime Python environment (`requirements-customer.txt`), pinned scene checkout, Isaac Sim 6.0.0 / ROS 2 Jazzy controller, and verified direct Ethernet link ([`docs/NETWORK.md`](NETWORK.md)).

### Role roots and custody

As the role owner, run the corresponding command on each host from a clean checkout. Keep each root disjoint from the checkout.

```sh
umask 077
# Workstation
python3 -m lab.lease_acceptance init --role workstation --root /absolute/secure-leasing-workstation
# Jetson
python3 -m lab.lease_acceptance init --role cell --root /absolute/secure-leasing-cell
```

The workstation holds the authoritative `config/site.json`, private `keys/customer/` and `keys/robot/`, `data/customer/` and `data/chain/`, and its tools, CRS, logs and runs. Keep customer and simulated controller credentials in their respective directories. Both run under the shared lab UID, which can read both sets. In a multi-party deployment, put the controller and its keys on provider-controlled equipment.

The cell keeps its projection, manager configuration, policy and DDS configuration under its role root, with cell credentials and the admission witness in `keys/`, private state in `data/provider/`, `data/coordinator/` and `data/aztec/`, and separate scene, CRS and log paths. Use `public/` for explicitly approved exchanges and review each file before publication. Recreate virtual environments, ROS install prefixes and runtime records at their final paths.

Create sibling backup roots on each owning host outside the role roots. The default `workstation.backup_root` and `jetson.backup_root` are each `<role-root>-backups`. The default `chain.backup_root` is `<workstation.backup_root>/chain`. Resolve and check paths for symlinks and overlap. [Backup and offline verification](BACKUP.md)

Use [the site example](../lab/config/lease_acceptance/site.example.json) for the workstation's private `config/site.json`. Set `workstation.root`, `jetson.root` and `workstation.python` and fill in site pins. The loader applies root-derived defaults and preserves explicit settings. Generate and transfer the restricted cell projection in §5. Keep immutable releases under the root-owned `/opt/manufacturing-cell/releases/` and the scoped daemon's configuration, storage, socket and unit under root-controlled ancestors. Limit container bind mounts to the inputs and writable state each process uses. [Scoped Docker setup](../device-setup/README.md#3-host-boot-configuration)

If the install needs a reversible TEE ACL grant, run the transaction on the Jetson in the coordinated maintenance window. Use the existing unprivileged cell account's decimal `tee.client_uid` and the actual decimal device major and minor from `ls -l /dev/tee0`:

```sh
sudo python3 runtime/cell/installer/tee_acl_transaction.py grant \
  --id TRANSACTION_ID --uid CELL_UID --major DEVICE_MAJOR --minor DEVICE_MINOR
```

Review the dry run before repeating with `--execute`. To reverse the grant, use `restore` with the same transaction ID, UID and device numbers. Review the projected change before adding `--execute`. Confirm the role UID and ACL after the change.

## 2. Build the provider Python site and assemble a release package

1. **Build the hash-pinned provider Python site** on ARM64 (CPython 3.10) from a reviewed wheelhouse matching [`requirements-provider.txt`](../requirements-provider.txt):

   ```sh
   python3 runtime/cell/installer/provider_site.py \
     --requirements requirements-provider.txt \
     --wheelhouse /path/to/aarch64-wheelhouse \
     --output /path/to/new-provider-site
   ```

   Expect `status: built` and a generated `PROVENANCE.json` recording the requirements and wheel SHA-256 digests. The provider launcher refuses to start without a valid `PROVENANCE.json` ([`runtime/cell/provider/launch.py`](../runtime/cell/provider/launch.py)).

2. **Assemble the release candidate** outside the repository checkout:

   ```sh
   python3 runtime/cell/installer/jetson_package_source.py \
     --repo /path/to/clean-checkout \
     --output /path/to/release-candidate \
     --tee-helper /path/to/arm64/tee_helper \
     --prc-lease-helper /path/to/arm64/prc_lease_helper \
     --provider-site /path/to/new-provider-site
   ```

   Record the printed `manifest_sha256` and retain `manifest.json` and `provenance.json`. The packager automatically excludes test files, keys, and offline admission-authority tools.

3. **Capture and verify the ARM64 dependencies.** Use the clean staging tree and inventory commands in [the reproduction guide](REPRODUCE.md#7-python-environments-and-clean-arm64-dependency-inventory). Compare both manifest digests against the approved release identity before publication.

## 3. Publish inactive and audit on the Jetson

Copy the assembled `release/` tree, its `manifest.json`, and the verified dependency tree and dependency manifest onto the Jetson. Publish inactive as root under `/opt/manufacturing-cell/releases/`.

```sh
sudo python3 runtime/cell/installer/jetson_package_transaction.py \
  --source-root /path/to/staged/release \
  --source-manifest /path/to/staged/manifest.json \
  --source-sha256 SOURCE_MANIFEST_SHA256 \
  --dependency-root /path/to/staged/dependencies \
  --dependency-manifest /path/to/staged/dependency-manifest.json \
  --dependency-sha256 DEPENDENCY_MANIFEST_SHA256
```

Expect `status: published` and `active_cutover: false`. The release directory is `release-<64hex>`, where the suffix is the lowercase SHA-256 of the source manifest digest followed immediately by the dependency manifest digest, both expressed as lowercase hex text. Use the entire directory name as `RELEASE_ID` below. Releases published earlier as `stage-e-v6-<64hex>` keep that exact name; the audit, coordinator launcher and provider accept both names only with the derived identity, root ownership and no group/other write. Publication refuses to overwrite a release, marker or partial directory of the same identity under either name.

Copy [`jetson_package_audit.py`](../runtime/cell/installer/jetson_package_audit.py) directly from the clean checkout for this release into an owner-only audit directory on the Jetson. Obtain the expected SHA-256 independently by running `sha256sum runtime/cell/installer/jetson_package_audit.py` in that checkout and recording it with the reviewed release pins. On the Jetson, verify the copied script against that expected hash before invoking it:

```sh
AUDIT=/absolute/private-audit/jetson_package_audit.py
printf '%s  %s\n' EXPECTED_AUDIT_SHA256 "$AUDIT" | sha256sum --check -
```

After the checksum passes, run the read-only closed-world audit using that copy.

```sh
python3 "$AUDIT" \
  --release /opt/manufacturing-cell/releases/RELEASE_ID \
  --source-sha256 SOURCE_MANIFEST_SHA256 \
  --dependency-sha256 DEPENDENCY_MANIFEST_SHA256
```

Expect `status: exact`. Stop on any mismatch, missing entry, extra file, or mode/ownership discrepancy. After a successful audit, set `jetson.release_dir` to the exact audited directory and pin `jetson.release_source_manifest_sha256` and `jetson.release_dependency_manifest_sha256` in the site. Verify the selected coordinator image and platform before use.

## 4. Register the cell on `DeviceRegistry`

With the Jetson release audited and the private registration witness placed at mode `0600` in an owner-only (`0700`) directory, run [`aztec/apps/cell/cell_live_registration.sh`](../aztec/apps/cell/cell_live_registration.sh) from `<release_dir>/aztec` as the cell user:

```sh
unset LD_PRELOAD
export PATH="/opt/manufacturing-cell/releases/RELEASE_ID/toolchain/bin:$PATH"
export DOCKER_HOST="unix:///path/to/scoped-docker/docker.sock"
export NATIVE_ACTOR_NODE=/opt/manufacturing-cell/releases/RELEASE_ID/toolchain/bin/node
export NATIVE_NOIR_EXECUTE=/opt/manufacturing-cell/releases/RELEASE_ID/toolchain/noir/noir-execute
export NATIVE_BB=/opt/manufacturing-cell/releases/RELEASE_ID/aztec/node_modules/@aztec-foundation/bb.js/build/arm64-linux/bb
export NATIVE_ACTOR_CRS_DIR=/path/to/crs CRS_PATH=/path/to/crs AZTEC_TSX_EXTERNAL_ROOT=/path/to/run-root
export JETSON_PROOF_THREADS=1 NATIVE_PXE_THREADS=1

bash apps/cell/cell_live_registration.sh \
  --run-id REGISTRATION_RUN_ID \
  --node NODE_URL \
  --aztec-dir /opt/manufacturing-cell/releases/RELEASE_ID/aztec \
  --wallet-alias CELL_WALLET_ALIAS \
  --runtime-state-dir /path/to/wallet-state \
  --out /path/to/public-registration-manifest.json \
  --private-state-out /path/to/private-cell-state.json \
  --device-cert /path/to/public-device-certificate.json \
  --registration-witness /path/to/private-witness.json \
  --tee-helper /opt/manufacturing-cell/releases/RELEASE_ID/bin/tee_helper \
  --no-sudo --deploy-manifest
```

Verify the resulting deployment and registration transactions, the registered `cell_commitment`, and `AVAILABLE` at epoch `0` before initializing the provider store.

## 5. Configure the site and initialize the provider store

### Controller files

1. Generate the lease policy with [`runtime.prc.lease_policy`](../runtime/prc/lease_policy.py) using the pinned scene and commissioned public DER keys as in [device setup](../device-setup/README.md#5-commission-a-blank-device). Use the policy matching the commissioned TA. Set `controller.policy_fingerprint` to `policy_fingerprint_sha256` from the policy. This is SHA-256 of the decoded `descriptor_cbor_hex` bytes. Use the policy file's SHA-256 separately.
2. Prepare the [direct Ethernet and DDS profiles](NETWORK.md), configure the final native Isaac and ROS paths, and write a new controller runtime record from the workstation. The command starts or reuses the verified normal controller, examines its setup and runs the protocol probe in the final environment. It stops the controller if it started it. Record the output SHA-256.

   ```sh
   umask 077
   SITE=/absolute/secure-leasing-workstation/config/site.json
   CTRL=/absolute/secure-leasing-workstation/public
   python3 -m lab.lease_acceptance --site "$SITE" controller-runtime --write "$CTRL/runtime-normal.json"
   ```

3. Populate a private copy of [the commissioning example](../integration/prc/commissioning.example.json) with current admission and registration values, the direct-link interfaces, addresses and MACs, and the inspected coordinator image ID and platform. With the same DER public keys, DDS profiles and policy used by the two hosts, generate and check the deployment manifest. The array below uses Bash.

   ```bash
   common=(
     --authority-der /absolute/secure-leasing-workstation/keys/robot/authority.der
     --evidence-der /absolute/secure-leasing-workstation/keys/robot/evidence.der
     --policy "$CTRL/policy.json"
     --workstation-dds-profile "$CTRL/fastdds.workstation.xml"
     --jetson-dds-profile /absolute/staging/fastdds.jetson.xml
     --runtime-json "$CTRL/runtime-normal.json"
     --commissioning /absolute/private/commissioning.json
   )
   python3 -m runtime.prc.deployment_manifest generate "${common[@]}" --output "$CTRL/deployment-final.json"
   sha256sum "$CTRL/deployment-final.json"
   python3 -m runtime.prc.deployment_manifest --check "$CTRL/deployment-final.json" "${common[@]}" \
     --source-manifest integration/prc/dependencies.json --expected-sha256 DEPLOYMENT_MANIFEST_SHA256
   ```

   Expect `PRC_DEPLOYMENT_MANIFEST_OK` and the verified digest. Copy the policy and deployment manifest byte-for-byte to the cell paths and put the checked Jetson DDS profile at its configured path. Verify each copy against its workstation SHA-256. Set all six workstation keys and the matching cell pins:

   | Workstation site key | Value |
   | --- | --- |
   | `controller.lease_policy` | Workstation policy path. The copy at `jetson.coordinator.policy` must contain the same bytes. |
   | `controller.lease_policy_sha256` | Policy file SHA-256, equal to `jetson.coordinator.policy_sha256`. |
   | `controller.prc_manifest` | Workstation deployment manifest path. The copy at `jetson.coordinator.prc_manifest` must contain the same bytes. |
   | `controller.prc_manifest_sha256` | Manifest file SHA-256, equal to `jetson.coordinator.prc_manifest_sha256`. |
   | `controller.runtime_json` | Workstation runtime record generated at the final paths. |
   | `controller.runtime_json_sha256` | SHA-256 printed by `controller-runtime --write`. |

   The policy fingerprint must match the commissioned manifest and the coordinator config's `policy_fingerprint`, which the harness derives from `controller.policy_fingerprint`. Run `doctor` and service preflight on the finalized site before any lease funding.

### Provider store and readiness

1. **Generate the cell projection.** From the authoritative site, write a new file and copy it to the Jetson's `config/` as a mode-`0600` file. Verify the printed SHA-256 after transfer.

   ```sh
   python3 -m lab.lease_acceptance --site "$SITE" cell-projection --write /absolute/private-staging/cell-site.json
   ```

   Complete the manager inputs in the workstation site before generating the final projection. The CLI supports `--without-manager` when staging a projection before those settings are available.

2. **Prepare the provider policy** on the Jetson from [`lab/config/lease_acceptance/provider-policy.example.json`](../lab/config/lease_acceptance/provider-policy.example.json), replacing the `accepted_token_classes` placeholder with the escrow token contract class ID(s) you accept (for a deployed token, `aztec/scripts/lab_escrow_token_class_id.mjs` reports it) and the escrow and transition bounds with your own. Its `min_challenge_window_blocks` of 20 matches the customer example's `challenge_window`. The three-block [`provider-policy.lab.example.json`](../lab/config/lease_acceptance/provider-policy.lab.example.json) is only for the lab acceptance campaign.
3. **Prepare `manager-config.json`** on the Jetson (see required keys in [`runtime/cell/provider/__main__.py`](../runtime/cell/provider/__main__.py) and [`lab/lease_acceptance/services.py`](../lab/lease_acceptance/services.py)). Use `umask 077` so private directories are `0700` and credentials/configs are `0600`.
4. **Sign the provider API endpoint, initialize the paused SQLite store, and bootstrap from registration** from `<release_dir>` on the Jetson (with `LD_PRELOAD`, `LD_LIBRARY_PATH`, and `NODE_OPTIONS` unset):

   ```sh
   python3 -I -S runtime/cell/provider/launch.py runtime.cell.provider.api_endpoint --config /path/to/manager-config.json
   python3 -I -S runtime/cell/provider/launch.py runtime.cell.provider.install --config /path/to/manager-config.json
   python3 -I -S runtime/cell/provider/launch.py runtime.cell.provider.bootstrap --config /path/to/manager-config.json --registration-only
   ```

   Copy the verified public `ProviderEndpoint` record to the workstation path named by `provider.endpoint_file`. `install` creates a fresh paused database; `bootstrap --registration-only` anchors availability at epoch `0` from the registration transaction.

5. **Run deployment acceptance while intake is paused:**

   ```sh
   python3 -m lab.lease_acceptance --site /path/to/site.json doctor
   python3 -m lab.lease_acceptance --site /path/to/site.json services up --without-manager --measure
   python3 -m lab.lease_acceptance --site /path/to/site.json approve deployment_acceptance --reviewer NAME
   python3 -m lab.lease_acceptance --site /path/to/site.json run deployment_acceptance --live --measure
   ```

   Verify the signed HTTPS API path from the workstation using the customer Python interpreter:

   ```sh
   /path/to/customer-python -B -m lab.lease_acceptance.provider_https_check \
     --site /path/to/site.json --endpoint /path/to/provider-endpoint.json
   ```

   Expect an authenticated `404` for the deliberately absent probe request (proving TLS pinning and RFC 9421 request verification). Only after all readiness checks pass, resume intake on the Jetson (below).

## 6. Normal operation

The `lease-acceptance` CLI on the workstation is the supported operator interface:

```sh
# Bring up / inspect / cleanly shut down the persistent lab chain + services
python3 -m lab.lease_acceptance --site /path/to/site.json lab up
python3 -m lab.lease_acceptance --site /path/to/site.json lab status
python3 -m lab.lease_acceptance --site /path/to/site.json lab down

# Manage only the application services (controller, coordinator, provider manager)
python3 -m lab.lease_acceptance --site /path/to/site.json services up
python3 -m lab.lease_acceptance --site /path/to/site.json services status
python3 -m lab.lease_acceptance --site /path/to/site.json services down

# Read-only health check across every boundary
python3 -m lab.lease_acceptance --site /path/to/site.json doctor
```

Pass `--measure` to `services up` (and `run`) to enable opt-in monotonic subspan and host-resource measurements (see [`docs/TESTING.md`](TESTING.md)).

### Intake control

Run from `<release_dir>` on the Jetson as the provider owner:

```sh
python3 -I -S runtime/cell/provider/launch.py runtime.cell.provider.api intake status --config /path/to/manager-config.json
python3 -I -S runtime/cell/provider/launch.py runtime.cell.provider.api intake pause  --config /path/to/manager-config.json
python3 -I -S runtime/cell/provider/launch.py runtime.cell.provider.api intake resume --config /path/to/manager-config.json
```

- `intake pause` stops new setup submissions and new admissions while allowing in-flight settlement watches, retirement, and reads to finish.
- Before `services down`, pause intake and confirm the slot is empty, no lease is open or settling, and no coordinator lease context remains installed. Never use `--force` for normal shutdown.
- The provider HTTPS server starts and stops with the manager process. `GET /health` returns `200 {"ok":true}` when the HTTP listener is up, but readiness requires the full `doctor` and `provider_https_check` checks above.

### Changing the TA or release

- **Release-only upgrade** (unchanged TA, unchanged `DeviceRegistry`, compatible store schema): publish and audit the new release inactive, pause intake, finish all leases, run `services down`, update the release pin in `site.json`, run `services up --without-manager` + `deployment_acceptance`, then resume intake.
- **TA change** (any change to TA code, equipment policy, or OP-TEE core): requires a new signed TA installation, reboot, fresh measurement derivation, fresh offline admission ceremony, a new `DeviceRegistry` deployment, and a fresh provider store (do not reuse an older provider store across Registries). Archive the retired provider root read-only on the Jetson.

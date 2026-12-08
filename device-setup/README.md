# Jetson and controller setup

Read-only inspection and local verification run on any host with the public files. Physical dispatch requires a separately commissioned Jetson Orin Nano, signed production TA, protected controller keys, site policy, commissioned manifest and a ROS 2 Jazzy link to the Isaac workstation. The deployment uses the Jetson’s installed release. [Recorded lease verification](../docs/VERIFICATION.md) · [Site inputs](../concordium/systemd/site.example.json)

## 1. Prerequisites

### 1.1 Blank board (initial commissioning)

- **Hardware:** NVIDIA Jetson Orin Nano developer kit with direct Ethernet link to the workstation and USB-C or SSH management access.
- **Board software:** Jetson Linux R36.5 (L4T) with `optee` sources matching upstream revision `0eced3cd13e02d49a8025ba51645d5fe93452219` (see [`runtime/cell/tee/pta/atomic_attestation_optee/README.md`](../runtime/cell/tee/pta/atomic_attestation_optee/README.md) for required pristine file hashes).
- **Cross-toolchain:** NVIDIA's hosted AArch64 cross-compiler `aarch64--glibc--stable-2022.08-1`, "(Buildroot 2022.08) 11.3.0", pinned by SHA-256 in the [flash guide](flash/README.md), and the matching OP-TEE `export-ta_arm64` development kit (`TA_DEV_KIT_DIR`).
- **OP-TEE client headers/libs:** `libteec` (`OPTEE_CLIENT_EXPORT`) on the target or cross-sysroot for building the host helpers (`tee_helper`, `prc_lease_helper`, and maintenance-only `prc_commission_helper`).
- **Pinned scene checkout:** Clean checkout of `protected-robot-controller-sim` at the commit pinned in [`integration/prc/dependencies.json`](../integration/prc/dependencies.json).
- **Flashing host:** the Jetson Linux R36.5 BSP (`Linux_for_Tegra/`) and NVIDIA's OP-TEE public sources for the same release, a USB-C connection and recovery-mode access ([`flash/README.md`](flash/README.md)).

The flash guide lists the firmware and toolchain digests. The ARM64 and workstation inputs are listed below.

### 1.2 Already-commissioned board

Do **not** re-flash, rebuild or reinstall the TA, and do not re-run commissioning or admission. Before installing a release, confirm and record:

- the board boots on slot A (`sudo nvbootctrl get-current-slot` prints `0`) with `lease-boot-verify.service` installed and `nv-l4t-bootloader-config.service` masked;
- `tee-supplicant` is active and `/dev/tee0` grants the cell service UID its ACL ([`boot/99-lease-tee.rules`](boot/99-lease-tee.rules));
- the signed, commissioned production TA is installed at `/usr/lib/optee_armtz/877663a7-e7d8-4e3d-82f9-0c1b078f3075.ta`
  and its SHA-256 matches the TA digest in the admission ceremony record. Confirm that `/usr/lib/optee_armtz/`
  contains no commissioning or retired TAs. Stock TAs from `nvidia-l4t-optee` may coexist with the production TA.
- `production-negative-probe` (kept in a maintenance directory) still reports the commissioned receipt identity and refuses commissioning commands;
- the admission certificate, the private registration witness and the controller's commissioned `authority.der` / `evidence.der` are present in their restricted directories;
- the scoped Docker daemon runs from root-controlled paths ([§3](#3-host-boot-configuration)).

Any change to the TA, the OP-TEE core or the equipment policy turns the board back into a commissioning case.

## 2. Custom OP-TEE core with the atomic attestation PTA

The stock Jetson OP-TEE image does not include the caller-restricted atomic P-256 attestation PTA required for registration and lease opening.

1. Apply and verify the overlay in [`runtime/cell/tee/pta/atomic_attestation_optee/`](../runtime/cell/tee/pta/atomic_attestation_optee/README.md) against a pristine OP-TEE checkout:

   ```sh
   runtime/cell/tee/pta/atomic_attestation_optee/apply_overlay.sh --apply /path/to/optee_os
   runtime/cell/tee/pta/atomic_attestation_optee/apply_overlay.sh --check /path/to/optee_os
   ```

   This replaces `core/pta/attestation.c` and `lib/libutee/include/pta_attestation.h`, and applies `ftpm_boot_guard.patch` so the T234 fuse query path works without blocking normal-world boot.

2. Verify the compile/link check from scratch before building your target TOS image:

   ```sh
   scratch=$(mktemp -d) && rmdir "$scratch"
   CROSS_COMPILE64=/path/to/aarch64-linux-gnu- NPROC=2 \
     runtime/cell/tee/pta/atomic_attestation_optee/compile_check.sh \
     /path/to/pinned/optee_os "$scratch"
   ```

3. Prepare the isolated core build, build the TOS image with `CFG_ATTESTATION_PTA=y`, `CFG_JETSON_FTPM_HELPER_PTA=y` and `CFG_TEGRA_FUSE=y` around the stock secure monitor and DTB, flash it into QSPI slot A and verify the booted slot, exactly as in [`flash/README.md`](flash/README.md). Blank boards only; never re-flash a commissioned board.
4. Keep `nv-l4t-bootloader-config.service` masked if firmware capsule updates would overwrite the custom OP-TEE slot, and install [`boot/lease-boot-verify.service`](boot/lease-boot-verify.service) so every healthy slot-A boot runs `nvbootctrl verify` and preserves the slot retry counter.

If the board ever falls back to slot B:

```sh
sudo nvbootctrl dump-slots-info        # confirm slot 0 is normal
sudo nvbootctrl set-active-boot-slot 0
sudo reboot
sudo nvbootctrl verify
```

## 3. Host boot configuration

Review and adapt the templates in [`boot/`](boot):

| File | Purpose |
| --- | --- |
| [`boot/99-lease-tee.rules`](boot/99-lease-tee.rules) | Grants the cell service UID read/write ACL on `/dev/tee0` at boot while keeping the root-only `0600` base mode |
| [`boot/lease-boot-verify.service`](boot/lease-boot-verify.service) | Calls `nvbootctrl verify` only when booted on slot A (slot 0) |
| [`boot/lease-scoped-dockerd.service.example`](boot/lease-scoped-dockerd.service.example) | Root-owned systemd unit for the cell's isolated, non-bridged Docker daemon. The network policy is in its flags (`--bridge=none --iptables=false --ip6tables=false --ip-forward=false --ip-masq=false --userland-proxy=false`) and `--group=<cell group>` scopes the socket |
| [`boot/daemon.json.example`](boot/daemon.json.example) | The daemon's `--config-file`: an empty JSON object (`{}`). Settings given as unit flags must not be repeated here (dockerd refuses conflicting directives) |

**Scoped Docker daemon placement.** The daemon runs as root, so everything it reads, writes or executes must sit under root-controlled ancestors that the cell user cannot replace: binaries in `/opt/lease-scoped-docker/bin/` (`root:root 0755`), configuration in `/etc/lease-scoped-docker/daemon.json` (`root:root 0644`), storage in `/var/lib/lease-scoped-docker/` (`root:root 0700`), and socket, exec root and PID file under `/run/lease-scoped-docker/` (created by systemd from `RuntimeDirectory=`). The socket is `root:<cell group> 0660`; the cell user gets access to that socket only, never to the configuration or storage. Never point the unit at a configuration or data directory inside a user-writable tree (for example a home directory or the cell role root), because a root daemon would follow a location the role UID can replace. Install as root:

```sh
sudo install -d -o root -g root -m 0755 /opt/lease-scoped-docker/bin /etc/lease-scoped-docker
sudo install -d -o root -g root -m 0700 /var/lib/lease-scoped-docker
sudo install -o root -g root -m 0755 /path/to/docker-static/* /opt/lease-scoped-docker/bin/
sudo install -o root -g root -m 0644 device-setup/boot/daemon.json.example /etc/lease-scoped-docker/daemon.json
sudo /opt/lease-scoped-docker/bin/dockerd --validate --userland-proxy=false --config-file=/etc/lease-scoped-docker/daemon.json
sed 's/CELL_GROUP/<cell group>/' device-setup/boot/lease-scoped-dockerd.service.example \
  | sudo install -o root -g root -m 0644 /dev/stdin /etc/systemd/system/lease-scoped-dockerd.service
sudo systemctl daemon-reload && sudo systemctl enable --now lease-scoped-dockerd
stat -c '%U:%G %a %n' /run/lease-scoped-docker/docker.sock   # root:<cell group> 660
```

Standalone validation without the unit's `--userland-proxy=false` flag can fail while looking for `docker-proxy` on `PATH`.

Acquire [Docker 29.1.3 for AArch64](https://download.docker.com/linux/static/stable/aarch64/docker-29.1.3.tgz). The reviewed extracted Docker CLI SHA-256 is `cc53d3b464e1dc784eeea00608a6efb8a4bf98b7d849fc35305a93842ff05fff`. The site's `jetson.docker_socket` is then `/run/lease-scoped-docker/docker.sock`.

Configure the dedicated direct-Ethernet link on both machines to autoconnect with static link-only addresses and no default route. Use site-specific Fast DDS profiles on that link.

## 4. Build the TA profiles and host helpers

The Lease Execution TA (`877663a7-e7d8-4e3d-82f9-0c1b078f3075`) has three mutually exclusive build profiles (see [`runtime/cell/tee/README.md`](../runtime/cell/tee/README.md)):

- **Key-commissioning image (`PRC_KEY_COMMISSION_PROFILE=1`):** blank-device setup only. Exclusively creates the receipt key, cell salt, and command key when none of them and no lease state exist. Never signs commands or accepts leases.
- **State-commissioning image (`PRC_STATE_COMMISSION_PROFILE=1`):** creates the initial lease state once the command key exists. Never signs commands or accepts leases.
- **Production image (default):** enforces the reviewed equipment/lease policy, never creates missing keys, salt, or state, and refuses commissioning commands.

All three builds are path-neutral via `-ffile-prefix-map` in [`runtime/cell/tee/ta/Makefile`](../runtime/cell/tee/ta/Makefile).

1. **Sanity-check all three unsigned profiles** against a synthetic policy before touching real keys:

   ```sh
   TA_DEV_KIT_DIR=/path/to/export-ta_arm64 \
   PRC_SCENE_DIR=/path/to/protected-robot-controller-sim \
   CROSS_COMPILE=/path/to/aarch64-buildroot-linux-gnu- \
     runtime/cell/tee/ta/prc/tests/build_lease_arm.sh
   ```

2. **Build the host helpers and maintenance probe** for the Jetson (keep `prc_commission_helper` and `production-negative-probe` strictly in a maintenance directory, never in a runtime release or `PATH`):

   ```sh
   make -C runtime/cell/tee/host O=/path/to/host-out \
     CROSS_COMPILE=/path/to/aarch64-buildroot-linux-gnu- \
     OPTEE_CLIENT_EXPORT=/path/to/optee_client_export /path/to/host-out/tee_helper
   make -C runtime/cell/tee/host -f Makefile.prc O=/path/to/host-out \
     CROSS_COMPILE=/path/to/aarch64-buildroot-linux-gnu- \
     OPTEE_CLIENT_EXPORT=/path/to/optee_client_export lease lease-commission
   /path/to/aarch64-buildroot-linux-gnu-gcc -Wall \
     -I/path/to/optee_client_export/include -L/path/to/optee_client_export/lib \
     -o /path/to/host-out/production-negative-probe \
     device-setup/production-negative-probe.c -lteec
   ```

   Pass `O` as an **absolute** path and request the helper by that path: the Makefile's explicit rule is `$(O_ABS)/tee_helper`. A bare `tee_helper` target falls through to make's implicit rule, which compiles inside the source directory without `-lteec`. Check before building that the link step names your output directory and `-lteec`:

   ```sh
   make -n -C runtime/cell/tee/host O=/path/to/host-out \
     CROSS_COMPILE=/path/to/aarch64-buildroot-linux-gnu- \
     OPTEE_CLIENT_EXPORT=/path/to/optee_client_export /path/to/host-out/tee_helper \
     | grep -- '-o /path/to/host-out/tee_helper .*-lteec'
   ```

## 5. Commission a blank device

Perform commissioning locally with no provider services running and no open `/dev/tee0` sessions. Create a root-only (`root:root`, mode `0700`) staging directory on the Jetson (for example `STAGE=/var/lib/lease-device-authority`), create `$STAGE/state` (mode `0700`), and copy [`scripts/admission/install_signed_ta_transaction.py`](../scripts/admission/install_signed_ta_transaction.py) to `$STAGE/installer.py` (mode `0600`).

1. **Generate the controller evidence keypair** on the controller workstation (keep the private key in a restricted directory; export only the public SubjectPublicKeyInfo DER file `evidence.der`).
2. **Commission the cell's receipt key, cell salt, and command key:**
   - Build and sign the `PRC_KEY_COMMISSION_PROFILE=1` TA (using a placeholder command public key DER during this step, since the commissioning image exposes only `IDENTITY` and `CREATE`).
   - Install the signed key-commission TA at `/usr/lib/optee_armtz/877663a7-e7d8-4e3d-82f9-0c1b078f3075.ta` and reboot.
   - Run `prc_commission_helper create "$STAGE/key-create.out"` **once**. The helper persists `CREATE_REQUESTED_DO_NOT_RETRY` before invoking the TA; never repeat `create` after an uncertain outcome.
   - Read back the public identities twice (`prc_commission_helper identity "$STAGE/state/identity.xy"` and `"$STAGE/state/identity.check.xy"`) and verify both 128-byte files are identical (`command_pubkey_xy || receipt_pubkey_xy`).
   - Derive the command public key DER (`command.der`) from the first 64 bytes and install it as the controller's authorized command public key (`authority.der`).
3. **Commission the initial lease state:**
   - Generate the real v3 equipment/lease policy from the pinned scene, `evidence.der`, and the commissioned `command.der`:

     ```sh
     python3 -m runtime.prc.lease_policy \
       --scene /path/to/protected-robot-controller-sim \
       --controller-public-der /path/to/evidence.der \
       --command-public-der /path/to/command.der \
       --output /path/to/reviewed-policy
     ```

   - Build and sign the `PRC_STATE_COMMISSION_PROFILE=1` TA with `PRC_POLICY_DIR=/path/to/reviewed-policy`, install it, and reboot.
   - Verify `prc_commission_helper identity` matches `$STAGE/state/identity.xy`, then run `prc_commission_helper create "$STAGE/state/create.out"` once.
4. **Install the production TA:**
   - Build and sign the production TA (`PRC_POLICY_DIR=/path/to/reviewed-policy`, neither commission flag set).
   - Install the reviewed signed production image under the site’s maintenance procedure. The [signed TA installer](../scripts/admission/install_signed_ta_transaction.py) records the activation transaction. After reboot, use the [production probe](production-negative-probe.c) with the commissioned receipt public key. Check that the identity matches and commissioning commands are refused.
   - Retain the measured signed TA, boot measurements, policy fingerprint, public identities and network profile in a private commissioned deployment record.

## Controller workstation

Download Isaac Sim **6.0.0** for Linux x86-64 from the [NVIDIA download page](https://docs.isaacsim.omniverse.nvidia.com/6.0.0/installation/download.html). Check NVIDIA's published MD5 (`40ec5248271a0c2e7bc03f1ae725ca4c`) and verify the Linux x86-64 archive SHA-256 (`ec89264fc3251f385130cb60cd3d3f356f5e4f7454f3adecdfe1ee958e14d56b`). Record the SHA-256 in the build receipt. Follow [NVIDIA's workstation installation](https://docs.isaacsim.omniverse.nvidia.com/6.0.0/installation/install_workstation.html) on a supported NVIDIA GPU workstation. Obtain Omniverse Kit, models and textures under the applicable NVIDIA Additional Software and Materials License. Review NVIDIA's terms for redistribution and third-party service use before distributing those components. [Isaac Sim license terms](https://docs.isaacsim.omniverse.nvidia.com/6.0.0/common/license-faq.html)

Use the verified scene checkout's `docs/ROS2_RUNBOOK.md`, section “Existing Isaac Sim installation”. Install the scene's `docker/requirements.lock` with `--require-hashes` into a new dependency directory using Isaac's `python.sh` (CPython 3.12). Fetch the scene model with `tools/fetch_scene_model.py` and verify it against the pinned `artifacts/model_manifest.json`. Build the pinned `ros2/prc_interfaces` IDL into a new workspace with `tools/build_ros2_native.sh`, using ROS 2 Jazzy and `colcon` from the signed ROS packages or the runbook's commit-checked, Pixi-locked NVIDIA Jazzy workspace. Record the resolved ROS and Python versions.

Use the pinned scene at `def2dfcffed402d544969be35442a4e795e08523`. The visual server needs Pillow in the Isaac environment and X11, XRes, XComposite, xprop and GStreamer on the workstation. Configure `controller.isaac_python` and `controller.prc_ros_prefix` at their installed paths. The workstation reads `keys/robot/authority.der`, `keys/robot/evidence.pem` and the site’s public deployment, runtime, policy and DDS files. [Relay site example](../concordium/systemd/site.example.json)

## ARM64 coordinator image

On an isolated Linux ARM64 builder, use the site's scoped Docker daemon from the [device setup guide](#3-host-boot-configuration). Acquire the base image before building. Check the OCI index in [the APT lock](../docker/arm64-apt.lock.json) and its selected `linux/arm64/v8` manifest, `sha256:1db94fb5490d0a9c5485e27624c9cf26206c6ff4b26136291628ce8de14f7a6c`.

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

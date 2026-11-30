# First-time device setup

This guide covers preparing a blank NVIDIA Jetson Orin Nano board before installing a V1 release ([`docs/INSTALL.md`](../docs/INSTALL.md)). First-time device setup is a one-time hardware and secure-environment prerequisite; it is kept separate from release installation and normal lease operation.

**Blank board or commissioned board?** Sections 2–6 (custom OP-TEE core and slot-A flash, TA builds, key and state commissioning, production TA, admission) run **once**, on a blank board. A board that has completed them, such as the V1 acceptance device, keeps its installed signed production TA, OP-TEE core and boot chain: a fresh V1 installation on it re-flashes nothing, rebuilds no TA and repeats no commissioning step. For such a board check only the commissioned-board prerequisites in [§1.2](#12-already-commissioned-board) and the readiness checklist in [§7](#7-pre-install-readiness-checklist), then continue with [`docs/INSTALL.md`](../docs/INSTALL.md).

> **Security note.** V1 is a research prototype. On an unfused Jetson Orin Nano development kit, OP-TEE signs TAs with its development key and stores private objects on REE-backed encrypted storage (`CFG_REE_FS=y`, no eMMC RPMB). See [`docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md) for the resulting trust boundaries and production requirements.

## 1. Prerequisites

### 1.1 Blank board (initial commissioning)

- **Hardware:** NVIDIA Jetson Orin Nano developer kit with direct Ethernet link to the workstation (see [`docs/NETWORK.md`](../docs/NETWORK.md)) and USB-C or SSH management access.
- **Board software:** Jetson Linux R36.5 (L4T) with `optee` sources matching upstream revision `0eced3cd13e02d49a8025ba51645d5fe93452219` (see [`runtime/cell/tee/pta/atomic_attestation_optee/README.md`](../runtime/cell/tee/pta/atomic_attestation_optee/README.md) for required pristine file hashes).
- **Cross-toolchain:** NVIDIA's hosted AArch64 cross-compiler `aarch64--glibc--stable-2022.08-1`, "(Buildroot 2022.08) 11.3.0", pinned by SHA-256 in [REPRODUCE §8](../docs/REPRODUCE.md#8-jetson-linux-op-tee-and-arm64-helper-builds), and the matching OP-TEE `export-ta_arm64` development kit (`TA_DEV_KIT_DIR`).
- **OP-TEE client headers/libs:** `libteec` (`OPTEE_CLIENT_EXPORT`) on the target or cross-sysroot for building the host helpers (`tee_helper`, `prc_lease_helper`, and maintenance-only `prc_commission_helper`).
- **Pinned scene checkout:** Clean checkout of `protected-robot-controller-sim` at the commit pinned in [`integration/prc/dependencies.json`](../integration/prc/dependencies.json).
- **Flashing host:** the Jetson Linux R36.5 BSP (`Linux_for_Tegra/`) and NVIDIA's OP-TEE public sources for the same release, a USB-C connection and recovery-mode access ([`flash/README.md`](flash/README.md)).

Acquisition routes, versions and integrity checks for each of these are listed in [`docs/REPRODUCE.md`](../docs/REPRODUCE.md#1-pinned-dependencies-and-acquisition-routes).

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

Any change to the TA, the OP-TEE core or the equipment policy turns the board back into a commissioning case ([`docs/INSTALL.md`](../docs/INSTALL.md#changing-the-ta-or-release)).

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

The static Docker binaries come from the route in [`docs/REPRODUCE.md`](../docs/REPRODUCE.md#1-pinned-dependencies-and-acquisition-routes). The site's `jetson.docker_socket` is then `/run/lease-scoped-docker/docker.sock`.

Configure the dedicated direct-Ethernet link on both machines to autoconnect with static link-only addresses and no default route (see [`docs/NETWORK.md`](../docs/NETWORK.md)). Do not auto-start the provider manager or the Aztec chain at boot; operators control them explicitly via `lease-acceptance`.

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
     runtime/cell/installer/device_authority/production-negative-probe.c -lteec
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
   - Pack a flat, uncompressed tar archive containing `production.ta` followed by `tee_helper` (no `./` prefix):

     ```sh
     tar -C /path/to/staged-bins -cf /path/to/ta-bundle.tar production.ta tee_helper
     ```

   - Prepare a reviewed parameter JSON file naming `stage_dir`, `hostname`, `boot_id`, `transaction_id`, and all required SHA-256 digests, and render the boot-bound one-shot installer with [`runtime/cell/installer/device_authority/generate-install-ta.py`](../runtime/cell/installer/device_authority/INSTALL_TA_GENERATION.md).
   - Run the reviewed installer as root (`sudo /path/to/install-ta.sh < /path/to/ta-bundle.tar`), reboot, and confirm with `production-negative-probe /path/to/receipt-pubkey.xy` (the second 64 bytes of `$STAGE/state/identity.xy`) that the receipt identity matches, commissioning commands return `TEE_ERROR_NOT_SUPPORTED`, and concurrent sessions return `TEE_ERROR_BUSY`.

## 6. Offline admission ceremony and DeviceRegistry registration

Once the production TA is booted and verified, derive the exact measurements from the **installed signed TA file** (TA signatures are randomized per build) and run the offline admission ceremony on the authority workstation:

1. **Create an enrollment challenge and capture platform attestation on the Jetson:**
   - [`scripts/admission/create_enrollment_challenge.sh`](../scripts/admission/create_enrollment_challenge.sh)
   - [`scripts/admission/capture_enrollment.sh`](../scripts/admission/capture_enrollment.sh)
2. **Derive the measurement policy and preflight:**
   - [`scripts/admission/derive_enrollment_policy.py`](../scripts/admission/derive_enrollment_policy.py)
   - [`scripts/admission/preflight_admission.sh`](../scripts/admission/preflight_admission.sh)
3. **Run the offline admission authority ceremony** (see [`aztec/apps/admission_authority/offline_provision.ts`](../aztec/apps/admission_authority/offline_provision.ts)) into an owner-only (`0700`) directory outside the repository:

   ```sh
   cd aztec
   scripts/run_tsx_aztec_runtime.sh apps/admission_authority/offline_provision.ts \
     --mode production \
     --challenge-request /path/to/challenge.json \
     --attestation-capture /path/to/capture.json \
     --measurement-policy /path/to/policy.json \
     --policy-provenance /path/to/provenance.json \
     --output-root /path/to/owner-only-ceremony-out \
     --expect-challenge-sha256 CHALLENGE_SHA256 \
     --expect-capture-sha256 CAPTURE_SHA256 \
     --expect-policy-sha256 POLICY_SHA256 \
     --expect-provenance-sha256 PROVENANCE_SHA256 \
     --expect-evidence-sha256 EVIDENCE_SHA256 \
     --expect-receipt-key-sha256 RECEIPT_PUBLIC_KEY_SHA256
   ```

   Retain the private ceremony outputs offline. Transfer only the private registration witness (mode `0600` in an owner-only `0700` directory) to the Jetson, and keep the public device certificate for registration.

4. **Deploy the `DeviceRegistry` and register the cell** using [`aztec/apps/cell/cell_live_registration.sh`](../aztec/apps/cell/cell_live_registration.sh) from the installed release's `aztec/` directory (see [`docs/INSTALL.md`](../docs/INSTALL.md) for the exact release registration step).

## 7. Pre-install readiness checklist

Before proceeding to [`docs/INSTALL.md`](../docs/INSTALL.md), confirm every item below:

- [ ] Jetson boots on slot A (`nvbootctrl get-current-slot` prints `0`) with the custom OP-TEE core and `tee-supplicant` running.
- [ ] `/dev/tee0` grants `rw` ACL to the cell service user while preserving `0600` root ownership.
- [ ] The scoped Docker daemon runs from root-controlled paths on its group-scoped socket (`root:<cell group> 0660`) with the pinned Aztec image and the site-built PRC coordinator image (`jetson.coordinator.image_id`, [`docs/REPRODUCE.md`](../docs/REPRODUCE.md#6-arm64-coordinator-image-offline-locked-build)) loaded.
- [ ] The signed production TA (`877663a7-e7d8-4e3d-82f9-0c1b078f3075.ta`) is installed, passes `production-negative-probe`, and has no commissioning or retired TAs present in `/usr/lib/optee_armtz/`.
- [ ] The controller is configured with the commissioned command public key (`authority.der`) and rejects commands signed by any other key without actuation.
- [ ] Direct Ethernet addresses and pinned Fast DDS profiles are verified on both machines ([`docs/NETWORK.md`](../docs/NETWORK.md)).
- [ ] The cell's Aztec wallet, Barretenberg CRS (including Grumpkin), TLS credentials, comms keypair, and public admission certificate / private witness are provisioned in restricted directories (`0700`/`0600`).

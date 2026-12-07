# Building and flashing the custom OP-TEE core (blank board only)

This guide covers one step of [first-time device setup](../README.md): building a Jetson TOS image whose OP-TEE core contains the atomic attestation PTA, and flashing it into the board's QSPI slot A. It is a source-and-procedure map; no OP-TEE images, BSP trees, firmware, logs or keys belong in this repository.

## Which boards need this

| Board state | What to do |
| --- | --- |
| **Blank board** (stock Jetson Linux, never commissioned for leasing) | Follow this guide, then continue with [§2.4 onward of the device-setup guide](../README.md#2-custom-op-tee-core-with-the-atomic-attestation-pta). |
| **Already-commissioned board** (custom core on slot A, signed production TA installed, admission complete) | **Do not re-flash.** Re-flashing replaces the OP-TEE core that the admission ceremony measured, so the existing admission certificate and registration would no longer match it. Verify the boot state only ([Verify the booted image](#5-verify-the-booted-image)) and keep the installed TA and boot chain. The deployed cell is already commissioned. |

Reflashing changes the measurements that the buyer verifies. Commission and review the new identity before offering rentals.

## 1. Inputs

| Input | Source and check |
| --- | --- |
| Jetson Linux R36.5 BSP (`Linux_for_Tegra/`) for the Orin Nano developer kit | NVIDIA Jetson Linux download page, under the NVIDIA software license shown there. [`core_build_prepare.py`](core_build_prepare.py) checks the stock `bootloader/tos-optee_t234.img`, `bootloader/standalonemm_optee_t234.bin` and `nv_tegra/tos-scripts/gen_tos_part_img.py` against pinned SHA-256 digests. |
| NVIDIA OP-TEE public source archive for the same release | Extracted from the release's public sources package (BSD-2-Clause OP-TEE plus NVIDIA notices). `core_build_prepare.py` pins the archive SHA-256, the pristine `optee/` tree digest and NVIDIA's `optee_src_build.sh` / `nvcommon_build.sh`. Pristine upstream revision `0eced3cd13e02d49a8025ba51645d5fe93452219`. |
| Repository source overlay | [`runtime/cell/tee/pta/atomic_attestation_optee/`](../../runtime/cell/tee/pta/atomic_attestation_optee/README.md): the atomic attestation PTA and the reviewed fTPM boot guard, each hash-checked. |
| AArch64 cross-compiler | NVIDIA's hosted `aarch64--glibc--stable-2022.08-1` toolchain, "(Buildroot 2022.08) 11.3.0", pinned by SHA-256 below. Bootlin's toolchain of the same name differs and lacks the `pkg-config` that the build needs. |

Use the **36.5.2** BSP and BSP Sources downloads from the [NVIDIA Jetson Linux release](https://developer.nvidia.com/embedded/jetson-linux-r3652). Verify the driver package against NVIDIA's release checksums and SHA-256 `752326264c5e16826d3044a78e59ae06109467d37705143b94e664c91a471f47`. Verify the outer `public_sources.tbz2` SHA-256 `4347a718e828edebee0d776d2110870d02a1d5766665d06c0abd3f325b1801d5`. Obtain and use the BSP and binary firmware under the Software License Agreement on the release page. Preserve the corresponding notices for the open-source components.

Download NVIDIA's hosted AArch64 cross-compiler for a Linux x86-64 build host from [`aarch64--glibc--stable-2022.08-1.tar.bz2`](https://developer.nvidia.com/downloads/embedded/l4t/r36_release_v3.0/toolchain/aarch64--glibc--stable-2022.08-1.tar.bz2). NVIDIA publishes no checksum for it. Verify the cross-compiler archive SHA-256 `8af54f268c462b2d0737df8789b5e35db03a2d1ecbec90e20948f66f9244fcdd` before extraction.

Run the [compile/link check](../README.md#2-custom-op-tee-core-with-the-atomic-attestation-pta) first; it proves the overlay builds against the pinned tree before you prepare anything flashable.

## 2. Prepare the isolated build tree

[`core_build_prepare.py`](core_build_prepare.py) copies the pristine tree to a new directory, applies the overlay and the fTPM guard, enables `CFG_ATTESTATION_PTA=y` and `CFG_JETSON_FTPM_HELPER_PTA=y` in the copied `optee_src_build.sh` (`CFG_TEGRA_FUSE=y` comes from the unchanged platform configuration), and extracts the **stock** secure monitor and OP-TEE DTB from the BSP's stock TOS image. It never modifies the BSP or the pristine tree, and never flashes:

```sh
python3 device-setup/flash/core_build_prepare.py \
  --repo /path/to/clean-checkout \
  --pristine /path/to/extracted-nvidia-optee-sources \
  --bsp /path/to/Linux_for_Tegra \
  --source-archive /path/to/public_sources.tbz2 \
  --output /path/to/new-core-build
```

Expect `CORE_PREPARATION_OK`. Keep the generated `build-inputs.json`: it records the archive, tree, stock TOS, monitor, DTB, StandaloneMM and overlay digests.

## 3. Build the OP-TEE core and the TOS image

Build the core with NVIDIA's script in the prepared tree, using the cross-compiler and StandaloneMM variables that the NVIDIA OP-TEE build instructions for this release specify. `CORE_ONLY=1` stops after the core link, before the optional legacy `xtest` stage:

```sh
cd /path/to/new-core-build
export CROSS_COMPILE_AARCH64_PATH=/path/to/nvidia-toolchain/aarch64--glibc--stable-2022.08-1
export UEFI_STMM_PATH=/path/to/Linux_for_Tegra/bootloader/standalonemm_optee_t234.bin
CORE_ONLY=1 ./optee_src_build.sh -p t234
sha256sum optee/build/t234/core/tee-raw.bin
```

The build exports `optee/build/t234/export-ta_arm64` for `TA_DEV_KIT_DIR` and `optee/install/t234/usr` for `OPTEE_CLIENT_EXPORT`. Host emulator builds also need a C compiler and OpenSSL 3 development headers.

Pack the new core with the **stock** monitor and DTB extracted in step 2, so that only the OP-TEE OS part of the TOS image changes:

```sh
python3 /path/to/Linux_for_Tegra/nv_tegra/tos-scripts/gen_tos_part_img.py \
  --monitor ./monitor-36.5.2.bin \
  --os ./optee/build/t234/core/tee-raw.bin \
  --dtb ./tegra234-optee-vendor.dtb \
  --tostype optee \
  ./tos.img
sha256sum ./tos.img
```

Record the `tee-raw.bin` and `tos.img` digests with the build inputs. The admission measurement policy is later derived from the booted core.

## 4. Flash slot A (QSPI only)

Hand the image to the BSP and flash only the QSPI boot firmware of slot A, leaving the NVMe root filesystem untouched. Put the board in recovery mode, connected over USB-C to the flashing host:

```sh
cp /path/to/new-core-build/tos.img /path/to/Linux_for_Tegra/bootloader/tos-optee_t234.img
cd /path/to/Linux_for_Tegra
sudo ./flash.sh --qspi-only --no-systemimg \
  -c ./bootloader/generic/cfg/flash_t234_qspi.xml \
  jetson-orin-nano-devkit-super internal
```

Copy the image into a disposable copy of `Linux_for_Tegra` if the stock BSP must stay pristine. A full root-filesystem flash (`tools/kernel_flash/l4t_initrd_flash.sh`) is needed only when the root filesystem itself must be rebuilt; it is not part of installing the core.

## 5. Verify the booted image

On the Jetson after reboot:

```sh
sudo nvbootctrl get-current-slot          # must print 0 (slot A)
sudo nvbootctrl dump-slots-info           # slot 0 normal, retry count preserved
systemctl is-active tee-supplicant        # active
ls -l /dev/tee0                           # present, root:root 0600 before the ACL rule
```

Then install [`boot/lease-boot-verify.service`](../boot/lease-boot-verify.service) and keep `nv-l4t-bootloader-config.service` masked as described in the [device-setup guide](../README.md#2-custom-op-tee-core-with-the-atomic-attestation-pta), so firmware capsule updates cannot overwrite the custom slot and every healthy slot-A boot is marked successful.

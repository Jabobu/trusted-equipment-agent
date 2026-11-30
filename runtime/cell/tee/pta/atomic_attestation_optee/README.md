# Atomic Attestation OP-TEE Overlay

This directory contains the atomic attestation PTA source replacement for
NVIDIA's external OP-TEE tree without modifying the BSP checkout. It replaces
only:

- `core/pta/attestation.c`
- `lib/libutee/include/pta_attestation.h`

It also applies the reviewed `ftpm_boot_guard.patch` to
`core/pta/tegra/jetson_ftpm_helper_pta.c`. This is a required boot-safety
delta for the minimal T234 profile where `CFG_JETSON_FTPM_HELPER_PTA=y` but
the main `bc50d971-d4c9-42c4-82cb-343fb7f37896` ms-tpm TA is not embedded.

The pinned upstream revision is
`0eced3cd13e02d49a8025ba51645d5fe93452219`. The required pristine source
hashes are:

```text
63d1e9d1c13909599000c03a13544f3643aefd3b78241b0ac6c4b010b906ac1c  core/pta/attestation.c
97ca42ee44dfc21c94b00917f5c126aecee5f9bb4e9dd8e8a8751b32206325e6  lib/libutee/include/pta_attestation.h
6b3ba20ecb2a5b50c37283b5386d19170468ff810ff059f4eaedfa47bcfe2991  core/pta/tegra/jetson_ftpm_helper_pta.c
```

The fTPM guard must produce exactly
`569fc1b5eaa43b8bb52604531c67d716211ff4975a74f293bb1202d58343977c`.
It preserves direct T234 fuse queries used by the atomic Attestation PTA but
does not call `init_ftpm_ta()` during `driver_init_late`; the helper stays
not-ready for the absent ms-tpm service instead of blocking normal-world boot.
The atomic PTA itself reads the T234 fuse surface directly, and none of its
key, storage, measurement, transcript, or command paths execute at boot.

The overlay is intentionally incompatible. It deletes the generic RSA/split
commands and exposes only one caller-restricted atomic P-256 command. The core
reads `ecid[3] || ecid[2] || ecid[1] || ecid[0]` as unsigned big-endian words,
derives the pseudonymous device ID internally, measures the authenticated
Lease Execution TA caller and OP-TEE, constructs the exact 308-byte transcript,
and returns one 442-byte low-s P-256 envelope. Raw ECID and private keys are
never returned.

The new P-256 key uses the distinct object identity
`mfg_platform_attest_p256_v1`; the historical RSA object is neither read nor
deleted. Registration/opening do not generate a missing key. Only an
enrollment-purpose call may create the new record, and corruption never falls
through to regeneration.

Apply to a disposable or explicitly approved OP-TEE checkout, then verify:

```sh
runtime/cell/tee/pta/atomic_attestation_optee/apply_overlay.sh \
  --apply /path/to/optee_os
runtime/cell/tee/pta/atomic_attestation_optee/apply_overlay.sh \
  --check /path/to/optee_os
```

The compile/link check in the complete pinned NVIDIA
T234 tree. `compile_check.sh` verifies the pristine revision and both base and
overlay hashes plus the pristine and guarded fTPM-helper hashes, copies the
tree to a new scratch directory, applies all required overlays there, and
builds with both `CFG_ATTESTATION_PTA=y`, `CFG_JETSON_FTPM_HELPER_PTA=y`, and
the platform-provided `CFG_TEGRA_FUSE=y`. It refuses to compile an unexplained
or unguarded fTPM helper before invoking `make`:

```sh
scratch=$(mktemp -d)
rmdir "$scratch"
CROSS_COMPILE64=aarch64-linux-gnu- NPROC=2 \
  runtime/cell/tee/pta/atomic_attestation_optee/compile_check.sh \
  /path/to/pinned/optee_os "$scratch"
```

The 2026-07-20 disposable Ubuntu 24.04 check used GCC 13.3.0. It first caught
the unsupported `uuid_equal()` call, which was replaced by the exact
`memcmp(..., sizeof(TEE_UUID))` idiom used by this NVIDIA revision. The corrected
source compiled `core/pta/attestation.o` and linked `core/tee.elf` and
`core/tee-raw.bin`. The repository `compile_check.sh` wrapper was then run from
scratch against the same pristine tree and produced:

```text
7f62d72ba4b1781338876d1a9b7b2d3e67818285aa8541c9c28cd68fec75dadc  core/pta/attestation.o
f40bbcf976174706681713e6816d20bc1574faa7a25f1270bc28703da7a59b24  core/tee.elf
e263bfd2f4a580dfeeed819ca9d9663447441fff95f8478e3070069e02301fe8  core/tee-raw.bin
```

These hashes identify that disposable scratch build only. OP-TEE build outputs
embed build metadata and paths, so the source/revision checks above are the
reproducible identity; target flashing records the final approved NVIDIA
toolchain and complete TOS image build before activation.

The source has an explicit `CFG_TEGRA_FUSE` compile guard. A non-Tegra build
remains portable when `CFG_ATTESTATION_PTA=n`; enabling this hardware-specific
PTA without the guarded Tegra fuse API is a deliberate compile-time error.
Build the pinned Tegra tree with `CFG_ATTESTATION_PTA=y` and the normal T234
toolchain, then follow [`device-setup/README.md`](../../../../../device-setup/README.md)
before applying the overlay, flashing slot A, or commissioning a board.

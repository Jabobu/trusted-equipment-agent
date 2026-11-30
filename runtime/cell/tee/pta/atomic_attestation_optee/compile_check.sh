#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
set -eu

EXPECTED_REVISION=0eced3cd13e02d49a8025ba51645d5fe93452219
BASE_CORE_SHA256=63d1e9d1c13909599000c03a13544f3643aefd3b78241b0ac6c4b010b906ac1c
BASE_HEADER_SHA256=97ca42ee44dfc21c94b00917f5c126aecee5f9bb4e9dd8e8a8751b32206325e6
OVERLAY_CORE_SHA256=4034964fec4e30d23056ddbdf628254d4902ea9a583ad818c42fa3e3d9092d13
OVERLAY_HEADER_SHA256=5fc29aa7f8ed1c1475c28519adc9bd555f12c614845838210746d7902570c802
BASE_FTPM_HELPER_SHA256=6b3ba20ecb2a5b50c37283b5386d19170468ff810ff059f4eaedfa47bcfe2991
GUARDED_FTPM_HELPER_SHA256=569fc1b5eaa43b8bb52604531c67d716211ff4975a74f293bb1202d58343977c
FTPM_BOOT_GUARD_PATCH_SHA256=174a1d8a76fc49820b0637a05cd784c9dd6992aad3fe19fde949dd4e61f75ff2

usage()
{
	echo "usage: $0 <pristine-optee_os-tree> <new-scratch-directory>" >&2
	exit 2
}

sha256_file()
{
	sha256sum "$1" | awk '{print $1}'
}

[ "$#" -eq 2 ] || usage
source_tree=$1
scratch=$2
[ -d "$source_tree" ] || { echo "missing OP-TEE tree: $source_tree" >&2; exit 1; }
[ ! -e "$scratch" ] || { echo "scratch path already exists: $scratch" >&2; exit 1; }

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
source_core=$source_tree/core/pta/attestation.c
source_header=$source_tree/lib/libutee/include/pta_attestation.h
source_ftpm_helper=$source_tree/core/pta/tegra/jetson_ftpm_helper_pta.c
overlay_core=$script_dir/overlay/core/pta/attestation.c
overlay_header=$script_dir/overlay/lib/libutee/include/pta_attestation.h
ftpm_boot_guard_patch=$script_dir/ftpm_boot_guard.patch

[ "$(git -C "$source_tree" rev-parse HEAD)" = "$EXPECTED_REVISION" ] || {
	echo "OP-TEE revision mismatch" >&2
	exit 1
}
[ "$(sha256_file "$source_core")" = "$BASE_CORE_SHA256" ] || {
	echo "pristine core source hash mismatch" >&2
	exit 1
}
[ "$(sha256_file "$source_header")" = "$BASE_HEADER_SHA256" ] || {
	echo "pristine header source hash mismatch" >&2
	exit 1
}
[ "$(sha256_file "$source_ftpm_helper")" = "$BASE_FTPM_HELPER_SHA256" ] || {
	echo "pristine fTPM helper source hash mismatch; refusing a build with an unguarded or unexplained helper" >&2
	exit 1
}
[ "$(sha256_file "$overlay_core")" = "$OVERLAY_CORE_SHA256" ] || {
	echo "repository core overlay hash mismatch" >&2
	exit 1
}
[ "$(sha256_file "$overlay_header")" = "$OVERLAY_HEADER_SHA256" ] || {
	echo "repository header overlay hash mismatch" >&2
	exit 1
}
[ "$(sha256_file "$ftpm_boot_guard_patch")" = "$FTPM_BOOT_GUARD_PATCH_SHA256" ] || {
	echo "repository fTPM boot-guard patch hash mismatch" >&2
	exit 1
}

mkdir -p "$scratch"
cp -a "$source_tree" "$scratch/optee_os"
install -m 0644 "$overlay_core" "$scratch/optee_os/core/pta/attestation.c"
install -m 0644 "$overlay_header" \
	"$scratch/optee_os/lib/libutee/include/pta_attestation.h"
patch -d "$scratch/optee_os" -p1 --forward --batch < "$ftpm_boot_guard_patch"
[ "$(sha256_file "$scratch/optee_os/core/pta/tegra/jetson_ftpm_helper_pta.c")" = \
	"$GUARDED_FTPM_HELPER_SHA256" ] || {
	echo "fTPM boot guard did not produce the reviewed source" >&2
	exit 1
}

cross_compile64=${CROSS_COMPILE64:-aarch64-linux-gnu-}
python3_bin=${PYTHON3:-python3}
make_bin=${MAKE:-make}
jobs=${NPROC:-2}

"$make_bin" -C "$scratch/optee_os" \
	PLATFORM=tegra \
	PLATFORM_FLAVOR=t234 \
	CROSS_COMPILE64="$cross_compile64" \
	PYTHON3="$python3_bin" \
	NV_CCC_PREBUILT="$scratch/optee_os/prebuilt/t234/libcommon_crypto.a" \
	CFG_ATTESTATION_PTA=y \
	CFG_JETSON_FTPM_HELPER_PTA=y \
	O="$scratch/build" \
	-j"$jobs"

test -s "$scratch/build/core/tee.elf"
test -s "$scratch/build/core/tee-raw.bin"
sha256sum "$scratch/build/core/tee.elf" "$scratch/build/core/tee-raw.bin"

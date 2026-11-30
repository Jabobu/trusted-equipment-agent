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
	echo "usage: $0 --check|--apply <optee_os_tree>" >&2
	exit 2
}

sha256_file()
{
	sha256sum "$1" | awk '{print $1}'
}

[ "$#" -eq 2 ] || usage
mode=$1
tree=$2
case "$mode" in
	--check|--apply) ;;
	*) usage ;;
esac

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
overlay_core=$script_dir/overlay/core/pta/attestation.c
overlay_header=$script_dir/overlay/lib/libutee/include/pta_attestation.h
ftpm_boot_guard_patch=$script_dir/ftpm_boot_guard.patch
target_core=$tree/core/pta/attestation.c
target_header=$tree/lib/libutee/include/pta_attestation.h
target_ftpm_helper=$tree/core/pta/tegra/jetson_ftpm_helper_pta.c

[ -f "$target_core" ] || { echo "missing $target_core" >&2; exit 1; }
[ -f "$target_header" ] || { echo "missing $target_header" >&2; exit 1; }
[ -f "$target_ftpm_helper" ] || { echo "missing $target_ftpm_helper" >&2; exit 1; }
[ "$(git -C "$tree" rev-parse HEAD)" = "$EXPECTED_REVISION" ] || {
	echo "OP-TEE revision mismatch" >&2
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

current_core=$(sha256_file "$target_core")
current_header=$(sha256_file "$target_header")
current_ftpm_helper=$(sha256_file "$target_ftpm_helper")
if [ "$mode" = "--apply" ]; then
	if [ "$current_core" != "$BASE_CORE_SHA256" ] ||
	   [ "$current_header" != "$BASE_HEADER_SHA256" ] ||
	   [ "$current_ftpm_helper" != "$BASE_FTPM_HELPER_SHA256" ]; then
		echo "refusing to replace non-baseline OP-TEE sources" >&2
		exit 1
	fi
	install -m 0644 "$overlay_core" "$target_core"
	install -m 0644 "$overlay_header" "$target_header"
	patch -d "$tree" -p1 --forward --batch < "$ftpm_boot_guard_patch"
	current_core=$(sha256_file "$target_core")
	current_header=$(sha256_file "$target_header")
	current_ftpm_helper=$(sha256_file "$target_ftpm_helper")
fi

[ "$current_core" = "$OVERLAY_CORE_SHA256" ] || {
	echo "core overlay is not applied" >&2
	exit 1
}
[ "$current_header" = "$OVERLAY_HEADER_SHA256" ] || {
	echo "header overlay is not applied" >&2
	exit 1
}
[ "$current_ftpm_helper" = "$GUARDED_FTPM_HELPER_SHA256" ] || {
	echo "fTPM boot guard is not applied" >&2
	exit 1
}
echo "atomic attestation and fTPM boot-guard overlays verified at $EXPECTED_REVISION"

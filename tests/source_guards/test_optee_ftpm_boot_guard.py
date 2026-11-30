from __future__ import annotations

import hashlib
from pathlib import Path
import subprocess


REPO_ROOT = Path(__file__).resolve().parents[2]
OVERLAY = REPO_ROOT / "runtime/cell/tee/pta/atomic_attestation_optee"
PRISTINE_SHA256 = "6b3ba20ecb2a5b50c37283b5386d19170468ff810ff059f4eaedfa47bcfe2991"
GUARDED_SHA256 = "569fc1b5eaa43b8bb52604531c67d716211ff4975a74f293bb1202d58343977c"
PATCH_SHA256 = "174a1d8a76fc49820b0637a05cd784c9dd6992aad3fe19fde949dd4e61f75ff2"


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_ftpm_patch_removes_boot_time_launch_and_has_frozen_hashes() -> None:
    patch_path = OVERLAY / "ftpm_boot_guard.patch"
    patch = read_text(patch_path)
    apply_script = read_text(OVERLAY / "apply_overlay.sh")
    compile_script = read_text(OVERLAY / "compile_check.sh")

    assert "-\trc = init_ftpm_ta();" in patch
    assert "+\trc = TEE_ERROR_ITEM_NOT_FOUND;" in patch
    assert "bc50d971-d4c9-42c4-82cb-343fb7f37896" not in patch
    assert hashlib.sha256(patch_path.read_bytes()).hexdigest() == PATCH_SHA256
    for script in (apply_script, compile_script):
        assert PRISTINE_SHA256 in script
        assert GUARDED_SHA256 in script
        assert "FTPM_BOOT_GUARD_PATCH_SHA256=" in script
        assert "ftpm_boot_guard.patch" in script
    assert compile_script.index("GUARDED_FTPM_HELPER_SHA256") < compile_script.index(
        '"$make_bin" -C'
    )
    assert compile_script.index("fTPM boot guard did not produce") < compile_script.index(
        '"$make_bin" -C'
    )


def test_guard_applies_to_exact_pristine_function_and_rejects_reapply(tmp_path: Path) -> None:
    target = tmp_path / "core/pta/tegra/jetson_ftpm_helper_pta.c"
    target.parent.mkdir(parents=True)
    prefix = "/* frozen fixture */\n" * 729
    body = """static TEE_Result jetson_ftpm_helper_pta_init(void)
{
\tTEE_Result rc = TEE_SUCCESS;

\t/* Launch fTPM TA */
\trc = init_ftpm_ta();

\t/* Initialize fTPM properties */
\tmemset(&ftpm_property, 0, sizeof(ftpm_property_t));
}
"""
    target.write_text(prefix + body, encoding="utf-8")

    first = subprocess.run(
        ["patch", "-d", str(tmp_path), "-p1", "--forward", "--batch"],
        input=read_text(OVERLAY / "ftpm_boot_guard.patch"),
        text=True,
        capture_output=True,
        check=False,
    )
    assert first.returncode == 0, first.stderr
    guarded = read_text(target)
    init_body = guarded[guarded.index("jetson_ftpm_helper_pta_init"):]
    assert "rc = init_ftpm_ta();" not in init_body
    assert "rc = TEE_ERROR_ITEM_NOT_FOUND;" in init_body

    second = subprocess.run(
        ["patch", "-d", str(tmp_path), "-p1", "--forward", "--batch"],
        input=read_text(OVERLAY / "ftpm_boot_guard.patch"),
        text=True,
        capture_output=True,
        check=False,
    )
    assert second.returncode != 0


def test_atomic_readme_freezes_boot_boundary() -> None:
    readme = read_text(OVERLAY / "README.md")
    assert "does not call `init_ftpm_ta()` during `driver_init_late`" in readme
    assert "atomic PTA itself reads the T234 fuse surface directly" in readme
    assert "none of its" in readme and "command paths execute at boot" in readme


def test_atomic_pta_has_direct_fuse_command_path_but_no_boot_initcall() -> None:
    source = read_text(OVERLAY / "overlay/core/pta/attestation.c")
    assert "tegra_fuse_get_ecid()" in source
    assert "pseudo_ta_register" in source
    assert "driver_init" not in source
    assert "service_init" not in source


def test_reviewed_source_hash_constants_are_well_formed() -> None:
    assert len(bytes.fromhex(PRISTINE_SHA256)) == hashlib.sha256().digest_size
    assert len(bytes.fromhex(GUARDED_SHA256)) == hashlib.sha256().digest_size

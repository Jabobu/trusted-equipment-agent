from __future__ import annotations

import os
from pathlib import Path
import stat
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from runtime.cell.installer import install_admission_private_layout as layout


@pytest.fixture
def base(tmp_path: Path) -> Path:
    target = tmp_path / "opt/manufacturing-cell"
    target.mkdir(parents=True, mode=0o755)
    target.chmod(0o755)
    return target


def release_sources() -> set[str]:
    """Files the V1 release packager (``jetson_package_source.py``) selects."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "jetson_package_source", REPO_ROOT / "runtime/cell/installer/jetson_package_source.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return set(module.selected_sources(REPO_ROOT))


def ensure(base: Path) -> Path:
    return layout.ensure_layout(base, root_uid=os.geteuid(), root_gid=os.getegid())


def test_fresh_and_idempotent_install(base: Path) -> None:
    path = ensure(base)
    first = path.stat()
    assert stat.S_IMODE(first.st_mode) == 0o711
    assert list(path.iterdir()) == []
    assert ensure(base) == path
    second = path.stat()
    assert (first.st_dev, first.st_ino) == (second.st_dev, second.st_ino)


@pytest.mark.parametrize("kind", ["wrong-mode", "symlink", "file", "unexpected-entry"])
def test_incompatible_existing_path_fails_closed(base: Path, kind: str) -> None:
    path = base / layout.DIRECTORY_NAME
    if kind == "symlink":
        path.symlink_to(base)
    elif kind == "file":
        path.write_text("not a directory", encoding="utf-8")
    else:
        path.mkdir(mode=0o711)
        path.chmod(0o711)
        if kind == "wrong-mode":
            path.chmod(0o700)
        else:
            (path / "unknown").write_text("x", encoding="utf-8")
    with pytest.raises(layout.LayoutError):
        ensure(base)


def test_existing_enrollment_workspace_is_untouched(base: Path) -> None:
    private = base / "private"
    private.mkdir(mode=0o700)
    private.chmod(0o700)
    for name in ("enrollment", "enrollment-request", "enrollment-tools"):
        child = private / name
        child.mkdir(mode=0o700)
        (child / "sentinel").write_bytes(name.encode())
    before = {
        path.relative_to(private): (
            path.lstat().st_mode,
            path.lstat().st_uid,
            path.lstat().st_gid,
            path.read_bytes() if path.is_file() else None,
        )
        for path in [private, *sorted(private.rglob("*"))]
    }
    ensure(base)
    after = {
        path.relative_to(private): (
            path.lstat().st_mode,
            path.lstat().st_uid,
            path.lstat().st_gid,
            path.read_bytes() if path.is_file() else None,
        )
        for path in [private, *sorted(private.rglob("*"))]
    }
    assert after == before


def test_mount_point_is_rejected(base: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = base / layout.DIRECTORY_NAME
    path.mkdir(mode=0o711)
    path.chmod(0o711)
    monkeypatch.setattr(layout.os.path, "ismount", lambda candidate: Path(candidate) == path)
    with pytest.raises(layout.LayoutError, match="mount point"):
        ensure(base)


def test_release_excludes_credentials() -> None:
    sources = release_sources()
    forbidden = (
        "device_admission_witness.json",
        "admission_authority_private_key.pem",
        "registration_blind_master.bin",
        "ceremony_manifest.json",
    )
    assert all(not any(secret in source for secret in forbidden) for source in sources)


def test_installer_source_never_creates_witness() -> None:
    source = (REPO_ROOT / "runtime/cell/installer/install_admission_private_layout.py").read_text(
        encoding="utf-8"
    )
    assert "device_admission_witness.json" not in source
    assert "PRIVATE_CREDENTIAL_CREATED=false" in source

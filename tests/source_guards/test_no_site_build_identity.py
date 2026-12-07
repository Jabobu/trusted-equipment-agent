"""The public tree ships recipes and metadata locks, never a site's build output.

A locally built coordinator image ID belongs in that site's ``site.json``
(``jetson.coordinator.image_id``) and private build receipt. Packages, wheels
and archives are acquired and verified at build time (docker/stage_prc_context.py).
"""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
BINARY_SUFFIXES = ('.deb', '.whl', '.tar', '.tar.gz', '.tgz', '.tar.xz', '.tar.zst', '.zip', '.7z', '.rpm')


def tracked():
    out = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z'], check=True, capture_output=True).stdout
    return [name for name in out.decode().split('\0') if name]


def test_no_package_wheel_or_archive_is_tracked():
    assert [name for name in tracked() if name.lower().endswith(BINARY_SUFFIXES)] == []

"""The public tree ships recipes and metadata locks, never a site's build output.

A locally built coordinator image ID belongs in that site's ``site.json``
(``jetson.coordinator.image_id``) and private build receipt. Packages, wheels
and archives are acquired and verified at build time (docker/stage_prc_context.py).
"""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
# The lab's earlier local coordinator image ID, split so this guard does not contain it.
LAB_LOCAL_IMAGE_ID = 'd777126a4ff4f893ac6c6acee74a95cd' + '953ba2ce61a862d28dbdc40ebbd1d486'
BINARY_SUFFIXES = ('.deb', '.whl', '.tar', '.tar.gz', '.tgz', '.tar.xz', '.tar.zst', '.zip', '.7z', '.rpm')


def tracked():
    out = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z'], check=True, capture_output=True).stdout
    return [name for name in out.decode().split('\0') if name]


def test_no_tracked_file_embeds_the_lab_local_image_id():
    hits = [name for name in tracked()
            if (ROOT / name).is_file() and LAB_LOCAL_IMAGE_ID.encode() in (ROOT / name).read_bytes()]
    assert hits == []


def test_no_package_wheel_or_archive_is_tracked():
    assert [name for name in tracked() if name.lower().endswith(BINARY_SUFFIXES)] == []

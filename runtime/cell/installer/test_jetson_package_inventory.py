"""Host test of the ARM64 staging inventory's optional source commit (no release is built)."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
from unittest import mock

import pytest

spec = importlib.util.spec_from_file_location('jetson_package_inventory',
                                              Path(__file__).with_name('jetson_package_inventory.py'))
inv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inv)

COMMIT = '0123456789abcdef0123456789abcdef01234567'


@pytest.fixture
def staged(tmp_path):
    root = tmp_path / 'staged'
    for name in inv.ROOTS:
        (root / name).mkdir(parents=True)
    (root / 'bin/tool').write_bytes(b'\x7fELF\x02\x01' + bytes(12) + (183).to_bytes(2, 'little'))
    (root / 'source/file.txt').write_text('payload\n')
    pins = {'source/file.txt': inv.digest(root / 'source/file.txt')}
    with mock.patch.object(inv, 'PINS', pins), mock.patch.object(inv, 'ELFS', ('bin/tool',)), \
            mock.patch.object(inv.platform, 'system', return_value='Linux'), \
            mock.patch.object(inv.platform, 'machine', return_value='aarch64'), \
            mock.patch.object(inv.subprocess, 'run',
                              return_value=mock.Mock(stdout='v24.15.0 1.0.0-rc.3 6.0.0')):
        yield root


def run(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        inv.main([str(a) for a in argv])
    return out.getvalue()


def test_no_private_commit_is_hard_coded():
    assert '2cb25ae1d5dab1ea679ec83d9a30bb29ab7e51bc' not in Path(inv.__file__).read_text()


def test_capture_without_a_commit_omits_the_key(staged, tmp_path):
    manifest = tmp_path / 'm.json'
    assert run('capture', '--root', staged, '--manifest', manifest).startswith('CAPTURE_OK')
    document = json.loads(manifest.read_text())
    assert set(document) == {'schema_version', 'entries'}
    assert 'VERIFY_OK' in run('verify', '--root', staged, '--manifest', manifest)


def test_capture_with_a_commit_records_it(staged, tmp_path):
    manifest = tmp_path / 'm.json'
    run('capture', '--root', staged, '--manifest', manifest, '--source-commit', COMMIT)
    assert json.loads(manifest.read_text())['source_base_commit'] == COMMIT
    assert 'VERIFY_OK' in run('verify', '--root', staged, '--manifest', manifest)
    assert 'VERIFY_OK' in run('verify', '--root', staged, '--manifest', manifest, '--source-commit', COMMIT)
    with pytest.raises(ValueError, match='source commit mismatch'):
        run('verify', '--root', staged, '--manifest', manifest, '--source-commit', 'f' * 40)


@pytest.mark.parametrize('value', ['abc', COMMIT.upper(), COMMIT + '0', 'g' * 40, ''])
def test_a_malformed_commit_is_refused(staged, tmp_path, value):
    with pytest.raises(SystemExit) as e, contextlib.redirect_stderr(io.StringIO()):
        run('capture', '--root', staged, '--manifest', tmp_path / 'm.json', '--source-commit', value)
    assert e.value.code == 2
    assert not (tmp_path / 'm.json').exists()


def test_verify_accepts_a_legacy_manifest_with_the_key_and_still_checks_content(staged, tmp_path):
    legacy = inv.inventory(staged)
    legacy['source_base_commit'] = '2' * 40
    manifest = tmp_path / 'legacy.json'
    manifest.write_text(json.dumps(legacy))
    assert 'VERIFY_OK' in run('verify', '--root', staged, '--manifest', manifest)
    (staged / 'source/extra.txt').write_text('new\n')
    with pytest.raises(ValueError, match='inventory mismatch'):
        run('verify', '--root', staged, '--manifest', manifest)
    (staged / 'source/extra.txt').unlink()
    legacy['source_base_commit'] = 'not-a-commit'
    manifest.write_text(json.dumps(legacy))
    with pytest.raises(ValueError, match='malformed'):
        run('verify', '--root', staged, '--manifest', manifest)

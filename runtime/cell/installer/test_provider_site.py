"""The provider site is built only from hash-pinned wheels, and the launcher isolates it."""
import hashlib
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from runtime.cell.installer.provider_site import build

REPO = Path(__file__).resolve().parents[3]


def wheel(directory, name, version, files):
    path = directory / f'{name}-{version}-py3-none-any.whl'
    with zipfile.ZipFile(path, 'w') as archive:
        for rel, text in files.items():
            archive.writestr(rel, text)
        archive.writestr(f'{name}-{version}.dist-info/METADATA', f'Name: {name}\nVersion: {version}\n')
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def pins(tmp_path, entries):
    req = tmp_path / 'requirements.txt'
    req.write_text('# pins\n' + ''.join(f'{n}=={v} --hash=sha256:{h}\n' for n, v, h in entries))
    return req


def test_builds_exactly_the_pinned_wheels(tmp_path):
    house = tmp_path / 'house'
    house.mkdir()
    _, a = wheel(house, 'alpha', '1.0', {'alpha/__init__.py': 'VALUE = 1\n'})
    _, b = wheel(house, 'beta_pkg', '2.0', {'beta_pkg/__init__.py': 'VALUE = 2\n'})
    wheel(house, 'gamma', '3.0', {'gamma/__init__.py': ''})  # present but not pinned: ignored
    provenance = build(pins(tmp_path, [('alpha', '1.0', a), ('beta-pkg', '2.0', b)]), house, tmp_path / 'site')
    assert [w['name'] for w in provenance['wheels']] == ['alpha', 'beta-pkg']
    assert (tmp_path / 'site/alpha/__init__.py').read_text() == 'VALUE = 1\n'
    assert not (tmp_path / 'site/gamma').exists()
    assert json.loads((tmp_path / 'site/PROVENANCE.json').read_text())['wheels'][1]['sha256'] == b


@pytest.mark.parametrize('fault', ['wrong_hash', 'unsafe_path', 'data_dir', 'overlap', 'bad_line'])
def test_refuses(tmp_path, fault):
    house = tmp_path / 'house'
    house.mkdir()
    files = {'alpha/__init__.py': ''}
    if fault == 'unsafe_path':
        files = {'../escape.py': ''}
    if fault == 'data_dir':
        files = {'alpha-1.0.data/scripts/run': ''}
    _, a = wheel(house, 'alpha', '1.0', files)
    entries = [('alpha', '1.0', '0' * 64 if fault == 'wrong_hash' else a)]
    if fault == 'overlap':
        _, b = wheel(house, 'beta', '1.0', {'alpha/__init__.py': ''})
        entries.append(('beta', '1.0', b))
    req = pins(tmp_path, entries)
    if fault == 'bad_line':
        req.write_text('alpha>=1.0\n')
    with pytest.raises(ValueError):
        build(req, house, tmp_path / 'site')


def release_with_site(tmp_path):
    release = tmp_path / 'release'
    (release / 'runtime/cell/provider').mkdir(parents=True)
    shutil.copy(REPO / 'runtime/cell/provider/launch.py', release / 'runtime/cell/provider/launch.py')
    (release / 'provider-site/pinnedpkg').mkdir(parents=True)
    (release / 'provider-site/PROVENANCE.json').write_text('{}')
    (release / 'provider-site/pinnedpkg/__init__.py').write_text("WHERE = 'provider-site'\n")
    (release / 'probe_mod.py').write_text(
        'import json, sys, pinnedpkg\n'
        'print(json.dumps({"path": sys.path, "where": pinnedpkg.WHERE, "args": sys.argv[1:]}))\n')
    return release


def test_launcher_puts_only_release_and_site_first_and_drops_system_site(tmp_path):
    release = release_with_site(tmp_path)
    out = subprocess.run([sys.executable, '-I', '-S', 'runtime/cell/provider/launch.py', 'probe_mod', '--x', '1'],
                         cwd=release, capture_output=True, text=True, check=True)
    value = json.loads(out.stdout)
    assert value['path'][:2] == [str(release), str(release / 'provider-site')]
    assert value['where'] == 'provider-site' and value['args'] == ['--x', '1']
    assert not any('site-packages' in p or 'dist-packages' in p for p in value['path'])


def test_launcher_refuses_without_isolation_or_site(tmp_path):
    release = release_with_site(tmp_path)
    plain = subprocess.run([sys.executable, 'runtime/cell/provider/launch.py', 'probe_mod'], cwd=release,
                           capture_output=True, text=True)
    assert plain.returncode != 0 and '-I -S' in plain.stderr
    (release / 'provider-site/PROVENANCE.json').unlink()
    missing = subprocess.run([sys.executable, '-I', '-S', 'runtime/cell/provider/launch.py', 'probe_mod'], cwd=release,
                             capture_output=True, text=True)
    assert missing.returncode != 0 and 'provider-site is missing' in missing.stderr


def test_services_launch_provider_code_through_the_launcher():
    from lab.lease_acceptance import services
    assert services.PROVIDER_PYTHON == ('python3', '-I', '-S', 'runtime/cell/provider/launch.py')

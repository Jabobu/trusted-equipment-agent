"""Host tests of the offline PRC build-context stager (no Docker, no network).

A throwaway GnuPG key signs a synthetic snapshot mirror, and a synthetic Git
repository stands in for the scene, so every refusal path runs offline.
"""
import hashlib
import importlib.util
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('stage_prc_context', REPO / 'docker/stage_prc_context.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
spec = importlib.util.spec_from_file_location('verify_prc_image', REPO / 'docker/verify_prc_image.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)

SNAP = 'https://snapshot.example.invalid/ubuntu/20990101T000000Z/'
ROS2 = {'ros2/prc_interfaces/CMakeLists.txt': b'cmake_minimum_required(VERSION 3.8)\n',
        'ros2/prc_interfaces/package.xml': b'<package format="3"><name>prc_interfaces</name></package>\n',
        'ros2/prc_interfaces/srv/Exchange.srv': b'uint8[] request\n---\nuint8[] response\n'}


def h(data):
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------ fixtures

class Gpg:
    def __init__(self, home):
        self.home = home
        subprocess.run(['gpg', '--batch', '--homedir', home, '--pinentry-mode', 'loopback', '--passphrase', '',
                        '--quick-gen-key', 'Synthetic Archive <archive@example.invalid>', 'ed25519', 'sign', 'never'],
                       check=True, capture_output=True)
        listing = subprocess.run(['gpg', '--homedir', home, '--with-colons', '--list-keys'],
                                 check=True, capture_output=True, text=True).stdout
        self.fingerprint = re.search(r'^fpr:+([0-9A-F]{40}):', listing, re.M).group(1)
        self.keyring = Path(home) / 'export.gpg'
        self.keyring.write_bytes(subprocess.run(['gpg', '--homedir', home, '--export'], check=True,
                                                capture_output=True).stdout)

    def clearsign(self, text):
        return subprocess.run(['gpg', '--batch', '--homedir', self.home, '--pinentry-mode', 'loopback',
                               '--passphrase', '', '--clearsign'], input=text, check=True, capture_output=True).stdout


@pytest.fixture(scope='module')
def keys():
    homes = [tempfile.mkdtemp(prefix='gpg-', dir='/tmp') for _ in range(2)]
    try:
        yield Gpg(homes[0]), Gpg(homes[1])
    finally:
        for home in homes:
            subprocess.run(['gpgconf', '--homedir', home, '--kill', 'gpg-agent'], capture_output=True)
            shutil.rmtree(home, ignore_errors=True)


def _deb(name, version, arch, component, data):
    filename = f'pool/{component}/x/{name}/{name}_{version}_{arch}.deb'
    return {'package': name, 'version': version, 'architecture': arch, 'filename': filename,
            'deb_name': Path(filename).name, 'url': SNAP + filename.replace('+', '%2b'),
            'size': len(data), 'sha256': h(data), 'depends': '', 'pre_depends': ''}, data


def _wheel(name, version, data):
    filename = f'{name}-{version}-py3-none-any.whl'
    return {'name': name, 'version': version, 'filename': filename, 'size': len(data), 'sha256': h(data),
            'url': f'https://files.pythonhosted.org/packages/aa/bb/{filename}', 'requires_dist': [],
            'requires_python': None}, data


class World:
    """A synthetic recipe, mirror, pre-downloaded files and scene checkout."""

    def __init__(self, root: Path, key: Gpg):
        self.root, self.key = root, key
        self.debs = [_deb('python3-alpha-whl', '1.0+dfsg-1', 'all', 'universe', b'alpha deb\n' * 50),
                     _deb('python3-beta', '2.0-1', 'arm64', 'main', b'beta deb\n' * 70)]
        self.wheels = [_wheel('alpha', '1.0', b'alpha wheel' * 30), _wheel('beta_pkg', '2.0', b'beta wheel' * 40)]
        self.apt = {'schema_version': S.APT_SCHEMA, 'packages': sorted((r for r, _ in self.debs), key=lambda r: r['deb_name']),
                    'inherited_base_packages': [],
                    'base_image': {'reference': 'ros:jazzy-ros-base@sha256:' + '1' * 64, 'index_digest': 'sha256:' + '1' * 64,
                                   'platform': 'linux/arm64/v8', 'platform_manifest_digest': 'sha256:' + '2' * 64},
                    'snapshot': {'url': SNAP, 'suites': ['noble', 'noble-updates'], 'components': ['main', 'universe'],
                                 'architecture': 'arm64', 'keyring': str(key.keyring),
                                 'signer_fingerprint': key.fingerprint}}
        self.apt['packages'] = [dict(r) for r in self.apt['packages']]
        self.wheel_lock = {'schema_version': S.WHEEL_SCHEMA, 'wheels': [dict(r) for r, _ in self.wheels],
                           'inherited_system_distributions': [{'name': 'six', 'version': '1.16.0'}]}
        self.lock_dir = root / 'recipe'
        self.lock_dir.mkdir()
        self.write_locks()
        (self.lock_dir / 'PRC.Dockerfile').write_text('FROM scratch\n')
        (self.lock_dir / 'verify_prc_image.py').write_text('print("ok")\n')
        self.debs_dir, self.wheels_dir = root / 'debs', root / 'wheels'
        self.debs_dir.mkdir(); self.wheels_dir.mkdir()
        for row in self.apt['packages']:
            (self.debs_dir / row['deb_name']).write_bytes(self.deb_bytes(row['deb_name']))
        for row in self.wheel_lock['wheels']:
            (self.wheels_dir / row['filename']).write_bytes(self.wheel_bytes(row['filename']))
        (self.debs_dir / 'unrelated.deb').write_bytes(b'ignored')
        self.mirror = root / 'mirror'
        self.build_mirror()
        self.scene, self.deps = self.build_scene()

    def deb_bytes(self, name):
        return next(d for r, d in self.debs if r['deb_name'] == name)

    def wheel_bytes(self, name):
        return next(d for r, d in self.wheels if r['filename'] == name)

    def write_locks(self):
        (self.lock_dir / 'arm64-apt.lock.json').write_text(json.dumps(self.apt, indent=2, sort_keys=True) + '\n')
        (self.lock_dir / 'arm64-wheels.lock.json').write_text(json.dumps(self.wheel_lock, indent=2, sort_keys=True) + '\n')
        (self.lock_dir / 'prc-requirements.lock').write_text(S.requirements_text(self.wheel_lock))

    def index_text(self, suite, component):
        stanzas = []
        for row in self.apt['packages']:
            if (suite, component) == (('noble-updates', 'universe') if row['architecture'] == 'all' else ('noble', 'main')):
                stanzas.append(f"Package: {row['package']}\nArchitecture: {row['architecture']}\nVersion: {row['version']}\n"
                               f"Filename: {row['filename']}\nSize: {row['size']}\nSHA256: {row['sha256']}\n"
                               f"Description: synthetic\n continuation line\n")
        stanzas.append('Package: other\nArchitecture: arm64\nVersion: 1\nFilename: pool/o.deb\nSize: 1\nSHA256: ' + '0' * 64 + '\n')
        return '\n'.join(stanzas).encode()

    def build_mirror(self, key=None, suite_names=None, index_override=None):
        shutil.rmtree(self.mirror, ignore_errors=True)
        for suite in self.apt['snapshot']['suites']:
            lines = [f'Origin: Ubuntu\nSuite: {(suite_names or {}).get(suite, suite)}\nCodename: noble\nSHA256:']
            for component in self.apt['snapshot']['components']:
                text = (index_override or {}).get((suite, component), self.index_text(suite, component))
                data = lzma.compress(text, format=lzma.FORMAT_XZ)
                path = self.mirror / f'dists/{suite}/{component}/binary-arm64/Packages.xz'
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                lines.append(f' {h(data)} {len(data):>16} {component}/binary-arm64/Packages.xz')
            (self.mirror / f'dists/{suite}/InRelease').write_bytes((key or self.key).clearsign(('\n'.join(lines) + '\n').encode()))

    def build_scene(self):
        scene = self.root / 'scene'
        for relative, data in {**ROS2, 'tools/scene_check.py': b'print(1)\n'}.items():
            (scene / relative).parent.mkdir(parents=True, exist_ok=True)
            (scene / relative).write_bytes(data)
        git = lambda *a: subprocess.run(['git', '-C', str(scene), *a], check=True, capture_output=True, text=True).stdout.strip()
        git('init', '-q')
        git('add', '-A')
        git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-qm', 'scene')
        pins = {k: h(v) for k, v in ROS2.items()}
        pins['tools/scene_check.py'] = h(b'print(1)\n')
        deps = self.root / 'dependencies.json'
        deps.write_text(json.dumps({'controller_dependency': {'commit': git('rev-parse', 'HEAD'),
                                                              'git_tree': git('rev-parse', 'HEAD^{tree}'),
                                                              'repository': 'https://example.invalid/scene',
                                                              'sha256': pins}}))
        return scene, deps

    def stage(self, name='context', **kw):
        options = dict(lock_dir=self.lock_dir, dependencies=self.deps, debs_dir=self.debs_dir, wheels_dir=self.wheels_dir,
                       apt_mirror=self.mirror, offline=True, keyring=self.key.keyring)
        options.update(kw)
        return S.stage(self.scene, self.root / name, **options)


@pytest.fixture
def world(tmp_path, keys):
    return World(tmp_path, keys[0])


def _refused(world, match, name='context', **kw):
    with pytest.raises(S.StageError, match=match):
        world.stage(name, **kw)
    assert not (world.root / name).exists()
    assert not [p for p in world.root.iterdir() if '.partial-' in p.name]


# ------------------------------------------------------------------ the checked-in recipe

@pytest.mark.parametrize('certvalidator_package', ['venv', 'system', 'missing'])
@pytest.mark.parametrize('missing_export', [None, 'Sign1Message', 'Es256', 'Algorithm', 'KID'])
def test_image_checks_runtime_imports_and_certvalidator_origin(monkeypatch, certvalidator_package, missing_export):
    exports = {'pycose.messages': ['Sign1Message'], 'pycose.algorithms': ['Es256'],
               'pycose.headers': ['Algorithm', 'KID']}
    imported = []

    def import_module(name):
        assert name != 'certvalidator', 'the certvalidator initializer must not execute'
        imported.append(name)
        return SimpleNamespace(__file__=V.IMPORTS[name] / 'module.py',
                               **{symbol: object() for symbol in exports.get(name, []) if symbol != missing_export})

    def find_spec(name):
        assert name == 'certvalidator'
        if certvalidator_package == 'missing':
            return None
        base = V.VENV_SITE if certvalidator_package == 'venv' else V.SYSTEM_SITE
        return SimpleNamespace(origin=base / 'certvalidator/__init__.py')

    monkeypatch.setattr(V.importlib, 'import_module', import_module)
    monkeypatch.setattr(V.importlib.util, 'find_spec', find_spec)
    errors = []
    V.check_imports(errors)
    assert set(exports) <= set(imported)
    assert len(errors) == (certvalidator_package != 'venv') + (missing_export is not None)
    if certvalidator_package != 'venv':
        assert any(error.startswith('certvalidator resolves to') for error in errors)
    if missing_export:
        assert any(missing_export in error for error in errors)


def test_checked_in_locks_are_consistent_and_complete():
    files, apt, wheels = S.load_recipe(REPO / 'docker')
    assert apt['base_image']['reference'] == ('ros:jazzy-ros-base@sha256:'
                                              '8eed0a4669bbf43ee331878a4c39bd8ebddea8e3312a58b4fae8edb14526b617')
    assert apt['base_image']['platform_manifest_digest'] == (
        'sha256:1db94fb5490d0a9c5485e27624c9cf26206c6ff4b26136291628ce8de14f7a6c')
    assert apt['snapshot']['url'] == 'https://snapshot.ubuntu.com/ubuntu/20261106T100000Z/'
    assert apt['snapshot']['signer_fingerprint'] == 'F6ECB3762474EDA9D21B7022871920D1991BC93C'
    assert sorted((r['package'], r['version'], r['architecture']) for r in apt['packages']) == [
        ('python3-pip-whl', '24.0+dfsg-1ubuntu1.3', 'all'), ('python3-setuptools-whl', '68.1.2-2ubuntu1.2', 'all'),
        ('python3-venv', '3.12.3-0ubuntu2.1', 'arm64'), ('python3.12-venv', '3.12.3-1ubuntu0.17', 'arm64')]
    assert {r['package']: r['version'] for r in apt['inherited_base_packages']} == {
        'build-essential': '12.10ubuntu1', 'git': '1:2.43.0-1ubuntu7.4', 'libssl-dev': '3.0.13-0ubuntu3.16',
        'python3-iniconfig': '1.1.1-2', 'python3-packaging': '24.0-1', 'python3-setuptools': '68.1.2-2ubuntu1.2',
        'python3-six': '1.16.0-4', 'ros-jazzy-rclpy': '7.1.12-1noble.20260911.111116',
        'ros-jazzy-ros-base': '0.11.0-1noble.20261006.040749', 'ros2-apt-source': '1.2.0~noble'}
    assert {(w['name'], w['version']) for w in wheels['wheels']} == {
        ('asn1crypto', '1.5.1'), ('attrs', '26.1.0'), ('cbor2', '6.1.5'), ('certvalidator', '0.11.1'),
        ('cffi', '2.1.1'), ('cryptography', '46.0.7'), ('ecdsa', '0.19.1'), ('oscrypto', '1.3.0'),
        ('pluggy', '1.7.0'), ('pycose', '1.1.0'), ('pycparser', '3.12'), ('pytest', '8.3.5')}
    owners = {r['package'] for r in apt['inherited_base_packages']}
    assert {(d['name'], d['version'], d['dpkg_package']) for d in wheels['inherited_system_distributions']} == {
        ('iniconfig', '1.1.1', 'python3-iniconfig'), ('packaging', '24.0', 'python3-packaging'),
        ('six', '1.16.0', 'python3-six')}
    assert all(d['dpkg_package'] in owners for d in wheels['inherited_system_distributions'])
    # The tracked recipe is metadata only.
    tracked = subprocess.run(['git', '-C', str(REPO), 'ls-files', 'docker'], check=True, capture_output=True,
                             text=True).stdout.split()
    assert sorted(tracked) == sorted('docker/' + n for n in (*S.RECIPE, 'stage_prc_context.py'))


def test_checked_in_wheel_lock_closes_over_locked_and_inherited_distributions():
    from packaging.requirements import Requirement
    _, _, wheels = S.load_recipe(REPO / 'docker')
    norm = lambda n: re.sub(r'[-_.]+', '-', n).lower()
    versions = {norm(w['name']): w['version'] for w in wheels['wheels']}
    versions.update({norm(d['name']): d['version'] for d in wheels['inherited_system_distributions']})
    env = {'python_version': '3.12', 'python_full_version': '3.12.3', 'sys_platform': 'linux', 'os_name': 'posix',
           'platform_machine': 'aarch64', 'platform_system': 'Linux', 'implementation_name': 'cpython',
           'platform_python_implementation': 'CPython', 'extra': ''}
    for wheel in wheels['wheels']:
        for text in wheel['requires_dist']:
            requirement = Requirement(text)
            if requirement.marker is not None and not requirement.marker.evaluate(env):
                continue
            assert norm(requirement.name) in versions, (wheel['name'], text)
            assert requirement.specifier.contains(versions[norm(requirement.name)], prereleases=True), (wheel['name'], text)


def test_checked_in_dockerfile_builds_offline_from_the_stage_only():
    text = ''.join(line for line in (REPO / 'docker/PRC.Dockerfile').read_text().splitlines(keepends=True)
                   if not line.lstrip().startswith('#'))
    assert text.count('FROM ') == 1 and ('FROM ros:jazzy-ros-base@sha256:'
                                           '8eed0a4669bbf43ee331878a4c39bd8ebddea8e3312a58b4fae8edb14526b617') in text
    assert 'apt-get update' not in text and 'curl' not in text and 'wget' not in text and 'ADD ' not in text
    assert 'apt-get install -y --no-install-recommends /tmp/stage/debs/*.deb' in text
    pip = [line for line in text.replace('\\\n', ' ').splitlines() if 'pip install' in line]
    assert len(pip) == 1 and all(flag in pip[0] for flag in (
        '--no-index', '--find-links /tmp/stage/wheels', '--no-deps', '--require-hashes', '-r /tmp/stage/prc-requirements.lock'))
    copied = set(re.findall(r'^COPY (.+?) /', text, re.M))
    assert copied == {'arm64-apt.lock.json arm64-wheels.lock.json prc-requirements.lock verify_prc_image.py',
                      'debs/', 'wheels/', 'ros2'}
    assert 'verify_prc_image.py /tmp/stage && rm -rf /tmp/stage' in text
    assert 'ENTRYPOINT ["/opt/prc/bin/python"]' in text
    for env in ('ROS_DISTRO=jazzy', 'RMW_IMPLEMENTATION=rmw_fastrtps_cpp', 'FASTDDS_BUILTIN_TRANSPORTS=UDPv4',
                'PYTHONDONTWRITEBYTECODE=1', 'PYTHONUNBUFFERED=1', 'ENV PYTHONPATH=/opt/prc_ros/', 'ENV LD_LIBRARY_PATH='):
        assert env in text


def test_requirements_lock_must_be_generated_from_the_wheel_lock(world):
    path = world.lock_dir / 'prc-requirements.lock'
    path.write_text(path.read_text().replace('alpha==1.0', 'alpha==1.1'))
    _refused(world, 'prc-requirements.lock differs')


def test_real_scene_checkout_verifies_when_available():
    scene = os.environ.get('PRC_SCENE_DIR')
    if not scene:
        pytest.skip('PRC_SCENE_DIR is not set')
    ros2, record = S.verify_scene(Path(scene), S.DEPENDENCIES)
    pins = json.loads(S.DEPENDENCIES.read_text())['controller_dependency']
    assert record['commit'] == pins['commit'] and record['git_tree'] == pins['git_tree']
    assert set(ros2) == {k for k in pins['sha256'] if k.startswith('ros2/')}


# ------------------------------------------------------------------ staging

def test_offline_stage_with_signed_mirror_is_exactly_the_allowlist(world, capsys):
    digest, count = world.stage()
    context = world.root / 'context'
    manifest = json.loads((context / 'context-manifest.json').read_text())
    paths = [row['path'] for row in manifest['files']]
    assert paths == sorted(paths) and count == len(paths) == 5 + 2 + 2 + 3
    assert set(paths) == set(S.RECIPE) | set(ROS2) | {
        'debs/' + r['deb_name'] for r in world.apt['packages']} | {'wheels/' + r['filename'] for r in world.wheel_lock['wheels']}
    assert 'debs/unrelated.deb' not in paths and 'tools/scene_check.py' not in paths
    assert not any(part == '.git' for p in context.rglob('*') for part in p.parts)
    assert manifest['context_sha256'] == digest == h(S.canonical(manifest['files']))
    assert manifest['apt_index_verification']['mode'] == 'signed_snapshot_index (local copy)'
    assert manifest['apt_index_verification']['matches'] == {
        'python3-alpha-whl_1.0+dfsg-1_all.deb': ['noble-updates/universe'], 'python3-beta_2.0-1_arm64.deb': ['noble/main']}
    assert str(world.root) not in (context / 'context-manifest.json').read_text()
    for row in manifest['files']:
        assert h((context / row['path']).read_bytes()) == row['sha256']
    assert S.verify_context(context, world.lock_dir, world.deps) == (digest, count)
    assert S.main(['--verify-context', str(context), '--lock-dir', str(world.lock_dir),
                   '--dependencies', str(world.deps)]) == 0
    assert capsys.readouterr().out == f'PRC_BUILD_CONTEXT_OK {digest} files={count}\n'


def test_context_sha256_is_deterministic(world):
    first = world.stage('one')
    second = world.stage('two', apt_mirror=None, no_index_verification=True)
    assert first == second
    one = json.loads((world.root / 'one/context-manifest.json').read_text())
    two = json.loads((world.root / 'two/context-manifest.json').read_text())
    assert one['files'] == two['files'] and one['context_sha256'] == two['context_sha256']
    assert two['apt_index_verification'] == {'mode': 'not_performed (lock-only; --no-index-verification)'}
    assert (world.root / 'one/context-manifest.json').read_bytes() == (
        world.root / 'one/context-manifest.json').read_bytes()
    again = world.stage('three')
    assert (world.root / 'one/context-manifest.json').read_bytes() == (world.root / 'three/context-manifest.json').read_bytes()
    assert again == first


def test_existing_output_and_output_inside_the_scene_are_refused(world):
    (world.root / 'context').mkdir()
    with pytest.raises(S.StageError, match='already exists'):
        world.stage()
    with pytest.raises(S.StageError, match='outside'):
        S.stage(world.scene, world.scene / 'ctx', lock_dir=world.lock_dir, dependencies=world.deps,
                debs_dir=world.debs_dir, wheels_dir=world.wheels_dir, offline=True, no_index_verification=True)


def test_offline_requires_an_explicit_index_choice(world):
    _refused(world, '--apt-mirror for signed index verification', apt_mirror=None)
    _refused(world, 'requires --debs-dir', debs_dir=None)


def test_corrupt_or_resized_deb_is_refused(world):
    name = world.apt['packages'][0]['deb_name']
    good = (world.debs_dir / name).read_bytes()
    (world.debs_dir / name).write_bytes(good[:-1] + b'X')
    _refused(world, 'SHA-256 differs')
    (world.debs_dir / name).write_bytes(good + b'X')
    _refused(world, 'exceeds its locked size')
    (world.debs_dir / name).unlink()
    _refused(world, 'missing pre-downloaded file')


def test_corrupt_or_symlinked_wheel_is_refused(world):
    name = world.wheel_lock['wheels'][1]['filename']
    good = (world.wheels_dir / name).read_bytes()
    (world.wheels_dir / name).write_bytes(good[:-1] + b'X')
    _refused(world, 'SHA-256 differs', no_index_verification=True, apt_mirror=None)
    (world.wheels_dir / name).write_bytes(good[:-2])
    _refused(world, 'size', no_index_verification=True, apt_mirror=None)
    (world.root / 'elsewhere.whl').write_bytes(good)
    (world.wheels_dir / name).unlink()
    (world.wheels_dir / name).symlink_to(world.root / 'elsewhere.whl')
    _refused(world, 'missing pre-downloaded file', no_index_verification=True, apt_mirror=None)


def test_tampered_inrelease_is_refused(world):
    path = world.mirror / 'dists/noble-updates/InRelease'
    path.write_bytes(path.read_bytes().replace(b'Origin: Ubuntu', b'Origin: Ubuntx'))
    _refused(world, 'noble-updates: InRelease signature verification failed')


def test_inrelease_signed_by_another_key_is_refused(world, keys):
    world.build_mirror(key=keys[1])
    with pytest.raises(S.StageError, match='signature verification failed|not signed by the locked signer'):
        world.stage(keyring=keys[1].keyring)
    world.apt['snapshot']['signer_fingerprint'] = keys[1].fingerprint
    world.write_locks()
    _refused(world, 'signature verification failed')     # pinned keyring lacks the other key


def test_unsigned_inrelease_is_refused(world):
    (world.mirror / 'dists/noble/InRelease').write_text('Origin: Ubuntu\nSuite: noble\nSHA256:\n')
    _refused(world, 'noble: InRelease signature verification failed')


def test_inrelease_of_another_suite_is_refused(world):
    world.build_mirror(suite_names={'noble-updates': 'noble'})
    _refused(world, 'noble-updates: InRelease names a different suite')


def test_tampered_packages_index_is_refused(world):
    path = world.mirror / 'dists/noble/main/binary-arm64/Packages.xz'
    data = path.read_bytes()
    path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    _refused(world, 'noble/main/binary-arm64/Packages.xz: SHA-256 differs')


def test_signed_index_with_different_bytes_or_without_the_package_is_refused(world):
    row = world.apt['packages'][1]
    text = world.index_text('noble', 'main').replace(row['sha256'].encode(), b'f' * 64)
    world.build_mirror(index_override={('noble', 'main'): text})
    _refused(world, 'signed index noble/main lists different bytes')
    world.build_mirror(index_override={('noble', 'main'): b'Package: other\nVersion: 1\nArchitecture: arm64\n'})
    _refused(world, 'not in any signed snapshot index: python3-beta_2.0-1_arm64.deb')


# ------------------------------------------------------------------ scene

def _git(scene, *args):
    return subprocess.run(['git', '-C', str(scene), *args], check=True, capture_output=True, text=True).stdout.strip()


def test_scene_at_another_commit_is_refused(world):
    (world.scene / 'README').write_text('later\n')
    _git(world.scene, 'add', 'README')
    _git(world.scene, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-qm', 'later')
    _refused(world, 'not the pinned commit')


def test_scene_with_modified_pinned_file_is_refused(world):
    (world.scene / 'tools/scene_check.py').write_text('print(2)\n')
    _refused(world, 'uncommitted changes|differs from pin')
    _git(world.scene, 'checkout', '--', 'tools/scene_check.py')
    (world.scene / 'ros2/prc_interfaces/package.xml').write_text('<package/>\n')
    _refused(world, 'ros2/ has modified')


def test_scene_with_extra_ros2_file_is_refused(world):
    (world.scene / 'ros2/prc_interfaces/srv/Extra.srv').write_text('---\n')
    _refused(world, 'ros2/ has modified, untracked or ignored files')


def test_scene_tracking_an_unpinned_ros2_file_is_refused(world):
    deps = json.loads(world.deps.read_text())
    del deps['controller_dependency']['sha256']['ros2/prc_interfaces/srv/Exchange.srv']
    world.deps.write_text(json.dumps(deps))
    _refused(world, 'not pinned in dependencies.json: ros2/prc_interfaces/srv/Exchange.srv')


def test_scene_tree_pin_mismatch_is_refused(world):
    deps = json.loads(world.deps.read_text())
    deps['controller_dependency']['git_tree'] = '0' * 40
    world.deps.write_text(json.dumps(deps))
    _refused(world, 'scene tree differs')


# ------------------------------------------------------------------ verify an existing context

@pytest.mark.parametrize('change', ['extra', 'extra_dir', 'modified', 'removed', 'manifest_digest', 'symlink', 'recipe'])
def test_verify_context_refuses_any_difference(world, change):
    world.stage()
    context = world.root / 'context'
    manifest_path = context / 'context-manifest.json'
    if change == 'extra':
        (context / 'debs/extra.deb').write_bytes(b'x')
    elif change == 'extra_dir':
        (context / '.git').mkdir(); (context / '.git/HEAD').write_text('ref\n')
    elif change == 'modified':
        path = context / 'ros2/prc_interfaces/package.xml'
        path.write_bytes(path.read_bytes() + b' ')
    elif change == 'removed':
        (context / 'wheels' / world.wheel_lock['wheels'][0]['filename']).unlink()
    elif change == 'manifest_digest':
        manifest = json.loads(manifest_path.read_text())
        manifest['context_sha256'] = '0' * 64
        manifest_path.write_text(json.dumps(manifest))
    elif change == 'symlink':
        (context / 'link').symlink_to(context / 'PRC.Dockerfile')
    elif change == 'recipe':
        (world.lock_dir / 'PRC.Dockerfile').write_text('FROM scratch\nRUN true\n')
    with pytest.raises(S.StageError):
        S.verify_context(context, world.lock_dir, world.deps)
    assert S.main(['--verify-context', str(context), '--lock-dir', str(world.lock_dir),
                   '--dependencies', str(world.deps)]) == 1


def test_a_consistently_rewritten_manifest_still_fails_against_the_locks(world):
    world.stage()
    context = world.root / 'context'
    name = 'wheels/' + world.wheel_lock['wheels'][0]['filename']
    (context / name).write_bytes(b'substituted wheel')
    manifest_path = context / 'context-manifest.json'
    manifest = json.loads(manifest_path.read_text())
    manifest['files'] = S.file_rows(context)
    manifest['context_sha256'] = S.context_digest(manifest['files'])
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(S.StageError, match='differs from the lock'):
        S.verify_context(context, world.lock_dir, world.deps)

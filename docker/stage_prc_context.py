#!/usr/bin/env python3
"""Stage, or verify, the offline build context of the ARM64 PRC coordinator image.

Stage a new context directory (never overwritten), then build it with the
network disabled (see device-setup/README.md):

    python3 docker/stage_prc_context.py --scene /path/to/prc-scene --output /path/to/new-context
    python3 docker/stage_prc_context.py --scene ... --output ... --offline \\
        --debs-dir /path/to/debs --wheels-dir /path/to/wheels --apt-mirror /path/to/snapshot-copy
    python3 docker/stage_prc_context.py --verify-context /path/to/context

Inputs and checks, all fail-closed:

* The recipe and locks come from this checkout's ``docker/`` directory:
  ``PRC.Dockerfile``, ``arm64-apt.lock.json``, ``arm64-wheels.lock.json``,
  ``prc-requirements.lock`` (must equal the text generated from the wheel lock)
  and ``verify_prc_image.py`` (the in-image check run by the Dockerfile).
* ``ros2/`` comes from the clean published scene checkout. Its commit, Git tree,
  clean worktree and every ``controller_dependency.sha256`` entry of
  ``integration/prc/dependencies.json`` are checked, and every tracked
  ``ros2/`` file must be one of those pinned entries with no extra file on disk.
* Each ``.deb`` must have the locked size and SHA-256, and must be listed with
  the same filename, size and SHA-256 in an arm64 ``Packages.xz`` of the dated
  Ubuntu snapshot whose size and SHA-256 appear in that suite's ``InRelease``,
  itself verified with ``gpgv`` against the Ubuntu archive keyring and the
  locked signer fingerprint. Online, everything is fetched from the snapshot;
  ``--apt-mirror DIR`` reads the same ``dists/`` files from a local copy.
  ``--offline`` without a mirror requires ``--no-index-verification``, which
  checks the files against the lock only and records that in the manifest.
* Each wheel must have the locked size and SHA-256 (PyPI file host online, or
  ``--wheels-dir``).

The context then contains only the five recipe files, ``debs/``, ``wheels/``,
``ros2/`` and ``context-manifest.json`` (sorted size and SHA-256 of every
other file and their combined ``context_sha256``). It has no secrets, keys,
Git history or host paths. ``--verify-context`` re-checks a context
against its manifest, this checkout's recipe and locks, and the scene pins.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
DEPENDENCIES = REPO / 'integration/prc/dependencies.json'
RECIPE = ('PRC.Dockerfile', 'arm64-apt.lock.json', 'arm64-wheels.lock.json', 'prc-requirements.lock',
          'verify_prc_image.py')
MANIFEST_NAME = 'context-manifest.json'
CONTEXT_SCHEMA = 'prc_build_context/v1'
APT_SCHEMA = 'prc_arm64_apt_lock/v1'
WHEEL_SCHEMA = 'prc_arm64_wheel_lock/v1'
HEX64 = re.compile(r'[0-9a-f]{64}')
FINGERPRINT = re.compile(r'[0-9A-F]{40}')
SAFE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+~-]*')
PYPI_HOST = 'files.pythonhosted.org'
INRELEASE_LIMIT = 4 * 1024 * 1024
TIMEOUT = 120


class StageError(Exception):
    pass


def _require(condition, message):
    if not condition:
        raise StageError(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()


# ------------------------------------------------------------------ locks

def requirements_text(wheel_lock) -> str:
    """The only accepted prc-requirements.lock bytes for a wheel lock."""
    lines = ['# Generated from docker/arm64-wheels.lock.json; edit the JSON lock, never this file.',
             '# Installed offline with --no-index --find-links <wheels> --no-deps --require-hashes.']
    for wheel in sorted(wheel_lock['wheels'], key=lambda w: w['name']):
        lines.append(f"{wheel['name']}=={wheel['version']} \\")
        lines.append(f"    --hash=sha256:{wheel['sha256']}")
    return '\n'.join(lines) + '\n'


def _check_artifact(row, kind, name_field):
    _require(type(row) is dict, f'{kind} entry is not an object')
    name = row.get(name_field)
    _require(isinstance(name, str) and SAFE_NAME.fullmatch(name) and '/' not in name,
             f'{kind} has an unsafe file name: {name!r}')
    _require(type(row.get('size')) is int and row['size'] > 0, f'{kind} {name}: invalid size')
    _require(isinstance(row.get('sha256'), str) and HEX64.fullmatch(row['sha256']), f'{kind} {name}: invalid sha256')
    _require(isinstance(row.get('url'), str) and row['url'].startswith('https://'), f'{kind} {name}: URL must be https')
    return name


def validate_locks(apt_lock, wheel_lock, requirements: bytes):
    _require(type(apt_lock) is dict and apt_lock.get('schema_version') == APT_SCHEMA, 'unsupported apt lock schema')
    _require(type(wheel_lock) is dict and wheel_lock.get('schema_version') == WHEEL_SCHEMA,
             'unsupported wheel lock schema')
    base = apt_lock.get('base_image') or {}
    for field in ('index_digest', 'platform_manifest_digest'):
        value = base.get(field, '')
        _require(isinstance(value, str) and value.startswith('sha256:') and HEX64.fullmatch(value[7:]),
                 f'apt lock base_image.{field} is not a sha256 digest')
    _require(base.get('reference', '').endswith('@' + base['index_digest']), 'base image reference is not digest-pinned')
    snapshot = apt_lock.get('snapshot') or {}
    url = snapshot.get('url', '')
    _require(isinstance(url, str) and url.startswith('https://') and url.endswith('/'), 'snapshot URL must be https://.../')
    _require(isinstance(snapshot.get('signer_fingerprint'), str)
             and FINGERPRINT.fullmatch(snapshot['signer_fingerprint']), 'snapshot signer fingerprint is malformed')
    _require(snapshot.get('architecture') == 'arm64', 'snapshot architecture must be arm64')
    for field in ('suites', 'components'):
        values = snapshot.get(field)
        _require(type(values) is list and values and all(isinstance(v, str) and SAFE_NAME.fullmatch(v) for v in values),
                 f'snapshot {field} is malformed')
    packages = apt_lock.get('packages')
    _require(type(packages) is list and packages, 'apt lock lists no packages')
    names = set()
    for row in packages:
        name = _check_artifact(row, 'deb', 'deb_name')
        _require(name.endswith('.deb') and name not in names, f'duplicate or non-.deb package file: {name}')
        names.add(name)
        filename = row.get('filename', '')
        path = PurePosixPath(filename)
        _require(isinstance(filename, str) and filename.startswith('pool/') and '..' not in path.parts
                 and path.name == name, f'deb {name}: pool filename mismatch')
        _require(row['url'].startswith(url) and urllib.parse.unquote(row['url'][len(url):]) == filename,
                 f'deb {name}: URL is not the snapshot pool path')
        for field in ('package', 'version', 'architecture'):
            _require(isinstance(row.get(field), str) and row[field], f'deb {name}: missing {field}')
        _require(row['architecture'] in ('arm64', 'all'), f'deb {name}: architecture must be arm64 or all')
    wheels = wheel_lock.get('wheels')
    _require(type(wheels) is list and wheels, 'wheel lock lists no wheels')
    seen, dists = set(), set()
    for row in wheels:
        name = _check_artifact(row, 'wheel', 'filename')
        _require(name.endswith('.whl') and name not in seen, f'duplicate or non-wheel file: {name}')
        seen.add(name)
        parsed = urllib.parse.urlsplit(row['url'])
        _require(parsed.hostname == PYPI_HOST and PurePosixPath(parsed.path).name == name and not parsed.query,
                 f'wheel {name}: URL is not the PyPI file host path of this file')
        dist = row.get('name', '')
        _require(isinstance(dist, str) and SAFE_NAME.fullmatch(dist) and dist not in dists, f'wheel {name}: bad name')
        dists.add(dist)
        normalized = re.sub(r'[-_.]+', '_', dist).lower()
        _require(name.lower().startswith(f"{normalized}-{row.get('version')}-"), f'wheel {name}: name/version mismatch')
    for row in wheel_lock.get('inherited_system_distributions', []):
        _require(row.get('name') not in dists, f"inherited distribution {row.get('name')} is also locked as a wheel")
    _require(requirements == requirements_text(wheel_lock).encode(),
             'prc-requirements.lock differs from the text generated from arm64-wheels.lock.json')


def load_recipe(lock_dir: Path):
    files = {}
    for name in RECIPE:
        path = lock_dir / name
        _require(path.is_file() and not path.is_symlink(), f'missing recipe input: {name}')
        files[name] = path.read_bytes()
    apt_lock = json.loads(files['arm64-apt.lock.json'])
    wheel_lock = json.loads(files['arm64-wheels.lock.json'])
    validate_locks(apt_lock, wheel_lock, files['prc-requirements.lock'])
    return files, apt_lock, wheel_lock


# ------------------------------------------------------------------ scene

def _git(root: Path, *args, binary=False):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    cmd = ['git', '-c', 'safe.directory=' + str(root), '-c', 'core.fsmonitor=false',
           '-c', 'core.hooksPath=/dev/null', '-C', str(root), *args]
    result = subprocess.run(cmd, capture_output=True, env=env, stdin=subprocess.DEVNULL)
    if result.returncode:
        raise StageError(f'git {args[0]} failed in the scene checkout: {result.stderr.decode(errors="replace").strip()}')
    return result.stdout if binary else result.stdout.decode().strip()


def scene_pin(dependencies: Path):
    document = json.loads(Path(dependencies).read_bytes())
    pin = document.get('controller_dependency')
    _require(type(pin) is dict and isinstance(pin.get('commit'), str) and isinstance(pin.get('git_tree'), str)
             and type(pin.get('sha256')) is dict and pin['sha256'], 'dependencies.json has no controller_dependency pin')
    return pin


def verify_scene(scene: Path, dependencies: Path):
    """Return {'ros2/...': bytes} after checking the clean pinned scene checkout."""
    pin = scene_pin(dependencies)
    root = Path(scene).resolve(strict=True)
    _require(Path(_git(root, 'rev-parse', '--show-toplevel')).resolve(strict=True) == root,
             'scene path is not the root of its own checkout')
    _require(_git(root, 'rev-parse', 'HEAD') == pin['commit'], 'scene checkout is not the pinned commit')
    _require(_git(root, 'rev-parse', 'HEAD^{tree}') == pin['git_tree'], 'scene tree differs from the pinned tree')
    _require(not _git(root, 'status', '--porcelain', '--untracked-files=all', '--ignored', '--', 'ros2'),
             'scene ros2/ has modified, untracked or ignored files')
    try:
        _git(root, 'diff', '--no-ext-diff', '--no-textconv', '--quiet', 'HEAD', '--')
    except StageError:
        raise StageError('scene checkout has uncommitted changes') from None
    for relative, expected in sorted(pin['sha256'].items()):
        path = root / relative
        _require(not path.is_symlink() and path.is_file() and path.resolve() == path,
                 f'pinned scene file is not a regular file: {relative}')
        _require(sha256(path.read_bytes()) == expected, f'scene content differs from pin: {relative}')
    pinned_ros2 = {k for k in pin['sha256'] if k.startswith('ros2/')}
    _require(pinned_ros2, 'dependencies.json pins no ros2/ file')
    tracked = {}
    for entry in _git(root, 'ls-tree', '-rz', 'HEAD', '--', 'ros2', binary=True).split(b'\0'):
        if not entry:
            continue
        meta, relative = entry.split(b'\t', 1)
        mode, kind, oid = meta.decode().split()
        relative = relative.decode()
        _require(mode in ('100644', '100755') and kind == 'blob', f'non-ordinary tracked scene file: {relative}')
        _require(relative in pinned_ros2, f'tracked scene file is not pinned in dependencies.json: {relative}')
        path = root / relative
        _require(not path.is_symlink() and path.is_file() and path.resolve() == path,
                 f'scene file is not a regular file: {relative}')
        data = path.read_bytes()
        _require(hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest() == oid,
                 f'scene file differs from its Git blob: {relative}')
        _require(sha256(data) == pin['sha256'][relative], f'scene content differs from pin: {relative}')
        tracked[relative] = data
    _require(set(tracked) == pinned_ros2, 'pinned ros2/ files missing from the scene tree: '
             + ', '.join(sorted(pinned_ros2 - set(tracked))))
    on_disk = set()
    for directory, folders, names in os.walk(root / 'ros2', followlinks=False):
        for name in folders + names:
            path = Path(directory) / name
            _require(not path.is_symlink(), f'symlink in scene ros2/: {path.relative_to(root)}')
            if path.is_file():
                on_disk.add(path.relative_to(root).as_posix())
            elif not path.is_dir():
                raise StageError(f'special file in scene ros2/: {path.relative_to(root)}')
    _require(on_disk == set(tracked), 'scene ros2/ holds files outside the pinned set: '
             + ', '.join(sorted(on_disk - set(tracked))))
    return tracked, {'commit': pin['commit'], 'git_tree': pin['git_tree'], 'repository': pin.get('repository')}


# ------------------------------------------------------------------ acquisition

def fetch(url: str, limit: int) -> bytes:
    _require(url.startswith('https://'), f'refusing non-HTTPS URL: {url}')
    request = urllib.request.Request(url, headers={'User-Agent': 'prc-context-stager/1'})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        data = response.read(limit + 1)
    _require(len(data) <= limit, f'download exceeds its locked size: {url}')
    return data


def checked(data: bytes, size: int, digest: str, what: str) -> bytes:
    _require(len(data) == size, f'{what}: size {len(data)} differs from locked {size}')
    _require(sha256(data) == digest, f'{what}: SHA-256 differs from the lock')
    return data


def read_local(directory: Path, name: str, limit: int) -> bytes:
    path = Path(directory) / name
    _require(not path.is_symlink() and path.is_file(), f'missing pre-downloaded file: {path}')
    _require(path.stat().st_size <= limit, f'pre-downloaded file exceeds its locked size: {name}')
    return path.read_bytes()


def gpgv_payload(inrelease: bytes, keyring: Path, fingerprint: str, what: str) -> bytes:
    """Verify a clearsigned InRelease; return only the signed payload."""
    _require(Path(keyring).is_file(), f'keyring not found: {keyring}')
    with tempfile.TemporaryDirectory(prefix='prc-gpgv-') as scratch:
        signed, payload = Path(scratch) / 'InRelease', Path(scratch) / 'payload'
        signed.write_bytes(inrelease)
        env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'GNUPGHOME': scratch, 'LC_ALL': 'C'}
        result = subprocess.run(['gpgv', '--status-fd', '1', '--keyring', str(Path(keyring).resolve()),
                                 '--output', str(payload), str(signed)],
                                capture_output=True, env=env, stdin=subprocess.DEVNULL)
        status = result.stdout.decode(errors='replace').splitlines()
        _require(result.returncode == 0, f'{what}: InRelease signature verification failed')
        _require(not any(line.split()[1:2] in (['BADSIG'], ['ERRSIG'], ['EXPKEYSIG'], ['REVKEYSIG'])
                         for line in status if line.startswith('[GNUPG:] ')), f'{what}: bad or unusable signature')
        valid = [line.split()[2:] for line in status if line.startswith('[GNUPG:] VALIDSIG ')]
        _require(any(fields and (fields[0] == fingerprint or fields[-1] == fingerprint) for fields in valid),
                 f'{what}: InRelease is not signed by the locked signer {fingerprint}')
        return payload.read_bytes()


def release_sha256(payload: bytes):
    fields, current = {}, None
    entries = {}
    for line in payload.decode('utf-8').splitlines():
        if line.startswith(' ') and current == 'SHA256':
            parts = line.split()
            _require(len(parts) == 3 and HEX64.fullmatch(parts[0]) and parts[1].isdigit(), 'malformed SHA256 entry')
            entries[parts[2]] = (int(parts[1]), parts[0])
        elif ':' in line and not line.startswith(' '):
            key, value = line.split(':', 1)
            current = key
            fields[key] = value.strip()
    return fields, entries


def packages_index(data: bytes):
    out = {}
    for stanza in data.decode('utf-8').split('\n\n'):
        record = {}
        for line in stanza.splitlines():
            if line and not line.startswith((' ', '\t')) and ':' in line:
                key, value = line.split(':', 1)
                record[key] = value.strip()
        if 'Package' in record:
            key = (record['Package'], record.get('Version'), record.get('Architecture'))
            out.setdefault(key, []).append((record.get('Filename'), record.get('Size'), record.get('SHA256')))
    return out


def verify_apt_index(apt_lock, read, keyring: Path):
    """Check every locked .deb against a signed snapshot index; return the matches."""
    snapshot = apt_lock['snapshot']
    found = {row['deb_name']: [] for row in apt_lock['packages']}
    for suite in snapshot['suites']:
        payload = gpgv_payload(read(f'dists/{suite}/InRelease', INRELEASE_LIMIT), keyring,
                               snapshot['signer_fingerprint'], suite)
        fields, entries = release_sha256(payload)
        _require(fields.get('Suite') == suite, f'{suite}: InRelease names a different suite')
        for component in snapshot['components']:
            relative = f'{component}/binary-{snapshot["architecture"]}/Packages.xz'
            _require(relative in entries, f'{suite}: InRelease does not list {relative}')
            size, digest = entries[relative]
            data = checked(read(f'dists/{suite}/{relative}', size), size, digest, f'{suite}/{relative}')
            try:
                index = packages_index(lzma.decompress(data, format=lzma.FORMAT_XZ))
            except lzma.LZMAError as error:
                raise StageError(f'{suite}/{relative}: {error}') from None
            for row in apt_lock['packages']:
                for filename, size_text, sha in index.get((row['package'], row['version'], row['architecture']), []):
                    _require((filename, size_text, sha) == (row['filename'], str(row['size']), row['sha256']),
                             f'{row["deb_name"]}: signed index {suite}/{component} lists different bytes')
                    found[row['deb_name']].append(f'{suite}/{component}')
    missing = sorted(name for name, where in found.items() if not where)
    _require(not missing, 'not in any signed snapshot index: ' + ', '.join(missing))
    return {name: sorted(set(where)) for name, where in sorted(found.items())}


# ------------------------------------------------------------------ context

def file_rows(root: Path):
    rows = []
    for directory, folders, names in os.walk(root, followlinks=False):
        folders.sort()
        for name in sorted(folders + names):
            path = Path(directory) / name
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                continue
            _require(stat.S_ISREG(info.st_mode), f'non-regular file in context: {path.relative_to(root)}')
            relative = path.relative_to(root).as_posix()
            if relative == MANIFEST_NAME:
                continue
            data = path.read_bytes()
            rows.append({'path': relative, 'sha256': sha256(data), 'size': len(data)})
    return sorted(rows, key=lambda row: row['path'])


def context_digest(rows) -> str:
    return sha256(canonical(rows))


def _write(path: Path, data: bytes):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with open(path, 'xb') as stream:
        stream.write(data)
    os.chmod(path, 0o644)


def expected_layout(apt_lock, wheel_lock, ros2):
    return (set(RECIPE) | {'debs/' + row['deb_name'] for row in apt_lock['packages']}
            | {'wheels/' + row['filename'] for row in wheel_lock['wheels']} | set(ros2))


def verify_context(context: Path, lock_dir: Path = HERE, dependencies: Path = DEPENDENCIES):
    context = Path(context)
    _require(context.is_dir() and not context.is_symlink(), f'not a context directory: {context}')
    manifest_path = context / MANIFEST_NAME
    _require(manifest_path.is_file() and not manifest_path.is_symlink(), 'context has no context-manifest.json')
    manifest = json.loads(manifest_path.read_bytes())
    _require(manifest.get('schema_version') == CONTEXT_SCHEMA, 'unsupported context manifest schema')
    files, apt_lock, wheel_lock = load_recipe(lock_dir)
    rows = file_rows(context)
    _require(rows == manifest.get('files'), 'context files differ from context-manifest.json')
    digest = context_digest(rows)
    _require(manifest.get('context_sha256') == digest, 'context_sha256 differs from the staged files')
    pins = scene_pin(dependencies)
    ros2 = {k for k in pins['sha256'] if k.startswith('ros2/')}
    by_path = {row['path']: row for row in rows}
    expected = expected_layout(apt_lock, wheel_lock, ros2)
    _require(set(by_path) == expected, 'context is not exactly the allowlisted layout: extra '
             + ', '.join(sorted(set(by_path) - expected)) + '; missing ' + ', '.join(sorted(expected - set(by_path))))
    for name in RECIPE:
        _require(by_path[name]['sha256'] == sha256(files[name]), f'{name} differs from this checkout')
    for row in apt_lock['packages']:
        staged = by_path['debs/' + row['deb_name']]
        _require((staged['size'], staged['sha256']) == (row['size'], row['sha256']), f'{row["deb_name"]} differs from the lock')
    for row in wheel_lock['wheels']:
        staged = by_path['wheels/' + row['filename']]
        _require((staged['size'], staged['sha256']) == (row['size'], row['sha256']), f'{row["filename"]} differs from the lock')
    for relative in ros2:
        _require(by_path[relative]['sha256'] == pins['sha256'][relative], f'{relative} differs from the scene pin')
    scene = manifest.get('scene') or {}
    _require((scene.get('commit'), scene.get('git_tree')) == (pins['commit'], pins['git_tree']),
             'context records a different scene')
    return digest, len(rows)


def stage(scene: Path, output: Path, *, lock_dir: Path = HERE, dependencies: Path = DEPENDENCIES,
          debs_dir=None, wheels_dir=None, apt_mirror=None, offline=False, no_index_verification=False,
          keyring=None):
    output = Path(output).absolute()
    _require(not output.exists() and not output.is_symlink(), f'output already exists: {output}')
    _require(output.parent.is_dir(), f'output parent does not exist: {output.parent}')
    for inside in (REPO, Path(scene).resolve()):
        _require(output != inside and inside not in output.parents, f'output must be outside {inside}')
    files, apt_lock, wheel_lock = load_recipe(lock_dir)
    snapshot = apt_lock['snapshot']
    if offline:
        _require(debs_dir is not None and wheels_dir is not None, '--offline requires --debs-dir and --wheels-dir')
        _require(apt_mirror is not None or no_index_verification,
                 '--offline needs --apt-mirror for signed index verification, or explicit --no-index-verification')
    _require(not (apt_mirror is not None and no_index_verification), '--apt-mirror and --no-index-verification conflict')
    ros2, scene_record = verify_scene(scene, dependencies)

    if no_index_verification:
        index = {'mode': 'not_performed (lock-only; --no-index-verification)'}
    else:
        if apt_mirror is not None:
            mirror = Path(apt_mirror)
            read = lambda relative, limit: read_local(mirror, relative, limit)
            mode = 'signed_snapshot_index (local copy)'
        else:
            read = lambda relative, limit: fetch(snapshot['url'] + relative, limit)
            mode = 'signed_snapshot_index (fetched)'
        matches = verify_apt_index(apt_lock, read, Path(keyring or snapshot['keyring']))
        index = {'mode': mode, 'signer_fingerprint': snapshot['signer_fingerprint'], 'matches': matches}

    staged = {name: files[name] for name in RECIPE}
    staged.update(ros2)
    for row in apt_lock['packages']:
        data = (read_local(debs_dir, row['deb_name'], row['size']) if debs_dir is not None
                else fetch(row['url'], row['size']))
        staged['debs/' + row['deb_name']] = checked(data, row['size'], row['sha256'], row['deb_name'])
    for row in wheel_lock['wheels']:
        data = (read_local(wheels_dir, row['filename'], row['size']) if wheels_dir is not None
                else fetch(row['url'], row['size']))
        staged['wheels/' + row['filename']] = checked(data, row['size'], row['sha256'], row['filename'])

    partial = Path(tempfile.mkdtemp(prefix='.' + output.name + '.partial-', dir=output.parent))
    try:
        os.chmod(partial, 0o755)
        for relative, data in sorted(staged.items()):
            _write(partial / relative, data)
        for directory, _, _ in os.walk(partial):  # host-independent modes, whatever the umask
            os.chmod(directory, 0o755)
        rows = file_rows(partial)
        digest = context_digest(rows)
        base = apt_lock['base_image']
        manifest = {
            'schema_version': CONTEXT_SCHEMA,
            'build': 'docker build --network=none --pull=false --platform linux/arm64 -f PRC.Dockerfile <this directory>',
            'base_image': {'reference': base['reference'], 'platform': base['platform'],
                           'platform_manifest_digest': base['platform_manifest_digest']},
            'locks': {name: sha256(files[name]) for name in RECIPE},
            'scene': scene_record,
            'apt_index_verification': index,
            'files': rows,
            'context_sha256': digest,
        }
        _write(partial / MANIFEST_NAME, canonical(manifest))
        verify_context(partial, lock_dir, dependencies)
        os.rename(partial, output)
    except BaseException:
        shutil.rmtree(partial, ignore_errors=True)
        raise
    return digest, len(rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--verify-context', type=Path, metavar='DIR', help='check an existing context; stage nothing')
    parser.add_argument('--scene', type=Path, help='clean checkout of the pinned published scene')
    parser.add_argument('--output', type=Path, help='new context directory (never overwritten)')
    parser.add_argument('--debs-dir', type=Path, help='pre-downloaded .deb files named as in the lock')
    parser.add_argument('--wheels-dir', type=Path, help='pre-downloaded wheels named as in the lock')
    parser.add_argument('--apt-mirror', type=Path, help='local copy of the snapshot dists/<suite>/ files')
    parser.add_argument('--offline', action='store_true', help='never use the network')
    parser.add_argument('--no-index-verification', action='store_true',
                        help='offline only: check .debs against the lock without a signed index (recorded)')
    parser.add_argument('--keyring', type=Path, help='Ubuntu archive keyring (default from the apt lock)')
    parser.add_argument('--lock-dir', type=Path, default=HERE, help=argparse.SUPPRESS)
    parser.add_argument('--dependencies', type=Path, default=DEPENDENCIES, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if args.verify_context is not None:
            if args.scene or args.output:
                parser.error('--verify-context takes no --scene or --output')
            digest, count = verify_context(args.verify_context, args.lock_dir, args.dependencies)
            print(f'PRC_BUILD_CONTEXT_OK {digest} files={count}')
            return 0
        if args.scene is None or args.output is None:
            parser.error('--scene and --output are required to stage a context')
        digest, count = stage(args.scene, args.output, lock_dir=args.lock_dir, dependencies=args.dependencies,
                              debs_dir=args.debs_dir, wheels_dir=args.wheels_dir, apt_mirror=args.apt_mirror,
                              offline=args.offline, no_index_verification=args.no_index_verification,
                              keyring=args.keyring)
        print(f'PRC_BUILD_CONTEXT_STAGED {digest} files={count}')
        return 0
    except (StageError, OSError, ValueError, KeyError, TypeError, urllib.error.URLError) as error:
        print(f'ERROR: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

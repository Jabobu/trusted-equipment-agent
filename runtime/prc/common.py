"""Pinned external scene dependency and append-only local evidence utilities."""
from __future__ import annotations

import hashlib
import importlib
import importlib.machinery
import importlib.util
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import types

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / 'integration/prc/dependencies.json'
SCENARIOS = ('normal', 'missed_grasp', 'obstructed', 'incomplete')
DYNAMIC_COMMAND_FIELDS = frozenset(('boot_id', 'challenge', 'execution_id', 'sequence',
                                    'expires_ns', 'authorization_context_digest'))
COMPATIBILITY = {'enforcement_id': 'PRC-B601-ENFORCEMENT-2',
                 'assessment_id': 'PRC-B601-ASSESSMENT-2', 'approval': 'approved'}
_trusted_scene = None
_empty_cache = None


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_new(path, data):
    """Never overwrite an earlier attempt or a previously returned signed object."""
    path = Path(path)
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()


def binding_version(document):
    """The manifest must explicitly select the v3 lease binding; there is no default."""
    schema = document.get('schema_version')
    if type(schema) is not int or schema != 3:
        raise ValueError('Unsupported dependency manifest schema')
    contract = document.get('binding_contract')
    if (type(contract) is not dict or type(contract.get('selected_version')) is not int
            or contract['selected_version'] != 3):
        raise ValueError('Explicit v3 binding selection is required')
    return contract['selected_version']


def pinned_scene(path, manifest=MANIFEST):
    global _trusted_scene, _empty_cache
    # Trust setup runs in a fresh interpreter. Even a correctly named cached
    # module could have executed different code before its file was verified.
    if any(name == prefix or name.startswith(prefix + '.') for name in sys.modules
           for prefix in ('tools', 'protected_robot_controller')):
        raise ValueError('Scene modules already loaded; use a fresh isolated interpreter')
    root = Path(path).resolve(strict=True)
    git = ['git', '-c', 'safe.directory=' + str(root), '-c', 'core.fsmonitor=false',
           '-c', 'core.hooksPath=/dev/null', '-C', str(root)]
    # Do not let a parent checkout or inherited GIT_DIR/GIT_WORK_TREE select
    # the repository whose identity is checked for this scene path.
    git_env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    top = subprocess.check_output([*git, 'rev-parse', '--show-toplevel'], text=True, env=git_env).strip()
    if Path(top).resolve(strict=True) != root:
        raise ValueError('Scene path is not the root of its own checkout')
    document = json.loads(Path(manifest).read_bytes())
    binding_version(document)
    pin = document['controller_dependency']
    compatibility = pin.get('compatibility')
    if type(compatibility) is not dict or any(compatibility.get(k) != v for k, v in COMPATIBILITY.items()):
        raise ValueError('Trusted release compatibility is missing, pending or mismatched')
    revision = subprocess.check_output([*git, 'rev-parse', 'HEAD'], text=True, env=git_env).strip()
    if revision != pin['commit']:
        raise ValueError('Scene checkout is not the pinned commit')
    tree = subprocess.check_output([*git, 'rev-parse', 'HEAD^{tree}'], text=True, env=git_env).strip()
    if tree != pin.get('git_tree'):
        raise ValueError('Scene tree differs from the trusted source pin')
    subprocess.run([*git, 'diff', '--no-ext-diff', '--no-textconv', '--exit-code', 'HEAD', '--'], check=True,
                   stdout=subprocess.DEVNULL, env=git_env)
    for relative, expected in pin['sha256'].items():
        if digest((root / relative).read_bytes()) != expected:
            raise ValueError('Scene content differs from pin: ' + relative)
    # Check the complete source tree before importing any of it, including files
    # outside the small profile/model manifest. Git HEAD alone is insufficient.
    # Include launchers, containerfiles, IDL, lockfiles and configuration too.
    listing = subprocess.check_output([*git, 'ls-tree', '-rz', 'HEAD'], env=git_env)
    tracked = set()
    for entry in listing.split(b'\0'):
        if not entry:
            continue
        metadata, relative = entry.split(b'\t', 1)
        mode, kind, oid = metadata.decode().split()
        relative = relative.decode()
        item = root / relative
        if mode not in ('100644', '100755') or kind != 'blob' or item.is_symlink():
            raise ValueError('Non-ordinary tracked scene source: ' + relative)
        if item.resolve(strict=True) != item:
            raise ValueError('Symlink in scene source path: ' + relative)
        data = item.read_bytes()
        actual = hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()
        if actual != oid:
            raise ValueError('Tracked scene source differs from pin: ' + relative)
        tracked.add(relative)
    for folder in ('tools', 'protected_robot_controller', 'tests', 'scenes', 'docs'):
        for item in (root / folder).rglob('*'):
            if item.is_symlink():
                raise ValueError('Symlink in import tree: ' + str(item))
            if (item.is_file() and '__pycache__' not in item.parts
                    and (item.suffix in ('.py', '.json', '.md', '.pyc', '.so', '.pyd'))
                    and str(item.relative_to(root)) not in tracked):
                raise ValueError('Unexpected importable scene file: ' + str(item))
    # Pytest can execute a root conftest or load plugins from configuration
    # outside the package directories. Include ignored files; ordinary Git
    # status and package-only scans cannot protect this delegated tool path.
    for directory, folders, filenames in os.walk(root, followlinks=False):
        folders[:] = [name for name in folders if name not in ('.git', '.venv', '__pycache__')]
        for name in [*folders, *filenames]:
            item = Path(directory) / name
            if item.is_symlink():
                raise ValueError('Symlink in scene tool tree: ' + str(item))
            executable_input = (item.suffix in ('.py', '.pyc', '.so', '.pyd', '.pth')
                                or item.name in ('pytest.ini', 'pyproject.toml', 'tox.ini', 'setup.cfg'))
            if item.is_file() and executable_input and str(item.relative_to(root)) not in tracked:
                raise ValueError('Unexpected importable scene file: ' + str(item))
    # Preserve existing caches but never execute their bytecode. A fresh private
    # empty prefix prevents reads; dont_write_bytecode prevents new writes.
    _empty_cache = tempfile.TemporaryDirectory(prefix='prc-empty-import-cache-')
    sys.pycache_prefix = _empty_cache.name
    sys.dont_write_bytecode = True
    # `tools` is a namespace in the pinned repository. Merely prepending the
    # root permits a later regular foreign package (or root tools.py) to win.
    # Bind its verified search path before any scene module can execute.
    if (root / 'tools/__init__.py').exists():
        raise ValueError('Pinned tools namespace unexpectedly became a regular package')
    namespace = types.ModuleType('tools')
    namespace.__path__ = [str(root / 'tools')]
    namespace.__package__ = 'tools'
    namespace.__spec__ = importlib.machinery.ModuleSpec('tools', loader=None, is_package=True)
    namespace.__spec__.submodule_search_locations = namespace.__path__
    sys.modules['tools'] = namespace
    specification = importlib.util.spec_from_file_location('protected_robot_controller',
        root / 'protected_robot_controller/__init__.py',
        submodule_search_locations=[str(root / 'protected_robot_controller')])
    package = importlib.util.module_from_spec(specification)
    sys.modules['protected_robot_controller'] = package
    specification.loader.exec_module(package)
    _trusted_scene = root
    return root, pin


def require_compatible_config(config):
    if type(config) is not dict or any(config.get(k) != COMPATIBILITY[k]
                                       for k in ('enforcement_id', 'assessment_id')):
        raise ValueError('Scene security contract differs from trusted compatibility approval')


def trusted_identity_pins(manifest):
    pins = json.loads(Path(manifest).read_bytes()).get('integration_trusted_setup', {})
    fields = ('ta_command_public_der_sha256', 'controller_evidence_public_der_sha256')
    if type(pins) is not dict:
        raise ValueError('Trusted public identity pins are not configured')
    for field in fields:
        value = pins.get(field)
        if type(value) is not str or not re.fullmatch(r'[0-9a-f]{64}', value) or value == '0' * 64:
            raise ValueError('Trusted public identity pin not configured: ' + field)
    return {field: pins[field] for field in fields}


def modules():
    if _trusted_scene is None:
        raise RuntimeError('Verify the pinned scene before importing its modules')
    return tuple(importlib.import_module(name) for name in (
        'protected_robot_controller.protocol', 'protected_robot_controller.limits',
        'tools.controller_fixture', 'tools.scene_fixture', 'tools.scene_evidence',
        'tools.scene_check'))


def source_inventory(root):
    """Use the published inventory helper only after its source was verified."""
    if _trusted_scene is None or Path(root).resolve() != _trusted_scene:
        raise RuntimeError('Verify the pinned scene before inventorying its source')
    return importlib.import_module('tools.scene_evidence').source_inventory(root)

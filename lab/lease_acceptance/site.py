"""Site configuration: where every machine, service, path and pinned binary is.

Nothing machine-specific is hard-coded in the harness. A site file is plain
JSON; ``lab/config/lease_acceptance/site.example.json`` documents every key.
Secrets (SSH password, wallet keys) are never stored in it: the SSH password is
read from the environment variable the site file names.

Role layout (D22). One neutral root per host, created by
``lease-acceptance init --role workstation|cell --root DIR``:

* ``workstation.root`` (``secure-leasing-workstation/``): ``config/`` (this
  site file), ``keys/customer/``, ``keys/robot/``, ``data/customer/``,
  ``data/chain/``, ``public/``, ``tools/``, ``crs/``, ``runs/``, ``logs/``.
* ``jetson.root`` (``secure-leasing-cell/``): ``config/`` (the generated cell
  projection, manager settings, policy, DDS profile), ``keys/``, ``public/``,
  ``data/provider/`` (``state/``), ``data/coordinator/``, ``data/aztec/``,
  ``data/lease-acceptance/``, ``scene/``, ``crs/``, ``logs/``.

Neither root holds backups or a ``compose.yaml``: backups go to a distinct
sibling backup root (``<root>-backups``). ``load_site`` derives every path of
the layout from the two roots (``WORKSTATION_DERIVED``, ``CELL_DERIVED``),
keeps any value the file sets explicitly, and validates the result: resolved
paths without symlinks on this host, and no overlap between private, shared and
public areas. ``cell_paths`` names the Jetson-side directories for both layouts
(role root or legacy ``jetson.run_dir``); ``cell_site`` is the cell projection.
"""
from __future__ import annotations

import copy
import json
import os
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

REQUIRED = {
    'results_root': str,
    'repository': str,
    'workstation': dict,
    'jetson': dict,
    'chain': dict,
    'controller': dict,
}


class SiteError(ValueError):
    pass


@dataclass(frozen=True)
class Site:
    path: Path
    data: dict[str, Any]

    def __getitem__(self, key: str) -> Any:
        return self.data[key]

    def get(self, dotted: str, default: Any = None) -> Any:
        node: Any = self.data
        for part in dotted.split('.'):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def require(self, dotted: str) -> Any:
        value = self.get(dotted)
        if value in (None, ''):
            raise SiteError(f'site config {self.path}: {dotted} is not set')
        return value

    @property
    def results_root(self) -> Path:
        return Path(self.data['results_root']).expanduser()

    @property
    def repository(self) -> Path:
        return Path(self.data['repository']).expanduser()


def load_site(path: str | Path) -> Site:
    p = Path(path).expanduser()
    try:
        data = json.loads(p.read_text())
    except FileNotFoundError:
        raise SiteError(f'site config not found: {p}') from None
    except json.JSONDecodeError as e:
        raise SiteError(f'site config {p} is not valid JSON: {e}') from None
    if not isinstance(data, dict):
        raise SiteError(f'site config {p}: top level must be an object')
    try:
        data = derive(data)
    except SiteError as e:
        raise SiteError(f'site config {p}: {e}') from None
    for key, kind in REQUIRED.items():
        if not isinstance(data.get(key), kind):
            raise SiteError(f'site config {p}: {key} must be a {kind.__name__}')
    problems = layout_problems(data)
    if problems:
        raise SiteError(f'site config {p}: ' + '; '.join(problems))
    return Site(p.resolve(), data)


# ----------------------------------------------------------------- role layout

WORKSTATION_DIRS = ('config', 'keys', 'keys/customer', 'keys/robot', 'data', 'data/customer', 'data/chain',
                    'public', 'tools', 'crs', 'runs', 'logs')
CELL_DIRS = ('config', 'keys', 'public', 'data', 'data/provider', 'data/provider/state', 'data/coordinator',
             'data/aztec', 'data/lease-acceptance', 'scene', 'crs', 'logs')
ROLE_DIRS = {'workstation': WORKSTATION_DIRS, 'cell': CELL_DIRS}
ROLE_SCHEMA = 'lease_acceptance_role_root/v1'
# Never inside a role root (D31: backups have their own sibling root; no Compose file).
FORBIDDEN_IN_ROOT = ('backups', 'compose.yaml', 'compose.yml', 'docker-compose.yaml', 'docker-compose.yml')

# Dotted site key -> path relative to workstation.root.
WORKSTATION_DERIVED = {
    'results_root': 'runs',
    'workstation.config_dir': 'config',
    'workstation.logs_dir': 'logs',
    'workstation.tools_dir': 'tools',
    'workstation.public_dir': 'public',
    'workstation.customer_keys_dir': 'keys/customer',
    'workstation.toolchain.crs_dir': 'crs',
    'customer.role_root': 'data/customer',
    'customer.comms_private_key': 'keys/customer/comms-key.json',
    'chain.home': 'data/chain',
    'chain.stack_root': 'data/chain/stack',
    'controller.key_dir': 'keys/robot',
    'controller.lease_policy': 'public/policy.json',
    'controller.prc_manifest': 'public/deployment-final.json',
    'controller.runtime_json': 'public/runtime-normal.json',
    'ros_link.workstation_dds_profile': 'public/fastdds.workstation.xml',
    'provider.endpoint_file': 'public/provider-endpoint.json',
    'cell.registration_manifest': 'public/registration/deployment_manifest.json',
}
# Dotted site key -> path relative to jetson.root (paths on the Jetson).
CELL_DERIVED = {
    'jetson.config_dir': 'config',
    'jetson.keys_dir': 'keys',
    'jetson.public_dir': 'public',
    'jetson.logs_dir': 'logs',
    'jetson.harness_root': 'data/lease-acceptance',
    'jetson.actor_root': 'data/aztec',
    'jetson.aztec_dir': 'data/aztec',
    'jetson.coordinator_dir': 'data/coordinator',
    'jetson.provider_dir': 'data/provider',
    'jetson.crs_dir': 'crs',
    'jetson.coordinator.scene': 'scene',
    'jetson.coordinator.tls_key': 'keys/tls-key.pem',
    'jetson.coordinator.policy': 'public/policy.json',
    'jetson.coordinator.prc_manifest': 'public/deployment-final.json',
    'ros_link.jetson_dds_profile': 'public/fastdds.jetson.xml',
    'provider.state_dir': 'data/provider/state',
    'provider.store_dir': 'data/provider/store',
    'provider.policy_file': 'config/provider-policy.json',
    'provider.opening_manifest': 'public/opening-manifest.json',
    'provider.registration_bundle': 'public/registration-bundle.json',
    'provider.api_certificate': 'keys/provider-api-cert.pem',
    'provider.api_private_key': 'keys/provider-api-key.pem',
    'provider.api_endpoint_record': 'public/provider-endpoint.json',
    'cell.comms_private_key': 'keys/cell-comms-key.json',
    'cell.coordinator_tls_cert': 'public/tls-cert.pem',
    'cell.private_state': 'keys/cell-state.json',
}
CELL_DEFAULTS = {'jetson.coordinator_tls_port': 9443, 'provider.api_port': 9444}


def _get(data: dict, dotted: str, default: Any = None) -> Any:
    node: Any = data
    for part in dotted.split('.'):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def _setdefault(data: dict, dotted: str, value: Any) -> None:
    *parents, last = dotted.split('.')
    node = data
    for part in parents:
        child = node.get(part)
        if child is None:
            child = node[part] = {}
        if not isinstance(child, dict):
            raise SiteError(f'{part} must be an object')
        node = child
    if node.get(last) in (None, ''):
        node[last] = value


def _root(value: Any, key: str) -> PurePosixPath:
    if not isinstance(value, str) or not value.startswith('/') or '\0' in value:
        raise SiteError(f'{key} must be an absolute path')
    p = PurePosixPath(os.path.normpath(value))
    if str(p) != value.rstrip('/') or len(p.parts) < 3:
        raise SiteError(f'{key} must be a normalized absolute path below a top-level directory: {value}')
    return p


def backup_root(root: PurePosixPath) -> str:
    """The distinct sibling backup root of a role root (never inside it)."""
    return str(root.parent / f'{root.name}-backups')


def derive(data: dict) -> dict:
    """The site with every role-layout path derived from ``workstation.root`` and
    ``jetson.root``. Values set in the file (including legacy ones) are kept."""
    out = copy.deepcopy(data)
    ws = _get(out, 'workstation.root')
    if ws not in (None, ''):
        root = _root(ws, 'workstation.root')
        for key, rel in WORKSTATION_DERIVED.items():
            _setdefault(out, key, str(root / rel))
        _setdefault(out, 'workstation.backup_root', backup_root(root))
        _setdefault(out, 'chain.backup_root', str(PurePosixPath(_get(out, 'workstation.backup_root')) / 'chain'))
    cell = _get(out, 'jetson.root')
    if cell not in (None, ''):
        root = _root(cell, 'jetson.root')
        for key, rel in CELL_DERIVED.items():
            _setdefault(out, key, str(root / rel))
        for key, value in CELL_DEFAULTS.items():
            _setdefault(out, key, value)
        _setdefault(out, 'jetson.backup_root', backup_root(root))
        uid = _get(out, 'tee.client_uid')
        if uid is not None:
            _setdefault(out, 'jetson.role_uid', uid)
            _setdefault(out, 'jetson.role_gid', _get(out, 'tee.client_gid', uid))
    return out


def _within(a: PurePosixPath, b: PurePosixPath) -> bool:
    return a == b or b in a.parents


def _overlap(a: PurePosixPath, b: PurePosixPath) -> bool:
    return _within(a, b) or _within(b, a)


# Areas that must be pairwise disjoint (no equality, no nesting).
WORKSTATION_AREAS = ('customer.role_root', 'chain.home', 'controller.key_dir', 'workstation.customer_keys_dir',
                     'workstation.public_dir', 'results_root', 'workstation.logs_dir', 'workstation.config_dir',
                     'workstation.tools_dir', 'workstation.toolchain.crs_dir')
CELL_AREAS = ('jetson.keys_dir', 'jetson.public_dir', 'jetson.config_dir', 'jetson.logs_dir', 'jetson.crs_dir',
              'jetson.coordinator.scene', 'jetson.harness_root', 'jetson.aztec_dir', 'jetson.coordinator_dir',
              'jetson.provider_dir')
# Private files and the areas they must never be in; public files and the private areas they avoid.
WORKSTATION_PRIVATE_FILES = ('customer.comms_private_key',)
WORKSTATION_PUBLIC_FILES = ('controller.lease_policy', 'controller.prc_manifest', 'controller.runtime_json',
                            'ros_link.workstation_dds_profile', 'provider.endpoint_file', 'cell.registration_manifest')
CELL_PRIVATE_FILES = ('jetson.coordinator.tls_key', 'cell.comms_private_key', 'provider.api_private_key',
                      'cell.private_state')
CELL_PUBLIC_FILES = ('jetson.coordinator.policy', 'jetson.coordinator.prc_manifest', 'ros_link.jetson_dds_profile',
                     'cell.coordinator_tls_cert', 'provider.opening_manifest', 'provider.registration_bundle',
                     'provider.api_endpoint_record')


def _paths(data: dict, keys) -> dict[str, PurePosixPath]:
    out = {}
    for key in keys:
        value = _get(data, key)
        if isinstance(value, str) and value.startswith('/'):
            out[key] = PurePosixPath(os.path.normpath(value))
    return out


def _host_symlink(path: str) -> str | None:
    """The first symlink component of a workstation path, if any."""
    cur = Path('/')
    for part in Path(path).parts[1:]:
        cur = cur / part
        if cur.is_symlink():
            return str(cur)
        if not cur.exists():
            return None
    return None


def layout_problems(data: dict) -> list[str]:
    """What is wrong with the resolved role-layout paths (empty for a legacy site)."""
    problems: list[str] = []
    groups = []
    if _get(data, 'workstation.root'):
        groups.append(('workstation', WORKSTATION_AREAS, WORKSTATION_PRIVATE_FILES, WORKSTATION_PUBLIC_FILES,
                       ('customer.role_root', 'chain.home', 'controller.key_dir', 'workstation.customer_keys_dir'),
                       ('workstation.public_dir', 'results_root', 'workstation.logs_dir'), True))
    if _get(data, 'jetson.root'):
        groups.append(('cell', CELL_AREAS, CELL_PRIVATE_FILES, CELL_PUBLIC_FILES,
                       ('jetson.keys_dir', 'jetson.harness_root', 'jetson.aztec_dir', 'jetson.coordinator_dir',
                        'jetson.provider_dir'),
                       ('jetson.public_dir', 'jetson.config_dir', 'jetson.logs_dir'), False))
    for role, area_keys, private_files, public_files, private_areas, shared_areas, local in groups:
        areas = _paths(data, area_keys)
        names = sorted(areas)
        for i, a in enumerate(names):
            for b in names[i + 1:]:
                if _overlap(areas[a], areas[b]):
                    problems.append(f'{role} paths {a} ({areas[a]}) and {b} ({areas[b]}) overlap')
        for key, path in _paths(data, private_files).items():
            for area in shared_areas:
                if area in areas and _within(path, areas[area]):
                    problems.append(f'private file {key} ({path}) lies in {area}')
        for key, path in _paths(data, public_files).items():
            for area in private_areas:
                if area in areas and _within(path, areas[area]):
                    problems.append(f'public file {key} ({path}) lies in private {area}')
        if local:
            for key, path in {**areas, **_paths(data, private_files + public_files)}.items():
                link = _host_symlink(str(path))
                if link:
                    problems.append(f'{key} ({path}) passes through the symlink {link}')
    if _get(data, 'jetson.root') and isinstance(_get(data, 'jetson.actor_root'), str):
        # Cell actors get the wallet tree, with separate mounts for action data and inputs.
        mount = PurePosixPath(os.path.normpath(_get(data, 'jetson.actor_root')))
        for key, path in _paths(data, ('jetson.keys_dir', 'jetson.provider_dir', 'jetson.coordinator_dir',
                                       'provider.state_dir', 'provider.store_dir', *CELL_PRIVATE_FILES)).items():
            if _overlap(path, mount):
                problems.append(f'{key} ({path}) overlaps the cell actor mount jetson.actor_root ({mount})')
    ws, cell = _get(data, 'workstation.root'), _get(data, 'jetson.root')
    for key in ('workstation.backup_root', 'chain.backup_root'):
        value = _get(data, key)
        if ws and value and _overlap(PurePosixPath(value), PurePosixPath(ws)):
            problems.append(f'{key} ({value}) must be outside workstation.root')
    if cell and _get(data, 'jetson.backup_root') and _overlap(PurePosixPath(_get(data, 'jetson.backup_root')),
                                                             PurePosixPath(cell)):
        problems.append('jetson.backup_root must be outside jetson.root')
    return problems


def cell_paths(site) -> dict[str, Any]:
    """The Jetson-side directories every cell consumer uses, for the role layout
    (``jetson.root``) or the legacy ``jetson.run_dir``. Explicit site values win.

    ``actor_root`` is what cell actor containers mount read-write
    (``AZTEC_TSX_EXTERNAL_ROOT``); ``work_root`` (the cell wallet and its tmp) and
    ``coordinator_root`` are what the coordinator mounts; ``keys_dir`` is never
    inside any of them in the role layout."""
    g = getattr(site, 'get', None)
    if g is None:  # a minimal site that only offers require()
        def g(key, default=None):
            try:
                return site.require(key)
            except (KeyError, SiteError):
                return default
    root, run = g('jetson.root'), g('jetson.run_dir')
    if root:
        r = PurePosixPath(root)
        work = PurePosixPath(g('jetson.aztec_dir') or r / 'data/aztec')
        coordinator = PurePosixPath(g('jetson.coordinator_dir') or r / 'data/coordinator')
        provider = PurePosixPath(g('jetson.provider_dir') or r / 'data/provider')
        state = PurePosixPath(g('provider.state_dir') or provider / 'state')
        harness = PurePosixPath(g('jetson.harness_root') or r / 'data/lease-acceptance')
        out = {'layout': 'role', 'root': str(r), 'actor_root': str(g('jetson.actor_root') or r / 'data/aztec'),
               'harness_root': str(harness), 'work_root': str(work),
               'coordinator_root': str(coordinator), 'coordinator_instances': str(coordinator / 'instances'),
               'receipt_dir': str(coordinator / 'receipts'), 'activation_dir': str(coordinator / 'activations'),
               'control_socket': str(coordinator / 'control/control.sock'),
               'provider_dir': str(provider), 'store_dir': str(g('provider.store_dir') or provider / 'store'),
               'state_dir': str(state), 'credentials_dir': str(g('jetson.keys_dir') or r / 'keys'),
               'public_dir': str(g('jetson.public_dir') or r / 'public'),
               'keys_dir': str(g('jetson.keys_dir') or r / 'keys'),
               'config_dir': str(g('jetson.config_dir') or r / 'config'),
               'logs_dir': str(g('jetson.logs_dir') or r / 'logs')}
    elif run:
        r = PurePosixPath(run)
        harness = PurePosixPath(g('jetson.harness_root') or r / 'lease-acceptance')
        state = PurePosixPath(g('provider.state_dir') or r / 'provider/state')
        out = {'layout': 'legacy', 'root': str(r), 'actor_root': str(r), 'harness_root': str(harness),
               'work_root': str(r / 'work'), 'coordinator_root': None, 'coordinator_instances': str(harness),
               'receipt_dir': str(r / 'provider/receipts'), 'activation_dir': str(r / 'provider/activations'),
               'control_socket': str(r / 'provider/control/control.sock'),
               'provider_dir': str(r / 'provider'), 'store_dir': str(g('provider.store_dir') or r / 'provider/store'),
               'state_dir': str(state), 'credentials_dir': str(r / 'provider/credentials'),
               'public_dir': str(g('jetson.public_dir') or r / 'public'), 'keys_dir': str(r / 'private'),
               'config_dir': str(r / 'config'), 'logs_dir': g('jetson.logs_dir')}
    else:
        raise SiteError(f'site config {getattr(site, "path", "")}: jetson.root (role layout) or jetson.run_dir is not set')
    out['wallet_state_dir'] = str(PurePosixPath(out['work_root']) / 'aztec_runtime_state')
    out['tmp_dir'] = str(PurePosixPath(out['work_root']) / 'tmp')
    out['db_path'] = str(PurePosixPath(out['state_dir']) / 'provider.sqlite')
    out['services_dir'] = str(PurePosixPath(out['harness_root']) / 'services')
    return out


IMAGE_ID_PATTERN = r'sha256:[0-9a-f]{64}'
PLATFORM_PATTERN = r'[a-z0-9]+/[a-z0-9_]+(?:/[a-z0-9]+)?'


def role_ids(site) -> tuple[int, int]:
    """The cell role UID/GID the coordinator and the discovery probe run as
    (``jetson.role_uid``/``role_gid``, else ``tee.client_uid``/``client_gid``)."""
    uid = site.get('jetson.role_uid', site.get('tee.client_uid'))
    gid = site.get('jetson.role_gid', site.get('tee.client_gid', uid))
    if type(uid) is not int or type(gid) is not int or not 1 <= uid <= 65533 or not 1 <= gid <= 65533:
        raise SiteError('the site must set the unprivileged cell role UID/GID (tee.client_uid, '
                        'jetson.role_uid/role_gid)')
    return uid, gid


def coordinator_image(site) -> tuple[str, str]:
    """The site-selected PRC image: ``jetson.coordinator.image_id`` and ``image_platform``."""
    import re
    image = site.require('jetson.coordinator.image_id')
    platform = site.require('jetson.coordinator.image_platform')
    if not isinstance(image, str) or not re.fullmatch(IMAGE_ID_PATTERN, image):
        raise SiteError('jetson.coordinator.image_id must be sha256:<64 lowercase hex>')
    if not isinstance(platform, str) or not re.fullmatch(PLATFORM_PATTERN, platform):
        raise SiteError('jetson.coordinator.image_platform must be os/architecture[/variant], e.g. linux/arm64')
    return image, platform


def coordinator_instance(site, name: str) -> str:
    """The directory of coordinator instance ``name`` (legacy: inside the harness root)."""
    paths = cell_paths(site)
    if paths['layout'] == 'role':
        return f'{paths["coordinator_instances"]}/{name}'
    return f'{paths["harness_root"]}/{name}/coordinator'


# --------------------------------------------------------- cell projection

CELL_PROJECTION_SCHEMA = 'lease_acceptance_cell_site/v1'
CELL_PROJECTION_KEYS = {
    'jetson': ('root', 'run_dir', 'release_dir', 'release_source_manifest_sha256', 'release_dependency_manifest_sha256',
               'crs_dir', 'docker_socket', 'coordinator_tls_port', 'role_uid', 'role_gid', 'config_dir', 'keys_dir',
               'public_dir', 'logs_dir', 'harness_root', 'actor_root', 'aztec_dir', 'coordinator_dir', 'provider_dir',
               'backup_root', 'expected_boot_slot', 'coordinator'),
    'tee': ('client_uid', 'client_gid', 'trusted_applications', 'must_be_absent'),
    'ros_link': ('jetson_interface', 'jetson_ipv4', 'workstation_ipv4', 'ros_domain_id', 'jetson_dds_profile',
                 'jetson_dds_profile_sha256'),
    'chain': ('node_url', 'node_version', 'l1_chain_id', 'rollup_address', 'anchor_block', 'channel_class_id',
              'fee_payment_mode', 'generation_id', 'registry_address'),
    'cell': ('account', 'comms_public_key', 'comms_private_key', 'coordinator_tls_cert', 'private_state'),
    'provider': ('registry_address', 'cell_commitment', 'policy_file', 'opening_manifest', 'registration_bundle',
                 'package_lifetime_blocks', 'store_dir', 'state_dir', 'poll_seconds', 'api_port', 'api_bind_address',
                 'api_certificate', 'api_private_key', 'api_endpoint_record'),
    'controller': ('policy_fingerprint', 'scene_commit'),
}
# jetson.coordinator keys the cell needs (never the workstation's copies).
CELL_COORDINATOR_KEYS = ('scene', 'tls_key', 'policy', 'policy_sha256', 'prc_manifest', 'prc_manifest_sha256',
                         'libteec', 'ready_timeout_seconds', 'image_id', 'image_platform')


def _workstation_paths(site) -> list[PurePosixPath]:
    out = []
    for key in ('workstation.root', 'results_root', 'repository', 'customer.role_root', 'customer.comms_private_key',
                'controller.key_dir', 'controller.scene_checkout', 'chain.stack_root', 'chain.home',
                'workstation.backup_root', *WORKSTATION_DERIVED):
        value = site.get(key)
        if isinstance(value, str) and value.startswith('/'):
            out.append(PurePosixPath(os.path.normpath(value)))
    return out


def _strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


def cell_site(site, *, manager: dict | None = None) -> dict:
    """The cell-side projection of the one authoritative site (``<jetson.root>/config``):
    cell paths, pins, policy and DDS settings, and the manager settings when given.
    Nothing from the workstation's private or local paths: a value naming any
    workstation path is refused rather than copied."""
    out: dict[str, Any] = {'schema': CELL_PROJECTION_SCHEMA, 'source_site_sha256': site_digest(site)}
    for block, keys in CELL_PROJECTION_KEYS.items():
        values = {}
        for key in keys:
            value = site.get(f'{block}.{key}')
            if value is None:
                continue
            if block == 'jetson' and key == 'coordinator':
                value = {k: v for k, v in (value or {}).items() if k in CELL_COORDINATOR_KEYS}
            values[key] = copy.deepcopy(value)
        if values:
            out[block] = values
    out['paths'] = cell_paths(site)
    if manager is not None:
        out['manager'] = copy.deepcopy(manager)
    leaks = workstation_leaks(site, out)
    if leaks:
        raise SiteError('the cell projection would carry workstation paths: ' + ', '.join(sorted(leaks)[:6]))
    return out


def workstation_leaks(site, value: Any) -> list[str]:
    """Strings in ``value`` that name a workstation-private or local path."""
    roots = _workstation_paths(site)
    leaks = []
    for text in _strings(value):
        if not text.startswith('/'):
            continue
        p = PurePosixPath(os.path.normpath(text))
        if any(_within(p, r) for r in roots):
            leaks.append(text)
    return leaks


def site_digest(site) -> str:
    """Canonical SHA-256 of the effective (finalized) site: sorted-key compact JSON."""
    import hashlib
    data = site.data if isinstance(site, Site) else getattr(site, 'data', site)
    if not isinstance(data, dict):
        return None   # a test double without site data: no digest to bind
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


# --------------------------------------------------------------------- init

class InitError(SiteError):
    pass


def _checkout_root() -> Path:
    return Path(__file__).resolve().parents[2]


def init_role_root(role: str, root: str | Path) -> dict:
    """Create (or check) the owner-only role layout under ``umask 077``: every
    directory 0700, nothing overwritten, no ``backups/`` or Compose file inside,
    no symlink anywhere in the root or under it, no directory another user can
    reach, and no overlap with this checkout. Idempotent on a clean tree."""
    if role not in ROLE_DIRS:
        raise InitError(f'role must be one of {sorted(ROLE_DIRS)}')
    root = Path(root)
    if not root.is_absolute():
        raise InitError(f'--root must be an absolute path: {root}')
    if Path(os.path.normpath(root)) != root or len(root.parts) < 3:
        raise InitError(f'--root must be a normalized path below a top-level directory: {root}')
    cur = Path(root.anchor)
    for part in root.parts[1:]:
        cur = cur / part
        if cur.is_symlink():
            raise InitError(f'{cur} is a symlink; the role root must be a real path')
    if not root.parent.is_dir():
        raise InitError(f'the parent of {root} does not exist')
    home = Path.home().resolve()
    checkout = _checkout_root()
    if root == home or home.is_relative_to(root) or _overlap(PurePosixPath(root), PurePosixPath(checkout)):
        raise InitError(f'{root} overlaps the home directory or the checkout {checkout}')
    uid = os.getuid()

    def check(path: Path) -> None:
        info = path.lstat()
        if path.is_symlink():
            raise InitError(f'{path} is a symlink')
        if not path.is_dir():
            raise InitError(f'{path} exists and is not a directory')
        if info.st_uid != uid:
            raise InitError(f'{path} is owned by uid {info.st_uid}, not {uid}')
        if info.st_mode & 0o077:
            raise InitError(f'{path} has unsafe permissions {oct(info.st_mode & 0o777)}; the role layout is owner-only (0700)')

    previous = os.umask(0o077)
    created, existing = [], []
    try:
        if root.exists():
            check(root)
            for name in FORBIDDEN_IN_ROOT:
                if os.path.lexists(root / name):
                    raise InitError(f'{root / name} must not exist inside a role root (backups have their own '
                                    f'sibling root {backup_root(PurePosixPath(root))}; there is no Compose file)')
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                for name in dirnames + filenames:
                    if os.path.islink(os.path.join(dirpath, name)):
                        raise InitError(f'{os.path.join(dirpath, name)} is a symlink inside the role root')
            marker = root / 'config/role.json'
            if marker.is_file():
                other = json.loads(marker.read_text()).get('role')
                if other != role:
                    raise InitError(f'{root} is a {other} root, not a {role} root')
        else:
            root.mkdir(mode=0o700)
            created.append('.')
        for rel in ROLE_DIRS[role]:
            path = root / rel
            if os.path.lexists(path):
                check(path)
                existing.append(rel)
            else:
                path.mkdir(mode=0o700)
                created.append(rel)
        marker = root / 'config/role.json'
        if not marker.exists():
            fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w') as f:
                json.dump({'schema': ROLE_SCHEMA, 'role': role, 'root': str(root),
                           'directories': list(ROLE_DIRS[role])}, f, indent=2, sort_keys=True)
                f.write('\n')
            created.append('config/role.json')
    finally:
        os.umask(previous)
    return {'role': role, 'root': str(root), 'created': created, 'existing': existing,
            'backup_root': backup_root(PurePosixPath(root)),
            'site_key': 'workstation.root' if role == 'workstation' else 'jetson.root'}

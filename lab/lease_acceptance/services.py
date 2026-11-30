"""Provider services that stay up across leases, like a node or validator.

    lease-acceptance services up [--controller-scenario normal]
    lease-acceptance services status
    lease-acceptance services down [--force]

Two services:

* ``controller``: the PRC controller (Isaac Sim) on the workstation, standing
  in for the robot. Fault scenarios need it in another scene mode, and the
  ``require_services`` step restarts it in that mode.
* ``coordinator``: the cell coordinator on the Jetson. The provider manager
  activates and retires each lease through its control socket.

``<results_root>/services.json`` records what was started: when, from which
commit, and the launcher hash and configuration, so a scenario can tell our
healthy services from leftovers. A scenario refuses a coordinator whose
launcher or configuration differs from what this checkout would start:
restart the services after changing either.
"""
from __future__ import annotations

import hashlib
import json
import shlex
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from .boundaries.coordinator import LAUNCHER
from .teardown import is_ours

STATE = 'services.json'
# The lab advances past the three-block challenge window before finalization;
# 4096 leaves ample room for lab proving and other traffic.
LAB_CUSTOMER_GRACE_BLOCKS = 4096
LAB_PROVIDER_CLOSE_GRACE_BLOCKS = 2
LAB_PROVIDER_CLOSE_IDLE_SECONDS = 300

# Executed on the Jetson, outside the provider store. Preserve every policy
# bound and change only the lab timing values for this manager instance.
_LAB_POLICY = r'''
import json, os, pathlib, sys, tempfile
source, target, mode = sys.argv[1:4]
with open(source) as f:
    policy = json.load(f)
if not isinstance(policy, dict):
    raise ValueError('provider policy must be an object')
classes = policy.get('accepted_token_classes')
if not isinstance(classes, list) or not classes or not all(isinstance(x, str) and x for x in classes):
    raise ValueError('accepted_token_classes must be a nonempty list of class ids')
normal, short_grace, short_idle = map(int, sys.argv[4:])
if mode == 'short':
    policy['customer_grace_blocks'] = short_grace
    policy['idle_time_seconds'] = short_idle
else:
    value = policy.get('customer_grace_blocks', 0)
    if type(value) is not int or value < 0:
        raise ValueError('invalid customer_grace_blocks')
    policy['customer_grace_blocks'] = max(value, normal)
target = pathlib.Path(target)
target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
fd, name = tempfile.mkstemp(dir=target.parent, prefix='.policy-')
try:
    with os.fdopen(fd, 'w') as f:
        json.dump(policy, f, sort_keys=True)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    os.replace(name, target)
finally:
    if os.path.exists(name): os.unlink(name)
'''


class ServiceError(RuntimeError):
    pass


def _now() -> str:
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def state_path(site) -> Path:
    return site.results_root / STATE


def load_state(site) -> dict[str, Any]:
    p = state_path(site)
    return json.loads(p.read_text()) if p.exists() else {}


def save_state(site, state: dict[str, Any]) -> None:
    from .runner import _write_json_atomic
    _write_json_atomic(state_path(site), state)


def _commit(site) -> str:
    from .runner import source_revision
    return source_revision(site.repository)['commit']


# ------------------------------------------------------------------ status

def controller_status(site, boundaries, state=None) -> dict[str, Any]:
    rec = (state or load_state(site)).get('controller')
    if not rec:
        return {'up': False, 'detail': 'not started'}
    if not is_ours(rec['pid'], 'controller'):
        return {'up': False, 'detail': f'recorded pid {rec["pid"]} is not running the controller', **rec}
    return {'up': True, 'detail': f'{rec["scenario"]} scene, pid {rec["pid"]}, since {rec["started"]}', **rec}


def coordinator_status(site, boundaries, state=None) -> dict[str, Any]:
    rec = (state or load_state(site)).get('coordinator')
    if not rec:
        return {'up': False, 'detail': 'not started'}
    coord = boundaries['coordinator']
    try:
        container = coord.container(rec['name'])
    except Exception as e:  # noqa: BLE001 - e.g. the Jetson's Docker daemon is down
        return {'up': False, 'detail': f'cannot check: {e}', **rec}
    if not container:
        return {'up': False, 'detail': f'no container for {rec["name"]}', **rec}
    if not boundaries['tee'].coordinator_listening():
        return {'up': False, 'detail': f'container {container[:12]} is not listening', **rec}
    withhold = withholding(rec)
    current = {'launcher_sha256': hashlib.sha256((Path(site.repository) / LAUNCHER).read_bytes()).hexdigest(),
               'config': coord.config(rec['name'], withhold_response=withhold)}
    stale = [k for k in current if current[k] != rec.get(k)]
    # The live container wins over the recorded one (recorded at start, and
    # None if discovery failed then).
    return {**rec, 'up': True, 'stale': stale, 'container': container, 'lab_withhold_response': withhold,
            'detail': f'{rec["name"]}, container {container[:12]}, since {rec["started"]}'
                      + ('; LAB: withholds the first controller response' if withhold else '')
                      + (f'; STALE ({", ".join(stale)} changed: restart the services)' if stale else '')}


def withholding(rec) -> bool:
    """Whether a recorded coordinator runs under the lab withhold wrapper (E4-1)."""
    return 'lab_withhold_observer' in ((rec or {}).get('config') or {})


# Provider code runs only from the release and its pinned provider-site (S3-2):
# `python3 -I -S launch.py <module>` excludes the host's system packages. Run from
# the release directory.
PROVIDER_PYTHON = ('python3', '-I', '-S', 'runtime/cell/provider/launch.py')


VK_WHITELIST = 'aztec/data/vk_whitelist.json'

def manager_config(site, *, lab_settlement_gate=False, short_idle=False) -> dict[str, Any]:
    """Build the manager's configuration from public values and paths in the site.

    Provider-only paths and identities are explicit, so no private files are read
    by the workstation. Coordinator control and receipt paths share its stable
    provider directory across service restarts.
    """
    from .site import cell_paths
    paths = cell_paths(site)
    run = paths['actor_root']
    provider = site.get('provider', {})
    if not isinstance(provider, dict):
        raise ServiceError('site provider must be an object')
    required = ('registry_address', 'cell_commitment', 'policy_file', 'opening_manifest',
                'registration_bundle', 'package_lifetime_blocks')
    cfg = {key: site.require('provider.' + key) for key in required}
    # The manager's actors run in containers that mount only the active release, so the
    # whitelist is that release's own file, as the harness's own steps use it. A stale
    # path naming another release was invisible to accept_open (live B0, 13 Nov).
    cfg['vk_whitelist'] = f'{site.require("jetson.release_dir").rstrip("/")}/{VK_WHITELIST}'
    configured = provider.get('vk_whitelist')
    if configured is not None and configured != cfg['vk_whitelist']:
        raise ServiceError(f'provider.vk_whitelist {configured!r} is not the active release whitelist '
                           f'{cfg["vk_whitelist"]!r}; remove it from the site: it is derived from jetson.release_dir')
    cfg.update({
        'release_dir': site.require('jetson.release_dir'), 'cell_run_dir': run,
        'wallet_state_dir': paths['wallet_state_dir'],
        'docker_socket': site.require('jetson.docker_socket'), 'node_url': site.require('chain.node_url'),
        'store_dir': paths['store_dir'],
        'db_path': paths['db_path'],
        'control_socket': paths['control_socket'], 'activation_dir': paths['activation_dir'],
        'receipt_store_dir': paths['receipt_dir'], 'crs_dir': site.require('jetson.crs_dir'),
        'cell_account': {'alias': site.require('cell.account.alias'), 'address': site.require('cell.account.address')},
        'cell_address': site.require('cell.account.address'), 'private_state': site.require('cell.private_state'),
        'cell_comms_private_key': site.require('cell.comms_private_key'),
        'cell_comms_pubkey': site.require('cell.comms_public_key'),
        'coordinator_tls_cert': site.require('cell.coordinator_tls_cert'),
        'coordinator_tls_host': site.require('ros_link.jetson_ipv4'),
        'coordinator_tls_port': int(site.require('jetson.coordinator_tls_port')),
        'api_bind_address': provider.get('api_bind_address', site.require('ros_link.jetson_ipv4')),
        'api_port': provider.get('api_port', 9444),
        'api_certificate': provider.get('api_certificate', f'{paths["credentials_dir"]}/api-cert.pem'),
        'api_private_key': provider.get('api_private_key', f'{paths["credentials_dir"]}/api-key.pem'),
        'api_endpoint_record': provider.get('api_endpoint_record', f'{paths["public_dir"]}/provider-endpoint.json'),
        'tee_helper': f'{site.require("jetson.release_dir")}/bin/tee_helper',
        'deployment': 'lab', 'lab_settlement_gate': bool(lab_settlement_gate),
        'poll_seconds': provider.get('poll_seconds', 5),
    })
    policy_source = cfg['policy_file']
    if not isinstance(policy_source, str) or not Path(policy_source).is_absolute():
        raise ServiceError('provider policy_file must be an absolute path')
    cfg['policy_file'] = f'{paths["services_dir"]}/lab-policy.json'
    if Path(cfg['policy_file']).is_relative_to(Path(cfg['store_dir'])):
        raise ServiceError('lab policy path must be outside the provider store')
    if paths['layout'] == 'role':
        # Cell actors mount cell_run_dir read-write: no key may be inside it.
        for name in ('cell_comms_private_key', 'api_private_key', 'private_state'):
            if Path(cfg[name]).is_relative_to(Path(run)):
                raise ServiceError(f'provider {name} {cfg[name]} lies inside the actor mount {run}; keep it in keys/')
    if site.get('chain.fee_payment_mode'):
        cfg['fee_payment_mode'] = site.get('chain.fee_payment_mode')
    if site.get('chain.anchor_block'):
        cfg['anchor'] = site.get('chain.anchor_block')
    for name in ('release_dir', 'cell_run_dir', 'wallet_state_dir', 'docker_socket', 'store_dir', 'db_path',
                 'control_socket', 'activation_dir', 'receipt_store_dir', 'crs_dir', 'policy_file',
                 'opening_manifest', 'registration_bundle', 'vk_whitelist', 'private_state',
                 'cell_comms_private_key', 'coordinator_tls_cert', 'tee_helper',
                 'api_certificate', 'api_private_key', 'api_endpoint_record'):
        if not isinstance(cfg[name], str) or not Path(cfg[name]).is_absolute():
            raise ServiceError(f'provider {name} must be an absolute path')
    return cfg


def _manager_slot(boundaries, rec) -> str | None:
    """Read the slot, failing closed if its state cannot be established."""
    if rec['config'].get('db_path'):
        script = """import json, sqlite3, sys
from pathlib import Path
p = Path(sys.argv[1])
db = sqlite3.connect(p.resolve().as_uri() + '?mode=ro', uri=True)
row = db.execute('SELECT lease_id FROM slot WHERE id=1').fetchone()
print(json.dumps({'lease_id': row[0]} if row else None))
"""
        r = boundaries['jetson'].run(['python3', '-c', script, rec['config']['db_path']], timeout=10)
        if not r.ok:
            raise ServiceError('cannot read the manager lease slot: ' + r.stderr.strip())
        try:
            value = json.loads(r.stdout)
            if value is None:
                return None
            if isinstance(value, dict) and isinstance(value.get('lease_id'), str) and value['lease_id']:
                return value['lease_id']
        except ValueError:
            pass
        raise ServiceError('cannot determine the manager lease slot from its record')
    path = shlex.quote(rec['config']['store_dir'] + '/slot.json')
    directory = shlex.quote(rec['config']['store_dir'])
    r = boundaries['jetson'].run(f'test -d {directory} && test -r {directory} || exit 1; '
                                 f'if test -e {path}; then cat {path}; else echo null; fi', timeout=10)
    if not r.ok:
        raise ServiceError('cannot read the manager lease slot: ' + r.stderr.strip())
    try:
        value = json.loads(r.stdout)
        if value is None:
            return None
        if isinstance(value, dict) and isinstance(value.get('lease_id'), str) and value['lease_id']:
            return value['lease_id']
    except ValueError:
        pass
    raise ServiceError('cannot determine the manager lease slot from its record')


def manager_status(site, boundaries, state=None) -> dict[str, Any]:
    rec = (state or load_state(site)).get('manager')
    if not rec:
        return {'up': False, 'detail': 'not started'}
    pid = int(rec['pid'])
    cfg_path = rec['config_path']
    # Check process identity as well as liveness; a reused PID is not our manager.
    cmd = f'if test -d /proc/{pid}; then tr "\\0" " " < /proc/{pid}/cmdline; else echo stopped; fi'
    try:
        r = boundaries['jetson'].run(cmd, timeout=10)
        if not r.ok:
            return {'up': False, 'check_failed': True, 'detail': f'cannot check manager pid {pid}: {r.stderr.strip()}', **rec}
        if 'runtime.cell.provider' not in r.stdout or cfg_path not in r.stdout:
            return {'up': False, 'detail': f'recorded pid {pid} is not the manager', **rec}
        result = boundaries['jetson'].run(['cat', rec['config']['store_dir'] + '/status.json'], timeout=10)
        try:
            status_data = json.loads(result.stdout) if result.ok else None
        except ValueError:
            status_data = None
        if not isinstance(status_data, dict):
            return {'up': True, 'fresh': False, 'detail': f'pid {pid}; status missing or invalid', **rec}
        last = status_data.get('last_poll_at')
        if isinstance(last, (int, float)) and not isinstance(last, bool):
            age = time.time() - last
        elif isinstance(last, str):
            age = time.time() - datetime.fromisoformat(last.replace('Z', '+00:00')).timestamp()
        else:
            raise ValueError('last poll time missing')
        fresh = -5 <= age <= max(30, float(rec['config']['poll_seconds']) * 3)
        detail = f'pid {pid}; last poll {age:.1f}s ago' + ('' if fresh else '; STALE status')
        return {'up': True, 'fresh': fresh, 'status': status_data, 'detail': detail, **rec}
    except Exception as e:  # noqa: BLE001 - status is diagnostic and remote may be unavailable
        return {'up': False, 'check_failed': True, 'fresh': False, 'detail': f'cannot check manager pid {pid}: {e}', **rec}


_STORE_AVAILABILITY = r'''
import json, pathlib, sqlite3, sys
db = pathlib.Path(sys.argv[1])
try:
    db.stat()
except FileNotFoundError:
    print('null')
    sys.exit(0)
def field(value):
    if type(value) is int:
        number = value
    elif isinstance(value, str):
        value = value.lower()
        number = int(value, 16 if value.startswith('0x') or len(value) == 64 or
                     any(c in 'abcdef' for c in value) else 10)
    else:
        raise ValueError('invalid field')
    if number < 0: raise ValueError('negative field')
    return number
sources = []
conn = sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True)
row = conn.execute('SELECT record_json FROM availability_source WHERE id=1').fetchone()
if row:
    record = json.loads(row[0])
    if record.get('schema') != 'bootstrap_availability/v1':
        raise ValueError('invalid bootstrap availability record')
    sources.append((field(record['epoch']), {'type': 'bootstrap', 'epoch': record['epoch']}))
for lease, text in conn.execute('SELECT lease_id, record_json FROM journal ORDER BY lease_id, sequence'):
    row = json.loads(text)
    if row.get('step') == 'settlement_release_recorded' and row.get('kind') == 'result':
        epoch = row['evidence']['next_available_epoch']
        sources.append((field(epoch), {'type': 'settlement_release', 'epoch': epoch, 'lease_id': lease}))
sources.sort(key=lambda item: item[0])
if len(sources) > 1 and sources[-1][0] == sources[-2][0]:
    raise ValueError('ambiguous latest availability')
print(json.dumps(sources[-1][1] if sources else None))
'''


def _availability_source(jetson, db_path):
    result = jetson.run(['python3', '-c', _STORE_AVAILABILITY, db_path], timeout=30)
    if not result.ok:
        raise ServiceError('cannot determine provider availability source: ' + (result.stderr or result.stdout).strip())
    try:
        source = json.loads(result.stdout)
        if source is not None and not isinstance(source, dict):
            raise ValueError('source is not an object')
        return source
    except ValueError as exc:
        raise ServiceError(f'invalid provider availability source: {exc}') from exc


def bootstrap_manager(site, boundaries, cfg):
    """Require a verified availability source before manager startup.

    V1 supports fresh installs only. The operator records the source once,
    after ``install``, with ``runtime.cell.provider.bootstrap --registration-only``;
    the harness never infers availability itself.
    """
    source = _availability_source(boundaries['jetson'], cfg['db_path'])
    if source is None:
        raise ServiceError('the provider store has no verified availability source; after a fresh install run '
                           '`runtime.cell.provider.bootstrap --config <manager-config> --registration-only` first')
    return {'action': 'already_recorded', 'source': source}


_RELEASE_SCHEMA_CHECK = r'''
import ast, pathlib, sqlite3, sys
db = pathlib.Path(sys.argv[1])
if not db.exists():
    sys.exit(0)
with sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True) as conn:
    rows = conn.execute('SELECT schema_version FROM schema_meta WHERE id=1').fetchall()
if len(rows) != 1 or type(rows[0][0]) is not int:
    raise ValueError('invalid provider schema metadata')
source = pathlib.Path(sys.argv[2]) / 'runtime/cell/provider/store.py'
tree = ast.parse(source.read_text())
versions = [node.value.value for node in tree.body if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == 'SCHEMA_VERSION' for target in node.targets)
            and isinstance(node.value, ast.Constant) and type(node.value.value) is int]
if len(versions) != 1 or versions[0] < rows[0][0]:
    raise ValueError('release is older than provider database schema')
'''


def _check_release_schema(site, boundaries):
    from .site import cell_paths
    result = boundaries['jetson'].run(['python3', '-c', _RELEASE_SCHEMA_CHECK,
                                       cell_paths(site)['db_path'], site.require('jetson.release_dir')],
                                      timeout=30)
    if not result.ok:
        raise ServiceError('provider release/schema check failed: ' + (result.stderr or result.stdout).strip())


def start_manager(site, boundaries, *, lab_settlement_gate=False, short_idle=False, measure=False):
    cfg = manager_config(site, lab_settlement_gate=lab_settlement_gate, short_idle=short_idle)
    _check_release_schema(site, boundaries)
    from .site import cell_paths
    paths = cell_paths(site)
    root = paths['provider_dir']
    # Role layout: the manager settings in config/, its log in logs/ (legacy: <run_dir>/provider).
    path = (paths['config_dir'] if paths['layout'] == 'role' else root) + '/manager-config.json'
    log = (paths['logs_dir'] if paths['layout'] == 'role' else root) + '/manager.log'
    q = shlex.quote
    # The policy copy is outside the store, and the config contains paths and identities only.
    policy_cmd = shlex.join(['python3', '-c', _LAB_POLICY, site.require('provider.policy_file'),
                             cfg['policy_file'], 'short' if short_idle else 'normal',
                             str(LAB_CUSTOMER_GRACE_BLOCKS), str(LAB_PROVIDER_CLOSE_GRACE_BLOCKS),
                             str(LAB_PROVIDER_CLOSE_IDLE_SECONDS)])
    cmd = (f'umask 077; mkdir -p -m 700 {q(root)} {q(str(Path(path).parent))} {q(str(Path(log).parent))} && '
           f'{policy_cmd} && cat > {q(path + ".incoming")} && '
           f'mv -f {q(path + ".incoming")} {q(path)}')
    r = boundaries['jetson'].run(cmd, input=json.dumps(cfg, sort_keys=True) + '\n', timeout=20)
    if not r.ok:
        raise ServiceError('manager configuration failed: ' + (r.stderr or r.stdout).strip())
    availability = bootstrap_manager(site, boundaries, cfg)
    state = load_state(site)
    state.setdefault('bootstrap', availability)
    save_state(site, state)
    # One owner-only record file per transaction attempt in this directory; the
    # collector keeps only the records of the run's own leases.
    extra = (f'TX_MEASUREMENT=1 TX_MEASUREMENT_PXE_HOST=cell '
             f'TX_MEASUREMENT_SCENARIO_ID=provider '
             f'TX_MEASUREMENT_OUT={q(root + "/tx_measurements.d")} '
             if measure else '')
    cmd = (f'cd {q(cfg["release_dir"])} && '
           f'(env -u LD_PRELOAD -u LD_LIBRARY_PATH -u NODE_OPTIONS {extra}setsid {shlex.join(PROVIDER_PYTHON)} runtime.cell.provider '
           f'--config {q(path)} >> {q(log)} 2>&1 < /dev/null & echo $!)')
    r = boundaries['jetson'].run(cmd, timeout=20)
    try:
        pid = int(r.stdout.strip())
        if not r.ok or pid <= 0:
            raise ValueError
    except ValueError:
        raise ServiceError('manager launch failed: ' + (r.stderr or r.stdout).strip()) from None
    rec = {'pid': pid, 'started': _now(), 'config_path': path, 'config': cfg, 'log': log,
           'availability': availability, 'measure': bool(measure),
           'short_idle': bool(short_idle), 'source_commit': _commit(site)}
    state = load_state(site)
    state['manager'] = rec
    save_state(site, state)
    return rec


def stop_manager(site, boundaries, *, force=False, timeout=300):
    state = load_state(site)
    rec = state.get('manager')
    if not rec:
        return 'not running'
    if not force:
        slot = _manager_slot(boundaries, rec)
        if slot:
            raise ServiceError(f'manager lease slot held by {slot}; finish the lease or use --force')
    st = manager_status(site, boundaries, state)
    if st.get('check_failed'):
        raise ServiceError(st['detail'])
    if st['up']:
        pid = int(rec['pid'])
        # SIGTERM only; long actor polls use the same graceful budget as R1 recovery.
        if type(timeout) is not int or not 1 <= timeout <= 900:
            raise ServiceError('invalid manager stop timeout')
        cmd = (f'kill -TERM {pid} && for i in $(seq 1 {timeout}); do '
               f'kill -0 {pid} 2>/dev/null || exit 0; sleep 1; done; exit 1')
        r = boundaries['jetson'].run(cmd, timeout=timeout + 5)
        if not r.ok:
            raise ServiceError('manager did not exit after SIGTERM: ' + r.stderr.strip())
    state.pop('manager')
    save_state(site, state)
    return 'stopped on SIGTERM' if st['up'] else 'not running'


def configure_manager(site, boundaries, *, lab_settlement_gate=False, short_idle=False, measure=None):
    """Switch lab modes only while the provider slot is free."""
    rec = load_state(site).get('manager')
    effective_measure = bool(rec.get('measure', False)) if measure is None and rec else bool(measure)
    if rec and (rec['config'].get('lab_settlement_gate', False), rec.get('short_idle', False),
                bool(rec.get('measure', False))) == (
            lab_settlement_gate, short_idle, effective_measure) and manager_status(site, boundaries)['up']:
        return rec
    stop_manager(site, boundaries)
    return start_manager(site, boundaries, lab_settlement_gate=lab_settlement_gate, short_idle=short_idle,
                         measure=effective_measure)


def status(site, boundaries) -> dict[str, dict[str, Any]]:
    state = load_state(site)
    return {'controller': controller_status(site, boundaries, state),
            'coordinator': coordinator_status(site, boundaries, state),
            'manager': manager_status(site, boundaries, state)}


# ------------------------------------------------- measurement segments
#
# A measured run's coordinator events are read later from byte ranges of each
# coordinator generation's event log. The exclusive-run assumption is
# essential: ``RunLock`` admits one harness process per results root, and the
# services commands run under it, so between ``open_measurement_window`` and
# ``close_measurement_window`` every coordinator start, stop and restart
# belongs to that run and every byte appended between a segment's offsets is
# its own. Offsets cannot separate unrelated activity inside one window.
#
# ``state['coordinator_segments'][run_id]`` keeps every generation of the run:
# a new instance directory starts at offset 0; a coordinator-only restart
# continues the same file from its size at the restart; a coordinator already
# running when the window opens starts at its size then. Each start and end
# snapshots identity, size and the SHA-256 of the whole prefix [0, size) to
# detect replacement, truncation, discontinuity and any in-place rewrite of
# bytes the collector will parse. Telemetry only: a failed snapshot is recorded
# in the segment and never stops a service operation.

EVENT_LOG_NAME = 'coordinator-events.jsonl'
# Hash of the whole prefix [0, prefix_len) of the event log at a snapshot.
SNAPSHOT_HASH_FIELDS = ('prefix_sha256', 'prefix_len')


def _event_log(rec) -> str:
    """The coordinator generation's event log: recorded with it (v8: inside the
    instance's mounted state directory), else ``<directory>/coordinator-events.jsonl``."""
    return rec.get('event_log') or f'{rec["directory"]}/{EVENT_LOG_NAME}'

_EVENT_LOG_STAT = r'''
import hashlib, json, os, stat, sys
try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode):
            raise ValueError('event log is not a regular file')
        digest, remaining = hashlib.sha256(), s.st_size
        while remaining:
            chunk = f.read(min(remaining, 1 << 20))
            if not chunk:
                raise ValueError('event log shortened during snapshot')
            digest.update(chunk)
            remaining -= len(chunk)
        print(json.dumps({'exists': True, 'dev': s.st_dev, 'ino': s.st_ino, 'size': s.st_size,
                          'prefix_sha256': digest.hexdigest(), 'prefix_len': s.st_size}))
except FileNotFoundError:
    print(json.dumps({'exists': False}))
'''


def _event_log_snapshot(boundaries, path) -> dict[str, Any]:
    try:
        r = boundaries['jetson'].run(['python3', '-c', _EVENT_LOG_STAT, path], timeout=15)
        if not r.ok:
            return {'error': (r.stderr or r.stdout).strip()[:200] or 'stat failed'}
        value = json.loads(r.stdout)
        if not isinstance(value, dict) or not isinstance(value.get('exists'), bool):
            return {'error': 'invalid stat output'}
        if value['exists']:
            from .runner import is_hex_digest
            if (any(type(value.get(key)) is not int or value[key] < 0 for key in ('dev', 'ino', 'size'))
                    or value.get('prefix_len') != value['size']
                    or not is_hex_digest(value.get('prefix_sha256'), 64)):
                return {'error': 'incomplete event log snapshot'}
        return value
    except Exception as e:  # noqa: BLE001 - telemetry never stops a service operation
        return {'error': f'{type(e).__name__}: {e}'}


def _window_run(state) -> str | None:
    window = state.get('measurement_window')
    return window.get('run_id') if isinstance(window, dict) else None


def _segments(state, run_id) -> list[dict[str, Any]]:
    return state.setdefault('coordinator_segments', {}).setdefault(run_id, [])


def _segment_start(state, boundaries, rec, reason: str) -> None:
    """Open a segment for a measured coordinator generation inside the open window."""
    try:
        run_id = _window_run(state)
        if not run_id or not rec or not rec.get('measure') or not rec.get('directory'):
            return
        segments = _segments(state, run_id)
        log = _event_log(rec)
        if any(seg.get('event_log') == log and 'end_offset' not in seg for seg in segments):
            return  # already open (a resumed window): keep its original start
        last = next((seg for seg in reversed(segments) if seg.get('event_log') == log), {})
        fields = SNAPSHOT_HASH_FIELDS
        continuous = reason == 'restart' and last.get('end_offset') is not None and not last.get('end_error')
        if continuous:
            snap = {'exists': last.get('end_ino') is not None, 'dev': last.get('end_dev'),
                    'ino': last.get('end_ino'), 'size': last['end_offset'],
                    **{key: last.get(f'end_{key}') for key in fields}}
        else:
            snap = _event_log_snapshot(boundaries, log)
        start = snap.get('size', 0) if reason != 'new_directory' else 0
        if 'error' in snap:
            start = None
        segment = {'generation': len(segments) + 1, 'directory': rec['directory'], 'event_log': log,
                   'coordinator': rec.get('name'), 'started': _now(), 'start_reason': reason,
                   'start_offset': start, 'start_dev': snap.get('dev'), 'start_ino': snap.get('ino'),
                   **{f'start_{key}': snap.get(key) for key in fields}}
        if reason == 'new_directory' and start == 0 and snap.get('exists'):
            # Startup may already have appended events to this new file.
            segment.update(start_prefix_sha256=hashlib.sha256(b'').hexdigest(), start_prefix_len=0)
        if reason == 'restart' and not continuous:
            segment['start_continuity_unknown'] = True
        if 'error' in snap:
            segment['start_error'] = snap['error']
        segments.append(segment)
    except Exception as e:  # noqa: BLE001
        state.setdefault('measurement_errors', []).append(f'segment start: {type(e).__name__}: {e}')


def _segment_end(state, boundaries, rec, reason: str) -> None:
    """Close the open segment of this coordinator generation with its final size and identity."""
    try:
        run_id = _window_run(state)
        if not run_id or not rec or not rec.get('directory'):
            return
        log = _event_log(rec)
        for segment in _segments(state, run_id):
            if segment.get('event_log') != log or 'end_offset' in segment:
                continue
            snap = _event_log_snapshot(boundaries, log)
            segment.update(ended=_now(), end_reason=reason, end_dev=snap.get('dev'), end_ino=snap.get('ino'),
                           end_offset=snap.get('size', 0) if snap.get('exists') else 0)
            segment.update({f'end_{key}': snap.get(key) for key in SNAPSHOT_HASH_FIELDS})
            if not snap.get('exists') and segment.get('start_ino') is not None:
                snap.setdefault('error', 'event log disappeared before the end snapshot')
            if 'error' in snap:
                segment['end_error'] = snap['error']
                segment['end_offset'] = None
    except Exception as e:  # noqa: BLE001
        state.setdefault('measurement_errors', []).append(f'segment end: {type(e).__name__}: {e}')


def open_measurement_window(site, boundaries, run_id: str) -> dict[str, Any]:
    """Start attributing coordinator generations to ``run_id`` (an exclusive run)."""
    state = load_state(site)
    previous = _window_run(state)
    if previous and previous != run_id:
        # A superseded window never captured its end boundary.
        for segment in _segments(state, previous):
            if 'end_offset' not in segment:
                segment.update(ended=_now(), end_reason='superseded', end_offset=None,
                               end_error='measurement window was superseded before its end was captured')
    state['measurement_window'] = {'run_id': run_id, 'opened': _now()}
    _segment_start(state, boundaries, state.get('coordinator'), 'running_at_window_start')
    save_state(site, state)
    return state['measurement_window']


def close_measurement_window(site, boundaries, run_id: str) -> list[dict[str, Any]]:
    """Close the run's open segments and return all of its segments (earlier generations kept)."""
    state = load_state(site)
    if _window_run(state) == run_id:
        for segment in _segments(state, run_id):
            if 'end_offset' not in segment:
                _segment_end(state, boundaries, {'directory': segment['directory'], 'event_log': segment.get('event_log')}, 'collection')
        state.pop('measurement_window', None)
    segments = list((state.get('coordinator_segments') or {}).get(run_id, []))
    save_state(site, state)
    return segments


# -------------------------------------------------------------- up / down

def start_controller(site, boundaries, scenario: str) -> dict[str, Any]:
    out = site.results_root / 'services'
    out.mkdir(mode=0o700, exist_ok=True)
    name = f'controller-{time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())}'
    started = boundaries['controller'].start(scenario, out, name)
    rec = {'pid': started['pid'], 'scenario': scenario, 'output': started['output'], 'log': started['log'],
           'started': _now(), 'source_commit': _commit(site)}
    state = load_state(site)
    state['controller'] = rec
    save_state(site, state)
    return rec


def stop_controller(site, boundaries) -> str:
    state = load_state(site)
    rec = state.get('controller')
    result = 'not running'
    if rec and is_ours(rec['pid'], 'controller'):
        result = 'stopped on SIGINT' if boundaries['controller'].stop(int(rec['pid'])) else 'needed SIGTERM'
    state.pop('controller', None)
    save_state(site, state)
    return result


def up(site, boundaries, *, controller_scenario: str = 'normal', withhold_response: bool = False,
       lab_settlement_gate: bool = False, manager: bool = True, measure: bool = False) -> dict[str, Any]:
    """Start whatever is not already up: controller, then (once the Jetson sees
    it) the coordinator, then the manager. Idempotent. ``withhold_response``
    (lab only) starts the coordinator under the withhold wrapper; a running
    coordinator in the other mode is refused, so a lease never meets a
    withholding coordinator by accident. ``manager=False`` is the cutover state
    for deployment acceptance: controller and coordinator up, manager stopped
    (a running manager is refused), so no lease is admitted before the lock
    checks and the acceptance readiness step bootstraps and starts it."""
    st = status(site, boundaries)
    if not manager and (st['manager']['up'] or st['manager'].get('check_failed')):
        raise ServiceError('the manager must be stopped for this start; run `services down` first')
    if st['coordinator']['up'] and st['coordinator'].get('stale'):
        raise ServiceError('the running coordinator is stale: ' + st['coordinator']['detail'])
    if st['coordinator']['up'] and st['coordinator']['lab_withhold_response'] != withhold_response:
        raise ServiceError('the running coordinator is in the other withhold mode: ' + st['coordinator']['detail']
                           + '; run `services down` first')
    if st['coordinator']['up'] and bool(st['coordinator'].get('measure', False)) != bool(measure):
        raise ServiceError('the running coordinator is in the other measurement mode; run `services down` first')
    controller_preflight(site, boundaries)
    _check_release_schema(site, boundaries)
    done: dict[str, Any] = {}
    if not st['controller']['up']:
        if boundaries['controller'].running():
            raise ServiceError(f'a controller not started by `services up` is running: {boundaries["controller"].running()}')
        done['controller'] = start_controller(site, boundaries, controller_scenario)
    ok, detail = boundaries['ros_link'].service_visible(timeout=30)
    if not ok:
        raise ServiceError(f'the Jetson cannot see the controller service: {detail}')
    done['discovery'] = detail
    if not st['coordinator']['up']:
        coord = boundaries['coordinator']
        name = f'services/coordinator-{time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())}'
        out = site.results_root / 'services' / name.split('/', 1)[1]
        out.mkdir(parents=True, mode=0o700)
        prepared = coord.prepare(name, out, withhold_response=withhold_response)
        started = coord.start(name, measure=measure) if measure else coord.start(name)
        rec = {'name': name, 'directory': prepared['directory'], 'event_log': prepared.get('event_log'),
               'container': started['container'],
               'log': started['log'], 'started': _now(), 'source_commit': _commit(site),
               'launcher_sha256': prepared['launcher_sha256'], 'measure': bool(measure),
               'config': coord.config(name, withhold_response=withhold_response)}
        state = load_state(site)
        state['coordinator'] = rec
        _segment_start(state, boundaries, rec, 'new_directory')
        save_state(site, state)
        done['coordinator'] = rec
    elif st['coordinator'].get('stale'):
        raise ServiceError('the running coordinator is stale: ' + st['coordinator']['detail'])
    elif st['coordinator']['lab_withhold_response'] != withhold_response:
        raise ServiceError('the running coordinator is in the other withhold mode: ' + st['coordinator']['detail']
                           + '; run `services down` first')
    if not manager:
        return done
    if st['manager'].get('check_failed'):
        raise ServiceError(st['manager']['detail'])
    if not st['manager']['up']:
        done['manager'] = (start_manager(site, boundaries, lab_settlement_gate=lab_settlement_gate, measure=measure)
                           if measure else start_manager(site, boundaries, lab_settlement_gate=lab_settlement_gate))
    elif st['manager']['config'].get('lab_settlement_gate', False) != lab_settlement_gate:
        raise ServiceError('the running manager is in the other settlement gate mode; run `services down` first')
    elif bool(st['manager'].get('measure', False)) != bool(measure):
        raise ServiceError('the running manager is in the other measurement mode; run `services down` first')
    return done


def down(site, boundaries, *, force: bool = False) -> dict[str, Any]:
    """Stop the recorded manager, coordinator and controller in order.

    Unless ``force`` is set, a recorded manager with a held slot is refused.
    The caller must independently check that no coordinator lease is active.
    """
    state = load_state(site)
    done: dict[str, Any] = {}
    if state.get('manager'):
        done['manager'] = stop_manager(site, boundaries, force=force)
        state = load_state(site)
    rec = state.get('coordinator')
    if rec:
        coord = boundaries['coordinator']
        done['coordinator'] = coord.stop(rec['name'])
        _segment_end(state, boundaries, rec, 'stop')
        state.pop('coordinator')
        save_state(site, state)
    done['controller'] = stop_controller(site, boundaries)
    tee = boundaries['tee']
    done['after'] = {'tee_holders': tee.holders(), 'coordinator_listening': tee.coordinator_listening()}
    return done


# ------------------------------------------------------------------ doctor

def doctor_checks(site, boundaries, checks):
    """Service lines for doctor, and the port check attributed to our coordinator.

    A listener on the coordinator port is expected when it is the recorded
    service container; anything else listening there still fails. Nothing may
    hold the TEE between leases, so that check is unchanged.
    """
    from .boundaries import Check
    st = status(site, boundaries)
    out = []
    for c in checks:
        if (c.boundary, c.name) == ('tee', 'coordinator idle') and not c.ok and st['coordinator']['up']:
            c = Check('tee', 'coordinator idle', True, f'port in use by the coordinator service {st["coordinator"]["name"]}')
        out.append(c)
    tee = boundaries['tee']
    try:
        ta = tee.ta_job_state()
    except Exception as e:  # noqa: BLE001
        ta = {'state': 'unknown', 'detail': str(e)}
    out.append(Check('tee', 'TA job state', ta['state'] == 'idle', f'{ta["state"]}: {ta["detail"]}', data=ta))
    for name in ('controller', 'coordinator', 'manager'):
        sv = st[name]
        stale = bool(sv.get('stale'))
        out.append(Check('services', name, not stale, ('up: ' if sv['up'] else 'down: ') + sv['detail'],
                         warning=not sv['up']))
    return out


def deployed_controller_checks(site, boundaries):
    from .boundaries.controller import deployed_controller_checks as check
    if boundaries.get('jetson') is None:
        return []
    coordinator = load_state(site).get('coordinator') or {}
    return check(site, boundaries, coordinator_name=coordinator.get('name'))


def controller_preflight(site, boundaries=None) -> None:
    """Check workstation and deployed controller inputs before startup or funding."""
    from .boundaries.controller import controller_file_checks
    failed = [c for c in controller_file_checks(site) if not c.ok]
    if not failed:
        failed = [c for c in deployed_controller_checks(site, boundaries or {}) if not c.ok]
    if failed:
        raise ServiceError('controller files fail the preflight (see `doctor`): '
                           + '; '.join(f'{c.name}: {c.detail}' for c in failed))


def controller_identity(site, rec) -> tuple[bool, str]:
    """The controller runs the expected scene mode and the pinned runtime (its setup.json
    against controller.runtime_json: runtime identity, Isaac version and Python)."""
    setup_path = Path(rec['output']) / 'setup.json'
    try:
        setup = json.loads(setup_path.read_text())
    except (OSError, ValueError) as e:
        return False, f'cannot read {setup_path}: {e}'
    if not isinstance(setup, dict):
        return False, f'{setup_path} is not a JSON object'
    if (setup.get('fault') or {}).get('scenario') != rec['scenario']:
        return False, f'setup.json scene {setup.get("fault")} differs from {rec["scenario"]}'
    pinned = site.get('controller.runtime_json')
    if not pinned:
        return False, 'controller.runtime_json is not set'
    from .boundaries.controller import read_controller_file
    try:
        raw = read_controller_file(pinned)
        expected = json.loads(raw)
        if not isinstance(expected, dict):
            raise ValueError('not a JSON object')
    except (OSError, ValueError) as e:
        return False, f'cannot read controller.runtime_json {pinned}: {e}'
    pin = site.get('controller.runtime_json_sha256')
    if pin and hashlib.sha256(raw).hexdigest() != pin:
        return False, 'controller.runtime_json does not match controller.runtime_json_sha256'
    if setup.get('runtime_identity') != expected.get('runtime_identity'):
        return False, 'controller runtime identity differs from controller.runtime_json'
    if setup.get('isaac_version') != expected.get('isaac_version'):
        return False, 'controller Isaac version differs from controller.runtime_json'
    python = setup.get('python_version')
    if not isinstance(python, str) or not python.split() or python.split()[0] != expected.get('python'):
        return False, 'controller Python version differs from controller.runtime_json'
    return True, 'expected scene, runtime identity, Isaac and Python versions'


# Provider state, read from one source each: services.json plus the container and the
# controller process (DOWN, STALE), the coordinator's installed lease context
# (LEASE_INSTALLED), the recorded modes against what the lease needs (WRONG_MODE).
DOWN, STALE, LEASE_INSTALLED, WRONG_MODE, READY = 'down', 'stale', 'lease_installed', 'wrong_mode', 'ready'
# What a lease does in each state. A lease that dispatches always restarts: a fresh
# controller and coordinator cost a minute and leave nothing to infer.
TRANSITIONS = {DOWN: 'refuse', STALE: 'refuse', LEASE_INSTALLED: 'refuse', WRONG_MODE: 'restart',
               READY: 'restart if the lease dispatches, else use'}


def provider_state(site, boundaries, *, controller_scenario: str, withhold_response: bool,
                   measure: bool | None = None) -> dict[str, Any]:
    st = status(site, boundaries)
    c, ctl, mgr = st['coordinator'], st['controller'], st['manager']
    if not (c['up'] and ctl['up']):
        state, detail = DOWN, f'coordinator {c["detail"]}; controller {ctl["detail"]}'
    elif c.get('stale'):
        state, detail = STALE, c['detail']
    elif c['lab_withhold_response'] != withhold_response or ctl['scenario'] != controller_scenario:
        state, detail = WRONG_MODE, (f'withhold {c["lab_withhold_response"]}, controller {ctl["scenario"]!r}; '
                                     f'the lease needs withhold {withhold_response}, {controller_scenario!r}')
    elif measure is not None and (bool(c.get('measure', False)) != bool(measure)
                                  or (mgr['up'] and bool(mgr.get('measure', False)) != bool(measure))):
        state, detail = WRONG_MODE, (f'measurement mode coordinator={bool(c.get("measure", False))}, '
                                     f'manager={bool(mgr.get("measure", False))}; the lease needs measure={bool(measure)}')
    else:
        state, detail = READY, c['detail']
    return {'state': state, 'detail': detail, 'coordinator': c, 'controller': ctl}


def restart(site, boundaries, *, controller_scenario: str, withhold_response: bool = False,
            measure: bool | None = None) -> dict[str, Any]:
    """Restart both services, the controller in ``controller_scenario``. The
    coordinator is restarted too: its ROS client is created at its startup and
    is not known to survive a controller restart underneath it."""
    state = load_state(site)
    rec = state.get('manager', {})
    gate = rec.get('config', {}).get('lab_settlement_gate', False)
    short_idle = rec.get('short_idle', False)
    effective_measure = (bool(state.get('coordinator', {}).get('measure', False)
                              or rec.get('measure', False))
                         if measure is None else bool(measure))
    down(site, boundaries)
    result = up(site, boundaries, controller_scenario=controller_scenario, withhold_response=withhold_response,
                lab_settlement_gate=gate, measure=effective_measure)
    if short_idle:
        result['manager'] = configure_manager(site, boundaries, lab_settlement_gate=gate, short_idle=True,
                                              measure=effective_measure)
    return result


def restart_coordinator(site, boundaries) -> dict[str, Any]:
    """Restart only the recorded coordinator, retaining its archive and configuration."""
    state = load_state(site)
    rec = state.get('coordinator')
    if not rec:
        raise ServiceError('no recorded coordinator to restart')
    current = coordinator_status(site, boundaries, state)
    if not current.get('up') or current.get('stale'):
        raise ServiceError('coordinator is not running with its recorded configuration')
    coord = boundaries['coordinator']
    stopped = coord.stop(rec['name'])
    if stopped.get('holders') or stopped.get('listening'):
        raise ServiceError('coordinator did not release the TEE and listener')
    _segment_end(state, boundaries, rec, 'restart')
    measure = bool(rec.get('measure', False))
    started = coord.start(rec['name'], restart=True, measure=measure) if measure else coord.start(rec['name'], restart=True)
    updated = {**rec, 'container': started['container'], 'log': started['log'], 'started': _now()}
    state['coordinator'] = updated
    _segment_start(state, boundaries, updated, 'restart')
    save_state(site, state)
    return {'stopped': stopped, 'coordinator': updated}


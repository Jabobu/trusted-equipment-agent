"""Live deployment probes. The manager is stopped throughout both lock tests."""
from __future__ import annotations

import json
import math
import shlex
import time

from .. import services
from ..model import Step, StepFailed, Tier

# The helper times out after ten seconds. Mark the holder only after acquiring
# the same device inode that the helpers lock, and always reap the holder.
_TA_PROBE = r'''
import json, os, shutil, subprocess, sys, tempfile, time
release, run, docker, sock, cid = sys.argv[1:]
env = dict(os.environ, DOCKER_HOST='unix://' + sock)
helper = release + '/bin/tee_helper'
tmp = tempfile.mkdtemp(prefix='accept-ta-', dir=run)
out = {}
def call(argv):
 start = time.monotonic()
 p = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=35)
 return {'exit': p.returncode, 'seconds': time.monotonic()-start, 'stderr': p.stderr[-500:]}
def direction(name, holder, target):
 marker = tmp + '/' + name
 cmd = ['flock', '-x', '/dev/tee0', 'sh', '-c', 'touch "$1"; sleep 14', 'sh', marker]
 p = subprocess.Popen(holder + cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
 try:
  end = time.monotonic()+10
  while not os.path.exists(marker):
   if p.poll() is not None or time.monotonic() >= end: raise RuntimeError(name + ' holder did not start')
   time.sleep(.1)
  out[name] = call(target + [helper, 'getpubkey'])
 finally:
  try: p.wait(timeout=18)
  except subprocess.TimeoutExpired:
   import signal
   try: os.killpg(p.pid, signal.SIGKILL)
   except ProcessLookupError: pass
   p.wait(); raise RuntimeError(name + ' holder did not exit')
try:
 direction('host_holds', [], [docker, 'exec', cid])
 direction('container_holds', [docker, 'exec', cid], [])
 out['free_host'] = call([helper, 'getpubkey'])
 out['free_container'] = call([docker, 'exec', cid, helper, 'getpubkey'])
except Exception as e: out['error'] = str(e)
finally: shutil.rmtree(tmp)
print(json.dumps(out))
'''

# Open the real persistent wallet and leave it open until the host releases it.
_WALLET_ACTOR = r'''
import { writeFile, access } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
const [aztec, marker, release] = process.argv.slice(2);
const { createNativeWallet } = await import(pathToFileURL(`${aztec}/scripts/lib/native_wallet.ts`).href);
const { createAztecNodeClient } = await import(pathToFileURL(`${aztec}/node_modules/@aztec-labs/aztec.js/dest/api/node.js`).href);
const wallet = await createNativeWallet(createAztecNodeClient(process.env.AZTEC_NODE_URL), { ephemeral: false });
await writeFile(marker, 'wallet opened\n');
while (true) { try { await access(release); break; } catch {} await new Promise(r => setTimeout(r, 250)); }
await wallet.stop();
'''

_WALLET_PROBE = r'''
import json, os, shutil, signal, subprocess, sys, tempfile, time
release, run, work, docker, sock, crs, node_url, source = sys.argv[1:]
az = release + '/aztec'; lock = work + '/.wallet.lock'
tmp = tempfile.mkdtemp(prefix='accept-wallet-', dir=run)
relaytmp = tempfile.mkdtemp(prefix='dap-', dir='/tmp')
script = tmp + '/probe.mjs'; open(script, 'w').write(source)
env = dict(os.environ, DOCKER_HOST='unix://' + sock, PATH=release+'/toolchain/bin:/usr/bin:/bin',
 TMPDIR=relaytmp,
 AZTEC_TSX_WORKDIR=work, AZTEC_TSX_EXTERNAL_ROOT=run, AZTEC_TSX_ACTION_DIR=tmp, NATIVE_ACTOR_NODE=release+'/toolchain/bin/node',
 NATIVE_NOIR_EXECUTE=release+'/toolchain/noir/noir-execute', NATIVE_ACTOR_CRS_DIR=crs,
 NATIVE_BB=az+'/node_modules/@aztec-foundation/bb.js/build/arm64-linux/bb', NATIVE_PXE_THREADS='1')
for k in ('LD_PRELOAD', 'LD_LIBRARY_PATH', 'NODE_OPTIONS', 'DOCKER_CONTEXT'): env.pop(k, None)
out = {}; procs = []; containers = []
def docker_run(*args): return subprocess.run([docker, *args], env=env, capture_output=True, text=True, timeout=20)
def actor(n):
 marker, done = tmp+'/'+n+'.opened', tmp+'/'+n+'.exit'
 command = ['bash', az+'/scripts/run_native_actor.sh', '--node', node_url, '--wallet-lock', lock,
            '--', 'node', script, az, marker, done]
 log = open(tmp+'/'+n+'.log', 'w')
 p = subprocess.Popen(command, env=env, stdout=log, stderr=log, start_new_session=True)
 procs.append((p, log)); return p, marker, done
def wait_for(predicate, timeout, message):
 end = time.monotonic()+timeout
 while not predicate():
  if time.monotonic() >= end: raise RuntimeError(message)
  time.sleep(.25)
def find(n):
 r = docker_run('ps', '--no-trunc', '--format', '{{.ID}} {{.Command}}')
 if r.returncode: raise RuntimeError('cannot list actor containers')
 matches = [line.split()[0] for line in r.stdout.splitlines() if tmp+'/'+n+'.opened' in line]
 if len(matches) > 1: raise RuntimeError('multiple probe containers')
 return matches[0] if matches else None
try:
 first, marker1, exit1 = actor('first')
 wait_for(lambda: os.path.exists(marker1) or first.poll() is not None, 180, 'first wallet did not open')
 if not os.path.exists(marker1): raise RuntimeError('first actor exited before opening wallet')
 cid1 = find('first')
 if not cid1: raise RuntimeError('first wallet container not found')
 containers.append(cid1)
 os.kill(first.pid, signal.SIGKILL); first.wait(timeout=10)
 out['launcher_exit'] = first.returncode
 out['first_container_after_kill'] = bool(find('first'))
 second, marker2, exit2 = actor('second')
 wait_for(lambda: bool(find('second')) or second.poll() is not None, 90, 'second actor did not start')
 cid2 = find('second')
 if not cid2: raise RuntimeError('second actor exited before waiting for lock')
 containers.append(cid2)
 def lock_waiter():
  p = docker_run('inspect', '--format', '{{.State.Pid}}', cid2)
  if p.returncode: return None
  try:
   pid = int(p.stdout.strip())
   argv = open('/proc/%d/cmdline' % pid, 'rb').read().split(b'\0')
   channel = open('/proc/%d/wchan' % pid).read().strip()
   if argv and argv[0].endswith(b'/flock') and b'-F' in argv and lock.encode() in argv:
    return {'pid': pid, 'argv': [x.decode('utf-8', 'replace') for x in argv if x], 'wait_channel': channel}
  except (OSError, ValueError): pass
  return None
 wait_started = time.monotonic()
 wait_for(lambda: lock_waiter() is not None or os.path.exists(marker2) or second.poll() is not None,
          30, 'second actor did not reach wallet lock')
 time.sleep(3)
 out['second_waiter'] = lock_waiter()
 out['second_wait_seconds'] = time.monotonic() - wait_started
 channel = (out['second_waiter'] or {}).get('wait_channel', '')
 out['second_waited'] = (isinstance(channel, str) and 'lock' in channel.lower() and
                         not os.path.exists(marker2) and second.poll() is None)
 open(exit1, 'w').close()
 wait_for(lambda: not find('first'), 90, 'first wallet container did not exit')
 out['first_exited'] = True
 wait_for(lambda: os.path.exists(marker2) or second.poll() is not None, 180, 'second wallet did not open')
 out['second_opened_after_exit'] = os.path.exists(marker2)
 open(exit2, 'w').close()
 second.wait(timeout=90)
 out['second_exit'] = second.returncode
except Exception as e: out['error'] = str(e)
finally:
 cleanup_errors = []
 for name in ('first', 'second'):
  try:
   cid = find(name)
   if cid and cid not in containers: containers.append(cid)
  except Exception as e: cleanup_errors.append(str(e))
 for cid in containers:
  try:
   if docker_run('inspect', '--format', '{{.State.Running}}', cid).stdout.strip() == 'true':
    killed = docker_run('kill', cid)
    if killed.returncode: cleanup_errors.append('could not stop probe container')
  except Exception as e: cleanup_errors.append(str(e))
 for name in ('first', 'second'):
  try:
   wait_for(lambda: not find(name), 10, 'probe container still running after cleanup')
  except Exception as e: cleanup_errors.append(str(e))
 for p, log in procs:
  # The killed launcher may have orphaned its docker CLI and host relay in
  # the same process group. Signal the group even when its leader is dead.
  try: os.killpg(p.pid, signal.SIGTERM)
  except ProcessLookupError: pass
  def group_alive():
   try: os.killpg(p.pid, 0); return True
   except ProcessLookupError: return False
  end = time.monotonic()+5
  while group_alive() and time.monotonic() < end:
   p.poll(); time.sleep(.1)
  if group_alive():
   try: os.killpg(p.pid, signal.SIGKILL)
   except ProcessLookupError: pass
   end = time.monotonic()+5
   while group_alive() and time.monotonic() < end:
    p.poll(); time.sleep(.1)
   if group_alive(): cleanup_errors.append('probe process group still exists')
  try: p.wait(timeout=2)
  except subprocess.TimeoutExpired: cleanup_errors.append('probe launcher did not exit')
  log.close()
 if cleanup_errors: out['cleanup_errors'] = cleanup_errors
 for directory in (tmp, relaytmp):
  try: shutil.rmtree(directory)
  except OSError as e: out.setdefault('cleanup_errors', []).append(str(e))
print(json.dumps(out))
'''

_SLOT = r'''
import json, pathlib, sqlite3, stat, sys
root = pathlib.Path(sys.argv[1])
if len(sys.argv) > 2:
 dbpath = pathlib.Path(sys.argv[2])
 with sqlite3.connect(dbpath.resolve().as_uri() + '?mode=ro', uri=True) as db:
  row = db.execute('SELECT lease_id FROM slot WHERE id=1').fetchone()
 print(json.dumps(row[0] if row else None))
 sys.exit(0)
try: mode = root.stat().st_mode
except FileNotFoundError: print('null'); sys.exit(0)
if not stat.S_ISDIR(mode): raise ValueError('store is not a directory')
path = root/'slot.json'
try: path.stat()
except FileNotFoundError: print('null')
else:
 value = json.loads(path.read_text())
 if not isinstance(value, dict) or not isinstance(value.get('lease_id'), str) or not value['lease_id']:
  raise ValueError('invalid slot')
 print(json.dumps(value['lease_id']))
'''
_OBSERVE = "import json,sys; from runtime.cell.provider.control import CoordinatorControlClient; print(json.dumps(CoordinatorControlClient(sys.argv[1]).observe('0'*64)))"
_PREVIOUS_INSTANCE = r'''
import json, pathlib, sys
path = pathlib.Path(sys.argv[1]) / 'status.json'
try: data = json.loads(path.read_text())
except FileNotFoundError: print('null'); sys.exit(0)
instance = data['instance_id']
if not isinstance(instance, str) or not instance: raise ValueError('invalid manager instance')
print(json.dumps(instance))
'''

_DATABASE_PROBE = r'''
import json, os, pathlib, sqlite3, sys
release, run, dbpath = sys.argv[1:]
sys.path.insert(0, release)
from runtime.cell.provider.store import SCHEMA_VERSION, check_mount, connect_db, sqlite_package_version
mounts = pathlib.Path('/proc/mounts').read_text()
check_mount(run, mounts)
check_mount(os.path.dirname(dbpath), mounts)
path = pathlib.Path(dbpath)
if not path.is_file(): raise ValueError('provider database is missing')
db = connect_db(path)
try:
 schema = db.execute('SELECT schema_version FROM schema_meta WHERE id=1').fetchone()
 if schema != (SCHEMA_VERSION,): raise ValueError('unsupported provider database schema')
 facts = {name: db.execute('PRAGMA ' + name).fetchone()[0]
          for name in ('journal_mode', 'synchronous', 'foreign_keys', 'busy_timeout')}
 facts.update(sqlite_package_version())
 facts.update(version=sqlite3.sqlite_version, schema_version=schema[0], mount_checked=True, run_root=run)
 print(json.dumps(facts))
finally:
 db.close()
'''


def _remote_json(ctx, script, *args, timeout=30):
    result = ctx.boundary('jetson').run(['python3', '-c', script, *args], timeout=timeout)
    if not result.ok:
        return {'error': (result.stderr or result.stdout).strip()[-1000:] or 'remote command failed'}
    try:
        value = json.loads(result.stdout)
    except ValueError:
        return {'error': 'remote command returned invalid JSON', 'stdout': result.stdout[-1000:]}
    return value


def _slot(ctx, cfg):
    args = [cfg['store_dir']]
    if cfg.get('db_path'):
        args.append(cfg['db_path'])
    value = _remote_json(ctx, _SLOT, *args)
    if isinstance(value, dict):
        raise RuntimeError(value.get('error', 'invalid slot response'))
    if value is not None:
        raise RuntimeError(f'manager lease slot held by {value}')


def _measure_mode(ctx, rec, state=None) -> bool:
    if state is None:
        state = services.load_state(ctx.site)
    return (bool((rec or {}).get('measure')) or bool(getattr(ctx, 'measure', False))
            or bool((state.get('coordinator') or {}).get('measure')))


def _prepare(ctx):
    state = services.load_state(ctx.site)
    rec = state.get('manager')
    modes = {'lab_settlement_gate': bool((rec or {}).get('config', {}).get('lab_settlement_gate')),
             'short_idle': bool((rec or {}).get('short_idle'))}
    cfg = services.manager_config(ctx.site, **modes)
    # Measurement mode is carried separately (manager_config takes no measure): the
    # stopped manager's, the run's --measure, or the measured coordinator's, so a
    # first-start manager in a measured deployment is measured too (N1).
    manager_measure = _measure_mode(ctx, rec, state)
    if rec:
        for field in ('store_dir', 'db_path', 'cell_run_dir', 'release_dir', 'control_socket', 'wallet_state_dir'):
            if rec['config'].get(field) != cfg.get(field):
                raise RuntimeError(f'manager {field} differs from current site configuration')
    _slot(ctx, cfg)
    stopped = services.stop_manager(ctx.site, ctx.boundaries)
    _slot(ctx, cfg)
    coord = services.coordinator_status(ctx.site, ctx.boundaries)
    if not coord.get('up') or coord.get('stale'):
        raise RuntimeError('coordinator must be running and current: ' + coord.get('detail', 'unknown'))
    cid = coord['container']
    return cfg, cid, stopped, modes, manager_measure


def _ta_run(ctx):
    try:
        cfg, cid, stopped, modes, manager_measure = _prepare(ctx)
        result = _remote_json(ctx, _TA_PROBE, cfg['release_dir'], cfg['cell_run_dir'],
                              cfg['release_dir'] + '/toolchain/bin/docker', cfg['docker_socket'], cid, timeout=240)
        return {'manager_stopped': stopped, 'manager_modes': modes, 'manager_measure': manager_measure,
                'probe': result}
    except Exception as exc:
        return {'error': str(exc)}


def _ta_check(ctx, evidence):
    p = evidence.get('probe', {})
    if not isinstance(p, dict):
        raise StepFailed('invalid TA probe observation', observed=evidence)
    valid = not evidence.get('error') and not p.get('error')
    for key in ('host_holds', 'container_holds'):
        row = p.get(key, {})
        seconds = row.get('seconds') if isinstance(row, dict) else None
        valid = (valid and isinstance(row, dict) and row.get('exit') == 75 and
                 type(seconds) in (int, float) and math.isfinite(seconds) and 9.5 <= seconds <= 15)
    for key in ('free_host', 'free_container'):
        row = p.get(key)
        valid = valid and isinstance(row, dict) and row.get('exit') == 0
    if not valid:
        raise StepFailed('TA lock deployment check failed', observed=evidence)
    measure = evidence['manager_measure'] if 'manager_measure' in evidence else _measure_mode(ctx, None)
    return {'ta_lock_accepted': True, 'manager_modes': evidence['manager_modes'], 'manager_measure': bool(measure)}


def _wallet_run(ctx):
    try:
        cfg = services.manager_config(ctx.site)
        _slot(ctx, cfg)
        if services.load_state(ctx.site).get('manager'):
            raise RuntimeError('manager must remain stopped during wallet check')
        result = _remote_json(ctx, _WALLET_PROBE, cfg['release_dir'], cfg['cell_run_dir'], cfg['wallet_state_dir'],
                              cfg['release_dir'] + '/toolchain/bin/docker', cfg['docker_socket'],
                              cfg['crs_dir'], cfg['node_url'], _WALLET_ACTOR, timeout=1200)
        return {'probe': result}
    except Exception as exc:
        return {'error': str(exc)}


def _wallet_check(ctx, evidence):
    p = evidence.get('probe', {})
    if (not isinstance(p, dict) or evidence.get('error') or p.get('error') or p.get('cleanup_errors') or p.get('launcher_exit') != -9 or
            p.get('first_container_after_kill') is not True or p.get('second_waited') is not True or
            p.get('first_exited') is not True or p.get('second_opened_after_exit') is not True or
            p.get('second_exit') != 0):
        raise StepFailed('wallet lock deployment check failed', observed=evidence)
    waiter, seconds = p.get('second_waiter'), p.get('second_wait_seconds')
    if (not isinstance(waiter, dict) or not isinstance(waiter.get('pid'), int) or waiter['pid'] <= 0 or
            not isinstance(waiter.get('argv'), list) or not waiter['argv'] or
            not isinstance(waiter['argv'][0], str) or not waiter['argv'][0].endswith('/flock') or
            '-F' not in waiter['argv'] or not any(isinstance(x, str) and x.endswith('/.wallet.lock') for x in waiter['argv']) or
            not isinstance(waiter.get('wait_channel'), str) or 'lock' not in waiter['wait_channel'].lower() or
            type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds < 3):
        raise StepFailed('wallet lock waiter was not established', observed=evidence)
    return {'wallet_lock_accepted': True}


def _ready_run(ctx):
    evidence = {}
    try:
        modes = ctx.get('manager_modes')
        cfg = services.manager_config(ctx.site, **modes)
        _slot(ctx, cfg)
        if services.load_state(ctx.site).get('manager'):
            raise RuntimeError('manager unexpectedly started before readiness check')
        database = _remote_json(ctx, _DATABASE_PROBE, cfg['release_dir'], cfg['cell_run_dir'], cfg['db_path'])
        evidence['database'] = database
        _check_database(database)
        previous = _remote_json(ctx, _PREVIOUS_INSTANCE, cfg['store_dir'])
        if isinstance(previous, dict):
            raise RuntimeError(previous.get('error', 'invalid prior manager status'))
        if previous is not None and not isinstance(previous, str):
            raise RuntimeError('invalid prior manager instance')
        evidence['previous_instance'] = previous
        try:
            measure = bool(ctx.get('manager_measure'))
        except KeyError:  # a run recorded before the measurement mode was carried
            measure = _measure_mode(ctx, None)
        evidence['measure'] = measure
        rec = services.start_manager(ctx.site, ctx.boundaries, **modes, measure=measure)
        evidence['availability'] = rec.get('availability')
        # A manager writes status after its first poll; wait a bounded time.
        end = time.monotonic() + max(120, float(cfg['poll_seconds']) * 3)
        while True:
            status = services.manager_status(ctx.site, ctx.boundaries)
            instance = (status.get('status') or {}).get('instance_id')
            current = isinstance(instance, str) and bool(instance) and instance != previous
            if status.get('up') and status.get('fresh') and current and (status.get('status') or {}).get('availability_source'):
                break
            if time.monotonic() >= end:
                break
            time.sleep(1)
        evidence['manager'] = status
        evidence['manager_is_current'] = current
        command = f'cd {shlex.quote(cfg["release_dir"])} && ' + shlex.join(['python3', '-c', _OBSERVE, cfg['control_socket']])
        r = ctx.boundary('jetson').run(command, timeout=75)
        try:
            observe = json.loads(r.stdout) if r.ok else {'error': (r.stderr or r.stdout).strip()}
        except ValueError:
            observe = {'error': 'invalid coordinator observation'}
        evidence['observe'] = observe
        _slot(ctx, cfg)
    except Exception as exc:
        evidence['error'] = str(exc)
    return evidence


def _check_database(facts):
    if (not isinstance(facts, dict) or facts.get('error') or facts.get('mount_checked') is not True or
            facts.get('journal_mode') != 'truncate' or facts.get('synchronous') != 2 or
            facts.get('foreign_keys') != 1 or facts.get('busy_timeout') != 10000 or
            not isinstance(facts.get('version'), str) or not facts['version'] or
            not isinstance(facts.get('package_version'), str) or not facts['package_version'] or
            not isinstance(facts.get('package_version_reason'), str) or not facts['package_version_reason']):
        raise RuntimeError('provider database deployment check failed: ' + str(facts))


def _ready_check(ctx, evidence):
    m, o = evidence.get('manager', {}), evidence.get('observe', {})
    if not isinstance(m, dict) or not isinstance(o, dict) or not isinstance(m.get('status', {}), dict):
        raise StepFailed('invalid manager/coordinator observation', observed=evidence)
    source = m.get('status', {}).get('availability_source')
    try:
        _check_database(evidence.get('database'))
    except RuntimeError as exc:
        raise StepFailed(str(exc), observed=evidence) from exc
    if (evidence.get('error') or not evidence.get('manager_is_current') or not m.get('up') or not m.get('fresh') or
            not isinstance(source, dict) or source.get('type') not in ('bootstrap', 'settlement_release') or
            source.get('epoch') is None or o.get('error') or o.get('job_phase') not in ('idle', 'retired') or
            o.get('in_flight_operation') is not None or o.get('blocked_reason') is not None or
            o.get('executor_state') != 'ready' or o.get('ta_lease_state') not in ('none', 'closed') or
            o.get('ta_pending') not in (None, 'unknown')):
        raise StepFailed('manager/coordinator deployment readiness check failed', observed=evidence)
    return {'provider_ready': True}


def ta_lock():
    return Step('ta_lock', Tier.LIVE, 'jetson', 'Stop manager; test TA lock in both directions and after release',
                _ta_run, provides=('ta_lock_accepted', 'manager_modes', 'manager_measure'), check=_ta_check)


def wallet_lock():
    return Step('wallet_lock', Tier.LIVE, 'jetson', 'Test wallet lock survives launcher death until container exit',
                _wallet_run, needs=('ta_lock_accepted',), provides=('wallet_lock_accepted',), check=_wallet_check)


def readiness():
    return Step('provider_readiness', Tier.LIVE, 'jetson', 'Bootstrap if needed, start manager, and check coordinator and availability',
                _ready_run, needs=('wallet_lock_accepted', 'manager_modes'), provides=('provider_ready',), check=_ready_check)

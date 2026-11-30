"""Lab fault injection: kill the provider manager inside a run, then restart only it.

The step runs inside the scenario's run, which already holds the harness lock, so it
calls the services functions directly; ``services up`` from another shell would be
refused by that lock.

**Pause and verify.** Seeing a trigger does not prove the manager is still in the
phase the trigger names: the observer can be descheduled, and the manager moves on.
So on the Jetson, in one process, the script:

1. checks the recorded manager's identity (pid, process start time from
   ``/proc/<pid>/stat``, a command line naming the release launcher,
   ``runtime.cell.provider`` and the recorded configuration);
2. waits for a candidate;
3. stops the manager with SIGSTOP and waits until the kernel reports it stopped;
4. establishes the phase again from durable or kernel state while nothing in the
   manager can move;
5. sends SIGKILL only if the phase is established, and otherwise SIGCONT (always,
   in a ``finally``) and records why. ``between_polls`` tries again at the next
   poll, up to ``attempts`` times; ``during_attestation`` does not, because the
   window does not recur. A refusal kills nothing and fails the step's check.

Phases:
- ``between_polls``: the manager writes ``status.json`` as the last act of a poll and
  then waits ``poll_seconds`` (``runtime/cell/provider/__main__.py``). With the
  manager stopped, the phase is established when ``status.json`` is still the write
  that triggered, and the stop happened at least a margin before ``last_poll_at`` +
  ``poll_seconds``, which is the earliest the next poll can begin (``last_poll_at``
  is taken before the write, on the same clock). API requests are served by other
  threads of the same process and are stopped with it.
- ``during_attestation``: the actor runner records the intent, then launches the
  actor, whose launcher writes ``actor.identity`` (process group, start time, boot)
  before exec; the runner records the result after the actor exits. With the
  manager stopped, the phase is established when the lease has exactly one
  ``actor:opening_package`` attempt, it has no result, resolution or block, no
  package is recorded, ``result.json`` is absent, and the identity file names a
  live, non-zombie process with the recorded start time on this boot. That
  excludes "not started" and "finished but not recorded".

Then the step restarts only the manager with its recorded lab modes and waits for a
poll from the new instance. The attestation actor runs in its own session and
outlives the kill; the restarted manager stops it before reading its records
(``ActorRunner._reconcile``). ``retried_attestation`` checks the interrupted attempt and successful retry afterwards.
"""
from __future__ import annotations

import json
import os
import time

from ..model import Step, StepFailed, Tier

POINTS = ('between_polls', 'during_attestation')

_IDENTITY = r'''
import json, pathlib, sys
pid, config = int(sys.argv[1]), sys.argv[2]
try:
    stat = pathlib.Path(f'/proc/{pid}/stat').read_text()
    argv = [a.decode() for a in pathlib.Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0') if a]
except FileNotFoundError:
    print(json.dumps(None)); sys.exit(0)
start = stat.rsplit(')', 1)[1].split()[19]
ok = (any(a.endswith('runtime/cell/provider/launch.py') for a in argv) and 'runtime.cell.provider' in argv
      and '--config' in argv and argv[argv.index('--config') + 1:argv.index('--config') + 2] == [config])
print(json.dumps({'start_ticks': start, 'argv_ok': ok}))
'''

_KILL = r'''
import datetime, json, os, pathlib, signal, sqlite3, sys, time
pid, start, config, point, status_path, db, lease, timeout, poll_seconds, attempts = sys.argv[1:]
pid, poll_seconds, attempts = int(pid), float(poll_seconds), int(attempts)
deadline = time.monotonic() + float(timeout)
MARGIN = 0.25   # seconds of the inter-poll wait that must remain when the manager is stopped

def fields(p):
    try:
        return pathlib.Path(f'/proc/{p}/stat').read_text().rsplit(')', 1)[1].split()
    except (FileNotFoundError, ProcessLookupError):
        return None

def same():
    f = fields(pid)
    try:
        argv = [a.decode() for a in pathlib.Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0') if a]
    except FileNotFoundError:
        return False
    return (f is not None and f[0] not in 'ZX' and f[19] == start and 'runtime.cell.provider' in argv
            and '--config' in argv and argv[argv.index('--config') + 1:argv.index('--config') + 2] == [config])

def status():
    try:
        value = json.loads(pathlib.Path(status_path).read_text())
        return (value.get('instance_id'), value['last_poll_at'])
    except (OSError, ValueError, KeyError, TypeError):
        return None

def epoch(text):
    return datetime.datetime.fromisoformat(str(text).replace('Z', '+00:00')).timestamp()

def records():
    conn = sqlite3.connect(pathlib.Path(db).resolve().as_uri() + '?mode=ro', uri=True, timeout=2)
    try:
        rows = conn.execute('SELECT record_json FROM journal WHERE lease_id=? ORDER BY sequence', (lease,)).fetchall()
    finally:
        conn.close()
    return [json.loads(r[0]) for r in rows]

def attempt(rows):
    """('missed'|'none'|'ambiguous'|'open', intent)."""
    if any(r['step'] == 'opening_package' and r['kind'] == 'result' for r in rows):
        return 'missed', None
    actor = [r for r in rows if r['step'] == 'actor:opening_package']
    intents = [r for r in actor if r['kind'] == 'intent']
    if not intents:
        return 'none', None
    closed = {r['action_id'] for r in actor if r['kind'] in ('result', 'resolved', 'blocked')}
    if len(intents) != 1 or intents[0]['action_id'] in closed:
        return 'ambiguous', None
    return 'open', intents[0]

def actor_running(intent):
    work = pathlib.Path(intent['evidence']['work'])
    try:
        ident = json.loads((work / 'actor.identity').read_text())
        boot = pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    except (OSError, ValueError):
        return False, 'actor not started (no identity)'
    if ident.get('boot') != boot:
        return False, 'actor identity from another boot'
    f = fields(ident.get('pgid'))
    if f is None or f[0] in 'ZX':
        return False, 'actor process has exited'
    if f[19] != ident.get('start'):
        return False, 'actor process identity changed'
    if (work / 'result.json').exists():
        return False, 'actor wrote its result'
    return True, {'pgid': ident['pgid'], 'work': str(work)}

def stop():
    os.kill(pid, signal.SIGSTOP)
    for _ in range(100):
        f = fields(pid)
        if f is None or f[0] in 'Tt':
            return f is not None
        time.sleep(0.01)
    return False

def gone():
    f = fields(pid)
    return f is None or f[0] in 'ZX'

def done(value):
    print(json.dumps(value)); sys.exit(0)

refusals, last = [], status()
while time.monotonic() < deadline and len(refusals) < attempts:
    if not same():
        done({'killed': False, 'reason': 'manager identity changed', 'refusals': refusals})
    detail = None
    if point == 'between_polls':
        current = status()
        if current is None or current == last:
            time.sleep(0.05); continue
        last = current
    else:
        try:
            state, intent = attempt(records())
        except sqlite3.OperationalError:
            time.sleep(0.1); continue
        if state == 'missed':
            done({'killed': False, 'reason': 'opening package recorded before the actor was seen running',
                  'refusals': refusals})
        if state == 'ambiguous':
            done({'killed': False, 'reason': 'more than one or a closed attestation attempt', 'refusals': refusals})
        if state != 'open' or not actor_running(intent)[0]:
            time.sleep(0.1); continue
    killed, problem = False, None
    try:
        if not stop():
            problem = 'manager did not stop'
        elif not same():
            problem = 'manager identity changed at the stop'
        elif point == 'between_polls':
            now = status()
            remaining = epoch(last[1]) + poll_seconds - time.time() if now == last else None
            if now != last:
                problem = 'a newer poll wrote its status before the stop'
            elif remaining < MARGIN:
                problem = f'next poll may have begun ({remaining:.3f}s of the wait left at the stop)'
            else:
                detail = {'last_poll_at': last[1], 'instance_id': last[0], 'wait_left_s': round(remaining, 3)}
        else:
            try:
                state, intent = attempt(records())
            except sqlite3.OperationalError as exc:
                state, problem = None, f'journal unreadable at the stop: {exc}'
            if problem is None and state != 'open':
                problem = f'attempt state at the stop: {state}'
            if problem is None:
                running, info = actor_running(intent)
                if not running:
                    problem = info
                else:
                    detail = {'action_id': intent['action_id'], **info}
        if problem is None:
            os.kill(pid, signal.SIGKILL)
            killed = True
    finally:
        if not killed:
            try:
                os.kill(pid, signal.SIGCONT)
            except ProcessLookupError:
                pass
    if killed:
        killed_at = time.time()
        for _ in range(200):
            if gone():
                break
            time.sleep(0.05)
        done({'killed': True, 'gone': gone(), 'phase': detail, 'killed_at': killed_at, 'refusals': refusals})
    refusals.append(problem)
    if point == 'during_attestation':
        done({'killed': False, 'reason': 'phase not established at the stop', 'refusals': refusals})
done({'killed': False, 'reason': 'phase not established' if refusals else 'trigger not reached before the timeout',
      'refusals': refusals})
'''

# Read the actor journal after the customer has received the package.
_RETRY_ATTEMPTS = r'''
import json, pathlib, sqlite3, sys
db, lease = sys.argv[1:]
conn = sqlite3.connect(pathlib.Path(db).resolve().as_uri() + '?mode=ro', uri=True, timeout=10)
rows = [json.loads(r[0]) for r in conn.execute('SELECT record_json FROM journal WHERE lease_id=? ORDER BY sequence', (lease,))]
conn.close()
actor = [r for r in rows if r['step'] == 'actor:opening_package']
print(json.dumps({'intents': [r['action_id'] for r in actor if r['kind'] == 'intent'],
                  'results': [{'action_id': r['action_id'], 'status': r.get('evidence', {}).get('status'),
                               'sent': r.get('evidence', {}).get('sent')} for r in actor if r['kind'] == 'result'],
                  'blocked': [r['action_id'] for r in actor if r['kind'] == 'blocked'],
                  'packages': sum(1 for r in rows if r['step'] == 'opening_package' and r['kind'] == 'result')}))
'''


def _remote(ctx, script, *args, timeout):
    result = ctx.boundary('jetson').run(['python3', '-I', '-c', script, *map(str, args)], timeout=timeout)
    if not result.ok:
        raise StepFailed('manager interruption script failed: ' + (result.stderr or result.stdout).strip()[-300:],
                         side_effect=True)
    return json.loads(result.stdout)


def _write_intent(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as out:
        json.dump(value, out, sort_keys=True)
        out.flush()
        os.fsync(out.fileno())


def _lease(ctx):
    return str(ctx.get('deal_id')).removeprefix('0x').lower()


def interrupt_manager(point, id=None, *, trigger_timeout=600, restart_timeout=120, attempts=5):
    if point not in POINTS:
        raise ValueError(f'unknown interruption point {point!r}')
    id = id or f'interrupt_manager_{point}'

    def run(ctx):
        from .. import services
        state = services.load_state(ctx.site)
        rec = state.get('manager')
        status = services.manager_status(ctx.site, ctx.boundaries, state)
        if not rec or not status.get('up'):
            raise StepFailed('no running manager is recorded: ' + status.get('detail', 'not started'))
        cfg, pid = rec['config'], int(rec['pid'])
        identity = _remote(ctx, _IDENTITY, pid, rec['config_path'], timeout=20)
        if not identity or not identity['argv_ok']:
            raise StepFailed(f'recorded pid {pid} is not the manager started through the release launcher',
                             observed={'identity': identity})
        lease = _lease(ctx) if point == 'during_attestation' else ''
        intent = {'schema': 'manager_interrupt_intent/v2', 'point': point, 'pid': pid,
                  'start_ticks': identity['start_ticks'], 'config_path': rec['config_path'],
                  'lease_id': lease or None, 'signal': 'SIGSTOP, verify, then SIGKILL or SIGCONT',
                  'recorded_at': time.time()}
        _write_intent(ctx.run_dir / f'{id}-intent.json', intent)
        killed = _remote(ctx, _KILL, pid, identity['start_ticks'], rec['config_path'], point,
                         cfg['store_dir'] + '/status.json', cfg.get('db_path', ''), lease, trigger_timeout,
                         cfg.get('poll_seconds', 5), attempts, timeout=trigger_timeout + 60)
        evidence = {'intent': intent, 'kill': killed}
        if not killed.get('killed'):
            return evidence
        if not killed.get('gone'):
            raise StepFailed(f'manager pid {pid} survived SIGKILL', side_effect=True, observed=evidence)
        try:
            # Restart with the killed manager's modes, measurement included (N1).
            restarted = services.start_manager(ctx.site, ctx.boundaries,
                                               lab_settlement_gate=bool(cfg.get('lab_settlement_gate', False)),
                                               short_idle=bool(rec.get('short_idle', False)),
                                               measure=bool(rec.get('measure', False))
                                               or bool(getattr(ctx, 'measure', False)))
        except Exception as exc:  # noqa: BLE001 - the restart failure is the evidence
            raise StepFailed(f'manager restart failed: {exc}', side_effect=True, observed=evidence) from None
        deadline = time.monotonic() + restart_timeout
        old_instance = (status.get('status') or {}).get('instance_id')
        while True:
            fresh = services.manager_status(ctx.site, ctx.boundaries)
            new_instance = (fresh.get('status') or {}).get('instance_id')
            if fresh.get('up') and fresh.get('fresh') and new_instance and new_instance != old_instance:
                break
            if time.monotonic() >= deadline:
                raise StepFailed('restarted manager has not completed a poll', side_effect=True,
                                 observed={**evidence, 'restarted_pid': restarted['pid'], 'status': fresh.get('detail')})
            time.sleep(2)
        evidence.update(restarted_pid=restarted['pid'], restarted_instance=new_instance,
                        restart_poll=fresh['status'].get('last_poll_at'),
                        availability=restarted.get('availability', {}).get('action'))
        return evidence

    def check(ctx, evidence):
        kill = evidence.get('kill', {})
        if not kill.get('killed'):
            raise StepFailed('manager not interrupted: ' + str(kill.get('reason')), observed=kill)
        phase = kill.get('phase') or {}
        if point == 'between_polls' and not phase.get('wait_left_s', 0) > 0:
            raise StepFailed('kill phase was not established between polls', observed=kill)
        if point == 'during_attestation' and not (phase.get('action_id') and phase.get('pgid')):
            raise StepFailed('kill phase was not established during the attestation', observed=kill)
        outputs = {f'{id}_restarted_pid': evidence['restarted_pid'],
                   'restarted_manager_instance': evidence['restarted_instance']}
        if point == 'during_attestation':
            outputs['interrupted_attestation_action'] = phase['action_id']
        return outputs

    provides = (f'{id}_restarted_pid', 'restarted_manager_instance') + (
        ('interrupted_attestation_action',) if point == 'during_attestation' else ())
    return Step(id, Tier.LIVE, 'jetson', f'Kill the provider manager ({point.replace("_", " ")}) and restart only it',
                run, provides=provides, check=check,
                describe=lambda ctx: {'point': point, 'procedure': 'SIGSTOP, verify the phase, SIGKILL or SIGCONT',
                                      'restart': 'manager only', 'trigger_timeout_s': trigger_timeout,
                                      'attempts': attempts if point == 'between_polls' else 1})


def retried_attestation(id='retried_attestation'):
    """Require exactly one interrupted, transaction-free attempt and one successful retry."""
    def run(ctx):
        from .. import services
        cfg = services.load_state(ctx.site)['manager']['config']
        return _remote(ctx, _RETRY_ATTEMPTS, cfg['db_path'], _lease(ctx), timeout=30)

    def check(ctx, evidence):
        action = ctx.get('interrupted_attestation_action')
        intents, results = evidence['intents'], evidence['results']
        if (len(intents) != 2 or intents[0] != action or intents[0] == intents[1]
                or results != [{'action_id': action, 'status': 'failed_nothing_sent', 'sent': []},
                               {'action_id': intents[1], 'status': 'done', 'sent': []}]
                or evidence['blocked'] or evidence['packages'] != 1):
            raise StepFailed('attestation was not retried exactly once without a transaction', observed=evidence)
        return {'attestation_attempts': 2}

    return Step(id, Tier.LOCAL, 'jetson', 'Verify the interrupted attestation and its successful retry', run,
                needs=('interrupted_attestation_action', 'opening_package'),
                provides=('attestation_attempts',), check=check)

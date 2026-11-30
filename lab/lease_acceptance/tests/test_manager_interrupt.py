"""The in-run manager interruption (R2 live kills), with its Jetson scripts run locally.

A stand-in manager is a real process whose command line has the launcher's shape and
whose loop has the real manager's order: poll work, then the status write as the last
act, then a wait of poll_seconds. It also writes a phase file, so a test can tell
where it was when it was killed. The attestation tests start a real actor through
the actor runner's own launcher (actors._LAUNCH), so actor.identity is genuine.
"""
import hashlib
import json
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from lab.lease_acceptance import runner, services
from lab.lease_acceptance.boundaries.shell import Result
from lab.lease_acceptance.model import RunContext, StepFailed
from lab.lease_acceptance.steps import manager_interrupt as mi
from lab.lease_acceptance.steps.manager_interrupt import interrupt_manager, retried_attestation
from runtime.cell.provider.actors import _LAUNCH
from runtime.cell.provider.store import Store

LEASE = 'ab' * 32
POLL_SECONDS, WORK_SECONDS = 1.0, 0.4

MANAGER = r'''
import datetime, json, sys, time, uuid, pathlib
arg = lambda name: sys.argv[sys.argv.index(name) + 1]
status, phase = pathlib.Path(arg('--status')), pathlib.Path(arg('--phase'))
poll, work = float(arg('--poll-seconds')), float(arg('--work-seconds'))
instance = str(uuid.uuid4())
def write(path, text):
    tmp = path.with_name('.' + path.name + '.tmp'); tmp.write_text(text); tmp.replace(path)
while True:
    write(phase, 'poll'); time.sleep(work)
    write(phase, 'done')
    write(status, json.dumps({'instance_id': instance,
                              'last_poll_at': datetime.datetime.now(datetime.timezone.utc).isoformat()}))
    time.sleep(poll)
'''


class LocalJetson:
    def __init__(self):
        self.calls = []

    def run(self, argv, *, timeout=30, input=None):
        self.calls.append(argv)
        argv = [sys.executable if a == 'python3' else a for a in argv]
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return Result(argv, r.returncode, r.stdout, r.stderr)


def start_manager_process(tmp_path, name='a'):
    launcher = tmp_path / 'release/runtime/cell/provider/launch.py'
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text(MANAGER)
    store = tmp_path / f'store-{name}'
    store.mkdir(exist_ok=True)
    config = str(tmp_path / f'manager-config-{name}.json')
    proc = subprocess.Popen([sys.executable, str(launcher), 'runtime.cell.provider', '--config', config,
                             '--status', str(store / 'status.json'), '--phase', str(store / 'phase'),
                             '--poll-seconds', str(POLL_SECONDS), '--work-seconds', str(WORK_SECONDS)])
    deadline = time.monotonic() + 10
    while not (store / 'status.json').exists():
        assert time.monotonic() < deadline
        time.sleep(0.02)
    return proc, config, store


def proc_state(pid):
    try:
        return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[0]
    except FileNotFoundError:
        return None


@pytest.fixture
def harness(tmp_path):
    procs = []
    db = tmp_path / 'state/provider.sqlite'
    Store(tmp_path / 'journal-store', db, create=True, require_guard=False).close()
    proc, config, store = start_manager_process(tmp_path)
    procs.append(proc)
    state = {'manager': {'pid': proc.pid, 'config_path': config, 'short_idle': True,
                         'config': {'store_dir': str(store), 'db_path': str(db), 'lab_settlement_gate': False,
                                    'poll_seconds': POLL_SECONDS}}}
    restarts = []

    def status(site, boundaries, st=None):
        rec = (st or state)['manager']
        data = json.loads((Path(rec['config']['store_dir']) / 'status.json').read_text())
        p = next((p for p in procs if p.pid == rec['pid']), None)
        alive = p is not None and p.poll() is None
        return {'up': alive, 'fresh': alive, 'status': data, 'detail': f'pid {rec["pid"]}'}

    def start(site, boundaries, *, lab_settlement_gate=False, short_idle=False, measure=False):
        restarts.append({'lab_settlement_gate': lab_settlement_gate, 'short_idle': short_idle, 'measure': measure})
        new, new_config, new_store = start_manager_process(tmp_path, f'r{len(restarts)}')
        procs.append(new)
        state['manager'] = {'pid': new.pid, 'config_path': new_config, 'short_idle': short_idle,
                            'config': {'store_dir': str(new_store), 'db_path': str(db), 'poll_seconds': POLL_SECONDS}}
        return {**state['manager'], 'availability': {'action': 'already_recorded'}}

    site = SimpleNamespace(results_root=tmp_path / 'results')
    ctx = RunContext(site=site, params={}, outputs={'deal_id': '0x' + LEASE}, run_dir=tmp_path,
                     step_dir=tmp_path, boundaries={'jetson': LocalJetson()}, dry_run=False)
    actors = []
    with patch.object(services, 'load_state', lambda site: state), \
            patch.object(services, 'manager_status', status), patch.object(services, 'start_manager', start):
        yield SimpleNamespace(ctx=ctx, state=state, first=proc, store=store, restarts=restarts, db=db,
                              tmp=tmp_path, actors=actors, config=config)
    for p in procs + actors:
        if p.poll() is None:
            p.kill()
        p.wait()


def run_kill(h, point, *, prelude='', timeout=20, attempts=5):
    """Run the step's Jetson kill script directly, optionally with an injected prelude."""
    ident = json.loads(subprocess.check_output([sys.executable, '-c', mi._IDENTITY, str(h.first.pid), h.config],
                                               text=True))
    out = subprocess.run([sys.executable, '-c', prelude + '\n' + mi._KILL, str(h.first.pid), ident['start_ticks'],
                          h.config, point, str(h.store / 'status.json'), str(h.db),
                          LEASE if point == 'during_attestation' else '', str(timeout), str(POLL_SECONDS),
                          str(attempts)], capture_output=True, text=True, timeout=timeout + 30, check=True)
    return json.loads(out.stdout)


# ------------------------------------------------------------------ kill 1

def test_between_polls_kills_in_the_wait_and_restarts_only_the_manager_under_the_run_lock(harness):
    step = interrupt_manager('between_polls', trigger_timeout=20, restart_timeout=20)
    # The scenario's run holds the harness lock; the step must not need it.
    with runner.RunLock(harness.ctx.site):
        evidence = step.run(harness.ctx)
    assert harness.first.wait(timeout=5) == -signal.SIGKILL
    assert (harness.store / 'phase').read_text() == 'done'      # poll work finished, next not begun
    kill = evidence['kill']
    assert kill['killed'] and kill['gone'] and 0.25 <= kill['phase']['wait_left_s'] <= POLL_SECONDS
    intent = json.loads((harness.tmp / 'interrupt_manager_between_polls-intent.json').read_text())
    assert intent['pid'] == harness.first.pid and intent['start_ticks']
    assert harness.restarts == [{'lab_settlement_gate': False, 'short_idle': True, 'measure': False}]
    out = step.check(harness.ctx, evidence)
    assert out['interrupt_manager_between_polls_restarted_pid'] == evidence['restarted_pid']


def test_between_polls_restart_keeps_the_measurement_mode(harness):
    # N1: a measured manager is restarted measured, so post-restart transactions are recorded.
    harness.state['manager']['measure'] = True
    step = interrupt_manager('between_polls', trigger_timeout=20, restart_timeout=20)
    with runner.RunLock(harness.ctx.site):
        evidence = step.run(harness.ctx)
    assert evidence['kill']['killed']
    assert harness.restarts == [{'lab_settlement_gate': False, 'short_idle': True, 'measure': True}]


def test_between_polls_restart_measures_when_the_run_measures(harness):
    harness.ctx.measure = True
    step = interrupt_manager('between_polls', trigger_timeout=20, restart_timeout=20)
    with runner.RunLock(harness.ctx.site):
        step.run(harness.ctx)
    assert harness.restarts[-1]['measure'] is True


def _delay(once):
    """Deschedule the observer after it sees a new status write until the manager has begun its
    next poll (Codex's reproduction of 13 November, with real timestamps)."""
    return r'''
import pathlib, time
_real = pathlib.Path.read_text
_last, _done = [None], [False]
def _read(self, *a, **k):
    text = _real(self, *a, **k)
    if self.name == 'status.json':
        if _last[0] is not None and text != _last[0] and not (ONCE and _done[0]):
            _done[0] = True
            until = time.monotonic() + 10
            while _real(self.parent / 'phase') != 'poll':
                assert time.monotonic() < until
                time.sleep(0.005)
        _last[0] = text
    return text
pathlib.Path.read_text = _read
'''.replace('ONCE', 'True' if once else 'False')


def test_a_delayed_observer_is_refused_and_the_kill_lands_in_a_later_wait(harness):
    result = run_kill(harness, 'between_polls', prelude=_delay(once=True))
    assert len(result['refusals']) == 1 and 'next poll may have begun' in result['refusals'][0]
    assert result['killed'] and result['gone'] and result['phase']['wait_left_s'] >= 0.25
    assert harness.first.wait(timeout=5) == -signal.SIGKILL
    assert (harness.store / 'phase').read_text() == 'done'


def test_an_observer_that_is_always_late_kills_nothing_and_leaves_the_manager_running(harness):
    result = run_kill(harness, 'between_polls', prelude=_delay(once=False), attempts=3)
    assert result['killed'] is False and result['reason'] == 'phase not established'
    assert len(result['refusals']) == 3
    time.sleep(0.1)
    assert harness.first.poll() is None and proc_state(harness.first.pid) not in ('T', 't')
    with pytest.raises(StepFailed, match='not interrupted'):
        interrupt_manager('between_polls').check(None, {'kill': result})


def test_a_process_that_is_not_the_recorded_manager_is_never_signalled(harness):
    harness.state['manager']['config_path'] = '/other/manager-config.json'
    with pytest.raises(StepFailed, match='not the manager'):
        interrupt_manager('between_polls', trigger_timeout=5).run(harness.ctx)
    assert harness.first.poll() is None and harness.restarts == []
    assert not (harness.tmp / 'interrupt_manager_between_polls-intent.json').exists()


# ------------------------------------------------------------------ kill 2

def _append(db, step, kind, action='a1', evidence=None):
    with Store(db.parent.parent / 'journal-store', db, require_guard=False) as store:
        store.append(LEASE, action_id=action, step=step, kind=kind, input_digest='d', evidence=evidence or {})


def _work(h, action='a1'):
    work = h.store / 'leases' / LEASE / 'actors' / action
    (work / 'capture').mkdir(parents=True)
    return work


def _start_actor(h, work, code='import time; time.sleep(30)'):
    proc = subprocess.Popen([sys.executable, '-c', _LAUNCH, str(work / 'actor.identity'), sys.executable, '-c', code],
                            start_new_session=True)
    h.actors.append(proc)
    return proc


def test_attestation_kill_waits_for_the_actor_to_be_running_not_just_the_intent(harness):
    work = _work(harness)
    _append(harness.db, 'actor:opening_package', 'intent', evidence={'work': str(work), 'route': 'host'})
    started = []
    timer = threading.Timer(1.0, lambda: started.append(_start_actor(harness, work)))
    timer.start()
    began = time.monotonic()
    evidence = interrupt_manager('during_attestation', trigger_timeout=20, restart_timeout=20).run(harness.ctx)
    timer.join()
    assert time.monotonic() - began >= 1.0
    kill = evidence['kill']
    assert kill['killed'] and kill['phase']['action_id'] == 'a1' and kill['phase']['pgid'] == started[0].pid
    assert harness.first.wait(timeout=5) == -signal.SIGKILL
    assert started[0].poll() is None          # the actor outlives the manager, as on the Jetson
    out = interrupt_manager('during_attestation').check(harness.ctx, evidence)
    assert out['interrupted_attestation_action'] == 'a1'


@pytest.mark.parametrize('finish', ['exited', 'result_written'])
def test_an_attestation_that_already_finished_is_never_killed(harness, finish):
    work = _work(harness)
    _append(harness.db, 'actor:opening_package', 'intent', evidence={'work': str(work), 'route': 'host'})
    if finish == 'exited':
        _start_actor(harness, work, code='pass').wait()
    else:
        _start_actor(harness, work)
        deadline = time.monotonic() + 5
        while not (work / 'actor.identity').exists():
            assert time.monotonic() < deadline
            time.sleep(0.02)
        (work / 'result.json').write_text('{"ok": true, "sent": []}')
    result = run_kill(harness, 'during_attestation', timeout=3)
    assert result == {'killed': False, 'reason': 'trigger not reached before the timeout', 'refusals': []}
    assert harness.first.poll() is None and proc_state(harness.first.pid) not in ('T', 't')


def test_a_missed_attestation_window_kills_nothing_and_fails_the_check(harness):
    _append(harness.db, 'actor:opening_package', 'intent', evidence={'work': str(_work(harness))})
    _append(harness.db, 'actor:opening_package', 'result', evidence={'status': 'done'})
    # The package record itself (its projection needs a real package; the script reads only the row).
    record = json.dumps({'sequence': 3, 'action_id': 'a2', 'step': 'opening_package', 'kind': 'result',
                         'input_digest': 'd', 'evidence': {}}, sort_keys=True)
    with sqlite3.connect(harness.db) as conn:
        conn.execute('INSERT INTO journal VALUES (?,?,?,?,?,?,?,?)', (LEASE, 3, 'a2', 'opening_package', 'result', 'd',
                     record, hashlib.sha256(record.encode()).hexdigest()))
    step = interrupt_manager('during_attestation', trigger_timeout=10)
    evidence = step.run(harness.ctx)
    assert evidence['kill']['killed'] is False and 'recorded before' in evidence['kill']['reason']
    assert harness.first.poll() is None and harness.restarts == []
    with pytest.raises(StepFailed, match='not interrupted'):
        step.check(harness.ctx, evidence)


def test_retry_check_reads_journal_and_requires_one_failed_attempt_and_success(harness):
    _append(harness.db, 'actor:opening_package', 'intent', action='a1')
    _append(harness.db, 'actor:opening_package', 'result', action='a1',
            evidence={'status': 'failed_nothing_sent', 'sent': []})
    _append(harness.db, 'actor:opening_package', 'intent', action='a2')
    _append(harness.db, 'actor:opening_package', 'result', action='a2', evidence={'status': 'done', 'sent': []})
    _append(harness.db, 'opening_package', 'result', action='pkg',
            evidence={'issued': {'package': {'opening_request_hash': 'abc'}}})
    harness.ctx._outputs.update(interrupted_attestation_action='a1', opening_package={})
    step = retried_attestation()
    evidence = step.run(harness.ctx)
    assert step.check(harness.ctx, evidence) == {'attestation_attempts': 2}
    for modified in ({**evidence, 'intents': ['a1']}, {**evidence, 'packages': 0},
                     {**evidence, 'blocked': ['a1']}):
        with pytest.raises(StepFailed, match='retried exactly once'):
            step.check(harness.ctx, modified)


def test_retry_check_reads_actual_provider_opening_and_actor_journals(tmp_path, monkeypatch):
    """The provider writes the names and shapes that the harness must read."""
    from runtime.cell.provider.actors import ActorRunner
    from runtime.cell.provider.opening import issue_packages
    from runtime.cell.provider.test_opening import context

    db = tmp_path / 'state/provider.sqlite'
    cell = tmp_path / 'cell'
    with Store(cell / 'provider', db, create=True, require_guard=False) as store:
        store.set_intake_paused(False)
        ctx, message = context(tmp_path, store)
        package = ctx.actors.package
        runner = ActorRunner(store, None, require_trusted_release=False, release_dir=tmp_path / 'release', cell_run_dir=cell,
                             node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'socket')
        ctx.actors = runner
        attempts = []

        class Process:
            def __init__(self, args, **kwargs):
                self.spec = json.loads(Path(args[-1]).read_text())
                self.returncode = None
                attempts.append(self.spec)

            def wait(self, timeout=None):
                if self.returncode is None:
                    self.returncode = 1 if len(attempts) == 1 else 0
                    Path(self.spec['result_out']).write_text(json.dumps({'ok': self.returncode == 0, 'sent': []}))
                    if self.returncode == 0:
                        out = Path(self.spec['args'][self.spec['args'].index('--out') + 1])
                        out.write_text(json.dumps(package))
                        for name in ('opening-manifest.json', 'opening_attestation_evidence.hex',
                                     'opening_cell_commitment_statement.hex',
                                     'opening_cell_commitment_statement_signature.hex'):
                            (out.parent / name).write_text('test evidence')
                return self.returncode

        with monkeypatch.context() as fake:
            fake.setattr('runtime.cell.provider.actors.actor_command', lambda **kw: [str(kw['spec_path'])])
            fake.setattr('runtime.cell.provider.actors.subprocess.Popen', Process)
            fake.setattr(runner, '_stop_group', lambda *args: [])
            assert issue_packages(ctx, current_block=1)[0]['status'] == 'failed'
            assert issue_packages(ctx, current_block=2)[0]['status'] == 'issued'

        actor_intent = next(row for row in store.records(message['deal_id'])
                            if row['step'].startswith('actor:') and row['kind'] == 'intent')
        outputs = {'deal_id': message['deal_id'], 'interrupted_attestation_action': actor_intent['action_id'],
                   'opening_package': {}}
        harness_ctx = SimpleNamespace(site=object(), get=outputs.__getitem__, boundary=lambda _: LocalJetson())
        with patch.object(services, 'load_state', return_value={'manager': {'config': {'db_path': str(db)}}}):
            step = retried_attestation()
            assert step.perform(harness_ctx) == {'attestation_attempts': 2}


# ------------------------------------------------------------------ scenarios

def test_kill_scenarios_kill_two_ends_with_the_attempt_check():
    from lab.lease_acceptance.scenarios import FAULT_NAMES, NAMES, load
    assert not set(FAULT_NAMES) & set(NAMES)
    one, two = (load(name) for name in FAULT_NAMES)
    ids = [s.id for s in one.steps]
    assert ids.index('confirm_open') < ids.index('interrupt_manager_between_polls') < ids.index('run_operations')
    ids = [s.id for s in two.steps]
    assert ids[-4:] == ['post_opening_request', 'interrupt_manager_during_attestation', 'wait_opening_package',
                        'retried_attestation']
    assert one.dependency_problems() == [] and two.dependency_problems() == []

import json
import os
import sys
from pathlib import Path

import pytest

from runtime.cell.provider.actors import ActorRunner, actor_command
from runtime.cell.provider.interfaces import ActorEffect
from runtime.cell.provider.store import Store, digest


class Chain:
    def __init__(self, status='not_found'):
        self.status = status
        self.checked = []

    def transaction_status(self, tx):
        self.checked.append(tx)
        return self.status


@pytest.fixture
def setup(tmp_path):
    cell = tmp_path / 'cell'
    state = cell / 'work/aztec_runtime_state'
    state.mkdir(parents=True)
    store = Store(cell / 'provider')
    chain = Chain()
    runner = ActorRunner(store, chain, require_trusted_release=False, release_dir=tmp_path / 'release', cell_run_dir=cell,
                         node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker')
    yield runner, chain
    store.close()


def intent(runner, tmp_path, *, forward=None, effects=(), transactions=1):
    work = tmp_path / 'attempt'
    (work / 'capture').mkdir(parents=True)
    if forward is not None:
        (work / 'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash': forward}))
    return {'evidence': {'work': str(work), 'route': 'container', 'transactions': transactions,
                         'effects': [{'path': str(p), 'check': c} for p, c in effects]}}


def test_reconciliation_orders_liveness_before_capture(setup, tmp_path, monkeypatch):
    runner, chain = setup
    i = intent(runner, tmp_path, forward='0x' + 'a' * 64)
    monkeypatch.setattr(runner, '_stop_group', lambda *args: ['still alive'])
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])
    result = runner._reconcile(i, {})
    assert result.status == 'blocked'
    assert not chain.checked


def test_reconciliation_nothing_sent_and_chain_evidence(setup, tmp_path, monkeypatch):
    runner, chain = setup
    monkeypatch.setattr(runner, '_stop_group', lambda *args: [])
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])
    i = intent(runner, tmp_path)
    assert runner._reconcile(i, {}).status == 'failed_nothing_sent'
    tx = '0x' + 'a' * 64
    (tmp_path / 'attempt/capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash': tx}))
    assert runner._reconcile(i, {}).status == 'blocked'   # not found yet is not "never sent"
    chain.status = 'unknown'
    assert runner._reconcile(i, {}).status == 'blocked'
    chain.status = 'mined'
    output = tmp_path / 'output.json'
    i['evidence']['effects'] = [{'path': str(output), 'check': 'json_status:OPEN_ACCEPTED'}]
    assert runner._reconcile(i, {}).status == 'blocked'
    output.write_text('{"status":"OTHER"}')
    assert runner._reconcile(i, {}).status == 'blocked'
    output.write_text('{"status":"OPEN_ACCEPTED"}')
    result = runner._reconcile(i, {})
    assert result.status == 'done' and list(result.sent) == [tx] and str(output) in result.outputs


@pytest.mark.parametrize('lease_id', ['00', 'ab'])
def test_unfinished_intent_is_reconciled_before_rerun(setup, tmp_path, monkeypatch, lease_id):
    runner, chain = setup
    work = tmp_path / 'old'
    (work / 'capture').mkdir(parents=True)
    d = digest({'actor': 'x', 'args': [], 'route': 'container', 'transactions': 1, 'account': None, 'effects': [], 'anchor': None})
    runner.store.append(lease_id, action_id='01', step='actor:open', kind='intent', input_digest=d,
                        evidence={'work': str(work), 'route': 'container', 'transactions': 1, 'effects': []})
    runner.store.records(lease_id)
    monkeypatch.setattr(runner, '_stop_group', lambda *args: ['orphan remains'])
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])
    result = runner.run(lease_id, 'open', actor='x', args=[], route='container', transactions=1, account=None)
    assert result.status == 'blocked'
    assert [r['kind'] for r in runner.store.records(lease_id)] == ['intent', 'blocked']


def test_route_and_wallet_lock(setup, tmp_path):
    runner, _ = setup
    with pytest.raises(ValueError):
        runner.run('ab', 'x', actor='apps/cell/distributed_cell_opening_package.ts', args=[],
                   route='host', transactions=0, account={'alias': 'x'})
    with pytest.raises(ValueError):
        runner.run('ab', 'x', actor='arbitrary', args=[], route='host', transactions=0, account=None)
    kwargs = dict(aztec_dir='/release/aztec', wrapper='/release/aztec/scripts/actor_runtime',
                  spec_path='/cell/spec', node_url='http://node', container=True)
    assert '--wallet-lock' not in actor_command(**kwargs)
    command = actor_command(**kwargs, wallet_lock='/cell/state/.wallet.lock')
    assert command[command.index('--wallet-lock') + 1] == '/cell/state/.wallet.lock'
    assert command.count('--wallet-lock') == 1


def test_intent_result_and_timeout_kills_group_and_container(setup, monkeypatch):
    runner, _ = setup
    calls = []
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command',
                        lambda **kw: [sys.executable, '-c', 'import time; time.sleep(30)'])
    monkeypatch.setattr(runner, '_stop_containers', lambda spec, env: calls.append(str(spec)) or [])
    result = runner.run('ab', 'sleep', actor='x', args=[], route='container', transactions=0,
                        account=None, timeout=.2)
    assert result.status == 'failed_nothing_sent'
    assert calls and calls[0].endswith('/actor-spec.json')
    records = runner.store.records('ab')
    assert [r['kind'] for r in records] == ['intent', 'result']
    identity = json.loads((Path(records[0]['evidence']['work']) / 'actor.identity').read_text())
    with pytest.raises(ProcessLookupError):
        os.killpg(identity['pgid'], 0)


def test_success_journals_effects_and_reuses_record(setup, tmp_path, monkeypatch):
    runner, _ = setup
    output = tmp_path / 'result-effect'
    script = ('import json,sys; p=sys.argv[1]; out=sys.argv[2]; '
              's=json.load(open(p)); open(out,"w").write("evidence"); '
              'json.dump({"ok":True,"sent":[]},open(s["result_out"],"w"))')
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command',
                        lambda **kw: [sys.executable, '-c', script, str(kw['spec_path']), str(output)])
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])
    kwargs = dict(actor='read', args=[], route='container', transactions=0, account=None,
                  effects=[ActorEffect(str(output))])
    result = runner.run('ab', 'read', **kwargs)
    assert result.status == 'done' and result.outputs[str(output)]
    assert [r['kind'] for r in runner.store.records('ab')] == ['intent', 'result']
    assert runner.run('ab', 'read', **kwargs).status == 'done'
    assert len(runner.store.records('ab')) == 2
    output.write_text('changed')
    assert runner.run('ab', 'read', **kwargs).status == 'blocked'


def test_preexisting_unchanged_effect_cannot_prove_completion(setup, tmp_path, monkeypatch):
    runner, chain = setup
    monkeypatch.setattr(runner, '_stop_group', lambda *args: [])
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])
    chain.status = 'mined'
    output = tmp_path / 'existing'
    output.write_text('old')
    i = intent(runner, tmp_path, forward='0x' + 'a' * 64, effects=[(output, 'exists')])
    import hashlib
    i['evidence']['effects_before'] = {str(output): hashlib.sha256(b'old').hexdigest()}
    assert runner._reconcile(i, {}).status == 'blocked'


def test_publishes_staged_transaction_outputs_and_private_state_after_shutdown(setup, tmp_path, monkeypatch):
    runner, chain = setup
    chain.status = 'mined'
    output = runner.store.lease_dir('ab') / 'released.json'
    private = tmp_path / 'private-state.json'
    private.write_text('{"epoch": 1}')
    script = '''
import json, sys
from pathlib import Path

spec = json.loads(Path(sys.argv[1]).read_text())
outputs = {flag: Path(path) for flag, path in spec['staged_outputs'].items()}
assert json.loads(outputs['--private-state'].read_text()) == {'epoch': 1}
outputs['--private-state'].write_text('{"epoch": 2}')
outputs['--out'].write_text('{"status": "RELEASED"}')
tx = '0x' + 'a' * 64
(Path(spec['capture_dir']) / 'tx-01-forward-1.json').write_text(json.dumps({'tx_hash': tx}))
Path(spec['result_out']).write_text(json.dumps({'ok': True, 'sent': [tx]}))
'''
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command',
                        lambda **kw: [sys.executable, '-c', script, str(kw['spec_path'])])
    stopped = []

    def stop_container(*_):
        assert not output.exists()
        assert json.loads(private.read_text()) == {'epoch': 1}
        stopped.append(True)
        return []

    monkeypatch.setattr(runner, '_stop_containers', stop_container)
    args = ['--out', str(output), '--private-state', str(private)]
    result = runner.run('ab', 'release', actor='x', args=args, route='container', transactions=1,
                        account=None, effects=[ActorEffect(str(output)), ActorEffect(str(private))])
    assert result.status == 'done'
    assert stopped
    assert json.loads(output.read_text()) == {'status': 'RELEASED'}
    assert json.loads(private.read_text()) == {'epoch': 2}
    assert private.stat().st_mode & 0o777 == 0o600
    intent, _ = runner.store.records('ab')
    work = Path(intent['evidence']['work'])
    assert json.loads((work / 'actor-spec.json').read_text())['args'] == args
    assert not list(work.glob('staged-*.json'))


def test_interrupted_host_attestation_blocks_even_without_forward(setup, tmp_path, monkeypatch):
    runner, _ = setup
    monkeypatch.setattr(runner, '_stop_group', lambda *args: [])
    i = intent(runner, tmp_path, transactions=0)
    i['evidence']['route'] = 'host'
    assert runner._reconcile(i, {}).status == 'blocked'


def test_container_cleanup_finds_kills_and_confirms(setup, tmp_path):
    runner, _ = setup
    spec = '/cell/attempt/actor-spec.json'
    state = tmp_path / 'state'
    state.write_text('alive')
    docker = tmp_path / 'docker'
    docker.write_text('''#!/usr/bin/python3
import os,sys
p=os.environ['FAKE_STATE']
if sys.argv[1] == 'ps':
 print('123456789abc' if open(p).read() == 'alive' else '')
elif sys.argv[1] == 'inspect':
 print('123456789abc ["/cell/attempt/actor-spec.json"]')
elif sys.argv[1] == 'kill':
 open(p,'w').write('gone')
''')
    docker.chmod(0o755)
    env = {'PATH': str(tmp_path), 'FAKE_STATE': str(state)}
    assert runner._stop_containers(spec, env) == []
    assert state.read_text() == 'gone'


@pytest.mark.parametrize('orphan_lease', ['00', 'ab'])
def test_orphan_from_other_lease_blocks_new_actor(setup, tmp_path, monkeypatch, orphan_lease):
    runner, _ = setup
    work = tmp_path / 'orphan'
    (work / 'capture').mkdir(parents=True)
    runner.store.append(orphan_lease, action_id='01', step='actor:old', kind='intent', input_digest='d',
                        evidence={'work': str(work), 'route': 'container', 'actor_runner': True})
    runner.store.records(orphan_lease)
    monkeypatch.setattr(runner, '_stop_group', lambda *args: ['orphan remains'])
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])
    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen',
                        lambda *args, **kwargs: pytest.fail('started another actor'))
    result = runner.run('cd', 'new', actor='x', args=[], route='container', transactions=0, account=None)
    assert result.status == 'blocked'
    assert not runner.store.records('cd')


def test_configurable_wallet_state_must_be_inside_mounted_root(setup, tmp_path):
    existing, chain = setup
    state = existing.cell_root / 'separate-wallet'
    runner = ActorRunner(existing.store, chain, require_trusted_release=False, release_dir=existing.release, cell_run_dir=existing.cell_root,
                         node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker',
                         wallet_state_dir=state)
    assert runner._environment('ab')['AZTEC_TSX_WORKDIR'] == str(state)
    assert 'AZTEC_TSX_WORKDIR' not in runner._environment('ab', 'host')
    with pytest.raises(ValueError):
        ActorRunner(existing.store, chain, require_trusted_release=False, release_dir=existing.release, cell_run_dir=existing.cell_root,
                    node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker',
                    wallet_state_dir=tmp_path / 'outside')


def test_transaction_reconciliation_runs_read_actor_without_overlap(setup, tmp_path, monkeypatch):
    runner, _ = setup
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])
    tx = '0x' + 'a' * 64
    main_out, read_out = tmp_path / 'main-out', tmp_path / 'read-out'
    script = '''import json,sys
s=json.load(open(sys.argv[1]))
if s['actor']=='transaction':
 json.dump({'tx_hash':'0x'+'a'*64},open(s['capture_dir']+'/tx-01-forward-1.json','w'))
 open(s['args'][0],'w').write('effect')
else:
 open(s['args'][0],'w').write('mined')
json.dump({'ok':True,'sent':(['0x'+'a'*64] if s['transactions'] else [])},open(s['result_out'],'w'))
'''
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command',
                        lambda **kw: [sys.executable, '-c', script, str(kw['spec_path'])])
    class ReadChain:
        def transaction_status(self, value):
            assert value == tx
            read = runner.run('cd', 'read', actor='read', args=[str(read_out)], route='container',
                              transactions=0, account=None, effects=[ActorEffect(str(read_out))])
            assert read.status == 'done'
            return read_out.read_text()
    runner.chain = ReadChain()
    result = runner.run('ab', 'transaction', actor='transaction', args=[str(main_out)], route='container',
                        transactions=1, account=None, effects=[ActorEffect(str(main_out))])
    assert result.status == 'done' and list(result.sent) == [tx]


def _fake_launch(monkeypatch, runner, *, returncode, write, times_out=False):
    """Replace the actor process: ``write(spec)`` plays the actor's file writes."""
    launches = []
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command', lambda **kw: [str(kw['spec_path'])])
    monkeypatch.setattr(runner, '_stop_group', lambda *a: [])
    monkeypatch.setattr(runner, '_stop_containers', lambda *a: [])

    class Process:
        pid = 1

        def __init__(self, args, **kwargs):
            launches.append(args)
            self.returncode = None
            write(json.loads(Path(args[-1]).read_text()))

        def wait(self, timeout=None):
            if times_out:
                import subprocess
                raise subprocess.TimeoutExpired('actor', timeout)
            self.returncode = returncode
            return returncode

    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen', Process)
    return launches


def test_captured_transaction_not_found_stays_unresolved_until_mined(setup, tmp_path, monkeypatch):
    """Not found yet is not "never sent": no new attempt; later reconciliation completes it."""
    runner, chain = setup
    tx, out = '0x' + 'b' * 64, tmp_path / 'open.json'

    def write(spec):
        (Path(spec['capture_dir']) / 'tx-01-forward-1.json').write_text(json.dumps({'tx_hash': tx}))
        out.write_text('{"status":"OPEN_ACCEPTED"}')
        Path(spec['result_out']).write_text(json.dumps({'ok': True, 'sent': [tx]}))
    launches = _fake_launch(monkeypatch, runner, returncode=0, write=write)
    run = lambda: runner.run('ab', 'accept_open', actor='apps/cell/distributed_cell_accept_open.ts', args=[],
                             route='container', transactions=1, account=None,
                             effects=[ActorEffect(str(out), 'json_status:OPEN_ACCEPTED')])
    chain.status = 'not_found'
    assert run().status == 'blocked'
    assert run().status == 'blocked'
    chain.status = 'mined'
    result = run()
    assert result.status == 'done' and list(result.sent) == [tx]
    assert len(launches) == 1


def test_host_actor_that_exits_with_a_failure_is_retryable(setup, monkeypatch):
    runner, _ = setup
    write = lambda spec: Path(spec['result_out']).write_text(json.dumps({'ok': False, 'sent': []}))
    launches = _fake_launch(monkeypatch, runner, returncode=1, write=write)
    run = lambda: runner.run('ab', 'opening_package', actor='apps/cell/distributed_cell_opening_package.ts',
                             args=[], route='host', transactions=0, account=None)
    assert run().status == 'failed_nothing_sent'
    assert run().status == 'failed_nothing_sent'
    assert len(launches) == 2


def test_host_actor_killed_by_the_timeout_stays_blocked(setup, monkeypatch):
    runner, _ = setup
    launches = _fake_launch(monkeypatch, runner, returncode=None, write=lambda spec: None, times_out=True)
    run = lambda: runner.run('ab', 'opening_package', actor='apps/cell/distributed_cell_opening_package.ts',
                             args=[], route='host', transactions=0, account=None, timeout=.1)
    assert run().status == 'blocked'
    assert run().status == 'blocked'
    assert len(launches) == 1


def test_one_journal_snapshot_per_actor_launch(setup, tmp_path, monkeypatch):
    runner, _ = setup
    runner.store.append('ab', action_id='99', step='actor:old', kind='result', input_digest='d', evidence={})
    taken = []
    original = runner.store.journal_snapshot

    def counted():
        taken.append(1)
        return original()

    monkeypatch.setattr(runner.store, 'journal_snapshot', counted)
    monkeypatch.setattr(runner, '_stop_group', lambda *args: [])
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])

    class Done:
        returncode = 0

        def __init__(self, *args, **kwargs):
            pass

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen', Done)
    runner.run('00', 'chain-new', actor='x', args=[], route='container', transactions=0, account=None)
    assert taken == [1]


def test_measured_actor_carries_lease_separately_from_its_attempt(setup, monkeypatch):
    """B3: the lease is its own field and each journalled action has its own label;
    the actor creates a fresh invocation ID per send, so a repeated action never
    collides with an earlier record."""
    runner, _ = setup
    monkeypatch.delenv('TX_MEASUREMENT', raising=False)
    env = runner._environment('ab')
    assert env['RUN_ID'] == 'ab' and env['TX_MEASUREMENT_LEASE_ID'] == 'ab'
    monkeypatch.setenv('TX_MEASUREMENT', '1')
    launches = []

    def popen(argv, **kwargs):
        if argv[1:2] == ['-c']:  # the actor launcher, not a docker inspection
            launches.append(dict(kwargs['env']))
        raise OSError('not launched in this test')

    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen', popen)
    runner.run('ab', 'measured_step', actor='x', args=[], route='container', transactions=0, account=None)
    (launch,) = launches
    lease, step, action = launch['TX_MEASUREMENT_ATTEMPT_ID'].split('/')
    assert (lease, step, len(action)) == ('ab', 'measured_step', 32)
    assert launch['TX_MEASUREMENT_LEASE_ID'] == 'ab'
    (intent,) = [r for r in runner.store.records('ab') if r['kind'] == 'intent']
    assert intent['action_id'] == action
    work = Path(intent['evidence']['work'])
    assert launch['AZTEC_TSX_EXTERNAL_ROOT'] == str(runner.cell_root)
    assert launch['AZTEC_TSX_ACTION_DIR'] == str(work)
    assert launch['TX_MEASUREMENT_OUT'] == str(work / 'tx_measurements.d')


def test_unmeasured_actor_gets_no_attempt_label(setup, monkeypatch):
    runner, _ = setup
    monkeypatch.delenv('TX_MEASUREMENT', raising=False)
    seen = []
    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen',
                        lambda *a, **k: seen.append(k['env']) or (_ for _ in ()).throw(OSError('stop')))
    runner.run('ab', 'step', actor='x', args=[], route='container', transactions=0, account=None)
    assert 'TX_MEASUREMENT_ATTEMPT_ID' not in seen[0]

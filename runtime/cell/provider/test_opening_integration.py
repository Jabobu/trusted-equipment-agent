"""Opening polls through the actual journalled runner, with no real actors."""
import json
from pathlib import Path

import pytest

from runtime.cell.provider.opening import issue_packages
from runtime.cell.provider.test_actors import setup as actor_setup
from runtime.cell.provider.test_opening import context, next_request_and_package


class ManagerCrash(BaseException):
    pass


def test_interrupted_host_attestation_retries_same_request(actor_setup, tmp_path, monkeypatch):
    runner, _ = actor_setup
    ctx, message = context(tmp_path, runner.store)
    package = ctx.actors.package
    ctx.actors = runner
    runner.tee_helper = ctx.config['tee_helper']
    launches = []
    monkeypatch.setattr('runtime.cell.provider.ta_state.ta_state', lambda helper: 'idle')
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command', lambda **kw: [str(kw['spec_path'])])
    monkeypatch.setattr(runner, '_stop_group', lambda *args: [])

    class Process:
        pid, returncode = 1, 0
        def __init__(self, args, **kwargs):
            spec = json.loads(Path(args[-1]).read_text())
            launches.append(spec['args'])
            if len(launches) == 1:
                raise ManagerCrash()
            directory = Path(spec['args'][spec['args'].index('--out-dir') + 1])
            (directory / 'OpeningPackage.json').write_text(json.dumps(package))
            for name in ('opening-manifest.json', 'opening_attestation_evidence.hex',
                         'opening_cell_commitment_statement.hex',
                         'opening_cell_commitment_statement_signature.hex'):
                (directory / name).write_text('effect')
            Path(spec['result_out']).write_text(json.dumps({'ok': True, 'sent': []}))
        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen', Process)
    with pytest.raises(ManagerCrash):
        issue_packages(ctx, current_block=1)
    assert issue_packages(ctx, current_block=2)[0]['status'] == 'failed'
    assert issue_packages(ctx, current_block=3)[0]['status'] == 'issued'
    assert launches[0] == launches[1]
    records = [r for r in runner.store.records(message['deal_id'])
               if r['step'] == 'actor:opening_package']
    assert [r['kind'] for r in records] == ['intent', 'result', 'intent', 'result']
    assert records[1]['evidence']['status'] == 'failed_nothing_sent'


def test_blocked_orphan_is_reconciled_each_poll_without_relaunch(actor_setup, tmp_path, monkeypatch):
    runner, _ = actor_setup
    ctx, message = context(tmp_path, runner.store)
    package = ctx.actors.package
    ctx.actors = runner
    launches, checks = [], []
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command', lambda **kw: ['fake'])

    def crash(*args, **kwargs):
        launches.append(args)
        raise ManagerCrash()

    def alive(*args):
        checks.append(args)
        return ['orphan remains']

    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen', crash)
    monkeypatch.setattr(runner, '_stop_group', alive)
    with pytest.raises(ManagerCrash):
        issue_packages(ctx, current_block=1)
    assert issue_packages(ctx, current_block=2)[0]['status'] == 'blocked'
    assert issue_packages(ctx, current_block=3)[0]['status'] == 'blocked'
    next_request, _ = next_request_and_package(message, package)
    ctx.messages.messages = [next_request]
    outcomes = issue_packages(ctx, current_block=4)
    assert outcomes[0]['status'] == 'refused'
    assert 'outstanding' in outcomes[0]['reason']
    assert len(launches) == 1 and len(checks) == 3
    records = [r for r in runner.store.records(message['deal_id'])
               if r['step'] == 'actor:opening_package']
    assert [r['kind'] for r in records] == ['intent', 'blocked', 'blocked', 'blocked']


def test_three_runner_failures_refuse_further_launches(actor_setup, tmp_path, monkeypatch):
    runner, chain = actor_setup
    ctx, message = context(tmp_path, runner.store)
    ctx.actors = runner
    launches = []
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command',
                        lambda **kw: [str(kw['spec_path'])])
    monkeypatch.setattr(runner, '_stop_group', lambda *a: [])

    class Process:
        pid = 1
        returncode = 1
        def __init__(self, args, **kwargs):
            launches.append(args)
            spec = json.loads(Path(args[-1]).read_text())
            # The attestation exits by itself with a failure record and sends
            # nothing (for example the TA lock timing out): retryable.
            Path(spec['result_out']).write_text(json.dumps({'ok': False, 'sent': []}))
        def wait(self, timeout=None):
            return self.returncode

    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen', Process)
    assert [issue_packages(ctx, current_block=n)[0]['status'] for n in (1, 2, 3)] == [
        'failed', 'failed', 'refused']
    ctx.messages.messages = [message]
    assert issue_packages(ctx, current_block=4)[0]['status'] == 'refused'
    assert len(launches) == 3
    assert chain.checked == []
    records = [r for r in runner.store.records(message['deal_id'])
               if r['step'] == 'actor:opening_package']
    assert [r['evidence']['status'] for r in records if r['kind'] == 'result'] == [
        'failed_nothing_sent'] * 3


def test_completed_package_recorded_once(actor_setup, tmp_path, monkeypatch):
    runner, _ = actor_setup
    ctx, message = context(tmp_path, runner.store)
    package = ctx.actors.package
    ctx.actors = runner
    launches = []
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command',
                        lambda **kw: [str(kw['spec_path'])])
    monkeypatch.setattr(runner, '_stop_group', lambda *a: [])

    class Process:
        pid = 1
        returncode = 0
        def __init__(self, args, **kwargs):
            launches.append(args)
            spec = json.loads(Path(args[-1]).read_text())
            args = spec['args']
            directory = Path(args[args.index('--out-dir') + 1])
            (directory / 'OpeningPackage.json').write_text(json.dumps(package))
            for name in ('opening-manifest.json', 'opening_attestation_evidence.hex',
                         'opening_cell_commitment_statement.hex',
                         'opening_cell_commitment_statement_signature.hex'):
                (directory / name).write_text('effect')
            Path(spec['result_out']).write_text(json.dumps({'ok': True, 'sent': []}))
        def wait(self, timeout=None):
            return self.returncode

    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen', Process)
    append = runner.store.append
    interrupted = []

    def fail_domain_once(lease_id, **record):
        if record['step'] == 'opening_package' and not interrupted:
            interrupted.append(True)
            raise OSError('interrupted before package record')
        return append(lease_id, **record)

    monkeypatch.setattr(runner.store, 'append', fail_domain_once)
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'blocked'
    assert issue_packages(ctx, current_block=2)[0]['status'] == 'issued'
    ctx.messages.messages = [message]
    assert issue_packages(ctx, current_block=3)[0]['status'] == 'issued'
    records = runner.store.records(message['deal_id'])
    assert len(launches) == 1
    assert len([r for r in records if r['step'] == 'opening_package' and r['kind'] == 'result']) == 1
    assert [r['kind'] for r in records if r['step'] == 'actor:opening_package'] == ['intent', 'result']

@pytest.mark.parametrize('state', ['active', 'unknown'])
def test_interrupted_attestation_blocks_when_ta_not_idle(actor_setup, tmp_path, monkeypatch, state):
    runner, _ = actor_setup
    ctx, message = context(tmp_path, runner.store)
    ctx.actors = runner
    runner.tee_helper = ctx.config['tee_helper']
    monkeypatch.setattr('runtime.cell.provider.ta_state.ta_state', lambda helper: state)
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command', lambda **kw: ['fake'])
    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen',
                        lambda *args, **kwargs: (_ for _ in ()).throw(ManagerCrash()))
    monkeypatch.setattr(runner, '_stop_group', lambda *args: [])
    with pytest.raises(ManagerCrash):
        issue_packages(ctx, current_block=1)
    assert issue_packages(ctx, current_block=2)[0]['status'] == 'blocked'
    records = [r for r in runner.store.records(message['deal_id']) if r['step'] == 'actor:opening_package']
    assert [r['kind'] for r in records] == ['intent', 'blocked']

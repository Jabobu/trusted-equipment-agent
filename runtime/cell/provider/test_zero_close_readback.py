"""Zero-work close recovery never repeats a mined transaction."""
import hashlib
import json
from pathlib import Path

import pytest

from runtime.cell.provider.actors import ActorRunner
from runtime.cell.provider.interfaces import ActorEffect, ActorResult
from runtime.cell.provider.store import Store, digest

LEASE = 'ab' * 32
CHANNEL = '0x' + '12' * 32
TX = '0x' + '34' * 32
ANCHOR = '0x' + '56' * 32


class Chain:
    status = 'mined'
    def transaction_status(self, tx):
        assert tx == TX
        return self.status


@pytest.fixture
def lab(tmp_path, monkeypatch):
    cell = tmp_path / 'cell'
    (cell / 'work/aztec_runtime_state').mkdir(parents=True)
    store = Store(cell / 'provider')
    runner = ActorRunner(store, Chain(), require_trusted_release=False, release_dir=tmp_path / 'release', cell_run_dir=cell,
                         node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker')
    monkeypatch.setattr(runner, '_stop_group', lambda *a: [])
    monkeypatch.setattr(runner, '_stop_containers', lambda *a: [])
    root = store.lease_dir(LEASE)
    (root / 'settlement').mkdir()
    manifest = root / 'manifest.open.json'
    manifest.write_text(json.dumps({'schema_version': 'distributed_deployment_manifest_v1',
        'status': 'OPEN_ACCEPTED', 'run': {'deal_id_hex': LEASE}, 'deployed': {'channel_address': CHANNEL[2:]},
        'parties': {'cell_address': '0x' + 'ab' * 32}}))
    store.append(LEASE, action_id='open', step='actor:accept_open', kind='result', input_digest='1' * 64,
                 evidence={'status': 'done', 'outputs': {str(manifest): hashlib.sha256(manifest.read_bytes()).hexdigest()}})
    out = root / 'settlement/close.json'
    args = ['--manifest', str(manifest), '--actor-role', 'cell', '--wallet-alias', 'cell', '--out', str(out)]
    actor = 'apps/client/distributed_client_zero_work_close.ts'
    effects = [{'path': str(out), 'check': 'exists'}]
    account = {'alias': 'cell'}
    key = digest({'actor': actor, 'args': args, 'route': 'container', 'transactions': 1,
                  'account': account, 'effects': effects, 'anchor': None})
    work = root / 'actors/0123'
    (work / 'capture').mkdir(parents=True)
    (work / 'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash': TX}))
    (work / 'actor-spec.json').write_text(json.dumps({'actor': actor, 'args': args, 'transactions': 1,
                                                       'account': account, 'anchor': None}))
    store.append(LEASE, action_id='0123', step='actor:settlement_zero_close', kind='intent', input_digest=key,
                 evidence={'work': str(work), 'route': 'container', 'transactions': 1,
                           'effects': effects, 'effects_before': {str(out): None}})
    kwargs = {'actor': actor, 'args': args, 'route': 'container', 'transactions': 1,
              'account': account, 'effects': [ActorEffect(str(out))]}
    yield runner, out, kwargs
    store.close()


def install_probe(runner, monkeypatch, *, bad=None):
    run = runner.run
    calls = []
    def wrapper(lease, step, **kw):
        if not step.startswith('zero_close_readback_'):
            return run(lease, step, **kw)
        calls.append(kw)
        assert kw['transactions'] == 0
        assert kw['args'][-3:] == ['--readback-zero-close', '--expected-zero-close-tx-hash', TX]
        read = {'tx_hash': TX, 'status': '2', 'settled_sequence': '0',
                'latest_receipt_hash': ANCHOR, 'final_receipt_hash': ANCHOR}
        if bad == 'sequence': read['settled_sequence'] = '1'
        if bad == 'anchor': read['final_receipt_hash'] = '0x' + '11' * 32
        value = {'status': 'ZERO_WORK_CLOSE_PENDING', 'zero_work_close': {'tx_hash': TX,
                 'channel_address': CHANNEL, 'preflight': None, 'readback': read}}
        if bad == 'preflight': value['zero_work_close']['preflight'] = {'status': 'OPEN'}
        path = Path(kw['effects'][0].path)
        path.write_text(json.dumps(value))
        if not any(r['step'] == 'actor:' + step and r['kind'] == 'result' for r in runner.store.records(lease)):
            runner.store.append(lease, action_id='probe', step='actor:' + step, kind='intent', input_digest='f' * 64, evidence={})
            runner.store.append(lease, action_id='probe', step='actor:' + step, kind='result', input_digest='f' * 64,
                                evidence={'status': 'done', 'outputs': {str(path): hashlib.sha256(path.read_bytes()).hexdigest()}})
        return ActorResult('done', outputs={str(path): hashlib.sha256(path.read_bytes()).hexdigest()})
    monkeypatch.setattr(runner, 'run', wrapper)
    return calls


def test_mined_zero_close_resolves_with_truthful_readback(lab, monkeypatch):
    runner, out, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    result = runner.run(LEASE, 'settlement_zero_close', **kwargs)
    assert result.status == 'done' and result.sent == [TX]
    assert json.loads(out.read_text())['zero_work_close']['preflight'] is None
    assert runner.store.records(LEASE)[-1]['kind'] == 'resolved'
    assert runner.run(LEASE, 'settlement_zero_close', **kwargs).status == 'done'
    assert len(calls) == 1


@pytest.mark.parametrize('bad', ['sequence', 'anchor', 'preflight'])
def test_zero_close_refuses_inconsistent_readback(lab, monkeypatch, bad):
    runner, out, kwargs = lab
    install_probe(runner, monkeypatch, bad=bad)
    assert runner.run(LEASE, 'settlement_zero_close', **kwargs).status == 'blocked'
    assert not out.exists()


def test_zero_close_retries_after_crash_after_publication(lab, monkeypatch):
    runner, out, kwargs = lab
    install_probe(runner, monkeypatch)
    replace = runner.store._replace
    crashed = False
    def interrupted(path, value):
        nonlocal crashed
        replace(path, value)
        if not crashed:
            crashed = True
            raise OSError('crash')
    monkeypatch.setattr(runner.store, '_replace', interrupted)
    assert runner.run(LEASE, 'settlement_zero_close', **kwargs).status == 'blocked'
    assert out.exists()
    assert runner.run(LEASE, 'settlement_zero_close', **kwargs).status == 'done'


@pytest.mark.parametrize('bad', ['partial', 'wrong_hash'])
def test_bad_original_zero_close_output_stays_blocked(lab, monkeypatch, bad):
    runner, out, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    value = {'status': 'ZERO_WORK_CLOSE_PENDING', 'zero_work_close': {'tx_hash': TX,
        'preflight': {'status': '1', 'latest_receipt_hash': ANCHOR}, 'postconditions': {'status': '2',
        'settled_sequence': '0', 'latest_receipt_hash': ANCHOR, 'final_receipt_hash': ANCHOR}}}
    if bad == 'wrong_hash': value['zero_work_close']['tx_hash'] = '0x' + '00' * 32
    contents = '{' if bad == 'partial' else json.dumps(value)
    out.write_text(contents)
    assert runner.run(LEASE, 'settlement_zero_close', **kwargs).status == 'blocked'
    assert not calls and out.read_text() == contents


def test_valid_existing_original_zero_close_keeps_normal_path(lab, monkeypatch):
    runner, out, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    manifest = json.loads(Path(kwargs['args'][kwargs['args'].index('--manifest') + 1]).read_text())
    manifest.update(status='ZERO_WORK_CLOSE_PENDING', zero_work_close={
        'schema_version': 'distributed_zero_work_close_v0', 'method': 'zero_work_close',
        'tx_hash': TX, 'channel_address': CHANNEL,
        'actor': {'protocol_role': 'cell', 'wallet_alias': 'cell', 'caller_address': '0x' + 'ab' * 32},
        'preflight': {'status': '1', 'latest_receipt_hash': ANCHOR, 'challenge_window': '3'},
        'postconditions': {'status': '2', 'settled_sequence': '0', 'latest_receipt_hash': ANCHOR,
            'final_receipt_hash': ANCHOR, 'challenge_window': '3'},
        'finalize_guidance': {'finalize_claimed_settled_sequence': '0'},
        'class_instance_verification': {'channel': {}, 'registry': {}}},
        aztec_transactions=[{'label': 'zero_work_close', 'tx_hash': TX, 'execution_result': 'success', 'block_number': '41'}])
    out.write_text(json.dumps(manifest))
    assert runner.run(LEASE, 'settlement_zero_close', **kwargs).status == 'done'
    assert runner.store.records(LEASE)[-1]['kind'] == 'result' and not calls


def test_existing_zero_close_for_another_channel_stays_blocked(lab, monkeypatch):
    # Format-normalized comparison still rejects a different channel.
    runner, out, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    manifest = json.loads(Path(kwargs['args'][kwargs['args'].index('--manifest') + 1]).read_text())
    manifest.update(status='ZERO_WORK_CLOSE_PENDING', zero_work_close={
        'schema_version': 'distributed_zero_work_close_v0', 'method': 'zero_work_close',
        'tx_hash': TX, 'channel_address': '0x' + '13' * 32,
        'actor': {'protocol_role': 'cell', 'wallet_alias': 'cell', 'caller_address': '0x' + 'ab' * 32},
        'preflight': {'status': '1', 'latest_receipt_hash': ANCHOR, 'challenge_window': '3'},
        'postconditions': {'status': '2', 'settled_sequence': '0', 'latest_receipt_hash': ANCHOR,
            'final_receipt_hash': ANCHOR, 'challenge_window': '3'},
        'finalize_guidance': {'finalize_claimed_settled_sequence': '0'},
        'class_instance_verification': {'channel': {}, 'registry': {}}},
        aztec_transactions=[{'label': 'zero_work_close', 'tx_hash': TX, 'execution_result': 'success', 'block_number': '41'}])
    out.write_text(json.dumps(manifest))
    assert runner.run(LEASE, 'settlement_zero_close', **kwargs).status == 'blocked'
    assert not calls

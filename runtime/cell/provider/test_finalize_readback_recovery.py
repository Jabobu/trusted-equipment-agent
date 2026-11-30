"""Mined finalize recovery requires the journaled pre-send state."""
import hashlib
import json
from pathlib import Path

import pytest

from runtime.cell.provider.actors import ActorRunner
from runtime.cell.provider.interfaces import ActorEffect, ActorResult
from runtime.cell.provider.store import Store, digest

LEASE = 'ab' * 32
CHANNEL = '0x' + 'cd' * 32
TX = '0x' + '12' * 32
FINAL = '0x' + '23' * 32
ANCHOR = '0x' + '34' * 32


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
    monkeypatch.setattr(runner, '_stop_group', lambda *args: [])
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])
    lease = LEASE
    root = store.lease_dir(lease)
    (root / 'settlement').mkdir()
    manifest = root / 'manifest.open.json'
    manifest.write_text(json.dumps({'status': 'OPEN_ACCEPTED', 'run': {'deal_id_hex': lease},
        'deployed': {'channel_address': CHANNEL[2:]}}))
    store.append(lease, action_id='open', step='actor:accept_open', kind='result', input_digest='1' * 64,
                 evidence={'status': 'done', 'outputs': {str(manifest): hashlib.sha256(manifest.read_bytes()).hexdigest()}})
    output = root / 'settlement/finalized.json'
    work = root / 'actors/finalize'
    (work / 'capture').mkdir(parents=True)
    (work / 'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash': TX}))
    actor = 'apps/client/distributed_client_close_finalize.ts'
    args = ['--manifest', str(manifest), '--actor-role', 'cell', '--wallet-alias', 'cell',
            '--finalize-only', '--out', str(output)]
    account = {'alias': 'cell'}
    effects = [{'path': str(output), 'check': 'exists'}]
    key = digest({'actor': actor, 'args': args, 'route': 'container', 'transactions': 1,
                  'account': account, 'effects': effects, 'anchor': None})
    (work / 'actor-spec.json').write_text(json.dumps({'actor': actor, 'args': args,
                                                      'transactions': 1, 'account': account, 'anchor': None}))
    binding = {'finalize_action_id': 'finalize', 'finalize_input_digest': key, 'channel': CHANNEL,
               'status': 2, 'sequence': 2, 'window': 7, 'final_hash': FINAL, 'anchor': ANCHOR,
               'block': 100, 'manifest_sha256': hashlib.sha256(manifest.read_bytes()).hexdigest(),
               'source_manifest_sha256': 'a' * 64, 'dependency_manifest_sha256': 'b' * 64}
    store.append(lease, action_id='finalize-inputs-finalize', step='settlement_finalize_inputs', kind='result',
                 input_digest=digest(binding), evidence=binding)
    store.append(lease, action_id='finalize', step='actor:settlement_finalize', kind='intent', input_digest=key,
                 evidence={'work': str(work), 'route': 'container', 'transactions': 1,
                           'effects': effects, 'effects_before': {str(output): None}})
    kwargs = {'actor': actor, 'args': args, 'route': 'container', 'transactions': 1,
              'account': account, 'effects': [ActorEffect(str(output))]}
    yield runner, lease, binding, output, kwargs
    store.close()


def install_probe(runner, monkeypatch, *, fail=False, wrong=False):
    actual_run = runner.run
    calls = []
    def run(lease, step, **kwargs):
        if not step.startswith('finalize_readback_'):
            return actual_run(lease, step, **kwargs)
        calls.append(kwargs)
        assert kwargs['transactions'] == 0
        assert kwargs['args'][-11:] == ['--readback-finalize', '--expected-finalize-tx-hash', TX,
            '--expected-finalize-sequence', '2', '--expected-finalize-hash', FINAL,
            '--expected-finalize-anchor', ANCHOR, '--expected-finalize-window', '7']
        if fail:
            return ActorResult('failed_nothing_sent', reason='wrong finalized state')
        path = Path(kwargs['effects'][0].path)
        value = {'schema_version': 'distributed_deployment_manifest_v1', 'status': 'FINALIZED',
            'aztec_transactions': [{'label': 'finalize_live', 'tx_hash': TX,
                                    'execution_result': 'success', 'block_number': '41'}],
            'settlement': {'finalize_tx_hash': TX, 'settled_sequence': '2',
            'finalize_actor': {'protocol_role': 'cell', 'wallet_alias': 'cell', 'caller_address': '0x123'},
            'readback': {'status': '4', 'settled_sequence': '2', 'finalize_tx_hash': TX,
            'challenge_window': '7', 'final_receipt_hash': FINAL, 'latest_receipt_hash': ANCHOR}}}
        if wrong:
            value['settlement']['readback']['final_receipt_hash'] = ANCHOR
        path.write_text(json.dumps(value))
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        if not any(r['step'] == 'actor:' + step and r['kind'] == 'result' for r in runner.store.records(lease)):
            runner.store.append(lease, action_id='final-readback', step='actor:' + step, kind='intent',
                                input_digest='f' * 64, evidence={})
            runner.store.append(lease, action_id='final-readback', step='actor:' + step, kind='result',
                                input_digest='f' * 64, evidence={'status': 'done'})
        return ActorResult('done', outputs={str(path): sha})
    monkeypatch.setattr(runner, 'run', run)
    return calls


def test_finalize_readback_resolves_once_without_send(lab, monkeypatch):
    runner, lease, _, output, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    result = runner.run(lease, 'settlement_finalize', **kwargs)
    assert result.status == 'done' and result.sent == [TX]
    assert runner.store.records(lease)[-1]['kind'] == 'resolved'
    assert json.loads(output.read_text())['settlement']['finalize_tx_hash'] == TX
    assert runner.run(lease, 'settlement_finalize', **kwargs).status == 'done' and len(calls) == 1


@pytest.mark.parametrize('content', ['{"status":', '{"status":"FINALIZED"}',
    json.dumps({'schema_version': 'distributed_deployment_manifest_v1', 'status': 'FINALIZED',
                'settlement': {'finalize_tx_hash': '0x' + '11' * 32, 'settled_sequence': '2',
                               'finalize_actor': {'protocol_role': 'cell', 'wallet_alias': 'cell', 'caller_address': 'cell'}}})])
def test_partial_or_wrong_existing_effect_is_blocked_without_overwrite(lab, monkeypatch, content):
    runner, lease, _, output, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    output.write_text(content)
    result = runner.run(lease, 'settlement_finalize', **kwargs)
    assert result.status == 'blocked'
    assert 'invalid existing finalize effect' in result.reason
    assert output.read_text() == content and not calls


def test_complete_existing_finalize_effect_is_accepted(lab):
    runner, lease, _, output, kwargs = lab
    output.write_text(json.dumps({'schema_version': 'distributed_deployment_manifest_v1', 'status': 'FINALIZED',
        'aztec_transactions': [{'label': 'finalize_live', 'tx_hash': TX,
                                'execution_result': 'success', 'block_number': '41'}],
        'settlement': {'finalize_tx_hash': TX, 'settled_sequence': '2', 'finalize_actor': {
            'protocol_role': 'cell', 'wallet_alias': 'cell', 'caller_address': 'cell'}}}))
    assert runner.run(lease, 'settlement_finalize', **kwargs).status == 'done'


@pytest.mark.parametrize('boundary', ['publication', 'resolution'])
def test_crash_after_finalize_readback_is_safe(lab, monkeypatch, boundary):
    runner, lease, _, output, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    original_replace, original_append = runner.store._replace, runner.store.append
    crashed = False
    def replace(path, value):
        nonlocal crashed
        original_replace(path, value)
        if boundary == 'publication' and not crashed:
            crashed = True
            raise OSError('crash after publication')
    def append(*args, **kw):
        nonlocal crashed
        if boundary == 'resolution' and kw.get('kind') == 'resolved' and not crashed:
            crashed = True
            raise RuntimeError('crash before resolution')
        return original_append(*args, **kw)
    monkeypatch.setattr(runner.store, '_replace', replace)
    monkeypatch.setattr(runner.store, 'append', append)
    try:
        runner.run(lease, 'settlement_finalize', **kwargs)
    except RuntimeError:
        pass
    assert output.exists()
    assert runner.run(lease, 'settlement_finalize', **kwargs).status == 'done'
    assert runner.store.records(lease)[-1]['kind'] == 'resolved'
    assert len(calls) == 2


@pytest.mark.parametrize('case', ['reverted', 'state', 'wrong_hash', 'manifest_changed'])
def test_finalize_refuses_unproven_effect(lab, monkeypatch, case):
    runner, lease, binding, output, kwargs = lab
    calls = install_probe(runner, monkeypatch, fail=case == 'state', wrong=case == 'wrong_hash')
    if case == 'reverted': runner.chain.status = 'reverted'
    if case == 'manifest_changed': Path(kwargs['args'][1]).write_text('{}')
    result = runner.run(lease, 'settlement_finalize', **kwargs)
    assert result.status == 'blocked' and not output.exists()
    if case in ('reverted', 'manifest_changed'):
        assert calls == []

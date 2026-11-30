import errno
import json
import os
from unittest.mock import patch

import pytest

from runtime.client.customer import actor
from runtime.client.customer.store import CustomerStore

TX = '0x' + 'a' * 64


def setup(tmp_path):
    store = CustomerStore(tmp_path / 'state')
    store.create_lease('aa', 'run')
    capture = tmp_path / 'capture'
    capture.mkdir()
    result = tmp_path / 'result.json'
    output = tmp_path / 'effect.json'
    staged = {'actor': 'actor.ts', 'args': [], 'capture_dir': str(capture), 'transactions': 1,
              'result_out': str(result), 'account': {'alias': 'alice'}}
    path = tmp_path / 'spec.json'
    path.write_text(json.dumps(staged))
    spec = {**staged, 'spec_path': str(path), 'expected_outputs': [{'path': str(output), 'check': 'json_status:READY'}]}
    return store, spec, output


def invoke(store, spec):
    return actor.run_actor(store, 'aa', 'fund', spec, command=['wrapper', spec['spec_path']], env={},
                           timeout_seconds=10, node_url='http://node')


@pytest.mark.parametrize('change,error', [
    ({'aztec_dir': '/different-aztec'}, 'staged actor spec differs from invocation'),
    ({'account': None}, 'staged actor spec differs from invocation'),
    ({'account': {'alias': 'bob'}}, 'staged actor spec differs from invocation'),
    ({'staged_outputs': {'--out': '/different-output'}}, 'cannot override staged_outputs'),
    ({'staged_outputs': {}}, 'cannot override staged_outputs'),
    ({'staged_outputs': None}, 'cannot override staged_outputs'),
])
def test_run_actor_rejects_changed_staged_launch_fields(tmp_path, change, error):
    store, spec, _ = setup(tmp_path)
    path = tmp_path / 'spec.json'
    path.write_text(json.dumps({**json.loads(path.read_bytes()), **change}))
    with store, patch.object(actor.subprocess, 'Popen') as launch:
        with pytest.raises(ValueError, match=error):
            invoke(store, spec)
        launch.assert_not_called()
        assert not store.records('aa')


@pytest.mark.parametrize('outputs', [{}, None], ids=['empty', 'null'])
def test_run_actor_rejects_present_empty_staged_outputs_in_invocation(tmp_path, outputs):
    store, spec, _ = setup(tmp_path)
    spec['staged_outputs'] = outputs
    with store, patch.object(actor.subprocess, 'Popen') as launch:
        with pytest.raises(ValueError, match='cannot override staged_outputs'):
            invoke(store, spec)
        launch.assert_not_called()
        assert not store.records('aa')


def test_run_actor_refuses_symlinked_spec(tmp_path):
    store, spec, _ = setup(tmp_path)
    alias = tmp_path / 'alias.json'
    alias.symlink_to(spec['spec_path'])
    with store, patch.object(actor.subprocess, 'Popen') as launch:
        with pytest.raises(OSError) as error:
            actor.run_actor(store, 'aa', 'fund', {**spec, 'spec_path': str(alias)},
                            command=['wrapper', spec['spec_path']], env={}, timeout_seconds=10, node_url='http://node')
        assert error.value.errno == errno.ELOOP
        launch.assert_not_called()
        assert not store.records('aa')


@pytest.mark.parametrize('make_file', [os.mkdir, os.mkfifo], ids=['directory', 'fifo'])
def test_run_actor_requires_regular_spec(tmp_path, make_file):
    store, spec, _ = setup(tmp_path)
    (tmp_path / 'spec.json').unlink()
    make_file(spec['spec_path'])
    with store, patch.object(actor.subprocess, 'Popen') as launch:
        with pytest.raises(ValueError, match='staged actor spec must be a regular non-symlink file'):
            invoke(store, spec)
        launch.assert_not_called()
        assert not store.records('aa')


def test_lost_response_reconciles_mined_transaction_without_second_launch(tmp_path):
    store, spec, output = setup(tmp_path)
    try:
        def crash(*args, **kwargs):
            assert store.records('aa')[-1]['kind'] == 'intent'
            (tmp_path / 'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash': TX}))
            output.write_text('{"status":"READY"}')
            raise RuntimeError('process killed after send')
        with patch.object(actor.subprocess, 'Popen', side_effect=crash):
            with pytest.raises(RuntimeError):
                invoke(store, spec)
        with patch.object(actor, '_group_gone', return_value=True), patch.object(actor, '_containers_gone', return_value=True), \
             patch.object(actor, '_tx_status', return_value='mined'), patch.object(actor.subprocess, 'Popen') as launch:
            result = invoke(store, spec)
        assert result['status'] == 'done' and result['sent'] == [TX]
        launch.assert_not_called()
        assert store.records('aa')[-1]['kind'] == 'result'
    finally:
        store.close()


def test_unknown_forward_and_live_container_block_without_replay(tmp_path):
    store, spec, output = setup(tmp_path)
    try:
        def crash(*args, **kwargs):
            (tmp_path / 'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash': TX}))
            output.write_text('{"status":"READY"}')
            raise RuntimeError('lost')
        with patch.object(actor.subprocess, 'Popen', side_effect=crash), pytest.raises(RuntimeError):
            invoke(store, spec)
        with patch.object(actor, '_group_gone', return_value=True), patch.object(actor, '_containers_gone', return_value=True), \
             patch.object(actor, '_tx_status', return_value='not_found'), patch.object(actor.subprocess, 'Popen') as launch:
            assert invoke(store, spec)['status'] == 'blocked'
            launch.assert_not_called()
        with patch.object(actor, '_group_gone', return_value=True), patch.object(actor, '_containers_gone', return_value=False), \
             patch.object(actor, '_tx_status') as read:
            assert 'may still run' in invoke(store, spec)['reason']
            read.assert_not_called()
    finally:
        store.close()


def test_mined_transaction_with_wrong_effect_remains_blocked(tmp_path):
    store, spec, output = setup(tmp_path)
    try:
        def crash(*args, **kwargs):
            (tmp_path / 'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash': TX}))
            output.write_text('{"status":"WRONG"}')
            raise RuntimeError('lost')
        with patch.object(actor.subprocess, 'Popen', side_effect=crash), pytest.raises(RuntimeError):
            invoke(store, spec)
        with patch.object(actor, '_group_gone', return_value=True), patch.object(actor, '_containers_gone', return_value=True), \
             patch.object(actor, '_tx_status', return_value='mined'):
            assert 'unexpected output status' in invoke(store, spec)['reason']
        assert store.records('aa')[-1]['kind'] == 'blocked'
    finally:
        store.close()


def test_contract_rights_skip_session_block_but_not_uncertain_chain(tmp_path):
    store, spec, _ = setup(tmp_path)
    try:
        store.append('aa', action_id='session', step='work', kind='intent', input_digest='d',
                     evidence={'coordinator_command':True})
        store.append('aa', action_id='session', step='work', kind='blocked', input_digest='d', evidence={})
        with patch.object(actor.subprocess, 'Popen', side_effect=RuntimeError('entered actor')):
            with pytest.raises(RuntimeError, match='entered actor'):
                actor.run_actor(store, 'aa', 'recover', spec, command=['wrapper', spec['spec_path']], env={},
                                timeout_seconds=10, node_url='http://node', allow_session_blocks=True)
    finally:
        store.close()
    store2, spec2, _ = setup(tmp_path / 'other')
    try:
        store2.append('aa', action_id='tx', step='actor:fund', kind='intent', input_digest='d', evidence={})
        with patch.object(actor.subprocess, 'Popen') as launch:
            result = actor.run_actor(store2, 'aa', 'recover', spec2, command=['wrapper', spec2['spec_path']], env={},
                                     timeout_seconds=10, node_url='http://node', allow_session_blocks=True)
        assert result == {'status':'blocked', 'reason':'earlier action unresolved'}
        launch.assert_not_called()
    finally:
        store2.close()


def test_fresh_actor_refuses_stale_capture(tmp_path):
    store, spec, output = setup(tmp_path)
    try:
        (tmp_path / 'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash':TX}))
        with patch.object(actor.subprocess, 'Popen') as launch:
            assert 'capture is not empty' in invoke(store, spec)['reason']
        assert not store.records('aa')
        launch.assert_not_called()
    finally:
        store.close()


def test_not_executed_resolution_requires_gone_actor_and_empty_capture(tmp_path):
    store, spec, output = setup(tmp_path)
    try:
        with patch.object(actor.subprocess, 'Popen', side_effect=RuntimeError('lost')), pytest.raises(RuntimeError):
            invoke(store, spec)
        action = store.records('aa')[0]['action_id']
        store.resolve('aa', action, by='operator', resolution='not_executed', evidence=b'checked')
        with patch.object(actor, '_group_gone', return_value=True), patch.object(actor, '_containers_gone', return_value=True), \
             patch.object(actor.subprocess, 'Popen', side_effect=RuntimeError('new attempt')):
            with pytest.raises(RuntimeError, match='new attempt'):
                invoke(store, spec)
        assert sum(r['kind'] == 'intent' for r in store.records('aa')) == 2
    finally:
        store.close()


def test_completed_operator_resolution_requires_authority(tmp_path):
    store, spec, output = setup(tmp_path)
    try:
        with patch.object(actor.subprocess, 'Popen', side_effect=RuntimeError('lost')), pytest.raises(RuntimeError):
            invoke(store, spec)
        action = store.records('aa')[0]['action_id']
        store.resolve('aa', action, by='operator', resolution='completed', evidence=b'checked')
        with patch.object(actor, '_reconcile', return_value={'status':'blocked','reason':'no chain proof'}):
            assert invoke(store, spec)['status'] == 'blocked'
        with patch.object(actor, '_reconcile', return_value={'status':'done','outputs':{},'sent':[TX]}):
            assert invoke(store, spec)['status'] == 'done'
        assert store.records('aa')[-1]['evidence']['status'] == 'done'
    finally:
        store.close()


@pytest.mark.parametrize('step,count', [('request',2), ('authorize',0), ('fund',2),
                                         ('close',1), ('finalize',1), ('recover',1)])
@pytest.mark.parametrize('crash_point', ['before_send', 'after_forward', 'after_effect'])
def test_actor_stages_reconcile_crashes_without_blind_replay(tmp_path, step, count, crash_point):
    store, spec, output = setup(tmp_path)
    try:
        staged_path = tmp_path / 'spec.json'
        staged = json.loads(staged_path.read_text())
        staged['transactions'] = count
        staged_path.write_text(json.dumps(staged))
        spec['transactions'] = count
        hashes = ['0x' + format(i + 1, '064x') for i in range(count)]
        def crash(*args, **kwargs):
            assert store.records('aa')[-1]['kind'] == 'intent'
            if crash_point in ('after_forward', 'after_effect'):
                for i, tx_hash in enumerate(hashes):
                    (tmp_path / f'capture/tx-{i:02d}-forward-1.json').write_text(json.dumps({'tx_hash':tx_hash}))
            if crash_point == 'after_effect':
                output.write_text('{"status":"READY"}')
                (tmp_path / 'result.json').write_text(json.dumps({'ok':True, 'sent':hashes}))
            raise RuntimeError('injected crash')
        def call():
            return actor.run_actor(store, 'aa', step, spec, command=['wrapper',spec['spec_path']], env={},
                                   timeout_seconds=10, node_url='http://node')
        with patch.object(actor.subprocess, 'Popen', side_effect=crash), pytest.raises(RuntimeError):
            call()
        with patch.object(actor, '_group_gone', return_value=True), patch.object(actor, '_containers_gone', return_value=True), \
             patch.object(actor, '_tx_status', return_value='mined'), patch.object(actor.subprocess, 'Popen') as launch:
            outcome = call()
        assert outcome['status'] == ('done' if crash_point == 'after_effect' else 'blocked')
        launch.assert_not_called()
    finally:
        store.close()

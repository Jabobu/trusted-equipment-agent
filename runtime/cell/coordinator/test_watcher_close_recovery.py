"""Watcher recovery when a close commits before its receipt is appended."""
from dataclasses import replace
import hashlib
import json

import pytest

from protocol.opening.open_flow import bytes32_to_field_hex
from runtime.cell.coordinator.test_auth_session import JOB_ID
from runtime.cell.coordinator.test_restart_recovery import restart, setup_job
from runtime.cell.provider.manager import ProviderManager
from runtime.cell.provider.settlement import watch
from runtime.cell.provider.test_settlement import setup


class LocalCoordinator:
    """Use the real coordinator directly, without opening a socket."""
    def __init__(self, control):
        self.control = control

    def observe(self, lease):
        return self.control.observe(lease)['result']

    def request(self, request):
        return self.control.request(request)


@pytest.mark.parametrize('case', ['preconfirmation', 'pending', 'closejob'])
@pytest.mark.parametrize('legacy_action', [False, True], ids=['with-transition', 'legacy-action'])
def test_watcher_recovers_close_crash_before_receipt_append(tmp_path, monkeypatch, case, legacy_action):
    env, _, accepted = setup_job(tmp_path / 'coordinator', confirmed=case != 'preconfirmation')
    control = restart(env)
    env.runtime, env.control = control.runtime_lease, control
    control.session_factory = env.session
    if case == 'pending':
        receipt_hash = hashlib.sha256(bytes.fromhex(accepted)).hexdigest()
        control.runtime_lease.job.prc_job = True
        env.executor.helper.value = {'status': 3, 'sequence': 1, 'job_id': JOB_ID,
            'origin_hash': receipt_hash, 'previous_confirmed_receipt_hash': receipt_hash}
    ctx, _, _, _ = setup(tmp_path / 'watcher', lease=JOB_ID, work=False)
    ctx.coordinator = LocalCoordinator(control)
    ctx.chain.available = lambda lease: True
    if case == 'preconfirmation':
        ctx.chain.open_status = lambda lease: 'never_opened'
    else:
        channel = 'channel-' + JOB_ID
        receipt_hash = bytes32_to_field_hex(hashlib.sha256(bytes.fromhex(accepted)).digest())
        ctx.chain.states[channel] = replace(ctx.chain.states[channel], latest_receipt_hash=receipt_hash)
    env.clock.monotonic += 31
    append = env.receipts.append

    def crash_before_terminal(lease, event):
        if event.get('event') == 'close_job':
            raise SystemExit('simulated crash before terminal append')
        return append(lease, event)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(env.receipts, 'append', crash_before_terminal)
            with pytest.raises(SystemExit, match='before terminal append'):
                watch(ctx, current_block=10)
        assert not any(e.get('event') == 'close_job' for e in env.receipts.read_events(JOB_ID))
        assert env.ta.receipt == env.ta.terminal
        assert env.ta.calls.count('provider_end') == (case != 'closejob')
        pending = [(action_id, item) for action_id, item in control.data['actions'].items()
                   if item.get('op') == 'close' and item.get('reply') is None]
        assert len(pending) == 1
        action_id, action = pending[0]
        request = {'op': 'close', 'lease_id': JOB_ID, 'generation': 1,
                   'action_id': action_id, 'input_digest': action['digest']}
        if legacy_action:
            data = json.loads(control.path.read_text())
            del data['actions'][action_id]['transition']
            control.path.write_text(json.dumps(data))
        env.executor.helper.value = None
        recovered = restart(env)
        env.runtime, env.control = recovered.runtime_lease, recovered
        recovered.session_factory = env.session
        ctx.coordinator = LocalCoordinator(recovered)
        assert recovered.observe(JOB_ID)['result']['blocked_reason'] is None
        assert recovered.request(request) == {'ok': True, 'result': {'terminal_receipt': env.ta.terminal}}
        events = env.receipts.read_events(JOB_ID)
        assert events[-1]['event'] == 'close_job'
        assert events[-1]['transition'] == ('close_job' if case == 'closejob' else 'provider_end')
        assert events[-1]['receipt'] == env.ta.terminal
        outcome = watch(ctx, current_block=11)
        assert any(r['step'] == 'settlement_close' and r['kind'] == 'resolved'
                   for r in ctx.store.records(JOB_ID))
        if case == 'preconfirmation':
            assert outcome == [{'lease_id': JOB_ID, 'status': 'retired'}]
        else:
            assert outcome == [{'lease_id': JOB_ID, 'status': 'watching'}]
            assert JOB_ID in ctx.chain.released
            manager = ProviderManager(ctx.store, ctx.coordinator, ctx.chain, ctx.policy, ctx.messages)
            assert manager.retire(JOB_ID, 1) == {'status': 'retired'}
        assert ctx.store.slot() is None
        assert recovered.observe(JOB_ID)['result']['job_phase'] == 'retired'
    finally:
        ctx.store.close()

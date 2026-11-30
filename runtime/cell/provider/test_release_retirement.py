import hashlib
import json

import pytest

from runtime.cell.provider.evidence import LeaseEvidence
from runtime.cell.provider.interfaces import ChannelState, ProviderContext
from runtime.cell.provider.manager import ProviderManager
from runtime.cell.provider.policy import Policy
from runtime.cell.provider.release_retirement import retire_released
from runtime.cell.provider.store import Store
from runtime.cell.provider.test_admission import policy_data
from runtime.cell.provider.test_manager import Coordinator, materials


LEASE = 'ab' * 32
TX = '0x' + '12' * 32


class Chain:
    def __init__(self):
        self.released = False

    def channel_state(self, channel):
        return ChannelState(10, 1, 0, '00' * 32, '00' * 32, 20, '00' * 32)

    def transaction_status(self, tx):
        assert tx == TX
        return 'mined'

    def available_at_epoch(self, epoch):
        return self.released

    def acceptance_deadline(self, channel):
        return 100


class ClosingCoordinator(Coordinator):
    def __init__(self):
        super().__init__()
        self.observation.update(job_phase='closed', ta_lease_state='closed',
                                begin_used=True, generation=1)

    def request(self, request):
        reply = super().request(request)
        if request['op'] == 'retire':
            self.observation.update(job_phase='retired', begin_used=False)
        return reply


def record(store, step, kind, evidence, action):
    store.append(LEASE, action_id=action, step=step, kind=kind,
                 input_digest='00', evidence=evidence)


@pytest.mark.parametrize('evidence', [None, False, OSError('unavailable')])
def test_unavailable_release_evidence_keeps_slot(tmp_path, evidence):
    class UnavailableChain:
        def release_seen(self, lease):
            if isinstance(evidence, Exception):
                raise evidence
            return evidence

    with Store(tmp_path) as store:
        store.reserve(LEASE)
        record(store, 'admission_claim', 'result', {'generation': 1}, 'claim')
        record(store, 'settlement_release_recorded', 'result', {}, 'record')
        coordinator = ClosingCoordinator()
        ctx = ProviderContext(store, coordinator, UnavailableChain(), None, None, None, {})
        assert retire_released(ctx, current_block=10) == [{'lease_id': LEASE, 'status': 'waiting_release'}]
        assert store.slot()['lease_id'] == LEASE
        assert not coordinator.requests


def test_release_must_be_recorded_by_settlement(tmp_path):
    with Store(tmp_path) as store:
        store.reserve(LEASE)
        ctx = ProviderContext(store, ClosingCoordinator(), Chain(), None, None, None, {})
        assert retire_released(ctx, current_block=10) == []
        assert store.slot()['lease_id'] == LEASE


def test_release_retires_once_across_polls_and_restart_then_allows_admission(tmp_path, materials):
    issued, authorization, notice = materials
    assert issued.expected_deal_id != LEASE
    chain = Chain()
    coordinator = ClosingCoordinator()
    policy = Policy.from_dict(policy_data())
    with Store(tmp_path) as store:
        store.reserve(LEASE)
        record(store, 'admission_claim', 'result', {
            'generation': 1, 'activation': {'authorization_context': {'channel_address': 'old'}}}, 'claim')
        record(store, 'actor:accept_open', 'intent', {}, 'open')
        record(store, 'actor:accept_open', 'result', {'status': 'done', 'sent': [TX]}, 'open')
        output = store.lease_dir(LEASE) / 'settlement' / 'terminal-released.json'
        output.parent.mkdir()
        output.write_text(json.dumps({'release': {'terminal_release_batch_tx_hash': TX,
                                                 'successor_available_epoch': '9'}}))
        record(store, 'actor:settlement_release', 'intent', {}, 'release')
        record(store, 'actor:settlement_release', 'result', {
            'status': 'done', 'sent': [TX],
            'outputs': {str(output): hashlib.sha256(output.read_bytes()).hexdigest()}}, 'release')
        record(store, 'settlement_release_recorded', 'result',
               {'manifest': str(output), 'next_available_epoch': '9', 'tx_hash': TX}, 'record')
        ctx = ProviderContext(store, coordinator, LeaseEvidence(store, chain), None, None, policy, {})
        assert retire_released(ctx, current_block=10) == [{'lease_id': LEASE, 'status': 'blocked', 'reason': 'Registry availability not verified'}]
        assert store.slot()['lease_id'] == LEASE
        assert [r['op'] for r in coordinator.requests] == ['drain', 'retire']
        chain.released = True
        assert retire_released(ctx, current_block=11) == [{'lease_id': LEASE, 'status': 'retired'}]
        assert store.slot() is None
        assert retire_released(ctx, current_block=12) == []
        assert [r['op'] for r in coordinator.requests] == ['drain', 'retire']
    with Store(tmp_path) as store:
        ctx = ProviderContext(store, coordinator, LeaseEvidence(store, chain), None, None, policy, {})
        assert retire_released(ctx, current_block=13) == []
        assert [r['op'] for r in coordinator.requests] == ['drain', 'retire']
        result = ProviderManager(store, coordinator, ctx.chain, policy).admit(
            issued, authorization, notice, current_block=13)
        assert result['status'] == 'admitted'
        assert store.slot()['lease_id'] == issued.expected_deal_id


def test_cancelled_unopened_channel_retires_and_clears_slot(tmp_path):
    class CancelledChain:
        def channel_state(self, channel):
            assert channel == 'old'
            return ChannelState(10, 4, 0, '00' * 32, '00' * 32, 20, '00' * 32)

        def available(self, lease):
            return True

    with Store(tmp_path) as store:
        store.reserve(LEASE)
        record(store, 'admission_claim', 'result', {
            'generation': 1, 'activation': {'authorization_context': {'channel_address': 'old'}}}, 'claim')
        coordinator = Coordinator()
        manager = ProviderManager(store, coordinator, LeaseEvidence(store, CancelledChain()), policy=None)
        assert manager.retire(LEASE, 1) == {'status': 'retired'}
        assert store.slot() is None
        assert [r['op'] for r in coordinator.requests] == ['drain', 'retire']

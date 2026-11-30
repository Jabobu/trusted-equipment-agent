"""A resolved, unsent OPEN attempt does not block retirement after the customer cancels
(regression from Codex's review of d05988e)."""
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from runtime.cell.provider.evidence import LeaseEvidence
from runtime.cell.provider.interfaces import ChannelState
from runtime.cell.provider.manager import ProviderManager
from runtime.cell.provider.store import Store
from runtime.cell.provider.test_release_retirement import ClosingCoordinator, LEASE, record

@pytest.mark.parametrize('channel_status', [0, 4], ids=['still-unopened', 'cancelled-unopened'])
def test_resolved_unsent_open_can_retire_after_ta_close(channel_status):
    class Chain:
        def channel_state(self, channel):
            assert channel == 'old'
            return ChannelState(100, channel_status, 0, '00' * 32, '00' * 32, 20, '00' * 32)
        def available(self, lease):
            assert lease == LEASE
            return True
    with TemporaryDirectory(prefix='codex-unsent-cancel-') as directory:
        with Store(Path(directory)) as store:
            store.reserve(LEASE)
            record(store, 'admission_claim', 'result', {
                'generation': 1,
                'activation': {'authorization_context': {'channel_address': 'old'}}}, 'claim')
            record(store, 'actor:accept_open', 'intent', {}, 'open')
            record(store, 'actor:accept_open', 'result', {
                'status': 'failed_nothing_sent', 'sent': [], 'reason': 'no forward record'}, 'open')
            # A begun, confirmed job has since closed in the TA. Its OPEN actor
            # stopped with no forward record; the chain never opened the channel.
            coordinator = ClosingCoordinator()
            manager = ProviderManager(store, coordinator, LeaseEvidence(store, Chain()), policy=None)
            outcome = manager.retire(LEASE, 1)
            assert outcome == {'status': 'retired'}, (outcome, store.slot())
            assert store.slot() is None

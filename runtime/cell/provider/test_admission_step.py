from dataclasses import asdict
from types import SimpleNamespace

import pytest

from protocol.setup.signing import private_key_to_public_key_hex
from protocol.setup.messages import sign_message
from protocol.opening.test_coordinator_auth import _materials
from protocol.opening.test_open_flow import COMMS_CELL_KEY, COMMS_CLIENT_KEY
from runtime.cell.provider.admission import IssuedPackage
from runtime.cell.provider.admission_step import admit_from_inbox
from runtime.cell.provider.opening import expire_packages
from runtime.cell.provider import admission_step
from runtime.cell.provider.policy import Policy
from runtime.cell.provider.store import Store, digest
from runtime.cell.provider.test_admission import policy_data
from runtime.cell.provider.test_manager import Chain, Coordinator


class Inbox:
    def __init__(self, store):
        self.store = store
        self.messages = {'OpeningAuthorization': [], 'InitDepositNotice': []}
        self.acks = []
        self.fail_ack = False

    def fetch(self, message_type):
        return list(self.messages[message_type])

    def ack(self, message_type, delivery_id):
        message = self.messages[message_type][0]
        records = self.store.records(message['deal_id'])
        assert any(r['step'] == 'admission_delivery_outcome' and
                   r['evidence']['delivery_id'] == delivery_id for r in records)
        if self.fail_ack:
            raise OSError('interrupted')
        self.acks.append((message_type, delivery_id))
        self.messages[message_type].pop(0)


def setup(store, issued_block=10, *, issued_deal_override=None):
    cert, package, authorization, notice, _ = _materials()
    issued = IssuedPackage(package, package['run_id'], package['deal_id'],
        private_key_to_public_key_hex(COMMS_CELL_KEY),
        private_key_to_public_key_hex(COMMS_CLIENT_KEY), cert, 'cell')
    issued_record = asdict(issued)
    if issued_deal_override is not None:
        issued_record['expected_deal_id'] = issued_deal_override
    store.append(issued.expected_deal_id, action_id='issued', step='opening_package',
                 kind='result', input_digest=digest(package),
                 evidence={'issued': issued_record, 'issued_block': issued_block})
    inbox = Inbox(store)
    ctx = SimpleNamespace(store=store, coordinator=Coordinator(), chain=Chain(), messages=inbox,
                          policy=Policy.from_dict(policy_data()),
                          config={'package_lifetime_blocks': 20})
    return ctx, issued, authorization, notice


def test_pairs_across_polls_and_acks_after_recording(tmp_path):
    with Store(tmp_path) as store:
        ctx, issued, authorization, notice = setup(store)
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '1'}]
        assert admit_from_inbox(ctx, current_block=11)[0]['status'] == 'pending'
        assert store.slot() is None
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '2'}]
        assert admit_from_inbox(ctx, current_block=12)[0]['status'] == 'admitted'
        assert store.slot()['lease_id'] == issued.expected_deal_id
        assert ctx.messages.acks == [('OpeningAuthorization', '1'), ('InitDepositNotice', '2')]
        assert len(ctx.coordinator.requests) == 1
        admit_from_inbox(ctx, current_block=13)
        assert len(ctx.coordinator.requests) == 1


def test_expired_package_and_mismatched_notice_are_refused(tmp_path):
    with Store(tmp_path) as store:
        ctx, _, authorization, notice = setup(store)
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '1'}]
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '2'}]
        # Expiry counts once recorded; the service records it first in each poll.
        assert expire_packages(ctx, current_block=30)[0]['status'] == 'expired'
        assert admit_from_inbox(ctx, current_block=30)[-1]['reason'] == 'opening package expired'
        assert store.slot() is None and not ctx.coordinator.requests
    with Store(tmp_path / 'other') as store:
        ctx, _, authorization, notice = setup(store)
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '1'}]
        mismatch = sign_message({**notice, 'deal_terms_commitment': 'ff' * 32}, COMMS_CLIENT_KEY)
        ctx.messages.messages['InitDepositNotice'] = [{**mismatch, 'delivery_id': '2'}]
        assert admit_from_inbox(ctx, current_block=11)[-1]['status'] == 'refused'
        assert store.slot() is None and not ctx.coordinator.requests
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '3'}]
        assert admit_from_inbox(ctx, current_block=12)[-1]['status'] == 'admitted'


def test_unpaired_expired_message_is_recorded_and_refused(tmp_path):
    with Store(tmp_path) as store:
        ctx, _, authorization, _ = setup(store)
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '1'}]
        assert expire_packages(ctx, current_block=30)[0]['status'] == 'expired'
        assert admit_from_inbox(ctx, current_block=30)[0]['reason'] == 'opening package expired'
        assert ctx.messages.acks == [('OpeningAuthorization', '1')]
        assert not ctx.coordinator.requests


def test_ack_failure_redelivery_does_not_readmit(tmp_path):
    with Store(tmp_path) as store:
        ctx, _, authorization, notice = setup(store)
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '1'}]
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '2'}]
        admit_from_inbox(ctx, current_block=11)
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '3'}]
        ctx.messages.fail_ack = True
        with pytest.raises(OSError):
            admit_from_inbox(ctx, current_block=12)
        ctx.messages.fail_ack = False
        assert admit_from_inbox(ctx, current_block=13)[-1]['status'] == 'admitted'
        assert len(ctx.coordinator.requests) == 1


def test_unreadable_chain_value_is_retried_not_refused(tmp_path):
    """normal_paid_lifecycle-20261112T171714Z: one failed channel read refused the lease for good."""
    with Store(tmp_path) as store:
        ctx, issued, authorization, notice = setup(store)
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '1'}]
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '2'}]
        ctx.chain.challenge_window = OSError('chain head hash unavailable')
        assert admit_from_inbox(ctx, current_block=11)[-1] == {
            'lease_id': issued.expected_deal_id, 'status': 'pending', 'reason': 'challenge window unavailable'}
        assert store.slot() is None and not ctx.coordinator.requests
        # Nothing is redelivered: the next poll resumes from the recorded pair.
        assert ctx.messages.messages == {'OpeningAuthorization': [], 'InitDepositNotice': []}
        assert admit_from_inbox(ctx, current_block=12) == []
        ctx.chain.challenge_window = 20
        assert admit_from_inbox(ctx, current_block=13)[-1]['status'] == 'admitted'
        assert store.slot()['lease_id'] == issued.expected_deal_id


def test_unreadable_registry_is_retried_on_the_next_poll(tmp_path):
    with Store(tmp_path) as store:
        ctx, issued, authorization, notice = setup(store)
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '1'}]
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '2'}]
        ctx.chain.available_at_epoch = lambda epoch: None
        assert admit_from_inbox(ctx, current_block=11)[-1]['status'] == 'pending'
        ctx.chain.available_at_epoch = lambda epoch: True
        assert admit_from_inbox(ctx, current_block=12)[-1]['status'] == 'admitted'


def test_refused_pair_is_final(tmp_path):
    with Store(tmp_path) as store:
        ctx, _, authorization, notice = setup(store)
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '1'}]
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '2'}]
        ctx.chain.challenge_window = 19
        assert admit_from_inbox(ctx, current_block=11)[-1]['reason'] == 'challenge window below policy minimum'
        ctx.chain.challenge_window = 20
        assert admit_from_inbox(ctx, current_block=12) == [
            {'lease_id': _lease(store), 'status': 'refused',
             'reason': 'challenge window below policy minimum'}]
        assert not ctx.coordinator.requests


def _lease(store):
    return next(d.name for d in (store.root / 'leases').iterdir())


def test_crash_after_admission_before_pair_record_reconciles(tmp_path, monkeypatch):
    with Store(tmp_path) as store:
        ctx, _, authorization, notice = setup(store)
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '1'}]
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '2'}]
        record = admission_step._record
        def crash_after_admit(store, lease_id, step, value, evidence):
            if step == 'admission_pair':
                raise OSError('interrupted after activation')
            return record(store, lease_id, step, value, evidence)
        monkeypatch.setattr(admission_step, '_record', crash_after_admit)
        with pytest.raises(OSError):
            admit_from_inbox(ctx, current_block=11)
        assert ctx.messages.acks == [('OpeningAuthorization', '1')]
        assert len(ctx.coordinator.requests) == 1
        monkeypatch.setattr(admission_step, '_record', record)
        assert admit_from_inbox(ctx, current_block=12)[-1]['status'] == 'admitted'
        assert len(ctx.coordinator.requests) == 1

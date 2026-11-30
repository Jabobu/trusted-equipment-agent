from dataclasses import replace

import pytest

from protocol.setup.signing import private_key_to_public_key_hex
from protocol.opening.test_coordinator_auth import _materials
from protocol.opening.test_open_flow import COMMS_CELL_KEY, COMMS_CLIENT_KEY
from runtime.cell.provider.admission import IssuedPackage
from runtime.cell.provider.manager import Blocked, ProviderManager
from runtime.cell.provider.interfaces import ChannelState
from runtime.cell.provider.policy import Policy
from runtime.cell.provider.store import Store, StoreError, digest
from runtime.cell.provider.test_admission import policy_data


class Coordinator:
    def __init__(self):
        self.requests = []
        self.observation = {
            'job_phase': 'idle', 'in_flight_operation': None,
            'generation': 0, 'blocked_reason': None, 'begin_used': False,
            'ta_lease_state': 'none', 'executor_state': 'ready',
            'last_refusal_reason': None, 'customer_idle_seconds': None, 'ta_pending': None, 'cleanup_block': None,
        }

    def observe(self, lease_id):
        return dict(self.observation)

    def request(self, request):
        self.requests.append(request)
        results = {'activate': {'activation_digest': 'ab' * 32},
                   'drain': {'status': 'drained'},
                   'close': {'terminal_receipt': 'abcd'},
                   'retire': {'retired': True}}
        return {'ok': True, 'result': results[request['op']]}


class Chain:
    def __init__(self):
        self.deadline = 100
        self.opened = 'never_opened'
        self.deadline_reads = []
        self.open_reads = []
        self.release = False
        self.challenge_window = 20

    def channel_state(self, channel_address):
        if isinstance(self.challenge_window, Exception):
            raise self.challenge_window
        if self.challenge_window is None:
            return None
        return ChannelState(1, 0, 0, '00' * 32, '00' * 32,
                            self.challenge_window, '00' * 32)

    def available_at_epoch(self, epoch):
        return True

    def acceptance_deadline(self, channel_address):
        self.deadline_reads.append(channel_address)
        if isinstance(self.deadline, Exception):
            raise self.deadline
        return self.deadline

    def open_status(self, lease_id):
        self.open_reads.append(lease_id)
        return self.opened

    def release_seen(self, lease_id):
        return self.release

    def available(self, lease_id):
        return True


@pytest.fixture
def materials():
    cert, package, authorization, notice, _ = _materials()
    issued = IssuedPackage(
        package=package, expected_run_id=package['run_id'],
        expected_deal_id=package['deal_id'],
        expected_cell_comms_pubkey=private_key_to_public_key_hex(COMMS_CELL_KEY),
        expected_client_comms_pubkey=private_key_to_public_key_hex(COMMS_CLIENT_KEY),
        coordinator_certificate_pem=cert, cell_address='cell',
    )
    return issued, authorization, notice


def manager(store, coordinator):
    return ProviderManager(store, coordinator, Chain(), Policy.from_dict(policy_data()))


@pytest.mark.parametrize('window,status,reason', [
    (19, 'refused', 'challenge window below policy minimum'),
    (None, 'pending', 'challenge window unavailable'),
    (OSError('unavailable'), 'pending', 'challenge window unavailable'),
])
def test_challenge_window_checked_before_admission(tmp_path, materials, window, status, reason):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        subject.chain.challenge_window = window
        assert subject.admit(issued, authorization, notice, current_block=1) == {
            'status': status, 'reason': reason}
        assert store.slot() is None
        assert not coordinator.requests


def test_invalid_then_valid_duplicate_and_restart(tmp_path, materials):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        invalid = dict(notice, deal_terms_commitment='ff' * 32)
        assert subject.admit(issued, authorization, invalid, current_block=1)['status'] == 'refused'
        assert not coordinator.requests
        assert subject.chain.deadline_reads == []
        first = subject.admit(issued, authorization, notice, current_block=1)
        assert first['status'] == 'admitted'
        assert subject.admit(issued, authorization, notice, current_block=2) == first
        assert len(coordinator.requests) == 1
        changed = replace(issued, cell_address='different cell')
        assert subject.admit(changed, authorization, notice, current_block=1)['status'] == 'refused'
    with Store(tmp_path) as store:
        assert manager(store, coordinator).admit(issued, authorization, notice, current_block=3) == first
        assert len(coordinator.requests) == 1


def test_competing_lease_and_mismatched_opening_do_not_activate(tmp_path, materials):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        wrong = replace(issued, expected_deal_id='aa' * 32)
        assert subject.admit(wrong, authorization, notice, current_block=1)['status'] == 'refused'
        assert not coordinator.requests
        assert store.reserve('bb' * 32)
        result = subject.admit(issued, authorization, notice, current_block=1)
        assert result == {'status': 'refused', 'reason': 'slot occupied'}
        assert not coordinator.requests


@pytest.mark.parametrize('field,value', [
    ('begin_used', True), ('ta_lease_state', 'active'),
    ('executor_state', 'executing'), ('in_flight_operation', {'name': 'begin'}),
    ('blocked_reason', 'recovery needed'), ('generation', -1),
    ('job_phase', 'job_active'),
])
def test_coordinator_must_be_ready(tmp_path, materials, field, value):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    coordinator.observation[field] = value
    with Store(tmp_path) as store:
        result = manager(store, coordinator).admit(issued, authorization, notice, current_block=1)
        assert result['status'] == 'refused'
        assert store.slot() is None
        assert not coordinator.requests


@pytest.mark.parametrize('field', [
    'job_phase', 'in_flight_operation', 'begin_used', 'ta_lease_state',
    'executor_state', 'generation', 'last_refusal_reason', 'blocked_reason',
    'customer_idle_seconds', 'ta_pending', 'cleanup_block',
])
def test_coordinator_observation_must_be_complete(tmp_path, materials, field):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    del coordinator.observation[field]
    with Store(tmp_path) as store:
        result = manager(store, coordinator).admit(issued, authorization, notice, current_block=1)
        assert result['status'] == 'refused'
        assert store.slot() is None
        assert not coordinator.requests


def test_new_coordinator_without_generation_starts_at_one(tmp_path, materials):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    coordinator.observation['generation'] = None
    with Store(tmp_path) as store:
        result = manager(store, coordinator).admit(issued, authorization, notice, current_block=1)
        assert result['status'] == 'admitted'
        assert result['generation'] == 1


def test_replay_unfinished_intent_resolves_or_blocks_without_repeating(tmp_path):
    lease_id = 'ab' * 32
    coordinator = Coordinator()
    fields = {'lease_id': lease_id, 'generation': 1}
    input_digest = digest({'op': 'drain', **fields})
    with Store(tmp_path) as store:
        store.append(lease_id, action_id='01', step='drain', kind='intent',
                     input_digest=input_digest, evidence={})
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        check = lambda observation: {'status': 'drained'} if observation['job_phase'] == 'idle' else None
        assert subject._step(lease_id, 1, 'drain', fields, check) == {'status': 'drained'}
        assert subject._step(lease_id, 1, 'drain', fields, check) == {'status': 'drained'}
        assert not coordinator.requests
        assert [r['kind'] for r in store.records(lease_id)] == ['intent', 'uncertain', 'resolved']
        lease2 = 'cd' * 32
        fields2 = {'lease_id': lease2, 'generation': 1}
        store.append(lease2, action_id='02', step='close', kind='intent',
                     input_digest=digest({'op': 'close', **fields2}), evidence={})
        with pytest.raises(Blocked, match='cannot be established'):
            subject._step(lease2, 1, 'close', fields2)
        assert not coordinator.requests
        assert [r['kind'] for r in store.records(lease2)] == ['intent', 'uncertain', 'blocked']


def test_store_has_only_one_writer(tmp_path):
    with Store(tmp_path):
        with pytest.raises(StoreError, match='already has a writer'):
            Store(tmp_path)
    with Store(tmp_path):
        pass


def test_restart_before_slot_reservation_rechecks_availability(tmp_path, materials, monkeypatch):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        def interrupted(_lease_id):
            raise OSError('interrupted before slot reservation')
        monkeypatch.setattr(store, 'reserve', interrupted)
        with pytest.raises(OSError):
            subject.admit(issued, authorization, notice, current_block=1)
        assert store.slot() is None
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        subject.chain.available_at_epoch = lambda epoch: False
        result = subject.admit(issued, authorization, notice, current_block=2)
        assert result['status'] == 'refused'
        assert store.slot() is None
        assert not coordinator.requests


def test_expired_setup_does_not_activate_after_reservation_crash(tmp_path, materials):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        original_step = subject._step
        def interrupted(*args, **kwargs):
            raise OSError('crash before activation')
        subject._step = interrupted
        with pytest.raises(OSError):
            subject.admit(issued, authorization, notice, current_block=1)
        subject._step = original_step
        result = subject.admit(issued, authorization, notice, current_block=53)
        assert result['status'] == 'blocked'
        assert store.slot()['lease_id'] == issued.expected_deal_id
        assert not coordinator.requests
        assert not subject.chain.open_reads


def test_malformed_message_rejected_without_consuming_slot(tmp_path, materials):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        assert subject.admit(issued, authorization, None, current_block=1)['status'] == 'refused'
        assert subject.admit(issued, authorization, notice, current_block=1)['status'] == 'admitted'


def test_opened_active_timeout_and_duplicate_leave_job_untouched(tmp_path, materials):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        first = subject.admit(issued, authorization, notice, current_block=1)
        assert first['status'] == 'admitted'
        assert subject.chain.deadline_reads == [notice['channel_address']]
        claims = [r for r in store.records(issued.expected_deal_id) if r['step'] == 'admission_claim']
        assert len(claims) == 1 and claims[0]['kind'] == 'result'
        coordinator.requests.clear()
        coordinator.observation.update(job_phase='job_active', begin_used=True,
                                       ta_lease_state='active', generation=first['generation'])
        subject.chain.opened = 'opened'
        before = store.records(issued.expected_deal_id)
        assert subject.check_setup_timeout(issued, first['generation'], current_block=101) == {'status': 'active'}
        subject.chain.deadline = RuntimeError('unavailable')
        assert subject.admit(issued, authorization, notice, current_block=101) == first
        assert coordinator.requests == []
        assert store.records(issued.expected_deal_id) == before
        assert store.slot()['lease_id'] == issued.expected_deal_id
        assert subject.retire(issued.expected_deal_id, first['generation'])['status'] == 'waiting'
        assert coordinator.requests == []


def test_opened_closed_job_retires_and_waits_for_release(tmp_path, materials):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        admitted = subject.admit(issued, authorization, notice, current_block=1)
        generation = admitted['generation']
        coordinator.requests.clear()
        coordinator.observation.update(job_phase='closed', begin_used=True,
                                       ta_lease_state='closed', generation=generation)
        subject.chain.opened = 'opened'
        assert subject.retire(issued.expected_deal_id, generation) == {'status': 'waiting_release'}
        assert [request['op'] for request in coordinator.requests] == ['drain', 'retire']
        assert store.slot()['lease_id'] == issued.expected_deal_id
        coordinator.observation['job_phase'] = 'retired'
        subject.chain.release = True
        assert subject.retire(issued.expected_deal_id, generation) == {'status': 'retired'}
        assert store.slot() is None
        assert [request['op'] for request in coordinator.requests] == ['drain', 'retire']


def test_unreadable_registry_is_pending_and_verified_unavailable_is_refused(tmp_path, materials):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        subject.chain.available_at_epoch = lambda epoch: None
        assert subject.admit(issued, authorization, notice, current_block=1) == {
            'status': 'pending', 'reason': 'Registry availability unreadable'}
        assert store.slot() is None and coordinator.requests == []
        subject.chain.available_at_epoch = lambda epoch: False
        assert subject.admit(issued, authorization, notice, current_block=1) == {
            'status': 'refused', 'reason': 'Registry unavailable at expected epoch'}
        subject.chain.available_at_epoch = lambda epoch: True
        assert subject.admit(issued, authorization, notice, current_block=1)['status'] == 'admitted'


@pytest.mark.parametrize('deadline', [None, -1, True, '100', RuntimeError('unavailable')])
def test_unreadable_deadline_leaves_admission_pending(tmp_path, materials, deadline):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        subject.chain.deadline = deadline
        assert subject.admit(issued, authorization, notice, current_block=1) == {
            'status': 'pending', 'reason': 'acceptance deadline unavailable'}
        assert store.slot() is None and coordinator.requests == []


def test_unreadable_deadline_blocks_timeout_without_mutation(tmp_path, materials):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        admitted = subject.admit(issued, authorization, notice, current_block=1)
        coordinator.requests.clear()
        before = store.records(issued.expected_deal_id)
        subject.chain.deadline = RuntimeError('unavailable')
        assert subject.check_setup_timeout(issued, admitted['generation'], current_block=101) == {
            'status': 'blocked', 'reason': 'acceptance deadline unavailable'}
        assert subject.chain.open_reads == [] and coordinator.requests == []
        assert store.records(issued.expected_deal_id) == before
        assert store.slot()['lease_id'] == issued.expected_deal_id


@pytest.mark.parametrize('opened', ['unresolved', 'unknown'])
def test_unresolved_open_timeout_does_not_mutate(tmp_path, materials, opened):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        admitted = subject.admit(issued, authorization, notice, current_block=1)
        coordinator.requests.clear()
        subject.chain.opened = opened
        before = store.records(issued.expected_deal_id)
        assert subject.check_setup_timeout(issued, admitted['generation'], current_block=101)['status'] == 'blocked'
        assert coordinator.requests == [] and store.records(issued.expected_deal_id) == before
        assert store.slot()['lease_id'] == issued.expected_deal_id


def test_never_opened_timeout_starts_retirement(tmp_path, materials):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    with Store(tmp_path) as store:
        subject = manager(store, coordinator)
        admitted = subject.admit(issued, authorization, notice, current_block=1)
        coordinator.observation['generation'] = admitted['generation']
        coordinator.requests.clear()
        assert subject.check_setup_timeout(issued, admitted['generation'], current_block=53) == {'status': 'retired'}
        assert [request['op'] for request in coordinator.requests] == ['drain', 'retire']
        assert store.slot() is None


def test_admission_checks_deadline_margin_from_channel(tmp_path, materials):
    issued, authorization, notice = materials
    coordinator = Coordinator()
    config = policy_data()
    config['setup_timeout_blocks'] = 0
    with Store(tmp_path) as store:
        subject = ProviderManager(store, coordinator, Chain(), Policy.from_dict(config))
        result = subject.admit(issued, authorization, notice, current_block=95)
        assert result == {'status': 'refused', 'reason': 'acceptance deadline margin exhausted'}
        assert subject.chain.deadline_reads == [notice['channel_address']]
        assert store.slot() is None and coordinator.requests == []

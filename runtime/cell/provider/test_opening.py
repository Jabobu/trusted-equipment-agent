import hashlib
import json
from pathlib import Path
import pytest
from protocol.setup.messages import sign_message
from protocol.setup.signing import private_key_to_public_key_hex, sign_digest_hex
from protocol.opening.cell_commitment_statement import PURPOSE_OPENING, build_statement, opening_challenge, opening_platform_challenge
from protocol.opening.test_coordinator_auth import _materials
from protocol.opening.open_flow import make_init_deposit_notice, make_opening_authorization, make_opening_package
from protocol.opening.test_open_flow import (ATTESTATION_KEY, AUTH_CLIENT_KEY, COMMS_CELL_KEY, COMMS_CLIENT_KEY,
                                             RECEIPT_KEY, _low_s_sign, f, opening_material)
from runtime.cell.provider.admission import IssuedPackage
from runtime.cell.provider.manager import ProviderManager
from runtime.cell.provider.interfaces import ActorResult, ProviderContext
from runtime.cell.provider.evidence import LeaseEvidence
from runtime.cell.provider.opening import issue_packages, expire_packages
from runtime.cell.provider.policy import Policy
from runtime.cell.provider.store import Store, encoded
from runtime.cell.provider.test_admission import policy_data
from runtime.cell.provider.test_manager import Chain as AdmissionChain, Coordinator


class FakeStore:
    def __init__(self, root):
        self.root = root
        (root / 'leases').mkdir(parents=True)
        self.journals = {}
        self.held = None

    def lease_dir(self, lease_id):
        path = self.root / 'leases' / lease_id
        path.mkdir(exist_ok=True)
        return path

    def records(self, lease_id):
        self.lease_dir(lease_id)
        return list(self.journals.get(lease_id, []))

    def retain(self, lease_id, value):
        data = encoded(value)
        name = hashlib.sha256(data).hexdigest()
        directory = self.lease_dir(lease_id) / 'inputs'
        directory.mkdir(exist_ok=True)
        (directory / name).write_bytes(data)
        return name

    def read_input_json(self, lease_id, ref):
        return json.loads((self.lease_dir(lease_id) / 'inputs' / ref).read_text())

    def materialize_input(self, lease_id, ref):
        return self.lease_dir(lease_id) / 'inputs' / ref

    def append(self, lease_id, **record):
        self.journals.setdefault(lease_id, []).append(record)
        return record

    def slot(self):
        return self.held

    def availability(self):
        return getattr(self, 'availability_record', None)

    def set_availability(self, value):
        self.availability_record = value


class Inbox:
    def __init__(self, message):
        self._next_id = 0
        self.messages = [message]
        self.posts = []
        self.post_attempts = []
        self.fail = False
        self.acks = []
        self.fail_ack = False
        self.on_ack = None

    @property
    def messages(self):
        return self._messages

    @messages.setter
    def messages(self, messages):
        self._messages = []
        for message in messages:
            self._next_id += 1
            self._messages.append({**message, 'delivery_id': str(self._next_id)})

    def fetch(self, message_type):
        assert message_type == 'OpeningRequest'
        return [dict(message) for message in self.messages]

    def ack(self, message_type, delivery_id):
        assert message_type == 'OpeningRequest'
        assert self.messages and self.messages[0]['delivery_id'] == delivery_id
        if self.on_ack:
            self.on_ack(delivery_id)
        if self.fail_ack:
            raise OSError('ack interrupted')
        self.acks.append(delivery_id)
        self.messages.pop(0)

    def post(self, message):
        self.post_attempts.append(message)
        if self.fail:
            raise OSError('lost response')
        self.posts.append(message)


class NewMessagesInbox(Inbox):
    """Messages remain available until acknowledged."""


class Actor:
    def __init__(self, package, store):
        self.store = store
        self.package = package
        self.calls = []
        self.fail = False
        self.results = []

    def run(self, lease_id, step, **kwargs):
        self.calls.append((lease_id, step, kwargs))
        records = [r for r in self.store.records(lease_id) if r['step'] == 'actor:' + step]
        intents = [r for r in records if r['kind'] == 'intent']
        completed = {r['action_id'] for r in records if r['kind'] == 'result'}
        unfinished = next((r for r in intents if r['action_id'] not in completed), None)
        action = unfinished['action_id'] if unfinished else str(len(intents) + 1)
        if unfinished is None:
            self.store.append(lease_id, action_id=action, step='actor:' + step,
                              kind='intent', input_digest='fake', evidence={})
        if self.fail:
            self.store.append(lease_id, action_id=action, step='actor:' + step,
                              kind='blocked', input_digest='fake', evidence={'status': 'blocked'})
            return ActorResult('blocked', reason='lost actor result')
        if self.results:
            result = self.results.pop(0)
            if result.status != 'done':
                self.store.append(lease_id, action_id=action, step='actor:' + step,
                                  kind='result' if result.status != 'blocked' else 'blocked',
                                  input_digest='fake', evidence={'status': result.status, 'reason': result.reason})
                return result
        args = kwargs['args']
        path = args[args.index('--out') + 1]
        with open(path, 'w') as out:
            json.dump(self.package, out)
        self.store.append(lease_id, action_id=action, step='actor:' + step,
                          kind='result', input_digest='fake', evidence={'status': 'done'})
        return ActorResult('done')


def context(tmp_path, store):
    cert, package, _, _, _ = _materials()
    cert_path = tmp_path / 'cert.pem'
    cert_path.write_text(cert)
    message = {'deal_id': package['deal_id'], 'run_id': package['run_id'],
               'sender_pubkey': private_key_to_public_key_hex(COMMS_CLIENT_KEY),
               'opening_request_hash': package['opening_request_hash'],
               'opening_request_hex': package['opening_request_hex']}
    inbox, actor = Inbox(message), Actor(package, store)
    registration = tmp_path / 'registration.json'
    registration.write_text(json.dumps({
        'parties': {'cell_address': 'cell'}, 'deployed': {'registry_address': 'registry'},
        'registry': {'registry_root': package['registry_root']},
        'availability': {'cell_commitment': package['cell_commitment'],
                         'availability_epoch_snapshot': package['availability_epoch_snapshot']},
    }))
    bootstrap_record = {'schema': 'bootstrap_availability/v1', 'source': 'registration',
                        'epoch': package['availability_epoch_snapshot'], 'tx_hash': 'test'}
    store.set_availability(bootstrap_record)
    config = {'opening_manifest': str(registration), 'cell_comms_private_key': '/provider/key.json',
              'cell_comms_pubkey': private_key_to_public_key_hex(COMMS_CELL_KEY),
              'coordinator_tls_cert': str(cert_path), 'coordinator_tls_host': 'jetson-manufacturing-cell',
              'coordinator_tls_port': 9443, 'tee_helper': '/provider/tee_helper', 'cell_address': 'cell',
              'package_lifetime_blocks': 10}
    return ProviderContext(store, None, None, inbox, actor, None, config), message


def next_request_and_package(message, package):
    """Make a distinct, internally consistent request and signed package."""
    data = bytearray.fromhex(message['opening_request_hex'])
    deal_id = (17).to_bytes(32, 'big')
    data[32:64] = deal_id
    request_hash = hashlib.sha256(data).hexdigest()
    request = {**message, 'deal_id': deal_id.hex(), 'opening_request_hex': data.hex(),
               'opening_request_hash': request_hash}
    new_package = sign_message({**package, 'deal_id': deal_id.hex(),
                                'opening_request_hex': data.hex(),
                                'opening_request_hash': request_hash}, COMMS_CELL_KEY)
    return request, new_package


def test_issue_duplicate_conflict_and_configuration(tmp_path):
    with Store(tmp_path / 'store') as store:
        ctx, message = context(tmp_path, store)
        first = issue_packages(ctx, current_block=1)[0]
        assert first['status'] == 'issued'
        ctx.messages.messages = [message]
        assert issue_packages(ctx, current_block=2)[0] == first
        assert ctx.messages.posts == [first['issued']['package']]
        assert len(ctx.actors.calls) == 1
        _, _, call = ctx.actors.calls[0]
        assert (call['route'], call['account'], call['transactions']) == ('host', None, 0)
        assert len(call['effects']) == 5
        assert call['args'][call['args'].index('--comms-private-key') + 1] == '/provider/key.json'
        assert '--no-sudo' in call['args']
        assert first['issued']['expected_client_comms_pubkey'] == message['sender_pubkey']
        request = bytes.fromhex(message['opening_request_hex'])
        changed = bytearray(request)
        changed[100] ^= 1
        ctx.messages.messages = [{**message, 'opening_request_hex': changed.hex(),
                                 'opening_request_hash': hashlib.sha256(changed).hexdigest()}]
        assert issue_packages(ctx, current_block=3)[0]['status'] == 'refused'
        assert len(ctx.actors.calls) == 1


def test_next_package_uses_verified_release_and_direct_helper(tmp_path):
    with Store(tmp_path / 'store') as store:
        ctx, message = context(tmp_path, store)
        previous = 'aa' * 32
        directory = store.lease_dir(previous) / 'settlement'
        directory.mkdir()
        output = directory / 'terminal-released.json'
        epoch = '0' * 63 + '9'
        tx = '0x' + 'a' * 64
        registration = json.loads(Path(ctx.config['opening_manifest']).read_text())
        released = {'status': 'TERMINAL_RELEASED', 'parties': registration['parties'],
                    'deployed': registration['deployed'],
                    'availability': {**registration['availability'], 'final_mode': 'AVAILABLE',
                                     'availability_epoch_snapshot': epoch},
                    'release': {'successor_available_epoch': epoch,
                                'terminal_release_batch_tx_hash': tx}}
        output.write_text(json.dumps(released))
        private = tmp_path / 'private.json'
        private.write_text(json.dumps({'availability_epoch_snapshot': epoch, 'final_mode': 'AVAILABLE',
                                       'last_terminal_release_batch_tx_hash': tx}))
        ctx.config['private_state'] = str(private)
        store.append(previous, action_id='release', step='actor:settlement_release', kind='intent',
                     input_digest='input', evidence={})
        store.append(previous, action_id='release', step='actor:settlement_release', kind='result',
                     input_digest='input', evidence={'status': 'done', 'sent': [tx],
                         'outputs': {str(output): hashlib.sha256(output.read_bytes()).hexdigest()}})
        store.append(previous, action_id='record', step='settlement_release_recorded', kind='result',
                     input_digest='input', evidence={'next_available_epoch': epoch, 'manifest': str(output),
                                                     'tx_hash': tx})
        class Chain:
            def transaction_status(self, value):
                return 'mined' if value == tx else 'unknown'
            def available_at_epoch(self, value):
                return value == epoch
        ctx.chain = LeaseEvidence(store, Chain())
        original = ctx.actors.package
        request, evidence, _, _ = opening_material()
        request_hash = hashlib.sha256(bytes.fromhex(request)).digest()
        receipt_pubkey = bytes.fromhex(private_key_to_public_key_hex(RECEIPT_KEY))
        statement = build_statement(purpose=PURPOSE_OPENING, chain_context=bytes.fromhex(f(14)),
            registry_address=bytes.fromhex(f(15)), registered_cell_leaf=bytes.fromhex(f(3)),
            cell_commitment=bytes.fromhex(f(4)), commitment_epoch=1,
            challenge=opening_challenge(request_hash, bytes.fromhex(epoch)),
            receipt_public_key_hash=hashlib.sha256(receipt_pubkey).digest(), policy_context=bytes.fromhex(f(5)))
        evidence = bytearray.fromhex(evidence)
        evidence[36:68] = opening_platform_challenge(request_hash, statement)
        evidence[378:442] = _low_s_sign(ATTESTATION_KEY, hashlib.sha256(evidence[:308]).digest())
        ctx.actors.package = make_opening_package(
            run_id=original['run_id'], comms_private_key_hex=COMMS_CELL_KEY, opening_request_hex=request,
            registry_root=f(2), admission_profile_commitment=f(5), registered_cell_leaf=f(3),
            cell_commitment=f(4), device_binding_commitment=f(7), availability_epoch_snapshot=epoch,
            platform_attestation_evidence_hex=bytes(evidence).hex(), cell_commitment_statement_hex=statement.hex(),
            cell_commitment_statement_signature_hex=sign_digest_hex(RECEIPT_KEY, hashlib.sha256(statement).digest()),
            commitment_epoch=1, chain_context=f(14), registry_address=f(15),
            coordinator_tls_host='jetson-manufacturing-cell', coordinator_tls_port=9443,
            coordinator_tls_cert_pem=Path(ctx.config['coordinator_tls_cert']).read_text())
        result = issue_packages(ctx, current_block=1)[0]
        assert result['status'] == 'issued'
        args = ctx.actors.calls[0][2]['args']
        derived = json.loads(Path(args[args.index('--manifest') + 1]).read_text())
        assert derived['availability']['availability_epoch_snapshot'] == epoch
        assert derived['availability']['initial_mode'] == 'AVAILABLE'
        assert derived['registry'] == registration['registry']
        assert '--no-sudo' in args
        assert json.loads(Path(ctx.config['opening_manifest']).read_text()) == registration
        package = result['issued']['package']
        authorization = make_opening_authorization(
            package, comms_private_key_hex=COMMS_CLIENT_KEY, client_authorization_private_key_hex=AUTH_CLIENT_KEY,
            deal_terms_commitment=f(8), registry_merkle_path=[f(i + 20) for i in range(8)],
            registry_merkle_index_bits=[False] * 8)
        notice = make_init_deposit_notice(run_id=package['run_id'], deal_id=package['deal_id'],
            comms_private_key_hex=COMMS_CLIENT_KEY, channel_address=f(10), tx_hash=f(11),
            deal_terms_commitment=authorization['deal_terms_commitment'])
        class NextEpochChain(AdmissionChain):
            def available_at_epoch(self, value):
                return value == epoch
        coordinator = Coordinator()
        manager = ProviderManager(store, coordinator, NextEpochChain(), Policy.from_dict(policy_data()))
        admitted = manager.admit(IssuedPackage(**result['issued']), authorization, notice, current_block=2)
        assert admitted['status'] == 'admitted'
        assert coordinator.requests[0]['commitment_inputs']['availability_epoch_snapshot'] == epoch


def test_inconsistent_release_private_state_blocks_package(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, _ = context(tmp_path, store)
    previous = 'aa' * 32
    store.lease_dir(previous)
    store.append(previous, action_id='record', step='settlement_release_recorded', kind='result',
                 input_digest='input', evidence={'next_available_epoch': '9', 'manifest': 'missing', 'tx_hash': 'tx'})
    class Chain:
        def release_seen(self, lease):
            return True
    ctx.chain = Chain()
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'blocked'
    assert ctx.actors.calls == []


def test_record_before_ack_crash_redelivers_without_reissuing(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    delivery_id = ctx.messages.fetch('OpeningRequest')[0]['delivery_id']
    ctx.messages.fail_ack = True
    with pytest.raises(OSError, match='ack interrupted'):
        issue_packages(ctx, current_block=1)
    records = store.records(message['deal_id'])
    claims = [r for r in records if r['step'] == 'opening_claim' and r['kind'] == 'result']
    assert len(claims) == 1
    retained = json.loads((store.lease_dir(message['deal_id']) / 'inputs' /
                           claims[0]['evidence']['message_ref']).read_text())
    assert retained == message
    assert 'delivery_id' not in retained
    assert ctx.actors.calls == []
    assert ctx.messages.fetch('OpeningRequest')[0]['delivery_id'] == delivery_id
    ctx.messages.fail_ack = False
    assert issue_packages(ctx, current_block=2)[0]['status'] == 'issued'
    assert ctx.messages.acks == [delivery_id]
    assert len(ctx.actors.calls) == 1
    assert len([r for r in store.records(message['deal_id'])
                if r['step'] == 'opening_claim' and r['kind'] == 'result']) == 1
    assert issue_packages(ctx, current_block=3) == []
    assert len(ctx.actors.calls) == 1


def test_refusal_survives_ack_crash_and_ack_failure_stops_later_ids(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    store.held = {'lease_id': 'aa' * 32}
    other, _ = next_request_and_package(message, ctx.actors.package)
    ctx.messages.messages = [message, other]
    ids = [m['delivery_id'] for m in ctx.messages.fetch('OpeningRequest')]
    ctx.messages.fail_ack = True
    with pytest.raises(OSError, match='ack interrupted'):
        issue_packages(ctx, current_block=1)
    assert ctx.messages.acks == []
    assert [m['delivery_id'] for m in ctx.messages.fetch('OpeningRequest')] == ids
    assert ctx.actors.calls == []
    store.held = None
    ctx.messages.fail_ack = False
    results = issue_packages(ctx, current_block=2)
    assert results[0]['status'] == 'refused'
    assert results[0]['reason'] == 'slot occupied'
    assert ctx.messages.acks == ids
    # Only the second delivery may issue after the slot is cleared.
    assert len(ctx.actors.calls) == 1


def test_acknowledges_in_fetch_order_only_after_durable_records(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    store.held = {'lease_id': 'aa' * 32}
    other, _ = next_request_and_package(message, ctx.actors.package)
    ctx.messages.messages = [message, other, dict(message)]
    delivered = ctx.messages.fetch('OpeningRequest')
    ids = [item['delivery_id'] for item in delivered]
    def check_record(delivery_id):
        item = next(item for item in delivered if item['delivery_id'] == delivery_id)
        records = store.records(item['deal_id'])
        assert any(r['step'] == 'opening_delivery' and r['kind'] == 'result' and
                   r['evidence'].get('delivery_id') == delivery_id for r in records)
    ctx.messages.on_ack = check_record
    results = issue_packages(ctx, current_block=1)
    assert [result['status'] for result in results] == ['refused'] * 3
    assert ctx.messages.acks == ids
    assert ctx.messages.fetch('OpeningRequest') == []
    assert ctx.actors.calls == []


def test_held_slot_and_one_outstanding_per_sender(tmp_path):
    with Store(tmp_path / 'store') as store:
        ctx, message = context(tmp_path, store)
        assert store.reserve('aa' * 32)
        assert issue_packages(ctx, current_block=1)[0]['reason'] == 'slot occupied'
        store.clear('aa' * 32)
        ctx.messages.messages = [message]
        assert issue_packages(ctx, current_block=2)[0]['status'] == 'issued'
        ctx.messages.messages = [{**message, 'deal_id': 'bb' * 32,
                                 'opening_request_hash': 'cc' * 32}]
        assert 'outstanding' in issue_packages(ctx, current_block=3)[0]['reason']
        assert len(ctx.actors.calls) == 1


def test_uncertain_actor_is_reconciled_on_redelivery(tmp_path):
    with Store(tmp_path / 'store') as store:
        ctx, message = context(tmp_path, store)
        ctx.actors.fail = True
        assert issue_packages(ctx, current_block=1)[0]['status'] == 'blocked'
        ctx.messages.messages = [message]
        assert issue_packages(ctx, current_block=2)[0]['status'] == 'blocked'
        assert len(ctx.actors.calls) == 2

def test_uncertain_post_retries_same_package_once_then_stops(tmp_path):
    with Store(tmp_path / 'store') as store:
        ctx, message = context(tmp_path, store)
        ctx.messages.fail = True
        assert issue_packages(ctx, current_block=1)[0]['status'] == 'pending'
        ctx.messages.fail = False
        issued = issue_packages(ctx, current_block=2)[0]
        assert issued['status'] == 'issued'
        ctx.messages.messages = [message]
        assert issue_packages(ctx, current_block=3)[0] == issued
        assert len(ctx.actors.calls) == 1
        assert ctx.messages.post_attempts == [issued['issued']['package']] * 2
        assert ctx.messages.posts == [issued['issued']['package']]
        post_records = [r for r in store.records(issued['issued']['expected_deal_id'])
                        if r['step'] == 'post_opening_package']
        assert [r['kind'] for r in post_records].count('uncertain') == 1
        assert [r['kind'] for r in post_records].count('result') == 1
        assert len({r['action_id'] for r in post_records}) == 1


def test_failed_attempt_retries_with_new_intent_and_succeeds(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    ctx.actors.results = [ActorResult('failed_nothing_sent', reason='TA lock timeout')]
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'failed'
    assert issue_packages(ctx, current_block=2)[0]['status'] == 'issued'
    records = [r for r in store.records(message['deal_id']) if r['step'] == 'actor:opening_package']
    intents = [r for r in records if r['kind'] == 'intent']
    assert len(intents) == 2
    assert intents[0]['action_id'] != intents[1]['action_id']
    assert len(ctx.actors.calls) == 2
    next_request, next_package = next_request_and_package(message, ctx.actors.package)
    ctx.messages.messages = [next_request]
    ctx.actors.package = next_package
    assert 'outstanding' in issue_packages(ctx, current_block=3)[0]['reason']


def test_three_failed_attempts_refuse_with_last_reason(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    ctx.actors.results = [ActorResult('failed_nothing_sent', reason=reason)
                          for reason in ('first', 'second', 'third')]
    for block in range(1, 4):
        result = issue_packages(ctx, current_block=block)[0]
    assert result['reason'] == 'third'
    ctx.messages.messages = [message]
    result = issue_packages(ctx, current_block=4)[0]
    assert result['status'] == 'refused'
    assert result['reason'] == 'third'
    assert len(ctx.actors.calls) == 3
    records = [r for r in store.records(message['deal_id']) if r['step'] == 'actor:opening_package']
    assert len([r for r in records if r['kind'] == 'intent']) == 3


def test_failed_attempt_is_not_outstanding_for_sender(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    ctx.actors.results = [ActorResult('failed_nothing_sent', reason='TA lock timeout')]
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'failed'
    next_request, next_package = next_request_and_package(message, ctx.actors.package)
    ctx.messages.messages = [next_request]
    ctx.actors.package = next_package
    assert issue_packages(ctx, current_block=2)[0]['status'] == 'issued'


def test_retry_uses_retained_sender_for_outstanding_limit(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    ctx.actors.results = [ActorResult('failed_nothing_sent', reason='TA lock timeout')]
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'failed'
    next_request, next_package = next_request_and_package(message, ctx.actors.package)
    ctx.messages.messages = [next_request]
    ctx.actors.package = next_package
    assert issue_packages(ctx, current_block=2)[0]['status'] == 'issued'
    # The same request bytes under another key are refused outright: a claim belongs
    # to its sender (S3-2 review), so they neither reach the actor nor its package.
    ctx.messages.messages = [{**message, 'sender_pubkey': private_key_to_public_key_hex(COMMS_CELL_KEY)}]
    result = issue_packages(ctx, current_block=3)[0]
    assert result['status'] == 'refused'
    assert result['reason'] == 'different sender for deal id'
    assert len(ctx.actors.calls) == 2


def test_failed_actor_retries_next_poll_without_new_mail(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    ctx.messages = NewMessagesInbox(message)
    ctx.actors.results = [ActorResult('failed_nothing_sent', reason='TA lock timeout')]
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'failed'
    assert len(ctx.actors.calls) == 1
    assert issue_packages(ctx, current_block=2)[0]['status'] == 'issued'
    assert len(ctx.actors.calls) == 2
    assert len(ctx.messages.posts) == 1
    assert issue_packages(ctx, current_block=3) == []
    assert len(ctx.actors.calls) == 2


def test_retained_claim_without_actor_intent_runs_without_new_mail(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    ctx.messages = NewMessagesInbox(message)
    ctx.messages.messages = []
    artifact = {'schema_version': 'mfg_opening_request_artifact/v1', 'status': 'OUTSTANDING',
                'opening_request_hex': message['opening_request_hex'],
                'opening_request_hash': message['opening_request_hash']}
    request_ref = store.retain(message['deal_id'], artifact)
    message_ref = store.retain(message['deal_id'], message)
    store.append(message['deal_id'], action_id='claim', step='opening_claim', kind='result',
                 input_digest='claim', evidence={'request_hash': message['opening_request_hash'],
                 'sender_pubkey': message['sender_pubkey'], 'request_ref': request_ref,
                 'message_ref': message_ref})
    assert issue_packages(ctx, current_block=2)[0]['status'] == 'issued'
    assert len(ctx.actors.calls) == 1
    assert issue_packages(ctx, current_block=3) == []
    assert len(ctx.actors.calls) == 1


def test_conflicting_delivery_does_not_prevent_pending_retry(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    ctx.messages = NewMessagesInbox(message)
    ctx.actors.results = [ActorResult('failed_nothing_sent', reason='TA lock timeout')]
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'failed'
    changed = bytearray.fromhex(message['opening_request_hex'])
    changed[100] ^= 1
    ctx.messages.messages = [{**message, 'opening_request_hex': changed.hex(),
                             'opening_request_hash': hashlib.sha256(changed).hexdigest()}]
    results = issue_packages(ctx, current_block=2)
    assert {result['status'] for result in results} == {'refused', 'issued'}
    assert len(ctx.actors.calls) == 2


def test_pending_publication_replayed_while_new_request_is_fetched(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    ctx.messages.fail = True
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'pending'
    next_request, next_package = next_request_and_package(message, ctx.actors.package)
    next_request['sender_pubkey'] = private_key_to_public_key_hex(COMMS_CELL_KEY)
    ctx.messages.messages = [next_request]
    ctx.actors.package = next_package
    ctx.messages.fail = False
    results = issue_packages(ctx, current_block=2)
    assert {r['request_hash'] for r in results} == {
        message['opening_request_hash'], next_request['opening_request_hash']}
    assert all(r['status'] == 'issued' for r in results)
    assert len(ctx.actors.calls) == 2
    assert len(ctx.messages.posts) == 2


def test_uncertain_post_retries_once_per_poll_without_new_mail(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    ctx.messages = NewMessagesInbox(message)
    ctx.messages.fail = True
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'pending'
    assert len(ctx.messages.post_attempts) == 1
    assert issue_packages(ctx, current_block=2)[0]['status'] == 'pending'
    assert len(ctx.messages.post_attempts) == 2
    ctx.messages.fail = False
    assert issue_packages(ctx, current_block=3)[0]['status'] == 'issued'
    assert len(ctx.messages.post_attempts) == 3
    assert all(post == ctx.messages.posts[0] for post in ctx.messages.post_attempts)
    assert issue_packages(ctx, current_block=4) == []
    assert len(ctx.messages.post_attempts) == 3
    assert len(ctx.actors.calls) == 1


def test_uncertain_actor_is_reconciled_without_new_mail(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    ctx.messages = NewMessagesInbox(message)
    ctx.actors.fail = True
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'blocked'
    issue_packages(ctx, current_block=2)
    issue_packages(ctx, current_block=3)
    assert len(ctx.actors.calls) == 3


@pytest.mark.parametrize('failure', ['actor', 'post'])
def test_duplicate_delivery_does_not_retry_within_one_poll(tmp_path, failure):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    ctx.messages.messages = [message, dict(message)]
    if failure == 'actor':
        ctx.actors.results = [ActorResult('failed_nothing_sent', reason='TA lock timeout')]
    else:
        ctx.messages.fail = True
    results = issue_packages(ctx, current_block=1)
    assert len(results) == 2
    assert results[0] == results[1]
    assert len(ctx.actors.calls) == 1
    assert len(ctx.messages.post_attempts) == (0 if failure == 'actor' else 1)


def test_expired_package_releases_sender_and_is_reported(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    first = issue_packages(ctx, current_block=100)[0]
    assert first['status'] == 'issued'
    package_record = next(r for r in store.records(message['deal_id'])
                          if r['step'] == 'opening_package' and r['kind'] == 'result')
    assert package_record['evidence']['issued_block'] == 100
    ctx.messages.messages = [message]
    assert issue_packages(ctx, current_block=109)[0]['status'] == 'issued'
    ctx.messages.messages = [message]
    # Until expiry is recorded the package still holds the sender's allowance.
    assert issue_packages(ctx, current_block=110)[0]['status'] == 'issued'
    assert expire_packages(ctx, current_block=110)[0]['status'] == 'expired'
    ctx.messages.messages = [message]
    assert issue_packages(ctx, current_block=110)[0]['status'] == 'expired'
    next_request, next_package = next_request_and_package(message, ctx.actors.package)
    ctx.messages.messages = [next_request]
    ctx.actors.package = next_package
    assert issue_packages(ctx, current_block=110)[0]['status'] == 'issued'
    assert len(ctx.actors.calls) == 2


def test_admitted_package_does_not_expire(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    assert issue_packages(ctx, current_block=100)[0]['status'] == 'issued'
    store.append(message['deal_id'], action_id='admit', step='admission_claim', kind='result',
                 input_digest='admission', evidence={})
    ctx.messages.messages = [message]
    assert issue_packages(ctx, current_block=1000)[0]['status'] == 'issued'
    next_request, next_package = next_request_and_package(message, ctx.actors.package)
    ctx.messages.messages = [next_request]
    ctx.actors.package = next_package
    result = issue_packages(ctx, current_block=1000)[0]
    assert result['status'] == 'refused'
    assert 'outstanding' in result['reason']
    assert len(ctx.actors.calls) == 1


def test_missing_issued_block_blocks_and_keeps_sender_limit(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    assert issue_packages(ctx, current_block=100)[0]['status'] == 'issued'
    package_record = next(r for r in store.records(message['deal_id'])
                          if r['step'] == 'opening_package' and r['kind'] == 'result')
    del package_record['evidence']['issued_block']
    ctx.messages.messages = [message]
    assert issue_packages(ctx, current_block=1000)[0]['status'] == 'blocked'
    next_request, next_package = next_request_and_package(message, ctx.actors.package)
    ctx.messages.messages = [next_request]
    ctx.actors.package = next_package
    assert 'outstanding' in issue_packages(ctx, current_block=1000)[0]['reason']
    assert len(ctx.actors.calls) == 1


@pytest.mark.parametrize('lifetime', [None, 0, -1, True, 1.5, '10'])
def test_invalid_package_lifetime_is_refused_before_actor(tmp_path, lifetime):
    store = FakeStore(tmp_path / 'store')
    ctx, _ = context(tmp_path, store)
    if lifetime is None:
        del ctx.config['package_lifetime_blocks']
    else:
        ctx.config['package_lifetime_blocks'] = lifetime
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'refused'
    assert ctx.actors.calls == []


def test_fake_store_retains_request_and_reconciles_uncertain_run(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    ctx.actors.fail = True
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'blocked'
    ctx.messages.messages = [message]
    assert issue_packages(ctx, current_block=2)[0]['status'] == 'blocked'
    claim = store.records(message['deal_id'])[0]
    retained = json.loads((store.lease_dir(message['deal_id']) / 'inputs' /
                           claim['evidence']['request_ref']).read_text())
    assert retained['opening_request_hex'] == message['opening_request_hex']
    assert [r['kind'] for r in store.records(message['deal_id'])
            if r['step'] != 'opening_delivery'] == ['result', 'intent', 'blocked', 'blocked']
    assert len(ctx.actors.calls) == 2


def test_unrelated_unresolved_intent_blocks_actor(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    store.append(message['deal_id'], action_id='other', step='activate', kind='intent',
                 input_digest='old', evidence={})
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'blocked'
    assert ctx.actors.calls == []
    assert [r['kind'] for r in store.records(message['deal_id'])
            if r['step'] == 'activate'] == ['intent', 'uncertain']


def test_blocked_delivery_resumes_after_unrelated_intent_resolved(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    store.append(message['deal_id'], action_id='other', step='activate', kind='intent',
                 input_digest='old', evidence={})
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'blocked'
    assert len(ctx.messages.acks) == 1
    assert ctx.actors.calls == []
    assert issue_packages(ctx, current_block=2) == []
    store.append(message['deal_id'], action_id='other', step='activate', kind='resolved',
                 input_digest='old', evidence={'result': {}})
    assert issue_packages(ctx, current_block=3)[0]['status'] == 'issued'
    assert len(ctx.actors.calls) == 1


def test_retired_sender_is_no_longer_outstanding(tmp_path):
    store = FakeStore(tmp_path / 'store')
    ctx, message = context(tmp_path, store)
    assert issue_packages(ctx, current_block=1)[0]['status'] == 'issued'
    # The manager journals the coordinator's retire result before clearing its slot.
    store.append(message['deal_id'], action_id='retire', step='retire', kind='result',
                 input_digest='retire-input', evidence={'result': {'retired': True}})
    store.held = {'lease_id': message['deal_id']}
    next_request = {**message, 'deal_id': 'bb' * 32, 'opening_request_hash': 'cc' * 32}
    ctx.messages.messages = [next_request]
    assert issue_packages(ctx, current_block=2)[0]['reason'] == 'slot occupied'
    store.held = None
    # A new request can reach the actor after retirement; this fake returns the old
    # package, so output identity validation blocks it instead of issuing it.
    ctx.messages.messages = [next_request]
    assert issue_packages(ctx, current_block=3)[0]['status'] == 'blocked'
    assert len(ctx.actors.calls) == 2


def test_package_requires_bootstrap_and_uses_its_epoch(tmp_path):
    with Store(tmp_path / 'store') as store:
        ctx, _ = context(tmp_path, store)
        bootstrap = store.availability()
        store.conn.execute('DELETE FROM availability_source WHERE id=1')
        assert issue_packages(ctx, current_block=1)[0]['status'] == 'blocked'
        assert not ctx.actors.calls
        store.set_availability(bootstrap)
        assert issue_packages(ctx, current_block=2)[0]['status'] == 'issued'
        manifest = json.loads(Path(ctx.actors.calls[-1][2]['args'][1]).read_text())
        assert manifest['availability']['availability_epoch_snapshot'] == bootstrap['epoch']

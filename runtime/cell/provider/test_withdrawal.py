"""Withdrawal decisions, never-activated claims, and crash boundaries."""
import json

import pytest

from protocol.setup.messages import canonical_json_bytes, make_unsigned_message, message_hash_hex, sign_message, verify_signed_message
from protocol.setup.signing import private_key_to_public_key_hex
from protocol.opening.test_open_flow import COMMS_CELL_KEY, COMMS_CLIENT_KEY
from runtime.cell.provider import withdrawal
from runtime.cell.provider.admission_step import admit_from_inbox
from runtime.cell.provider.manager import ProviderManager, end_unactivated_claim, run_once
from runtime.cell.provider.opening import _outstanding, _package_expired, issue_packages
from runtime.cell.provider.store import Store, digest
from runtime.cell.provider.test_admission_step import setup
from runtime.cell.provider.test_opening import context, next_request_and_package


class Crash(BaseException):
    pass


class Inbox:
    def __init__(self, store):
        self.store = store
        self.messages = {name: [] for name in ('OpeningRequest', 'PackageWithdrawal',
                                              'OpeningAuthorization', 'InitDepositNotice')}
        self.posts = []
        self.acks = []
        self.fail_post = False

    def fetch(self, message_type):
        return list(self.messages[message_type])

    def ack(self, message_type, delivery_id):
        message = self.messages[message_type][0]
        if message_type == 'PackageWithdrawal':
            records = self.store.records(message['deal_id'])
            assert any(r['step'] in ('package_withdrawal', 'withdrawal_delivery') and
                       r['evidence']['delivery_id'] == delivery_id for r in records)
            for record in records:
                if record['step'] == 'package_withdrawal':
                    verify_signed_message(record['evidence']['result'])
        self.acks.append((message_type, delivery_id))
        self.messages[message_type].pop(0)

    def post(self, message):
        verify_signed_message(message)
        self.posts.append(canonical_json_bytes(message))
        if self.fail_post:
            raise OSError('post result lost')


def prepare(tmp_path, store, *, issued_deal_override=None):
    ctx, issued, authorization, notice = setup(store, issued_deal_override=issued_deal_override)
    ctx.messages = Inbox(store)
    key = tmp_path / 'cell-key.json'
    key.write_text(json.dumps({'private_key': COMMS_CELL_KEY}))
    ctx.config['cell_comms_private_key'] = str(key)
    store.append(issued.expected_deal_id, action_id='opening', step='opening_claim', kind='result',
                 input_digest='opening', evidence={'sender_pubkey': issued.expected_client_comms_pubkey})
    return ctx, issued, authorization, notice


def request(issued, **changes):
    fields = dict(run_id=issued.expected_run_id, deal_id=issued.expected_deal_id,
                  sender_pubkey=issued.expected_client_comms_pubkey,
                  opening_package_hash=message_hash_hex(issued.package),
                  opening_request_hash=issued.package['opening_request_hash'],
                  cell_comms_pubkey=issued.expected_cell_comms_pubkey)
    fields.update(changes)
    key = COMMS_CLIENT_KEY if fields['sender_pubkey'] == issued.expected_client_comms_pubkey else '03' * 32
    return sign_message(make_unsigned_message('PackageWithdrawal', **fields), key)


def deliver(ctx, message, delivery_id='1'):
    ctx.messages.messages['PackageWithdrawal'] = [{**message, 'delivery_id': delivery_id}]


def decisions(store, lease):
    return [r for r in store.records(lease) if r['step'] == 'package_withdrawal']


def outstanding(store, issued, block=11):
    return _outstanding(store, issued.expected_client_comms_pubkey, 'ff' * 32, block, 20)


@pytest.mark.parametrize('field,value', [
    ('sender_pubkey', private_key_to_public_key_hex('03' * 32)),
    ('cell_comms_pubkey', private_key_to_public_key_hex('04' * 32)),
    ('opening_package_hash', '55' * 32), ('opening_request_hash', '66' * 32),
    ('run_id', 'another-run'), ('deal_id', '77' * 32),
])
def test_each_binding_failure_is_ignored_and_acknowledged(tmp_path, field, value):
    with Store(tmp_path / 'store') as store:
        ctx, issued, _, _ = prepare(tmp_path, store)
        message = request(issued, **{field: value})
        deliver(ctx, message)
        result = withdrawal.withdraw_packages(ctx, current_block=11)
        assert result[0]['status'] == 'ignored'
        assert ctx.messages.acks == [('PackageWithdrawal', '1')]
        records = store.records(message['deal_id'])
        record = next(r for r in records if r['step'] == 'withdrawal_delivery')
        assert record['evidence']['outcome']['reason']
        assert store.read_input_json(message['deal_id'], record['evidence']['message_ref']) == message
        assert not ctx.messages.posts and not ctx.coordinator.requests
        assert not decisions(store, issued.expected_deal_id)
        assert outstanding(store, issued)


def test_deal_binding_uses_retained_issued_identity(tmp_path):
    with Store(tmp_path / 'store') as store:
        # One retained package can disagree with the signed wire deal.
        ctx, issued, _, _ = prepare(tmp_path, store, issued_deal_override='77' * 32)
        deliver(ctx, request(issued))
        assert withdrawal.withdraw_packages(ctx, current_block=11)[0] == {
            'lease_id': issued.expected_deal_id, 'status': 'ignored', 'reason': 'deal_id mismatch'}
        assert not ctx.messages.posts and outstanding(store, issued)


def test_withdrawal_frees_allowance_and_next_request_is_issued(tmp_path):
    with Store(tmp_path / 'store') as store:
        ctx, opening = context(tmp_path, store)
        ctx.messages = Inbox(store)
        ctx.messages.messages['OpeningRequest'] = [{**opening, 'delivery_id': '1'}]
        first = issue_packages(ctx, current_block=1)[0]['issued']
        from runtime.cell.provider.admission import IssuedPackage
        issued = IssuedPackage(**first)
        key = tmp_path / 'key.json'
        key.write_text(json.dumps({'privateKey': COMMS_CELL_KEY}))
        ctx.config['cell_comms_private_key'] = str(key)
        deliver(ctx, request(issued), '2')
        assert withdrawal.withdraw_packages(ctx, current_block=2)[0]['status'] == 'withdrawn'
        next_message, next_package = next_request_and_package(opening, first['package'])
        ctx.actors.package = next_package
        ctx.messages.messages['OpeningRequest'] = [{**next_message, 'delivery_id': '3'}]
        assert issue_packages(ctx, current_block=2)[0]['status'] == 'issued'
        assert len(ctx.actors.calls) == 2


def test_same_poll_withdrawal_wins_and_delayed_messages_never_resume(tmp_path):
    with Store(tmp_path / 'store') as store:
        ctx, issued, authorization, notice = prepare(tmp_path, store)
        deliver(ctx, request(issued))
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '2'}]
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '3'}]
        result = run_once(ctx, current_block=11, steps=[withdrawal.withdraw_packages, admit_from_inbox])
        assert result[0]['status'] == 'withdrawn'
        assert all(r['reason'] == 'package withdrawn' for r in result[1:])
        inbox = ctx.messages
    with Store(tmp_path / 'store') as store:
        ctx.store = inbox.store = store
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '4'}]
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '5'}]
        assert all(r['reason'] == 'package withdrawn' for r in admit_from_inbox(ctx, current_block=12))
        subject = ProviderManager(store, ctx.coordinator, ctx.chain, ctx.policy)
        assert subject.admit(issued, authorization, notice, current_block=12)['reason'] == 'package withdrawn'
        assert not any(r['step'] == 'admission_claim' for r in store.records(issued.expected_deal_id))
        assert not ctx.coordinator.requests and store.slot() is None
        assert len(inbox.acks) == 5


@pytest.mark.parametrize('block', [11, 100])
def test_refused_before_claim_and_expired_packages_can_be_withdrawn(tmp_path, block):
    with Store(tmp_path / 'store') as store:
        ctx, issued, _, _ = prepare(tmp_path, store)
        store.append(issued.expected_deal_id, action_id='pair', step='admission_pair', kind='result',
                     input_digest='pair', evidence={'outcome': {'status': 'refused', 'reason': 'not ready'}})
        deliver(ctx, request(issued))
        before = store.records(issued.expected_deal_id)
        assert withdrawal.withdraw_packages(ctx, current_block=block)[0]['status'] == 'withdrawn'
        assert store.records(issued.expected_deal_id)[:len(before)] == before
        assert not outstanding(store, issued)
        assert not any(r['step'] == 'admission_ended' for r in store.records(issued.expected_deal_id))
        assert not ctx.coordinator.requests


def test_prior_admission_refuses_withdrawal_and_keeps_allowance(tmp_path):
    with Store(tmp_path / 'store') as store:
        ctx, issued, authorization, notice = prepare(tmp_path, store)
        subject = ProviderManager(store, ctx.coordinator, ctx.chain, ctx.policy)
        first = subject.admit(issued, authorization, notice, current_block=11)
        assert first['status'] == 'admitted'
        before = list(ctx.coordinator.requests)
        deliver(ctx, request(issued))
        assert withdrawal.withdraw_packages(ctx, current_block=12)[0] == {
            'lease_id': issued.expected_deal_id, 'status': 'refused', 'reason': 'admitted'}
        assert subject.admit(issued, authorization, notice, current_block=12) == first
        assert ctx.coordinator.requests == before and outstanding(store, issued)


@pytest.mark.parametrize('failure', ['second_readiness', 'reservation'])
def test_failed_claim_ends_and_cannot_resume_even_after_restart(tmp_path, monkeypatch, failure):
    with Store(tmp_path / 'store') as store:
        ctx, issued, authorization, notice = prepare(tmp_path, store)
        subject = ProviderManager(store, ctx.coordinator, ctx.chain, ctx.policy)
        if failure == 'second_readiness':
            answers = iter([0, 'coordinator not ready'])
            monkeypatch.setattr(subject, '_ready', lambda *a: next(answers))
        else:
            monkeypatch.setattr(store, 'reserve', lambda lease: False)
        assert subject.admit(issued, authorization, notice, current_block=11)['status'] == 'refused'
        records = store.records(issued.expected_deal_id)
        assert len([r for r in records if r['step'] == 'admission_ended']) == 1
        assert not _outstanding(store, issued.expected_client_comms_pubkey, 'ff' * 32, 11, 20)
        assert _package_expired(records, 11, 20) is True
        inbox = ctx.messages
    with Store(tmp_path / 'store') as store:
        ctx.store = inbox.store = store
        subject = ProviderManager(store, ctx.coordinator, ctx.chain, ctx.policy)
        assert subject.admit(issued, authorization, notice, current_block=12)['reason'] == 'admission ended'
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '2'}]
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '3'}]
        assert all(r['reason'] == 'admission ended' for r in admit_from_inbox(ctx, current_block=12))
        deliver(ctx, request(issued))
        assert withdrawal.withdraw_packages(ctx, current_block=12)[0]['status'] == 'withdrawn'
        assert not ctx.coordinator.requests and store.slot() is None


def unfinished_claim(store, ctx, issued, authorization, notice, monkeypatch):
    subject = ProviderManager(store, ctx.coordinator, ctx.chain, ctx.policy)
    with monkeypatch.context() as patch:
        patch.setattr(store, 'reserve', lambda lease: (_ for _ in ()).throw(Crash()))
        with pytest.raises(Crash):
            subject.admit(issued, authorization, notice, current_block=11)


def refused_pair(store, lease, inputs=None, reason='coordinator not ready'):
    if inputs is None:
        claim = [r for r in store.records(lease) if r['step'] == 'admission_claim'][0]
        inputs = {k: claim['evidence']['inputs'][k] for k in ('authorization', 'notice')}
    store.append(lease, action_id='pair', step='admission_pair', kind='result', input_digest='pair',
                 evidence={'inputs': inputs, 'outcome': {'status': 'refused', 'reason': reason}})


def test_refusing_a_different_pair_does_not_end_a_pending_claim(tmp_path, monkeypatch):
    """Review of S2-6: only the claimed pair's refusal may end the claim."""
    with Store(tmp_path / 'store') as store:
        ctx, issued, authorization, notice = prepare(tmp_path, store)
        unfinished_claim(store, ctx, issued, authorization, notice, monkeypatch)
        lease = issued.expected_deal_id
        refused_pair(store, lease, inputs={'authorization': 'aa' * 32, 'notice': 'bb' * 32},
                     reason='different content for deal id')
        admit_from_inbox(ctx, current_block=12)
        assert not [r for r in store.records(lease) if r['step'] == 'admission_ended']
        assert outstanding(store, issued)


def test_resume_reconciles_existing_refused_claim_without_deliveries(tmp_path, monkeypatch):
    with Store(tmp_path / 'store') as store:
        ctx, issued, authorization, notice = prepare(tmp_path, store)
        unfinished_claim(store, ctx, issued, authorization, notice, monkeypatch)
        refused_pair(store, issued.expected_deal_id)
        inbox = ctx.messages
    with Store(tmp_path / 'store') as store:
        ctx.store = inbox.store = store
        admit_from_inbox(ctx, current_block=12)
        assert len([r for r in store.records(issued.expected_deal_id) if r['step'] == 'admission_ended']) == 1
        assert not outstanding(store, issued)
        deliver(ctx, request(issued))
        assert withdrawal.withdraw_packages(ctx, current_block=12)[0]['status'] == 'withdrawn'
        assert not ctx.coordinator.requests


def test_ending_a_claim_never_redecides_a_refused_withdrawal(tmp_path, monkeypatch):
    with Store(tmp_path / 'store') as store:
        ctx, issued, authorization, notice = prepare(tmp_path, store)
        unfinished_claim(store, ctx, issued, authorization, notice, monkeypatch)
        deliver(ctx, request(issued))
        assert withdrawal.withdraw_packages(ctx, current_block=11)[0]['status'] == 'refused'
        original = decisions(store, issued.expected_deal_id)[0]
        refused_pair(store, issued.expected_deal_id)
        admit_from_inbox(ctx, current_block=12)
        assert not outstanding(store, issued)
        deliver(ctx, request(issued, generated_at='2026-11-12T18:00:00Z'), '2')
        assert withdrawal.withdraw_packages(ctx, current_block=12)[0]['status'] == 'refused'
        assert decisions(store, issued.expected_deal_id) == [original]
        assert ctx.messages.posts == [canonical_json_bytes(original['evidence']['result'])] * 2


@pytest.mark.parametrize('activation_kind', ['intent', 'uncertain', 'blocked', 'result', 'resolved', None])
def test_activation_of_any_kind_or_held_slot_never_ends(tmp_path, monkeypatch, activation_kind):
    with Store(tmp_path / 'store') as store:
        ctx, issued, authorization, notice = prepare(tmp_path, store)
        unfinished_claim(store, ctx, issued, authorization, notice, monkeypatch)
        if activation_kind is None:
            store.reserve(issued.expected_deal_id)
        else:
            store.append(issued.expected_deal_id, action_id='activation', step='activate', kind=activation_kind,
                         input_digest='activation', evidence={})
        refused_pair(store, issued.expected_deal_id)
        admit_from_inbox(ctx, current_block=12)
        assert not end_unactivated_claim(store, issued.expected_deal_id, 'not ready')
        assert not any(r['step'] == 'admission_ended' for r in store.records(issued.expected_deal_id))
        assert outstanding(store, issued, block=100)
        deliver(ctx, request(issued))
        assert withdrawal.withdraw_packages(ctx, current_block=12)[0]['status'] == 'refused'
        assert not ctx.coordinator.requests


@pytest.mark.parametrize('boundary', ['nothing_recorded', 'recorded_before_ack', 'acked_before_post',
                                      'post_uncertain', 'posted_before_result'])
def test_restart_table_reuses_one_decision_and_recorded_bytes(tmp_path, monkeypatch, boundary):
    with Store(tmp_path / 'store') as store:
        ctx, issued, _, _ = prepare(tmp_path, store)
        deliver(ctx, request(issued))
        with monkeypatch.context() as patch:
            if boundary == 'nothing_recorded':
                original = withdrawal._append
                def crash(*args, **kwargs):
                    if args[2] == 'package_withdrawal':
                        raise Crash()
                    return original(*args, **kwargs)
                patch.setattr(withdrawal, '_append', crash)
            elif boundary == 'recorded_before_ack':
                patch.setattr(ctx.messages, 'ack', lambda *a: (_ for _ in ()).throw(Crash()))
            elif boundary == 'acked_before_post':
                patch.setattr(withdrawal, '_post', lambda *a: (_ for _ in ()).throw(Crash()))
            elif boundary == 'posted_before_result':
                original = withdrawal._append
                def crash(*args, **kwargs):
                    if args[2:4] == ('post_package_withdrawal', 'result'):
                        raise Crash()
                    return original(*args, **kwargs)
                patch.setattr(withdrawal, '_append', crash)
            else:
                ctx.messages.fail_post = True
            if boundary == 'post_uncertain':
                assert withdrawal.withdraw_packages(ctx, current_block=11)[0]['status'] == 'pending'
            else:
                with pytest.raises(Crash):
                    withdrawal.withdraw_packages(ctx, current_block=11)
        saved = decisions(store, issued.expected_deal_id)
        assert len(saved) == (0 if boundary == 'nothing_recorded' else 1)
        if saved:
            assert not outstanding(store, issued)
        inbox = ctx.messages
    with Store(tmp_path / 'store') as store:
        ctx.store = inbox.store = store
        inbox.fail_post = False
        assert withdrawal.withdraw_packages(ctx, current_block=12)[0]['status'] == 'withdrawn'
        decision, = decisions(store, issued.expected_deal_id)
        if saved:
            assert decision == saved[0]
        encoded = canonical_json_bytes(decision['evidence']['result'])
        assert inbox.posts and all(post == encoded for post in inbox.posts)
        # Neither a repeated poll nor a restart creates another decision.
        withdrawal.withdraw_packages(ctx, current_block=13)
        assert len(decisions(store, issued.expected_deal_id)) == 1


def test_reused_delivery_id_with_different_content_raises_after_restart(tmp_path):
    with Store(tmp_path / 'store') as store:
        ctx, issued, _, _ = prepare(tmp_path, store)
        deliver(ctx, request(issued))
        withdrawal.withdraw_packages(ctx, current_block=11)
        inbox = ctx.messages
    with Store(tmp_path / 'store') as store:
        ctx.store = inbox.store = store
        # Even changing the deal cannot hide reuse from the retained delivery index.
        deliver(ctx, request(issued, deal_id='77' * 32))
        with pytest.raises(ValueError, match='delivery_id reused'):
            withdrawal.withdraw_packages(ctx, current_block=12)
        assert len(decisions(store, issued.expected_deal_id)) == 1
        assert len(inbox.posts) == 1


def test_duplicates_same_and_new_signed_bytes_return_original_result(tmp_path):
    with Store(tmp_path / 'store') as store:
        ctx, issued, _, _ = prepare(tmp_path, store)
        first = request(issued)
        for message, delivery_id in ((first, '1'), (first, '2'),
                (request(issued, generated_at='2026-11-12T18:00:00Z'), '3')):
            deliver(ctx, message, delivery_id)
            withdrawal.withdraw_packages(ctx, current_block=11)
        decision, = decisions(store, issued.expected_deal_id)
        assert decision['evidence']['result']['withdrawal_hash'] == message_hash_hex(first)
        assert ctx.messages.posts == [canonical_json_bytes(decision['evidence']['result'])] * 3


def test_withdrawal_stops_uncertain_package_posts_and_request_retries(tmp_path):
    with Store(tmp_path / 'store') as store:
        ctx, opening = context(tmp_path, store)
        ctx.messages.fail = True
        result = issue_packages(ctx, current_block=1)[0]
        assert result['status'] == 'pending'
        from runtime.cell.provider.admission import IssuedPackage
        issued = IssuedPackage(**result['issued'])
        inbox = Inbox(store)
        ctx.messages = inbox
        key = tmp_path / 'key.json'
        key.write_text(json.dumps({'private_key': COMMS_CELL_KEY}))
        ctx.config['cell_comms_private_key'] = str(key)
        deliver(ctx, request(issued))
        withdrawal.withdraw_packages(ctx, current_block=2)
        issue_packages(ctx, current_block=2)
        inbox.messages['OpeningRequest'] = [{**opening, 'delivery_id': '2'}]
        assert issue_packages(ctx, current_block=2)[0]['status'] == 'expired'
        assert len(ctx.actors.calls) == 1
        assert len(inbox.posts) == 1


def test_service_orders_withdrawal_before_admission(tmp_path, monkeypatch):
    from runtime.cell.provider import __main__ as service
    config = {name: str(tmp_path) for name in service._RUNTIME_PATHS}
    config['store_dir'] = str(tmp_path / 'store')
    config['db_path'] = str(tmp_path / 'provider.sqlite')
    monkeypatch.setattr(service, 'SqliteStore', lambda root, db: Store(root))
    path = tmp_path / 'config.json'
    path.write_text(json.dumps(config))
    monkeypatch.setattr(service, 'validate_config', lambda value: value)
    monkeypatch.setattr(service, 'build_context', lambda config, store: None)
    seen = []
    monkeypatch.setattr(service, 'run_loop', lambda ctx, steps, once: seen.extend(s.__name__ for s in steps))
    monkeypatch.setattr(service, 'sqlite_package_version', lambda: {'package_version': 'test', 'package_version_reason': 'fixture'})
    from runtime.cell.provider import api_server
    stopped = []
    monkeypatch.setattr(api_server, 'start_api', lambda config: type('Server', (), {'stop': lambda self: stopped.append(True)})())
    service.main(['--config', str(path), '--once'])
    assert seen == ['expire_packages', 'issue_packages', 'withdraw_packages', 'admit_from_inbox',
                    'open_leases', 'watch', 'retire_released']
    assert stopped == [True]


def test_uncertain_activation_blocks_retry_without_being_ended(tmp_path, monkeypatch):
    with Store(tmp_path / 'store') as store:
        ctx, issued, authorization, notice = prepare(tmp_path, store)
        subject = ProviderManager(store, ctx.coordinator, ctx.chain, ctx.policy)
        original = ctx.coordinator.request
        def lost_result(payload):
            original(payload)
            raise OSError('activation result lost')
        with monkeypatch.context() as patch:
            patch.setattr(ctx.coordinator, 'request', lost_result)
            with pytest.raises(OSError):
                subject.admit(issued, authorization, notice, current_block=11)
        inbox = ctx.messages
    with Store(tmp_path / 'store') as store:
        ctx.store = inbox.store = store
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '2'}]
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '3'}]
        assert admit_from_inbox(ctx, current_block=12)[-1]['status'] == 'blocked'
        assert not any(r['step'] == 'admission_ended' for r in store.records(issued.expected_deal_id))
        assert len(ctx.coordinator.requests) == 1
        assert store.slot()['lease_id'] == issued.expected_deal_id
        deliver(ctx, request(issued))
        assert withdrawal.withdraw_packages(ctx, current_block=12)[0]['status'] == 'refused'
        assert len(ctx.coordinator.requests) == 1


def test_uncertain_refusal_publication_does_not_block_existing_lease_retirement(tmp_path):
    with Store(tmp_path / 'store') as store:
        ctx, issued, authorization, notice = prepare(tmp_path, store)
        subject = ProviderManager(store, ctx.coordinator, ctx.chain, ctx.policy)
        admitted = subject.admit(issued, authorization, notice, current_block=11)
        assert admitted['status'] == 'admitted'
        ctx.messages.fail_post = True
        deliver(ctx, request(issued))
        assert withdrawal.withdraw_packages(ctx, current_block=12)[0]['withdrawal_outcome'] == 'refused'
        assert len(ctx.coordinator.requests) == 1
        # Result publication is replay-safe; the already admitted lease still
        # terminates through the usual never-opened retirement path.
        assert subject.retire(issued.expected_deal_id, admitted['generation']) == {'status': 'retired'}
        assert [r['op'] for r in ctx.coordinator.requests] == ['activate', 'drain', 'retire']
        assert store.slot() is None

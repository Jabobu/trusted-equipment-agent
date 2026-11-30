"""Database inbox and execution-boundary pause regressions."""
import json

from runtime.cell.provider.admission_step import admit_from_inbox
from runtime.cell.provider.setup_messages import SetupMessageStore
from runtime.cell.provider.manager import ProviderManager, run_once
from runtime.cell.provider.opening import _claim, _issue, issue_packages
from runtime.cell.provider.store import SqliteStore
from runtime.cell.provider.test_admission_step import setup
from runtime.cell.provider.test_opening import context
from runtime.cell.provider.withdrawal import withdraw_packages


def database(tmp_path):
    return SqliteStore(tmp_path / 'store', tmp_path / 'state' / 'provider.sqlite',
                       create=True, require_guard=False)


def test_pending_admission_is_paused_at_execution_boundary(tmp_path):
    with database(tmp_path) as store:
        store.set_intake_paused(False)
        ctx, issued, authorization, notice = setup(store)
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '1'}]
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '2'}]
        ctx.chain.challenge_window = OSError('unavailable')
        assert admit_from_inbox(ctx, current_block=11)[-1]['status'] == 'pending'
        assert ctx.messages.messages == {'OpeningAuthorization': [], 'InitDepositNotice': []}
        before = store.records(issued.expected_deal_id)
        ctx.chain.challenge_window = 20
        store.set_intake_paused(True)
        seen = []
        def watch(ctx, *, current_block):
            seen.append('watch')
            return []
        def retire_released(ctx, *, current_block):
            seen.append('retire')
            return []
        steps = [admit_from_inbox, watch, retire_released]
        assert run_once(ctx, current_block=12, steps=steps) == []
        assert seen == ['watch', 'retire']
        assert store.records(issued.expected_deal_id) == before
        assert not ctx.coordinator.requests
        assert ProviderManager(store, ctx.coordinator, ctx.chain, ctx.policy).admit(
            issued, authorization, notice, current_block=12) == {'status': 'pending', 'reason': 'intake paused'}
        store.set_intake_paused(False)
        assert run_once(ctx, current_block=13, steps=steps)[-1]['status'] == 'admitted'
        assert len(ctx.coordinator.requests) == 1


def test_unfinished_issuance_is_paused_until_resume(tmp_path):
    with database(tmp_path) as store:
        ctx, message = context(tmp_path, store)
        assert _claim(ctx, message, 1) is None
        ctx.messages.messages = []
        before = store.records(message['deal_id'])
        assert run_once(ctx, current_block=1, steps=[issue_packages]) == []
        assert not ctx.actors.calls
        assert store.records(message['deal_id']) == before
        assert _issue(ctx, message, 1) == {'status': 'pending', 'reason': 'intake paused'}
        store.set_intake_paused(False)
        assert run_once(ctx, current_block=1, steps=[issue_packages])[0]['status'] == 'issued'
        assert len(ctx.actors.calls) == 1


def test_inbox_api_identities_and_ack(tmp_path):
    with database(tmp_path) as store:
        ctx, issued, authorization, notice = setup(store)
        inbox = SetupMessageStore(store)
        assert inbox.add_inbox(authorization) == 'api-1'
        assert inbox.add_inbox(notice) == 'api-2'
        assert inbox.add_inbox(notice) == 'api-2'
        assert inbox.fetch('OpeningAuthorization')[0]['delivery_id'] == 'api-1'
        assert inbox.fetch('InitDepositNotice')[0]['delivery_id'] == 'api-2'
        inbox.ack('OpeningAuthorization', 'api-1')
        assert inbox.fetch('OpeningAuthorization') == []
        assert len(inbox.fetch('InitDepositNotice')) == 1


def test_inbox_admission_is_processed_once(tmp_path):
    with database(tmp_path) as store:
        ctx, issued, authorization, notice = setup(store)
        inbox = SetupMessageStore(store)
        inbox.add_inbox(authorization)
        inbox.add_inbox(notice)
        ctx.messages = inbox
        store.set_intake_paused(False)
        assert admit_from_inbox(ctx, current_block=11)[-1]['status'] == 'admitted'
        assert inbox.fetch('OpeningAuthorization') == []
        assert inbox.fetch('InitDepositNotice') == []
        admit_from_inbox(ctx, current_block=12)
        assert len(ctx.coordinator.requests) == 1


def test_outbox_stores_signed_package_byte_for_byte(tmp_path):
    from protocol.setup.messages import canonical_json_text
    with database(tmp_path) as store:
        ctx, issued, _, _ = setup(store)
        store.append(issued.expected_deal_id, action_id='claim', step='opening_claim', kind='result',
                     input_digest='fixture', evidence={'sender_pubkey': issued.expected_client_comms_pubkey})
        outbox = SetupMessageStore(store)
        outbox.post(issued.package)
        outbox.post(issued.package)
        rows = store.conn.execute('SELECT envelope_json, recipient_pubkey FROM outbox').fetchall()
        assert rows == [(canonical_json_text(issued.package), issued.expected_client_comms_pubkey)]


def test_coordinator_evidence_query_and_digest(tmp_path):
    import hashlib
    import pytest
    from runtime.cell.provider.coordinator_evidence import CoordinatorEvidence
    path = tmp_path / 'receipt.jsonl'
    raw = b'{"event":"test"}\n'
    path.write_bytes(raw)
    class Control:
        def request(self, request):
            assert request == {'op': 'evidence', 'lease_id': 'aa'}
            return {'ok': True, 'result': {'activation': {'generation': 2},
                'receipt_events': [{'event': 'test'}], 'receipt_path': str(path),
                'receipt_sha256': hashlib.sha256(raw).hexdigest()}}
    evidence = CoordinatorEvidence(Control())
    snapshot = evidence.query('aa')
    assert evidence.activation('aa') == {'generation': 2}
    assert json.loads(evidence.receipts('aa', snapshot)) == {'event': 'test'}
    assert evidence.verified_receipt_path('aa', snapshot) == path
    path.write_bytes(raw + b'changed')
    with pytest.raises(OSError, match='digest mismatch'):
        evidence.verified_receipt_path('aa', snapshot)


def test_api_delivery_ids_are_unique_and_sequential(tmp_path):
    import random
    from protocol.setup.messages import sign_message
    from protocol.opening.test_open_flow import COMMS_CLIENT_KEY
    rng = random.Random(6639)
    expected = {}
    api_ids = []
    with database(tmp_path) as store:
        _, _, authorization, _ = setup(store)
        inbox = SetupMessageStore(store)
        operations = list(range(30))
        rng.shuffle(operations)
        for n in operations:
            message = sign_message({**authorization, 'run_id': 'api-%d' % n}, COMMS_CLIENT_KEY)
            delivery = inbox.add_inbox(message)
            api_ids.append(delivery)
            assert inbox.add_inbox(message) == delivery
            assert delivery not in expected
            expected[delivery] = message
        assert api_ids == ['api-%d' % n for n in range(1, 31)]
    with SqliteStore(tmp_path / 'store', tmp_path / 'state' / 'provider.sqlite', require_guard=False) as store:
        actual = SetupMessageStore(store).fetch('OpeningAuthorization')
        assert len(actual) == len(expected)
        for row in actual:
            delivery = row.pop('delivery_id')
            assert row == expected.pop(delivery)
        assert not expected


def test_manager_waits_for_busy_database_then_blocks_step(tmp_path):
    import sqlite3
    import time
    from types import SimpleNamespace

    with database(tmp_path) as store:
        blocker = sqlite3.connect(store.db_path, isolation_level=None)
        blocker.execute('BEGIN IMMEDIATE')
        def claim(ctx, *, current_block):
            ctx.store.append('aa', action_id='a', step='admission_claim', kind='result',
                             input_digest='d', evidence={})
            return []
        start = time.monotonic()
        try:
            assert run_once(SimpleNamespace(store=store), current_block=1, steps=[claim]) == [
                {'step': 'claim', 'status': 'blocked', 'reason': 'provider database busy'}]
            assert time.monotonic() - start >= 9.5
            assert store.records('aa') == []
        finally:
            blocker.rollback()
            blocker.close()


def test_full_database_blocks_step_without_partial_input(tmp_path):
    from types import SimpleNamespace
    with database(tmp_path) as store:
        pages = store.conn.execute('PRAGMA page_count').fetchone()[0]
        store.conn.execute('PRAGMA max_page_count=%d' % (pages + 1))
        def retain(ctx, *, current_block):
            ctx.store.retain('aa', {'payload': 'x' * (1024 * 1024)})
            return []
        assert run_once(SimpleNamespace(store=store), current_block=1, steps=[retain]) == [
            {'step': 'retain', 'status': 'blocked', 'reason': 'provider database full'}]
        assert store.conn.execute('SELECT COUNT(*) FROM retained_inputs').fetchone()[0] == 0
        assert not store.conn.in_transaction


def test_sixty_second_actor_holds_no_database_transaction(tmp_path):
    import threading
    import time
    from types import SimpleNamespace
    from protocol.setup.messages import sign_message
    from protocol.opening.test_coordinator_auth import _materials
    from protocol.opening.test_open_flow import COMMS_CLIENT_KEY
    from runtime.cell.provider.store import connect_db

    with database(tmp_path) as store:
        ctx, message = context(tmp_path, store)
        store.set_intake_paused(False)
        original = ctx.actors
        _, _, authorization, _, _ = _materials()
        messages = [sign_message({**authorization, 'run_id': 'actor-test-%d' % i}, COMMS_CLIENT_KEY)
                    for i in range(3)]
        actor_started = threading.Event()
        failures, committed = [], []
        class SlowActor:
            def run(self, *args, **kwargs):
                assert not store.conn.in_transaction
                actor_started.set()
                time.sleep(60)
                assert not store.conn.in_transaction
                return original.run(*args, **kwargs)
        def submit():
            try:
                assert actor_started.wait(10)
                start = time.monotonic()
                conn = connect_db(store.db_path)
                try:
                    inbox = SetupMessageStore(SimpleNamespace(conn=conn, hook=lambda name: None))
                    for offset, item in zip((0, 29, 58), messages):
                        delay = start + offset - time.monotonic()
                        if delay > 0:
                            time.sleep(delay)
                        committed.append(inbox.add_inbox(item))
                finally:
                    conn.close()
            except BaseException as exc:
                failures.append(exc)
        ctx.actors = SlowActor()
        thread = threading.Thread(target=submit)
        thread.start()
        start = time.monotonic()
        result = issue_packages(ctx, current_block=1)
        elapsed = time.monotonic() - start
        thread.join(5)
        assert not thread.is_alive()
        assert not failures
        assert elapsed >= 60
        assert result[0]['status'] == 'issued'
        assert committed == ['api-1', 'api-2', 'api-3']
        assert len(store.conn.execute('SELECT * FROM inbox').fetchall()) == 3


def test_duplicate_projection_decisions_block_the_step_atomically(tmp_path):
    from types import SimpleNamespace

    for index, (journal_step, table, evidence) in enumerate((
            ('admission_claim', 'admissions', {}),
            ('package_withdrawal', 'withdrawals',
             {'result': {'withdrawal_hash': 'a', 'outcome': 'withdrawn', 'reason': None}}))):
        with database(tmp_path / str(index)) as store:
            store.append('aa', action_id='first', step=journal_step, kind='result',
                         input_digest='one', evidence=evidence)
            prior = store.records('aa')
            projection = store.conn.execute('SELECT * FROM ' + table).fetchall()
            def duplicate(ctx, *, current_block):
                ctx.store.append('aa', action_id='second', step=journal_step, kind='result',
                                 input_digest='two', evidence=evidence)
                return []
            assert run_once(SimpleNamespace(store=store), current_block=1, steps=[duplicate]) == [
                {'step': 'duplicate', 'status': 'blocked', 'reason': 'provider database constraint violation'}]
            assert store.records('aa') == prior
            assert store.conn.execute('SELECT * FROM ' + table).fetchall() == projection
            assert not store.conn.in_transaction

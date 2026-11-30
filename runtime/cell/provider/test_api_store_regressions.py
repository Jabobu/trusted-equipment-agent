"""Regressions from Codex's review of the S3-2 draft (13 November).

1. Another customer re-signing the same OpeningRequest bytes must not receive the
   first customer's package, through issuance or request status, also after restart.
2. An allowance is freed only by a recorded expiry: a failed expiry write cannot let a
   replacement package be issued, and a recorded expiry survives a lower block.
"""
from pathlib import Path

import pytest

from protocol.setup.messages import make_unsigned_message, sign_message
from protocol.setup.signing import private_key_to_public_key_hex
from protocol.opening.test_open_flow import COMMS_CLIENT_KEY
from runtime.cell.provider.api_status import lease_response, request_status
from runtime.cell.provider.setup_messages import SetupMessageStore
from runtime.cell.provider.opening import expire_packages, issue_packages, _package_expired
from runtime.cell.provider.store import Store, StoreError
from runtime.cell.provider.test_opening import context, next_request_and_package

OTHER_KEY = '19' * 32


def test_same_request_bytes_from_another_customer_get_nothing_also_after_restart(tmp_path):
    root = tmp_path / 'store'
    with Store(root) as store:
        ctx, fields = context(tmp_path, store)
        ctx.messages = SetupMessageStore(store)
        original = sign_message(make_unsigned_message('OpeningRequest', **fields), COMMS_CLIENT_KEY)
        original_id = ctx.messages.add_inbox(original)
        assert issue_packages(ctx, current_block=1)[0]['status'] == 'issued'
        other_public = private_key_to_public_key_hex(OTHER_KEY)
        replay = sign_message({**original, 'sender_pubkey': other_public}, OTHER_KEY)
        replay_id = ctx.messages.add_inbox(replay)
        outcome = issue_packages(ctx, current_block=2)
        assert outcome[0] == {'request_hash': fields['opening_request_hash'], 'status': 'refused',
                              'reason': 'different sender for deal id'}
        assert len(ctx.actors.calls) == 1
        own = request_status(store.conn, original_id)
        assert own['status'] == 'issued' and own.get('result')
    with Store(root) as store:   # restart: the decisions are read back from the journal
        replay_status = request_status(store.conn, replay_id)
        assert replay_status['status'] == 'refused'
        assert 'result' not in replay_status or replay_status['result'] is None
        assert request_status(store.conn, original_id)['status'] == 'issued'
        assert lease_response(store.conn, fields['deal_id'], other_public) is None


def test_failed_expiry_write_keeps_the_allowance_and_recorded_expiry_is_final(tmp_path, monkeypatch):
    root = tmp_path / 'store'
    with Store(root) as store:
        ctx, fields = context(tmp_path, store)
        ctx.messages = SetupMessageStore(store)
        ctx.messages.add_inbox(sign_message(make_unsigned_message('OpeningRequest', **fields), COMMS_CLIENT_KEY))
        assert issue_packages(ctx, current_block=1)[0]['status'] == 'issued'
        old_deal = fields['deal_id']
        lifetime = ctx.config['package_lifetime_blocks']
        next_fields, next_package = next_request_and_package(fields, ctx.actors.package)
        ctx.actors.package = next_package
        ctx.messages.add_inbox(sign_message(make_unsigned_message('OpeningRequest', **next_fields), COMMS_CLIENT_KEY))
        late = 1 + lifetime + 5
        # The expiry write fails: the old package keeps the sender's allowance.
        original_append = store.append
        def failing_append(lease_id, **record):
            if record.get('step') == 'package_expired':
                raise StoreError('disk full')
            return original_append(lease_id, **record)
        monkeypatch.setattr(store, 'append', failing_append)
        with pytest.raises(StoreError):
            expire_packages(ctx, current_block=late)
        monkeypatch.setattr(store, 'append', original_append)
        refused = issue_packages(ctx, current_block=late)
        assert refused[0]['status'] == 'refused' and 'outstanding' in refused[0]['reason']
        assert len(ctx.actors.calls) == 1
        assert _package_expired(store.records(old_deal), late, lifetime) is False
        # Once recorded, expiry frees the allowance and holds under a lower block.
        assert expire_packages(ctx, current_block=late)[0]['status'] == 'expired'
        # The refused request was final for its delivery; the customer submits it again.
        ctx.messages.add_inbox(sign_message(make_unsigned_message(
            'OpeningRequest', **next_fields, generated_at='2026-11-13T10:00:00Z'), COMMS_CLIENT_KEY))
        assert issue_packages(ctx, current_block=late)[0]['status'] == 'issued'
    with Store(root) as store:
        assert _package_expired(store.records(old_deal), 2, lifetime) is True
        assert len([r for r in store.records(old_deal) if r['step'] == 'package_expired']) == 1


@pytest.mark.parametrize('code,message,reason', [
    (5, 'database is locked', 'provider database busy'),
    (5 | (2 << 8), 'database is locked', 'provider database busy'),   # extended SQLITE_BUSY_SNAPSHOT
    (6, 'database table is locked', 'provider database busy'),
    (13, 'database or disk is full', 'provider database full'),
    (None, 'database is locked', 'provider database busy'),           # Python 3.10: no error code
    (None, 'database or disk is full', 'provider database full'),
])
def test_busy_and_full_database_block_the_step_on_every_python(code, message, reason):
    """Both paths: the SQLite result code (Python 3.11+) and the message (Python 3.10, the Jetson host)."""
    import sqlite3
    from types import SimpleNamespace
    from runtime.cell.provider.manager import run_once
    def step(ctx, *, current_block):
        exc = sqlite3.OperationalError(message)
        if code is not None:
            exc.sqlite_errorcode = code
        raise exc
    ctx = SimpleNamespace(store=SimpleNamespace(intake_paused=lambda: False))
    assert run_once(ctx, current_block=1, steps=[step]) == [{'step': 'step', 'status': 'blocked', 'reason': reason}]


def test_other_operational_errors_still_raise():
    import sqlite3
    from types import SimpleNamespace
    from runtime.cell.provider.manager import run_once
    def step(ctx, *, current_block):
        exc = sqlite3.OperationalError('no such table: journal')
        exc.sqlite_errorcode = 1
        raise exc
    with pytest.raises(sqlite3.OperationalError):
        run_once(SimpleNamespace(store=SimpleNamespace(intake_paused=lambda: False)), current_block=1, steps=[step])


@pytest.mark.parametrize('error', ['database is locked', 'database or disk is full'])
def test_failed_expiry_write_blocks_issuance_and_admission_for_that_poll(tmp_path, error):
    """Codex, 13 November: run_once caught the failed expiry write and still admitted."""
    import sqlite3
    from runtime.cell.provider.admission_step import admit_from_inbox
    from runtime.cell.provider.manager import run_once
    from runtime.cell.provider.test_admission_step import setup
    from runtime.cell.provider.withdrawal import withdraw_packages
    with Store(tmp_path / 'store') as store:
        ctx, issued, auth, notice = setup(store)
        ctx.messages = SetupMessageStore(store)
        ctx.messages.add_inbox(auth)
        ctx.messages.add_inbox(notice)
        steps = [expire_packages, issue_packages, withdraw_packages, admit_from_inbox]
        original_append = store.append
        def failing(lease_id, **record):
            if record['step'] == 'package_expired':
                raise sqlite3.OperationalError(error)
            return original_append(lease_id, **record)
        store.append = failing
        outcomes = run_once(ctx, current_block=30, steps=steps)
        assert {'step': 'admit_from_inbox', 'status': 'blocked',
                'reason': 'package expiry not recorded this poll'} in outcomes
        assert {'step': 'issue_packages', 'status': 'blocked',
                'reason': 'package expiry not recorded this poll'} in outcomes
        assert not ctx.coordinator.requests
        assert not any(r['step'] in ('package_expired', 'admission_claim') for r in store.records(issued.expected_deal_id))
        store.append = original_append
        outcomes = run_once(ctx, current_block=30, steps=steps)
        assert any(r['step'] == 'package_expired' for r in store.records(issued.expected_deal_id))
        assert any(o.get('reason') == 'opening package expired' for o in outcomes)
        assert not ctx.coordinator.requests
        assert not any(r['step'] == 'admission_claim' for r in store.records(issued.expected_deal_id))


def test_schema_includes_the_api_tables_so_the_server_changes_no_schema(tmp_path):
    """The API's inbox digest column and nonce table are part of schema version 1."""
    with Store(tmp_path / 'store') as store:
        columns = {row[1] for row in store.conn.execute('PRAGMA table_info(inbox)')}
        tables = {row[0] for row in store.conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert 'envelope_sha256' in columns and 'api_nonces' in tables

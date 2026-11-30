"""The customer commits command intent before the coordinator sees a byte."""
import io
import json
import ssl

import pytest

from protocol.opening.coordinator_auth import ALL_AUTH_SCOPES
from runtime.client.coordinator_client import CoordinatorConnection
from runtime.client.customer.session import JournalledConnection, SessionBlocked
from runtime.client.customer.store import CustomerStore

LEASE = '11' * 32


@pytest.fixture
def store(tmp_path):
    with CustomerStore(tmp_path / 'customer') as db:
        db.create_lease(LEASE, 'test')
        yield db


class Sock:
    def __init__(self):
        self.timeout = 10

    def gettimeout(self):
        return self.timeout

    def settimeout(self, value):
        self.timeout = value


class ObservedWriter(io.BytesIO):
    def __init__(self, store, fail=False):
        super().__init__()
        self.store = store
        self.fail = fail
        self.records_at_write = []
        self.attempted = []

    def write(self, data):
        self.records_at_write = self.store.records(LEASE)
        self.attempted.append(data)
        if self.fail:
            raise ConnectionError('injected loss before write')
        return super().write(data)


def connection(store, response=b'{"ok":true}\n', *, fail_write=False):
    conn = CoordinatorConnection('host', 443, ssl.create_default_context())
    conn._sock = Sock()
    conn._rfile = io.BytesIO(response)
    conn._wfile = ObservedWriter(store, fail_write)
    conn._auth_next_counter = 17
    conn._auth_granted_scopes = tuple(ALL_AUTH_SCOPES)
    return conn


def test_exact_wire_bytes_in_intent_before_write_and_result_before_return(store):
    conn = connection(store)
    journalled = JournalledConnection(conn, store, LEASE)
    payload = {'command': 'begin_job', 'job_id': LEASE, 'agreement': 'abcd'}
    assert journalled.request(payload) == {'ok': True}
    sent = conn._wfile.getvalue()
    assert json.loads(sent)['request_counter'] == 17
    before = conn._wfile.records_at_write
    assert len(before) == 1 and before[0]['kind'] == 'intent'
    # The retained representation must permit recovering the exact bytes,
    # including the authentication counter injected by CoordinatorConnection.
    def strings(value):
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for item in value.values():
                yield from strings(item)
        elif isinstance(value, list):
            for item in value:
                yield from strings(item)

    assert sent.decode() in strings(before[0]['evidence']) or sent.hex() in strings(before[0]['evidence'])
    records = store.records(LEASE)
    assert [r['kind'] for r in records] == ['intent', 'result']
    assert records[0]['action_id'] == records[1]['action_id']


def test_failed_send_keeps_durable_intent(store):
    conn = connection(store, fail_write=True)
    journalled = JournalledConnection(conn, store, LEASE)
    with pytest.raises(ConnectionError):
        journalled.request({'command': 'begin_job', 'job_id': LEASE})
    records = store.records(LEASE)
    assert records[0]['kind'] == 'intent'
    assert not any(r['kind'] in {'result', 'resolved'} for r in records)


def test_lost_response_never_records_a_result(store):
    conn = connection(store, response=b'')
    journalled = JournalledConnection(conn, store, LEASE)
    with pytest.raises(ConnectionError):
        journalled.request({'command': 'begin_job', 'job_id': LEASE})
    assert len(conn._wfile.attempted) == 1
    records = store.records(LEASE)
    assert records[0]['kind'] == 'intent'
    assert not any(r['kind'] in {'result', 'resolved'} for r in records)


def test_failed_intent_commit_has_no_wire_effect(store, monkeypatch):
    conn = connection(store)
    journalled = JournalledConnection(conn, store, LEASE)
    def fail(*args, **kwargs):
        raise OSError('injected commit failure')
    monkeypatch.setattr(store, 'append', fail)
    with pytest.raises(OSError):
        journalled.request({'command': 'begin_job', 'job_id': LEASE})
    assert not conn._wfile.attempted


def test_result_commit_failure_remains_unresolved(store, monkeypatch):
    conn = connection(store)
    journalled = JournalledConnection(conn, store, LEASE)
    append = store.append
    def fail_result(*args, **kwargs):
        if kwargs['kind'] == 'result':
            raise OSError('injected result commit failure')
        return append(*args, **kwargs)
    monkeypatch.setattr(store, 'append', fail_result)
    with pytest.raises(OSError):
        journalled.request({'command': 'begin_job', 'job_id': LEASE})
    assert len(conn._wfile.attempted) == 1
    assert not any(r['kind'] in {'result', 'resolved'} for r in store.records(LEASE))


class CoordinatorDouble:
    def __init__(self, *, state=None, result=None, lose=False, refuse=False):
        self.calls = []
        self.state = state or {'ok': True, 'state': 'JOB_ACTIVE', 'job_id': LEASE,
                               'open_confirmed': True, 'blocked': False,
                               'operation_in_flight': None}
        self.result = result
        self.lose = lose
        self.refuse = refuse

    def request(self, payload, **kwargs):
        self.calls.append(dict(payload))
        if self.refuse:
            raise PermissionError('authorization refused')
        if payload['command'] == 'get_state':
            return dict(self.state)
        if payload['command'] == 'get_prc_result':
            return dict(self.result)
        if self.lose:
            raise ConnectionError('response lost after dispatch')
        return {'ok': True, 'receipt': 'feed'}


WORK = {'command': 'prc_dispatch', 'signed_intent': 'ab' * 402,
        'binding': 'cd', 'runtime': 'ef', 'operation_index': 1}


def lost_work(store):
    conn = CoordinatorDouble(lose=True)
    with pytest.raises(ConnectionError):
        JournalledConnection(conn, store, LEASE).request(WORK)
    assert [call['command'] for call in conn.calls] == ['prc_dispatch']


def test_unknown_work_blocks_without_redispatch(store):
    from runtime.client.customer.session import SessionBlocked
    lost_work(store)
    conn = CoordinatorDouble(result={'ok': True, 'status': 'unknown'})
    bridge = JournalledConnection(conn, store, LEASE, resume=True)
    with pytest.raises(SessionBlocked, match='operation_outcome_unknown'):
        bridge.recover()
    assert [call['command'] for call in conn.calls] == ['get_state', 'get_prc_result']
    assert store.records(LEASE)[-1]['kind'] == 'blocked'
    assert store.db.execute('SELECT state FROM leases WHERE lease_id=?', (LEASE,)).fetchone()[0] == 'blocked: operation_outcome_unknown'


def test_retained_result_is_returned_for_existing_verifier_without_redispatch(store):
    lost_work(store)
    retained = {'ok': True, 'status': 'completed', 'report': '1234', 'receipt': 'abcd'}
    conn = CoordinatorDouble(result=retained)
    bridge = JournalledConnection(conn, store, LEASE, resume=True)
    bridge.recover()
    assert bridge.request(WORK) == retained
    assert [call['command'] for call in conn.calls] == ['get_state', 'get_prc_result']
    assert conn.calls[-1]['execution_id'] == store.records(LEASE)[0]['evidence']['execution_id']


def test_authentication_refusal_records_session_unavailable(store):
    from runtime.client.customer.session import SessionBlocked
    lost_work(store)
    conn = CoordinatorDouble(refuse=True)
    bridge = JournalledConnection(conn, store, LEASE, resume=True)
    with pytest.raises(SessionBlocked, match='session_unavailable'):
        bridge.recover()
    assert [call['command'] for call in conn.calls] == ['get_state']
    assert store.records(LEASE)[-1]['kind'] == 'blocked'


def test_resume_does_not_accept_a_different_work_command(store):
    from runtime.client.customer.session import SessionBlocked
    lost_work(store)
    conn = CoordinatorDouble(result={'ok': True, 'status': 'completed', 'report': 'ab'})
    bridge = JournalledConnection(conn, store, LEASE, resume=True)
    bridge.recover()
    with pytest.raises(SessionBlocked):
        bridge.request({**WORK, 'signed_intent': 'cd' * 402})
    assert [call['command'] for call in conn.calls] == ['get_state', 'get_prc_result']


@pytest.mark.parametrize('payload', [
    {'command': 'begin_job', 'job_id': LEASE},
    {'command': 'confirm_state', 'client_cosig': 'ab' * 64},
    {'command': 'confirm_open_onchain'},
    WORK,
    {'command': 'abort_pending_prc_receipt', 'abort_authorization_v1': 'cd' * 32},
    {'command': 'close_job'},
])
@pytest.mark.parametrize('failure', ['intent', 'wire', 'answer'])
def test_each_session_command_is_intent_first_and_unresolved_on_crash(store, monkeypatch, payload, failure):
    conn = connection(store, response=b'' if failure == 'answer' else b'{"ok":true}\n',
                      fail_write=failure == 'wire')
    bridge = JournalledConnection(conn, store, LEASE)
    if failure == 'intent':
        def fail(*args, **kwargs):
            raise OSError('intent commit failure')
        monkeypatch.setattr(store, 'append', fail)
    with pytest.raises((OSError, ConnectionError)):
        bridge.request(payload)
    rows = store.records(LEASE)
    if failure == 'intent':
        assert not conn._wfile.attempted
        assert rows == []
    else:
        assert len(conn._wfile.attempted) == 1
        assert rows[0]['kind'] == 'intent'
        assert not any(r['kind'] in ('result', 'resolved') for r in rows)


def test_report_acceptance_cosign_is_journalled_before_wire(store):
    conn = connection(store, response=b'{"ok":true,"receipt":"ab"}\n')
    bridge = JournalledConnection(conn, store, LEASE)
    bridge.request({'command': 'confirm_state', 'client_cosig': '12' * 64})
    conn._rfile = io.BytesIO(b'')
    with pytest.raises(ConnectionError):
        bridge.request({'command': 'confirm_state', 'client_cosig': '34' * 64})
    rows = store.records(LEASE)
    assert [r['step'] for r in rows] == ['receipt0_cosign', 'receipt0_cosign', 'report_cosign']
    assert rows[-1]['kind'] == 'intent'
    assert rows[-1]['evidence']['payload']['client_cosig'] == '34' * 64


def test_later_authoritative_result_clears_session_block(store):
    from runtime.client.customer.session import SessionBlocked
    lost_work(store)
    unknown = CoordinatorDouble(result={'ok': True, 'status': 'unknown'})
    with pytest.raises(SessionBlocked, match='operation_outcome_unknown'):
        JournalledConnection(unknown, store, LEASE, resume=True).recover()
    retained = {'ok': True, 'status': 'completed', 'report': '1234'}
    JournalledConnection(CoordinatorDouble(result=retained), store, LEASE, resume=True).recover()
    assert store.db.execute('SELECT state FROM leases WHERE lease_id=?', (LEASE,)).fetchone()[0] == 'running'
    assert store.records(LEASE)[-1]['kind'] == 'resolved'


def test_session_recovery_does_not_clear_an_unrelated_uncertainty(store):
    lost_work(store)
    store.append(LEASE, action_id='other', step='chain_transaction', kind='intent',
                 input_digest='a' * 64, evidence={})
    with store.db:
        store.db.execute('UPDATE leases SET state=? WHERE lease_id=?', ('blocked: other', LEASE))
    retained = {'ok': True, 'status': 'completed', 'report': '1234'}
    JournalledConnection(CoordinatorDouble(result=retained), store, LEASE, resume=True).recover()
    assert store.db.execute('SELECT state FROM leases WHERE lease_id=?', (LEASE,)).fetchone()[0] == 'blocked: other'


def test_earlier_uncertain_chain_action_prevents_coordinator_send(store):
    from runtime.client.customer.session import SessionBlocked
    store.append(LEASE, action_id='chain-1', step='fund', kind='intent',
                 input_digest='a' * 64, evidence={})
    conn = connection(store)
    with pytest.raises(SessionBlocked, match='earlier_action_uncertain'):
        JournalledConnection(conn, store, LEASE).request({'command': 'begin_job', 'job_id': LEASE})
    assert not conn._wfile.attempted
    assert store.records(LEASE)[-1]['kind'] == 'blocked'


def test_resume_cosign_restores_recorded_signature_for_same_receipt(monkeypatch):
    from protocol.receipts.client_protocol import ReceiptV2, receipt_v2_full_hash
    from runtime.client.coordinator_client import ManufacturingClient
    from runtime.client.customer.live_session import DurableManufacturingClient

    receipt = ReceiptV2(job_id=bytes.fromhex(LEASE), sequence=1, prev_hash=bytes(32),
        command_digest=bytes.fromhex('11' * 32), policy_verdict=0, sensor_digest=bytes(32),
        post_fk_ok=False, timestamp_ms=0, origin_hash=bytes(32), jetson_sig=bytes(64),
        client_cosig=bytes(64))
    class Saved:
        def saved_confirmation(self, current):
            assert current is receipt
            return {'command': 'confirm_state', 'client_cosig': 'ab' * 64}

    client = object.__new__(DurableManufacturingClient)
    client._conn = Saved()
    client._receipts = [receipt]
    client._pending_confirmation = None
    def observe(self, **kwargs):
        assert self._pending_confirmation == (receipt_v2_full_hash(receipt), bytes.fromhex('ab' * 64))
        return 'confirmed'
    monkeypatch.setattr(ManufacturingClient, '_cosign_current', observe)
    assert client._cosign_current() == 'confirmed'


def test_saved_confirmation_refuses_changed_receipt(store):
    from protocol.receipts.client_protocol import ReceiptV2
    from runtime.client.customer.session import SessionBlocked
    receipt = ReceiptV2(job_id=bytes.fromhex(LEASE), sequence=1, prev_hash=bytes(32),
        command_digest=bytes.fromhex('11' * 32), policy_verdict=0, sensor_digest=bytes(32),
        post_fk_ok=False, timestamp_ms=0, origin_hash=bytes(32), jetson_sig=bytes(64),
        client_cosig=bytes(64))
    payload = {'command': 'confirm_state', 'client_cosig': 'ab' * 64}
    store.append(LEASE, action_id='c1', step='report_cosign', kind='intent',
                 input_digest='a' * 64,
                 evidence={'coordinator_command': True, 'payload': payload, 'receipt': receipt.to_hex()})
    bridge = JournalledConnection(CoordinatorDouble(), store, LEASE, resume=True)
    assert bridge.saved_confirmation(receipt) == payload
    receipt.command_digest = bytes.fromhex('22' * 32)
    with pytest.raises(SessionBlocked, match='receipt_confirmation_unknown'):
        bridge.saved_confirmation(receipt)


def test_operator_completed_begin_returns_attached_response(store):
    conn = connection(store, response=b'')
    payload = {'command': 'begin_job', 'job_id': LEASE}
    with pytest.raises(ConnectionError):
        JournalledConnection(conn, store, LEASE).request(payload)
    action_id = store.records(LEASE)[0]['action_id']
    original = {'ok': True, 'job_id': LEASE, 'receipt': 'ab' * 334,
                'initialization': {'status': 'CHANNEL_KEY_IMPORTED', 'channel_address': '22' * 32}}
    store.resolve(LEASE, action_id, by='operator', resolution='completed',
                  evidence=json.dumps({'response': original}).encode())
    reattached = CoordinatorDouble()
    bridge = JournalledConnection(reattached, store, LEASE, resume=True)
    bridge.recover()
    assert bridge.request(payload) == original
    assert reattached.calls == [{"command": "get_state"}]


def test_operator_not_executed_work_still_uses_query_and_never_resends(store):
    from runtime.client.customer.session import SessionBlocked
    lost_work(store)
    action_id = store.records(LEASE)[0]['action_id']
    store.resolve(LEASE, action_id, by='operator', resolution='not_executed', evidence=b'operator evidence')
    conn = CoordinatorDouble(result={'ok': True, 'status': 'unknown'})
    with pytest.raises(SessionBlocked, match='operation_outcome_unknown'):
        JournalledConnection(conn, store, LEASE, resume=True).recover()
    assert [row['command'] for row in conn.calls] == ['get_state', 'get_prc_result']


def test_reattachment_observes_coordinator_block_even_with_no_uncertain_action(store):
    from runtime.client.customer.session import SessionBlocked
    bridge = JournalledConnection(CoordinatorDouble(), store, LEASE)
    bridge.request({'command': 'begin_job', 'job_id': LEASE})
    conn = CoordinatorDouble(state={'ok': True, 'state': 'JOB_ACTIVE', 'blocked': True, 'blocked_reason': 'fenced'})
    with pytest.raises(SessionBlocked, match='coordinator_blocked: fenced'):
        JournalledConnection(conn, store, LEASE, resume=True).recover()
    assert [call['command'] for call in conn.calls] == ['get_state']


def test_abort_queries_operation_before_state_and_never_resends(store):
    from runtime.client.customer.session import SessionBlocked
    payload = {'command': 'abort_pending_prc_receipt', 'abort_authorization_v1': 'aa' * 64}
    store.append(LEASE, action_id='abort-1', step='abort', kind='intent', input_digest='a' * 64,
                 evidence={'coordinator_command': True, 'payload': payload, 'execution_id': '11' * 16})
    conn = CoordinatorDouble(result={'ok': True, 'status': 'unknown'})
    with pytest.raises(SessionBlocked, match='abort_outcome_unknown'):
        JournalledConnection(conn, store, LEASE, resume=True).recover()
    assert [call['command'] for call in conn.calls] == ['get_prc_result', 'get_state']
    assert conn.calls[0]['execution_id'] == '11' * 16


def test_cleared_coordinator_fence_resolves_status_without_resending_completed_command(store):
    from runtime.client.customer.session import SessionBlocked
    payload = {'command':'begin_job', 'job_id':LEASE}
    original = JournalledConnection(CoordinatorDouble(), store, LEASE).request(payload)
    blocked = CoordinatorDouble(state={'ok':True, 'state':'JOB_ACTIVE', 'blocked':True, 'blocked_reason':'fenced'})
    with pytest.raises(SessionBlocked):
        JournalledConnection(blocked, store, LEASE, resume=True).recover()
    assert store.lease_status(LEASE)['unresolved']
    healthy = CoordinatorDouble()
    resumed = JournalledConnection(healthy, store, LEASE, resume=True)
    resumed.recover()
    assert resumed.request(payload) == original
    assert store.lease_status(LEASE)['unresolved'] == []
    assert store.lease_status(LEASE)['state'] == 'running'
    assert [item['command'] for item in healthy.calls] == ['get_state']

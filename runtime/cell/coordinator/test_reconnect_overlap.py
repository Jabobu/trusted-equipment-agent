"""Lease-owned operations, reconnects and receipt durability (S1-1)."""
from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path

import pytest

from protocol.prc.lease import derive_execution_id
from runtime.cell.coordinator.server import (
    CachedOpenConfirmation,
    CoordinatorProtocolError,
    CoordinatorRuntimeLease,
    SessionPhase,
)
from runtime.cell.coordinator.test_auth_session import (
    AUTH_PUBLIC_KEY,
    CHANNEL_ADDRESS,
    JOB_ID,
    Clock,
    _authenticate,
    _begin_request,
    _context,
    _session,
)
from runtime.cell.coordinator.test_session import FakeTeeHelper, fake_receipt_hex, make_receipt_hex

RECEIPT0 = fake_receipt_hex(0xAA)
TERMINAL = fake_receipt_hex(0xDD)
OTHER_JOB = "cd" * 32


class PausedCloseHelper(FakeTeeHelper):
    """The TA close call, held open until the test releases it."""

    def __init__(self, fail: bool = False):
        super().__init__()
        self.entered, self.proceed, self.fail = threading.Event(), threading.Event(), fail

    def close_job(self) -> str:
        self.calls.append(("close_job",))
        self.entered.set()
        assert self.proceed.wait(10)
        if self.fail:
            raise RuntimeError("TA close failed")
        return TERMINAL


class PausedExecutor:
    """A dispatch held open inside the executor until the test releases it."""

    def __init__(self, receipt: str = ''):
        self.entered, self.proceed, self.dispatches = threading.Event(), threading.Event(), 0
        self.receipt = receipt

    def dispatch(self, intent, binding, runtime, index):
        self.dispatches += 1
        self.entered.set()
        assert self.proceed.wait(10)
        # The executor's full dispatch response: what the customer's verifier reads.
        return {'hello': 'a1', 'binding': 'a0', 'command': 'aa', 'report': 'bb', 'ta_result': 'cc',
                'receipt': self.receipt,
                'status': 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE' if self.receipt else
                          'AUTHENTICATED_NON_EARNING_PENDING'}


def _active_job(tmp_path, helper=None):
    """A lease, and an authenticated first connection attached to an open, active job."""
    clock = Clock()
    context = _context(clock)
    lease = CoordinatorRuntimeLease()
    first = _session(tmp_path / "first", clock=clock, context=context, runtime_lease=lease, challenge_byte=0x41)
    if helper is not None:
        first._tee_helper = helper
    _, _, auth = _authenticate(first, context)
    lease.acquire(first._lease_owner, JOB_ID)
    first.job_id_hex, first.client_pubkey_hex, first.channel_address = JOB_ID, AUTH_PUBLIC_KEY, CHANNEL_ADDRESS
    first.receipt0_hex = RECEIPT0
    first.receipt0_hash_hex = hashlib.sha256(bytes.fromhex(RECEIPT0)).hexdigest()
    first.receipt0_confirmed = True
    first._receipt_store.append(JOB_ID, {"event": "confirm_state", "receipt": RECEIPT0})
    first._open_confirmation = CachedOpenConfirmation(
        job_id_hex=JOB_ID, channel_address=CHANNEL_ADDRESS, receipt0_hash_hex=first.receipt0_hash_hex,
        latest_receipt_hash_hex=first.receipt0_hash_hex, detail="test", source_command="test",
        confirmed_at="2026-11-11T00:00:00Z")
    first.phase = SessionPhase.JOB_ACTIVE
    return clock, context, lease, first, auth["next_request_counter"]


def _in_thread(session, request):
    """Run one request on its own thread, as the threading TLS server does."""
    outcome = {}

    def run():
        try:
            outcome['response'] = session.handle_request(request)
        except Exception as exc:  # noqa: BLE001 - the test inspects it
            outcome['error'] = exc
    thread = threading.Thread(target=run)
    thread.start()
    return thread, outcome


def _reconnect(tmp_path, clock, context, lease, byte=0x43, operation_wait_seconds=30.0):
    second = _session(tmp_path / f"second-{byte}", clock=clock, context=context, runtime_lease=lease,
                      challenge_byte=byte, operation_wait_seconds=operation_wait_seconds)
    second._receipt_store = type(second._receipt_store)(tmp_path / "first" / "receipts-65")
    _, _, auth = _authenticate(second, context)
    return second, auth["next_request_counter"]


def test_close_in_flight_keeps_its_terminal_receipt_and_frees_the_job(tmp_path):
    helper = PausedCloseHelper()
    clock, context, lease, first, counter = _active_job(tmp_path, helper)
    thread, outcome = _in_thread(first, {"command": "close_job", "request_counter": counter})
    assert helper.entered.wait(10)

    second, _ = _reconnect(tmp_path, clock, context, lease)
    assert second.phase == SessionPhase.JOB_CLOSING  # reattached to the closing job

    helper.proceed.set()
    thread.join(10)

    stored = [e for e in first._receipt_store.read_events(JOB_ID) if e.get("event") == "close_job"]
    assert [e["receipt"] for e in stored] == [TERMINAL], f"terminal receipt not stored; close said {outcome}"
    assert lease.job.phase == SessionPhase.IDLE
    lease.acquire(object(), OTHER_JOB)  # the next lease can take the coordinator


def test_failed_close_in_flight_returns_the_job_to_active(tmp_path):
    helper = PausedCloseHelper(fail=True)
    clock, context, lease, first, counter = _active_job(tmp_path, helper)
    thread, outcome = _in_thread(first, {"command": "close_job", "request_counter": counter})
    assert helper.entered.wait(10)
    second, _ = _reconnect(tmp_path, clock, context, lease)
    helper.proceed.set()
    thread.join(10)

    assert "TA close failed" in str(outcome.get('error'))
    assert second.phase == SessionPhase.JOB_ACTIVE


def test_dispatch_in_flight_leaves_the_job_with_the_reattached_connection(tmp_path):
    """The coordinator keeps no dispatch state of its own (E6-3), so the job is
    unchanged for the new connection. The first handler's result is not
    returned to anyone: the customer recovers it from the TA's pending state."""
    clock, context, lease, first, counter = _active_job(tmp_path)
    executor = PausedExecutor()
    first._prc_executor = executor
    request = {"command": "prc_dispatch", "request_counter": counter, "signed_intent": "00" * 402,
               "binding": "a0", "runtime": "7b7d", "operation_index": 0}
    thread, outcome = _in_thread(first, request)
    assert executor.entered.wait(10)

    second, _ = _reconnect(tmp_path, clock, context, lease)
    assert (second.phase, second.job_id_hex) == (SessionPhase.JOB_ACTIVE, JOB_ID)

    executor.proceed.set()
    thread.join(10)
    assert executor.dispatches == 1
    assert (second.phase, second.job_id_hex) == (SessionPhase.JOB_ACTIVE, JOB_ID)
    assert second.receipt0_hash_hex == hashlib.sha256(bytes.fromhex(RECEIPT0)).hexdigest()
    assert 'response' in outcome  # an empty-receipt result needs no job field and is returned


def test_a_reconnected_customer_retrieves_the_result_of_the_one_dispatch(tmp_path):
    clock, context, lease, first, counter = _active_job(tmp_path)
    receipt = make_receipt_hex(job_id=bytes.fromhex(JOB_ID), sequence=1,
                             command_digest=hashlib.sha256(bytes.fromhex('aa')).digest(),
                             sensor_digest=hashlib.sha256(bytes.fromhex('bb')).digest(),
                             origin_hash=hashlib.sha256(bytes.fromhex(RECEIPT0)).digest())
    executor = PausedExecutor(receipt)
    first._prc_executor = executor
    request = {"command": "prc_dispatch", "request_counter": counter, "signed_intent": "00" * 402,
               "binding": "a0", "runtime": "7b7d", "operation_index": 0}
    thread, outcome = _in_thread(first, request)
    assert executor.entered.wait(10)
    second, second_counter = _reconnect(tmp_path, clock, context, lease)
    executor.proceed.set()
    thread.join(10)

    assert executor.dispatches == 1
    assert (second.phase, second.job_id_hex) == (SessionPhase.JOB_ACTIVE, JOB_ID)
    # The first connection's response is lost with its stream. The new connection asks
    # for the operation by its stable identity and gets what was retained.
    execution_id = derive_execution_id(bytes.fromhex(request["signed_intent"])[:338]).hex()
    found = second.handle_request({"command": "get_prc_result", "request_counter": second_counter,
                                   "execution_id": execution_id})
    original = {'hello': 'a1', 'binding': 'a0', 'command': 'aa', 'report': 'bb', 'ta_result': 'cc',
                'receipt': receipt, 'status': 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE'}
    assert {field: found.get(field) for field in original} == original  # the whole verification payload
    assert executor.dispatches == 1


def test_the_same_authorization_cannot_begin_again_after_the_job_closed(tmp_path):
    helper = FakeTeeHelper()
    clock, context, lease, first, counter = _active_job(tmp_path, helper)
    assert first.handle_request({"command": "close_job", "request_counter": counter})["ok"]
    assert lease.job.phase == SessionPhase.IDLE

    again, counter = _reconnect(tmp_path, clock, context, lease, byte=0x45)
    again._tee_helper = helper
    with pytest.raises(CoordinatorProtocolError):
        again.handle_request(_begin_request(counter))
    assert [c[0] for c in helper.calls].count("begin_job") == 0


def test_a_begin_the_ta_accepted_but_the_store_never_recorded_is_not_repeated(tmp_path):
    clock = Clock()
    context = _context(clock)
    helper = FakeTeeHelper()
    first = _session(tmp_path / "first", clock=clock, context=context, challenge_byte=0x51)
    first._tee_helper = helper
    store = first._receipt_store
    _, _, auth = _authenticate(first, context)

    append = store.append

    def stops_once_the_ta_was_called(*args, **kwargs):
        # A record written before the helper call (a begin intent) goes through;
        # the stop is injected at the record that follows the TA's answer.
        if any(call[0] == "begin_job" for call in helper.calls):
            raise OSError("coordinator stopped before the begin result was recorded")
        return append(*args, **kwargs)
    store.append = stops_once_the_ta_was_called
    with pytest.raises(OSError):
        first.handle_request(_begin_request(auth["next_request_counter"]))
    assert [c[0] for c in helper.calls].count("begin_job") == 1
    del store.append  # the store works again after the restart

    # A restarted coordinator: new process state, same store and the same TA.
    again = _session(tmp_path / "again", clock=clock, context=context, challenge_byte=0x52,
                     runtime_lease=CoordinatorRuntimeLease())
    again._tee_helper, again._receipt_store = helper, store
    _, _, auth = _authenticate(again, context)
    try:
        again.handle_request(_begin_request(auth["next_request_counter"]))
    except CoordinatorProtocolError:
        pass  # refusing, or blocking until reconciled, are both acceptable
    assert [c[0] for c in helper.calls].count("begin_job") == 1, "the helper was asked to begin a second time"


def _store_fails(store):
    def fail(*args, **kwargs):
        raise OSError("receipt store write failed")
    store.append = fail


def test_a_confirmation_that_was_not_retained_blocks_the_close(tmp_path):
    helper = FakeTeeHelper()
    clock, context, lease, first, counter = _active_job(tmp_path, helper)
    confirmed = bytearray.fromhex(make_receipt_hex(
        job_id=bytes.fromhex(JOB_ID), sequence=1, command_digest=b'c' * 32,
        sensor_digest=b's' * 32, origin_hash=bytes.fromhex(first.receipt0_hash_hex)))
    confirmed[270:334] = bytes.fromhex('5a' * 64)
    helper.get_state = lambda: confirmed.hex()
    _store_fails(first._receipt_store)
    with pytest.raises(OSError):
        first.handle_request({"command": "confirm_state", "request_counter": counter, "client_cosig": "5a" * 64})
    assert [c[0] for c in helper.calls].count("confirm_state") == 1  # the TA has advanced
    del first._receipt_store.append

    with pytest.raises(CoordinatorProtocolError):
        first.handle_request({"command": "close_job", "request_counter": counter + 1})
    assert [c[0] for c in helper.calls].count("close_job") == 0, "closed without the accepted receipt retained"


def test_a_terminal_receipt_that_was_not_retained_does_not_free_the_lease(tmp_path):
    helper = FakeTeeHelper()
    clock, context, lease, first, counter = _active_job(tmp_path, helper)
    _store_fails(first._receipt_store)
    with pytest.raises(OSError):
        first.handle_request({"command": "close_job", "request_counter": counter})
    assert lease.job.phase != SessionPhase.IDLE
    with pytest.raises(CoordinatorProtocolError):
        lease.acquire(object(), OTHER_JOB)


def test_reconnect_wait_expires_without_cancelling_or_repeating_dispatch(tmp_path):
    clock, context, lease, first, counter = _active_job(tmp_path)
    executor = PausedExecutor()
    first._prc_executor = executor
    request = {"command": "prc_dispatch", "request_counter": counter, "signed_intent": "00" * 402,
               "binding": "a0", "runtime": "7b7d", "operation_index": 0}
    thread, outcome = _in_thread(first, request)
    assert executor.entered.wait(10)
    second, next_counter = _reconnect(tmp_path, clock, context, lease, operation_wait_seconds=0.05)
    execution_id = derive_execution_id(bytes.fromhex(request['signed_intent'])[:338]).hex()
    state = second.handle_request({"command": "get_local_state", "request_counter": next_counter})
    assert state['operation_in_flight'] == 'prc_dispatch'
    assert 'receipt' not in state
    assert second.handle_request({"command": "get_prc_result", "request_counter": next_counter + 1,
                                  "execution_id": execution_id})['status'] == 'in_progress'
    with pytest.raises(CoordinatorProtocolError, match='operation in progress'):
        second.handle_request({"command": "prc_begin_run", "request_counter": next_counter + 2,
                               "scenario": "normal"})
    assert thread.is_alive() and executor.dispatches == 1
    executor.proceed.set()
    thread.join(10)
    assert not thread.is_alive() and 'response' in outcome and executor.dispatches == 1
    result = second.handle_request({"command": "get_prc_result", "request_counter": next_counter + 3,
                                    "execution_id": execution_id})
    assert result['status'] == 'AUTHENTICATED_NON_EARNING_PENDING'
    second._prc_executor = executor
    replay = second.handle_request(dict(request, request_counter=next_counter + 4))
    assert replay['status'] == result['status'] and executor.dispatches == 1


def _receipt0_for(job_id):
    receipt = bytearray.fromhex(make_receipt_hex(job_id=bytes.fromhex(job_id), sequence=0,
        command_digest=b'c' * 32, sensor_digest=b's' * 32, origin_hash=bytes(32)))
    receipt[36:68] = bytes(32)
    return receipt.hex()


@pytest.mark.parametrize('ta_state', ['matching', 'empty', 'other_job'])
def test_unfinished_begin_intent_only_resolves_from_matching_ta_receipt0(tmp_path, ta_state):
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    session._receipt_store.append(JOB_ID, {'event': 'begin_intent'})
    helper = FakeTeeHelper()
    def get_state():
        helper.calls.append(('get_state',))
        if ta_state == 'empty':
            raise RuntimeError('TA is empty')
        return _receipt0_for(JOB_ID if ta_state == 'matching' else OTHER_JOB)
    helper.get_state = get_state
    session._tee_helper = helper
    _, _, auth = _authenticate(session, context)
    counter = auth['next_request_counter']
    with pytest.raises(CoordinatorProtocolError):
        session.handle_request(_begin_request(counter))
    assert not any(call[0] == 'begin_job' for call in helper.calls)
    events = session._receipt_store.read_events(JOB_ID)
    if ta_state == 'matching':
        assert events[-1]['event'] == 'begin_job' and events[-1]['result'] == 'begun'
        assert events[-1]['receipt'] == _receipt0_for(JOB_ID)
        assert session._runtime_lease.job.blocked_reason is not None
        with pytest.raises(CoordinatorProtocolError, match='another coordinator session'):
            session._runtime_lease.acquire(object(), OTHER_JOB)
        with pytest.raises(CoordinatorProtocolError, match='already consumed'):
            session.handle_request(_begin_request(counter + 1))
    else:
        assert [event['event'] for event in events] == ['begin_intent']
        state = session.handle_request({'command': 'get_local_state', 'request_counter': counter + 1})
        assert state['blocked'] and 'unfinished begin intent' in state['blocked_reason']
        commands = ['begin_job', 'confirm_state', 'confirm_open_onchain', 'prc_begin_run', 'prc_dispatch',
                    'abort_pending_prc_receipt', 'close_job']
        calls = list(helper.calls)
        for offset, command in enumerate(commands, start=2):
            request = _begin_request(counter + offset) if command == 'begin_job' else {
                'command': command, 'request_counter': counter + offset}
            with pytest.raises(CoordinatorProtocolError, match='blocked'):
                session.handle_request(request)
        assert helper.calls == calls


def test_failure_before_begin_helper_records_not_invoked_and_allows_retry(tmp_path):
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    _, _, auth = _authenticate(session, context)
    counter = auth['next_request_counter']
    invalid = dict(_begin_request(counter), prc_signed_agreement='00' * 216)
    with pytest.raises(CoordinatorProtocolError, match='agreement'):
        session.handle_request(invalid)
    events = session._receipt_store.read_events(JOB_ID)
    assert [(row['event'], row.get('result')) for row in events] == [
        ('begin_intent', None), ('begin_result', 'not_invoked')]
    assert not any(call[0] == 'begin_job' for call in session._tee_helper.calls)
    assert session.handle_request(_begin_request(counter + 1))['ok']
    assert [call[0] for call in session._tee_helper.calls].count('begin_job') == 1


def test_invalid_initialization_is_recorded_as_not_invoked(tmp_path):
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    session._channel_initializer = object()
    _, _, auth = _authenticate(session, context)
    counter = auth['next_request_counter']
    with pytest.raises(CoordinatorProtocolError, match='InitializationRequest'):
        session.handle_request(_begin_request(counter))
    events = session._receipt_store.read_events(JOB_ID)
    assert [(row['event'], row.get('result')) for row in events] == [
        ('begin_intent', None), ('begin_result', 'not_invoked')]
    session._channel_initializer = None
    assert session.handle_request(_begin_request(counter + 1))['ok']


def test_failed_channel_import_is_recorded_as_not_invoked(tmp_path):
    from runtime.cell.coordinator.test_channel_initialization import (
        CHANNEL_INSTANCE, CHANNEL_KEY, RecordingInitializer,
    )
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    initializer = RecordingInitializer([], fail=True)
    session._channel_initializer = initializer
    _, _, auth = _authenticate(session, context)
    counter = auth['next_request_counter']
    request = dict(_begin_request(counter), message_type='InitializationRequest',
                   schema_version='manufacturing_initialization_request/v1',
                   channel_instance_hex=CHANNEL_INSTANCE, channel_decryption_key=CHANNEL_KEY)
    with pytest.raises(RuntimeError, match='PXE import rejected'):
        session.handle_request(request)
    events = session._receipt_store.read_events(JOB_ID)
    assert [(row['event'], row.get('result')) for row in events] == [
        ('begin_intent', None), ('begin_result', 'not_invoked')]
    assert not any(call[0] == 'begin_job' for call in session._tee_helper.calls)
    initializer.fail = False
    assert session.handle_request(dict(request, request_counter=counter + 1))['ok']


def test_result_lookup_reports_pending_abort_and_unknown_without_dispatch(tmp_path):
    clock, context, lease, first, counter = _active_job(tmp_path)
    class NoReport:
        dispatches = 0
        def dispatch(self, *_args):
            self.dispatches += 1
            raise RuntimeError('no usable report')
    executor = NoReport()
    first._prc_executor = executor
    intent = b'i' * 402
    with pytest.raises(CoordinatorProtocolError, match='no usable report'):
        first.handle_request({'command': 'prc_dispatch', 'request_counter': counter,
                              'signed_intent': intent.hex(), 'binding': 'a0',
                              'runtime': '7b7d', 'operation_index': 0})
    execution_id = derive_execution_id(intent[:338]).hex()
    assert first.handle_request({'command': 'get_prc_result', 'request_counter': counter + 1,
                                 'execution_id': execution_id})['status'] == 'pending_abort'
    assert first.handle_request({'command': 'get_prc_result', 'request_counter': counter + 2,
                                 'execution_id': 'ff' * 16})['status'] == 'unknown'
    assert executor.dispatches == 1


def test_incomplete_verification_payload_is_pending_abort(tmp_path):
    clock, context, lease, first, counter = _active_job(tmp_path)
    class Incomplete:
        def dispatch(self, *_args):
            return {'hello': '01', 'binding': '02', 'command': '03', 'report': '', 'ta_result': '04',
                    'receipt': '', 'status': 'AUTHENTICATED_NON_EARNING_PENDING'}
    first._prc_executor = Incomplete()
    intent = b'i' * 402
    with pytest.raises(CoordinatorProtocolError, match='payload is incomplete'):
        first.handle_request({'command': 'prc_dispatch', 'request_counter': counter,
                              'signed_intent': intent.hex(), 'binding': 'a0',
                              'runtime': '7b7d', 'operation_index': 0})
    result = first.handle_request({'command': 'get_prc_result', 'request_counter': counter + 1,
                                   'execution_id': derive_execution_id(intent[:338]).hex()})
    assert result['status'] == 'pending_abort'


def test_pending_read_waits_for_the_dispatch_result(tmp_path):
    clock, context, lease, first, counter = _active_job(tmp_path)
    executor = PausedExecutor()
    pending = {'job_id': JOB_ID, 'origin_hash': first.receipt0_hash_hex, 'sequence': 1}
    class PendingHelper:
        def pending(self): return pending
    executor.helper = PendingHelper()
    first._prc_executor = executor
    thread, outcome = _in_thread(first, {'command': 'prc_dispatch', 'request_counter': counter,
        'signed_intent': '00' * 402, 'binding': 'a0', 'runtime': '7b7d', 'operation_index': 0})
    assert executor.entered.wait(10)
    second, counter = _reconnect(tmp_path, clock, context, lease)
    second._prc_executor = executor
    reader, read_outcome = _in_thread(second, {'command': 'get_prc_pending', 'request_counter': counter})
    executor.proceed.set()
    thread.join(10)
    reader.join(10)
    assert 'response' in outcome and read_outcome['response']['pending'] == pending
    assert executor.dispatches == 1


def test_close_waiter_receives_the_stored_terminal_receipt(tmp_path):
    helper = PausedCloseHelper()
    clock, context, lease, first, counter = _active_job(tmp_path, helper)
    first_thread, first_outcome = _in_thread(first, {'command': 'close_job', 'request_counter': counter})
    assert helper.entered.wait(10)
    second, counter = _reconnect(tmp_path, clock, context, lease)
    second_thread, second_outcome = _in_thread(second, {'command': 'close_job', 'request_counter': counter})
    helper.proceed.set()
    first_thread.join(10)
    second_thread.join(10)
    assert first_outcome['response']['receipt'] == second_outcome['response']['receipt'] == TERMINAL
    state = second.handle_request({'command': 'get_local_state', 'request_counter': counter + 1})
    assert state['terminal_receipt'] == TERMINAL
    assert [call[0] for call in helper.calls].count('close_job') == 1


def test_close_blocks_without_the_last_accepted_receipt(tmp_path):
    helper = FakeTeeHelper()
    clock, context, lease, first, counter = _active_job(tmp_path, helper)
    lease.job.latest_accepted_receipt = 'ab' * 334
    with pytest.raises(CoordinatorProtocolError, match='last accepted receipt'):
        first.handle_request({'command': 'close_job', 'request_counter': counter})
    state = first.handle_request({'command': 'get_local_state', 'request_counter': counter + 1})
    assert state['blocked'] and 'last accepted receipt' in state['blocked_reason']
    assert not any(call[0] == 'close_job' for call in helper.calls)


def test_uncertain_confirmation_helper_outcome_blocks_later_ta_calls(tmp_path):
    class LostConfirmation(FakeTeeHelper):
        failed = False
        def get_state(self):
            self.calls.append(('get_state',))
            if self.failed:
                raise RuntimeError('state unavailable')
            return fake_receipt_hex(0xcc)
        def confirm_state(self, client_cosig_hex):
            self.calls.append(('confirm_state', client_cosig_hex))
            self.failed = True
            raise RuntimeError('confirmation response lost')
    helper = LostConfirmation()
    clock, context, lease, first, counter = _active_job(tmp_path, helper)
    with pytest.raises(RuntimeError, match='response lost'):
        first.handle_request({'command': 'confirm_state', 'request_counter': counter,
                              'client_cosig': '5a' * 64})
    state = first.handle_request({'command': 'get_local_state', 'request_counter': counter + 1})
    assert state['blocked'] and 'confirmation helper outcome' in state['blocked_reason']
    with pytest.raises(CoordinatorProtocolError, match='blocked'):
        first.handle_request({'command': 'close_job', 'request_counter': counter + 2})
    assert [call[0] for call in helper.calls] == ['get_state', 'confirm_state', 'get_state']


def test_refused_begin_is_not_applied_and_can_be_retried(tmp_path):
    from runtime.cell.coordinator.tee_helper import TeeHelperError
    class RefusedBegin(FakeTeeHelper):
        def get_state(self):
            self.calls.append(('get_state',))
            raise TeeHelperError('getstate', 1, 'getstate failed: 0xffff0007')
        def begin_job(self, job_id_hex, client_pubkey_hex):
            self.calls.append(('begin_job', job_id_hex, client_pubkey_hex))
            if len([call for call in self.calls if call[0] == 'begin_job']) == 1:
                raise RuntimeError('invalid agreement')
            return _receipt0_for(job_id_hex)
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    session._tee_helper = RefusedBegin()
    _, _, auth = _authenticate(session, context)
    counter = auth['next_request_counter']
    with pytest.raises(RuntimeError, match='invalid agreement'):
        session.handle_request(_begin_request(counter))
    events = session._receipt_store.read_events(JOB_ID)
    assert [(row['event'], row.get('result')) for row in events] == [
        ('begin_intent', None), ('begin_result', 'not_applied')]
    assert session.handle_request(_begin_request(counter + 1))['ok']
    assert [call[0] for call in session._tee_helper.calls] == [
        'get_state', 'begin_job', 'get_state', 'get_state', 'begin_job']


def test_begin_with_lost_reply_records_matching_ta_receipt0(tmp_path):
    from runtime.cell.coordinator.tee_helper import TeeHelperError
    class BeganWithLostReply(FakeTeeHelper):
        receipt = None
        def get_state(self):
            self.calls.append(('get_state',))
            if self.receipt is None:
                raise TeeHelperError('getstate', 1, 'getstate failed: 0xffff0007')
            return self.receipt
        def begin_job(self, job_id_hex, client_pubkey_hex):
            self.calls.append(('begin_job', job_id_hex, client_pubkey_hex))
            self.receipt = _receipt0_for(job_id_hex)
            raise RuntimeError('begin response lost')
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    session._tee_helper = BeganWithLostReply()
    _, _, auth = _authenticate(session, context)
    response = session.handle_request(_begin_request(auth['next_request_counter']))
    assert response['ok'] and response['receipt'] == _receipt0_for(JOB_ID)
    assert session._receipt_store.read_events(JOB_ID)[-1]['receipt'] == response['receipt']
    assert session._runtime_lease.job.blocked_reason is None
    assert [call[0] for call in session._tee_helper.calls] == ['get_state', 'begin_job', 'get_state']


def test_refused_prc_begin_with_no_lease_is_not_applied(tmp_path):
    from types import SimpleNamespace
    from runtime.cell.coordinator.prc_lease import PrcLeaseError
    from runtime.cell.coordinator.tee_helper import TeeHelperError
    class EmptyTA(FakeTeeHelper):
        def get_state(self):
            self.calls.append(('get_state',))
            raise TeeHelperError('getstate', 1, 'getstate failed: 0xffff0007')
    class PrcHelper:
        calls = []
        def pending(self):
            self.calls.append('pending')
            raise PrcLeaseError('secure call failed; protected state may be pending')
        def begin_job(self, agreement):
            self.calls.append('begin')
            if len([call for call in self.calls if call == 'begin']) == 1:
                raise PrcLeaseError('invalid agreement signature')
            return bytes.fromhex(_receipt0_for(JOB_ID))
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    helper = PrcHelper()
    session._tee_helper, session._prc_executor = EmptyTA(), SimpleNamespace(helper=helper)
    _, _, auth = _authenticate(session, context)
    agreement = (b'PRC-LEASE-AGREEMENT-V1\0' + bytes.fromhex(JOB_ID)
                 + bytes.fromhex(AUTH_PUBLIC_KEY) + bytes(216 - 23 - 32 - 64))
    request = dict(_begin_request(auth['next_request_counter']), prc_signed_agreement=agreement.hex())
    with pytest.raises(PrcLeaseError, match='invalid agreement signature'):
        session.handle_request(request)
    assert session._receipt_store.read_events(JOB_ID)[-1]['result'] == 'not_applied'
    assert session.handle_request(dict(request, request_counter=auth['next_request_counter'] + 1))['ok']
    assert helper.calls == ['pending', 'begin', 'pending', 'pending', 'begin']


@pytest.mark.parametrize('lost_reply', [False, True])
def test_confirmation_failure_is_reconciled_with_ta_state(tmp_path, lost_reply):
    class ConfirmHelper(FakeTeeHelper):
        current = None
        def get_state(self):
            self.calls.append(('get_state',))
            return self.current
        def confirm_state(self, signature):
            self.calls.append(('confirm_state', signature))
            if signature != '5a' * 64:
                raise RuntimeError('invalid signature')
            receipt = bytearray.fromhex(self.current)
            receipt[270:334] = bytes.fromhex(signature)
            self.current = receipt.hex()
            if lost_reply:
                raise RuntimeError('confirmation response lost')
    helper = ConfirmHelper()
    clock, context, lease, first, counter = _active_job(tmp_path, helper)
    helper.current = make_receipt_hex(job_id=bytes.fromhex(JOB_ID), sequence=1,
        command_digest=b'c' * 32, sensor_digest=b's' * 32, origin_hash=bytes.fromhex(first.receipt0_hash_hex))
    if not lost_reply:
        with pytest.raises(RuntimeError, match='invalid signature'):
            first.handle_request({'command': 'confirm_state', 'request_counter': counter,
                                  'client_cosig': '6b' * 64})
        assert lease.job.blocked_reason is None
        counter += 1
    response = first.handle_request({'command': 'confirm_state', 'request_counter': counter,
                                     'client_cosig': '5a' * 64})
    assert response['ok'] and lease.job.blocked_reason is None
    assert first._receipt_store.read_events(JOB_ID)[-1]['receipt'] == helper.current
    assert helper.current.endswith('5a' * 64)


@pytest.mark.parametrize('lost_reply', [False, True])
def test_prc_receipt0_confirmation_reconciles_only_readable_state(tmp_path, lost_reply):
    from types import SimpleNamespace
    from runtime.cell.coordinator.prc_lease import PrcLeaseError
    class Pending:
        reads = 0
        def pending(self):
            self.reads += 1
            raise PrcLeaseError('secure call failed; protected state may be pending')
    class Receipt0Helper(FakeTeeHelper):
        current = _receipt0_for(JOB_ID)
        def get_state(self):
            self.calls.append(('get_state',))
            return self.current
        def confirm_state(self, signature):
            self.calls.append(('confirm_state', signature))
            if signature != '5a' * 64:
                raise RuntimeError('invalid signature')
            receipt = bytearray.fromhex(self.current)
            receipt[270:334] = bytes.fromhex(signature)
            self.current = receipt.hex()
            if lost_reply:
                raise RuntimeError('confirmation response lost')
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    helper, pending = Receipt0Helper(), Pending()
    session._tee_helper, session._prc_executor = helper, SimpleNamespace(helper=pending)
    _, _, auth = _authenticate(session, context)
    session._runtime_lease.acquire(session._lease_owner, JOB_ID)
    session.job_id_hex, session.client_pubkey_hex = JOB_ID, AUTH_PUBLIC_KEY
    session.receipt0_hex = helper.current
    session.receipt0_hash_hex = hashlib.sha256(bytes.fromhex(helper.current)).hexdigest()
    session.channel_address, session._prc_job = CHANNEL_ADDRESS, True
    session.phase = SessionPhase.RECEIPT0_PENDING
    counter = auth['next_request_counter']
    if not lost_reply:
        with pytest.raises(RuntimeError, match='invalid signature'):
            session.handle_request({'command': 'confirm_state', 'request_counter': counter,
                                    'client_cosig': '6b' * 64})
        assert session._runtime_lease.job.blocked_reason is None
        counter += 1
    request = {'command': 'confirm_state', 'request_counter': counter, 'client_cosig': '5a' * 64}
    if lost_reply:
        with pytest.raises(RuntimeError, match='confirmation response lost'):
            session.handle_request(request)
        assert session._runtime_lease.job.blocked_reason == 'confirmation helper outcome is uncertain'
        assert session._receipt_store.read_events(JOB_ID) == []
    else:
        result = session.handle_request(request)
        assert result['ok'] and session.phase == SessionPhase.WAITING_FOR_OPEN
        assert session._receipt_store.read_events(JOB_ID)[-1]['receipt'] == helper.current
        assert session._runtime_lease.job.blocked_reason is None
    assert pending.reads >= 2


def test_prc_confirmation_blocks_when_pending_state_is_unreadable(tmp_path):
    from types import SimpleNamespace
    from runtime.cell.coordinator.prc_lease import PrcLeaseError
    class Pending:
        def pending(self):
            raise PrcLeaseError('secure call failed; protected state may be pending')
    class RefusedConfirmation(FakeTeeHelper):
        def confirm_state(self, signature):
            self.calls.append(('confirm_state', signature))
            raise RuntimeError('invalid signature')
    helper = RefusedConfirmation()
    clock, context, lease, first, counter = _active_job(tmp_path, helper)
    first._prc_job = True
    first._prc_executor = SimpleNamespace(helper=Pending())
    with pytest.raises(RuntimeError, match='invalid signature'):
        first.handle_request({'command': 'confirm_state', 'request_counter': counter,
                              'client_cosig': '6b' * 64})
    assert lease.job.blocked_reason == 'confirmation helper outcome is uncertain'


def test_prc_receipt0_pending_read_timeout_is_not_a_ta_refusal(tmp_path):
    from types import SimpleNamespace
    from runtime.cell.coordinator.prc_lease import PrcLeaseError
    class TimedOutPending:
        def pending(self):
            raise PrcLeaseError('secure call failed; protected state may be pending') from TimeoutError()
    class Receipt0Helper(FakeTeeHelper):
        def get_state(self): return _receipt0_for(JOB_ID)
        def confirm_state(self, signature): raise RuntimeError('invalid signature')
    clock, context, lease, first, counter = _active_job(tmp_path, Receipt0Helper())
    first.receipt0_hex = _receipt0_for(JOB_ID)
    first._prc_job, first.phase = True, SessionPhase.RECEIPT0_PENDING
    first._prc_executor = SimpleNamespace(helper=TimedOutPending())
    with pytest.raises(RuntimeError, match='invalid signature'):
        first.handle_request({'command': 'confirm_state', 'request_counter': counter,
                              'client_cosig': '6b' * 64})
    assert lease.job.blocked_reason == 'confirmation helper outcome is uncertain'


def test_malformed_confirmation_is_rejected_before_the_helper(tmp_path):
    helper = FakeTeeHelper()
    clock, context, lease, first, counter = _active_job(tmp_path, helper)
    with pytest.raises(CoordinatorProtocolError, match='client_cosig'):
        first.handle_request({'command': 'confirm_state', 'request_counter': counter, 'client_cosig': 'aa'})
    state = first.handle_request({'command': 'get_local_state', 'request_counter': counter + 1})
    assert not state['blocked']
    assert not any(call[0] == 'confirm_state' for call in helper.calls)


def test_result_lookup_needs_only_state_read_scope(tmp_path):
    clock, context, lease, first, counter = _active_job(tmp_path)
    lease.job.prc_results['12' * 16] = {'status': 'pending_abort'}
    second = _session(tmp_path / 'read-only', clock=clock, context=context, runtime_lease=lease,
                      challenge_byte=0x49, scopes=('state.read',))
    _, _, auth = _authenticate(second, context, requested_scopes=('state.read',))
    counter = auth['next_request_counter']
    assert second.handle_request({'command': 'get_prc_result', 'request_counter': counter,
                                  'execution_id': '12' * 16})['status'] == 'pending_abort'
    with pytest.raises(CoordinatorProtocolError, match='ungranted scope'):
        second.handle_request({'command': 'prc_dispatch', 'request_counter': counter + 1})


def test_recorded_prc_abort_result_replays_after_job_release(tmp_path, monkeypatch):
    from protocol.setup.signing import private_key_to_public_key_hex
    from runtime.cell.coordinator import test_auth_session as auth_fixture
    fixture = Path(__file__).resolve().parents[3] / 'integration/prc-receipt-settlement/abort-replay'
    job_id = format(3, '064x')
    private_key = format(74, '064x')
    monkeypatch.setattr(auth_fixture, 'JOB_ID', job_id)
    monkeypatch.setattr(auth_fixture, 'AUTH_PUBLIC_KEY', private_key_to_public_key_hex(private_key))
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    event = next(row for row in map(json.loads, (fixture / 'provider-receipts.jsonl').read_text().splitlines())
                 if row['event'] == 'prc_abort_pending_close')
    session._receipt_store.append(job_id, event)
    _, _, auth = _authenticate(session, context, private_key=private_key)
    counter = auth['next_request_counter']
    request = {'command': 'abort_pending_prc_receipt', 'request_counter': counter,
               'abort_authorization_v1': (fixture / 'abort-authorization.bin').read_bytes().hex()}
    response = session.handle_request(request)
    assert response['status'] == 'ABORTED_PENDING_AND_CLOSED'
    assert response['state'] == SessionPhase.IDLE.value
    assert response['terminal_receipt'] == event['receipt']
    assert response['q9_abort_ack_v1'] == event['q9_abort_ack_v1']
    assert session._tee_helper.calls == []
    changed = bytearray.fromhex(request['abort_authorization_v1'])
    changed[-1] ^= 1
    with pytest.raises(CoordinatorProtocolError, match='different PRC abort authorization'):
        session.handle_request(dict(request, request_counter=counter + 1,
                                    abort_authorization_v1=changed.hex()))
    assert session._tee_helper.calls == []


@pytest.mark.parametrize('mode', ['success', 'store_failure', 'queue_failure', 'lost_reply', 'refused'])
def test_prc_abort_result_or_store_failure_stays_with_lease(tmp_path, monkeypatch, mode):
    from protocol.setup.signing import private_key_to_public_key_hex
    from protocol.abort.pending_abort import Q9AbortPendingAuthorizationV1
    from runtime.cell.coordinator.prc_lease import PrcLeaseError
    from runtime.cell.coordinator.receipt_store import PxeQueue
    from runtime.cell.coordinator import test_auth_session as auth_fixture
    fixture = Path(__file__).resolve().parents[3] / 'integration/prc-receipt-settlement/abort-replay'
    job_id, private_key = format(3, '064x'), format(74, '064x')
    monkeypatch.setattr(auth_fixture, 'JOB_ID', job_id)
    monkeypatch.setattr(auth_fixture, 'AUTH_PUBLIC_KEY', private_key_to_public_key_hex(private_key))
    event = next(row for row in map(json.loads, (fixture / 'provider-receipts.jsonl').read_text().splitlines())
                 if row['event'] == 'prc_abort_pending_close')
    auth_bytes = (fixture / 'abort-authorization.bin').read_bytes()
    abort_auth = Q9AbortPendingAuthorizationV1.from_bytes(auth_bytes)
    receipt0 = json.loads((fixture / 'capture.json').read_text())['receipts'][0]['receipt_hex']
    class AbortHelper(FakeTeeHelper):
        current = (fixture / 'b-receipt.bin').read_bytes().hex()
        closed = False
        def get_state(self):
            self.calls.append(('get_state',))
            return self.current
        def abort_pending_close(self, auth_hex):
            self.calls.append(('abort_pending_close', auth_hex))
            if auth_hex != auth_bytes.hex():
                raise RuntimeError('invalid abort signature')
            self.current, self.closed = event['receipt'], True
            if mode == 'lost_reply' and [call[0] for call in self.calls].count('abort_pending_close') == 1:
                raise RuntimeError('abort response lost')
            return {'status': 'ABORTED_PENDING_AND_CLOSED', 'terminal_receipt': event['receipt'],
                    'q9_abort_ack_v1': event['q9_abort_ack_v1']}
    clock = Clock()
    context = _context(clock)
    lease = CoordinatorRuntimeLease()
    first = _session(tmp_path / 'first', clock=clock, context=context, runtime_lease=lease)
    queue_path = tmp_path / 'queue.jsonl'
    queue = PxeQueue(queue_path)
    class QueueAfterWrite:
        def enqueue(self, *args):
            queue.enqueue(*args)
            raise OSError('queue reply lost')
    first._pxe_queue = QueueAfterWrite() if mode == 'queue_failure' else queue
    first._tee_helper = AbortHelper()
    class PendingHelper:
        def pending(self):
            if first._tee_helper.closed:
                raise PrcLeaseError('secure call failed; protected state may be pending')
            return {'job_id': job_id, 'origin_hash': abort_auth.origin_hash.hex(),
                    'sequence': abort_auth.pending_sequence, 'status': 5}
    from types import SimpleNamespace
    first._prc_executor = SimpleNamespace(helper=PendingHelper())
    _, _, auth = _authenticate(first, context, private_key=private_key)
    lease.acquire(first._lease_owner, job_id)
    first.job_id_hex, first.client_pubkey_hex = job_id, context.client_authorization_pubkey
    first.receipt0_hex, first.receipt0_hash_hex = receipt0, abort_auth.origin_hash.hex()
    first.channel_address, first.receipt0_confirmed = context.channel_address, True
    first._open_confirmation = CachedOpenConfirmation(job_id_hex=job_id, channel_address=context.channel_address,
        receipt0_hash_hex=first.receipt0_hash_hex, latest_receipt_hash_hex=first.receipt0_hash_hex,
        detail='test', source_command='test', confirmed_at='2026-11-11T00:00:00Z')
    first.phase = SessionPhase.JOB_ACTIVE
    request = {'command': 'abort_pending_prc_receipt', 'request_counter': auth['next_request_counter'],
               'abort_authorization_v1': auth_bytes.hex()}
    if mode == 'refused':
        wrong = bytearray(auth_bytes)
        wrong[-1] ^= 1
        with pytest.raises(RuntimeError, match='invalid abort signature'):
            first.handle_request(dict(request, abort_authorization_v1=wrong.hex()))
        assert lease.job.blocked_reason is None
        request['request_counter'] += 1
    if mode == 'store_failure':
        _store_fails(first._receipt_store)
        with pytest.raises(OSError, match='receipt store'):
            first.handle_request(request)
        del first._receipt_store.append
    elif mode == 'queue_failure':
        with pytest.raises(OSError, match='queue reply lost'):
            first.handle_request(request)
    else:
        response = first.handle_request(request)
        assert response['state'] == SessionPhase.IDLE.value
        assert lease.job.phase == SessionPhase.IDLE
    second = _session(tmp_path / 'second', clock=clock, context=context, runtime_lease=lease, challenge_byte=0x43)
    second._receipt_store, second._tee_helper, second._prc_executor = first._receipt_store, first._tee_helper, object()
    second._pxe_queue = first._pxe_queue
    _, _, auth = _authenticate(second, context, private_key=private_key)
    if mode in ('store_failure', 'queue_failure'):
        state = second.handle_request({'command': 'get_local_state', 'request_counter': auth['next_request_counter']})
        assert state['blocked'] and 'abort terminal receipt' in state['blocked_reason']
        with pytest.raises(CoordinatorProtocolError, match='blocked'):
            second.handle_request(dict(request, request_counter=auth['next_request_counter'] + 1))
    else:
        replay = second.handle_request(dict(request, request_counter=auth['next_request_counter']))
        assert replay == response
    expected_attempts = 2 if mode in ('refused', 'lost_reply') else 1
    assert [call[0] for call in first._tee_helper.calls].count('abort_pending_close') == expected_attempts
    if mode == 'store_failure':
        assert not queue_path.exists()
    else:
        assert len(queue_path.read_text().splitlines()) == 1

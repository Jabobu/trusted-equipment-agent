"""Restart recovery uses retained evidence and read-only TA state."""
import hashlib
import pytest

from runtime.cell.coordinator.control_socket import CoordinatorControl
from runtime.cell.coordinator.server import CoordinatorProtocolError, CoordinatorRuntimeLease, SessionPhase
from runtime.cell.coordinator.test_auth_session import AUTH_PUBLIC_KEY, CERTIFICATE_HASH, JOB_ID
from runtime.cell.coordinator.test_control_socket import Environment
from runtime.cell.coordinator.test_reconnect_overlap import _receipt0_for


def restart(env):
    return CoordinatorControl(env.control.directory, CoordinatorRuntimeLease(), env.receipts,
        env.ta, env.executor, CERTIFICATE_HASH, CoordinatorProtocolError,
        monotonic_time=env.clock.monotonic_time)


def setup_job(tmp_path, confirmed=True):
    env = Environment(tmp_path)
    env.activate()
    initial = _receipt0_for(JOB_ID)
    env.receipts.append(JOB_ID, {'event': 'begin_job', 'result': 'begun', 'receipt': initial,
                                 'client_pubkey': AUTH_PUBLIC_KEY})
    raw = bytearray.fromhex(initial)
    raw[270:334] = b's' * 64
    accepted = raw.hex()
    if confirmed:
        env.receipts.append(JOB_ID, {'event': 'confirm_state', 'receipt': accepted})
    env.ta.receipt = accepted if confirmed else initial
    env.ta.calls.clear()
    return env, initial, accepted


@pytest.mark.parametrize('confirmed', [False, True])
def test_rebuilds_at_operation_boundary_and_restarts_idle_timer(tmp_path, confirmed):
    env, initial, accepted = setup_job(tmp_path, confirmed)
    env.clock.monotonic += 50
    control = restart(env)
    state = control.observe(JOB_ID)['result']
    assert state['blocked_reason'] is None
    assert state['customer_idle_seconds'] == 0
    assert control.runtime_lease.job.phase == (SessionPhase.WAITING_FOR_OPEN if confirmed else SessionPhase.RECEIPT0_PENDING)
    assert control.runtime_lease.job.receipt0_hex == (accepted if confirmed else initial)
    assert set(env.ta.calls) == {'get_state'}
    control.authorization_snapshot()


def test_pending_restart_blocks_customer_and_drain(tmp_path):
    env, _, accepted = setup_job(tmp_path)
    origin = hashlib.sha256(bytes.fromhex(accepted)).hexdigest()
    env.executor.helper.value = {'status': 3, 'sequence': 1, 'job_id': JOB_ID,
        'origin_hash': origin, 'previous_confirmed_receipt_hash': origin}
    control = restart(env)
    state = control.observe(JOB_ID)['result']
    assert state['cleanup_block'] == 'operation_pending_at_restart'
    assert state['customer_idle_seconds'] == 0
    with pytest.raises(ValueError, match='unavailable'):
        control.authorization_snapshot()
    assert control.request(env.request('drain'))['error']['code'] == 'blocked'


@pytest.mark.parametrize('mismatch,reason', [
    ('begin', 'begin result'), ('job', 'TA job'), ('receipt0', 'Receipt0'),
    ('accepted', 'last accepted receipt'), ('pending_job', 'pending job'),
    ('pending_origin', 'pending receipt or origin'),
])
def test_disagreement_blocks_with_named_reason(tmp_path, mismatch, reason):
    env, initial, accepted = setup_job(tmp_path)
    if mismatch == 'begin':
        env.receipts.path_for(JOB_ID).unlink()
    elif mismatch == 'job':
        raw = bytearray.fromhex(accepted); raw[0] ^= 1; env.ta.receipt = raw.hex()
    elif mismatch == 'receipt0':
        raw = bytearray.fromhex(initial); raw[206] ^= 1
        env.receipts.path_for(JOB_ID).unlink()
        env.receipts.append(JOB_ID, {'event': 'begin_job', 'receipt': raw.hex()})
        env.receipts.append(JOB_ID, {'event': 'confirm_state', 'receipt': accepted})
    elif mismatch == 'accepted':
        raw = bytearray.fromhex(accepted); raw[50] ^= 1; env.ta.receipt = raw.hex()
    else:
        origin = hashlib.sha256(bytes.fromhex(accepted)).hexdigest()
        env.executor.helper.value = {'status': 3, 'sequence': 1, 'job_id': JOB_ID,
            'origin_hash': origin, 'previous_confirmed_receipt_hash': origin}
        if mismatch == 'pending_job':
            env.executor.helper.value['job_id'] = '11' * 32
        else:
            env.executor.helper.value['origin_hash'] = '11' * 32
    control = restart(env)
    assert reason in control.observe(JOB_ID)['result']['blocked_reason']
    assert set(env.ta.calls) == {'get_state'}


def test_restart_after_preconfirmation_provider_end_allows_retirement(tmp_path):
    env, initial, _ = setup_job(tmp_path, confirmed=False)
    from runtime.cell.coordinator.test_session import make_receipt_hex
    previous = hashlib.sha256(bytes.fromhex(initial)).digest()
    terminal = bytearray.fromhex(make_receipt_hex(job_id=bytes.fromhex(JOB_ID), sequence=1,
        command_digest=bytes(32), sensor_digest=bytes(32), origin_hash=previous))
    terminal[36:68] = previous
    env.ta.receipt = terminal.hex()
    env.receipts.append(JOB_ID, {'event': 'close_job', 'transition': 'provider_end', 'receipt': terminal.hex()})
    control = restart(env)
    assert control.observe(JOB_ID)['result']['blocked_reason'] is None
    assert control.request(env.request('drain'))['result']['status'] == 'drained'
    assert control.request(env.request('retire'))['result']['retired']


def test_restart_blocks_missing_abort_acknowledgement(tmp_path):
    env, _, accepted = setup_job(tmp_path)
    from runtime.cell.coordinator.test_session import make_receipt_hex
    previous = hashlib.sha256(bytes.fromhex(accepted)).digest()
    terminal = bytearray.fromhex(make_receipt_hex(job_id=bytes.fromhex(JOB_ID), sequence=1,
        command_digest=bytes(32), sensor_digest=bytes(32), origin_hash=previous))
    terminal[36:68] = previous
    env.ta.receipt = terminal.hex()
    env.receipts.append(JOB_ID, {'event': 'prc_abort_pending_close', 'receipt': terminal.hex()})
    control = restart(env)
    assert 'abort acknowledgement missing' in control.observe(JOB_ID)['result']['blocked_reason']


def test_rebuilt_job_reattaches_authenticated_customer(tmp_path):
    env, _, accepted = setup_job(tmp_path)
    control = restart(env)
    env.runtime, env.control = control.runtime_lease, control
    control.session_factory = env.session
    session, counter = env.authenticate()
    reply = session.handle_request({'command': 'get_state', 'request_counter': counter})
    assert reply['state'] == 'WAITING_FOR_OPEN'
    assert reply['receipt'] == accepted


def test_cleanup_after_restart_can_close_then_retire(tmp_path):
    env, _, accepted = setup_job(tmp_path)
    origin = hashlib.sha256(bytes.fromhex(accepted)).hexdigest()
    env.executor.helper.value = {'status': 3, 'sequence': 1, 'job_id': JOB_ID,
        'origin_hash': origin, 'previous_confirmed_receipt_hash': origin}
    control = restart(env)
    env.runtime, env.control = control.runtime_lease, control
    control.session_factory = env.session
    assert control.observe(JOB_ID)['result']['ta_pending']['status'] == 'pending'
    assert control.request(env.request('close'))['result']['terminal_receipt'] == env.ta.terminal
    env.executor.helper.value = None
    assert control.request(env.request('drain'))['result']['status'] == 'drained'
    assert control.request(env.request('retire'))['result']['retired']


def test_restart_with_stored_abort_acknowledgement_allows_retirement(tmp_path):
    env, _, accepted = setup_job(tmp_path)
    from protocol.abort.pending_abort import Q9AbortPendingAckV1, Q9_ABORT_REASON_CLIENT_EVIDENCE_REJECTED
    from runtime.cell.coordinator.test_session import make_receipt_hex
    previous = hashlib.sha256(bytes.fromhex(accepted)).digest()
    terminal = bytearray.fromhex(make_receipt_hex(job_id=bytes.fromhex(JOB_ID), sequence=1,
        command_digest=bytes(32), sensor_digest=bytes(32), origin_hash=previous))
    terminal[36:68] = previous
    ack = Q9AbortPendingAckV1(job_id=bytes.fromhex(JOB_ID), origin_hash=previous,
        abandoned_sequence=1, reason_code=Q9_ABORT_REASON_CLIENT_EVIDENCE_REJECTED,
        pending_receipt_hash=b'p' * 32, terminal_receipt_hash=hashlib.sha256(terminal).digest(),
        previous_confirmed_receipt_hash=previous, abort_authorization_hash=b'a' * 32,
        verifier_diagnostic_hash=b'd' * 32, elapsed_ms_since_job_start=1, ta_signature=b's' * 64)
    env.ta.receipt = terminal.hex()
    env.receipts.append(JOB_ID, {'event': 'prc_abort_pending_close', 'receipt': terminal.hex(),
                                  'q9_abort_ack_v1': ack.to_bytes().hex()})
    control = restart(env)
    assert control.observe(JOB_ID)['result']['blocked_reason'] is None
    assert control.request(env.request('drain'))['result']['status'] == 'drained'
    assert control.request(env.request('retire'))['result']['retired']


def test_missing_terminal_can_be_read_back_on_explicit_close(tmp_path):
    env, initial, _ = setup_job(tmp_path, confirmed=False)
    from runtime.cell.coordinator.test_session import make_receipt_hex
    previous = hashlib.sha256(bytes.fromhex(initial)).digest()
    terminal = bytearray.fromhex(make_receipt_hex(job_id=bytes.fromhex(JOB_ID), sequence=1,
        command_digest=bytes(32), sensor_digest=bytes(32), origin_hash=previous))
    terminal[36:68] = previous
    env.ta.terminal = env.ta.receipt = terminal.hex()
    control = restart(env)
    assert 'terminal receipt missing' in control.observe(JOB_ID)['result']['blocked_reason']
    assert 'close_job' not in env.ta.calls
    assert control.request(env.request('close'))['result']['terminal_receipt'] == terminal.hex()
    assert control.observe(JOB_ID)['result']['blocked_reason'] is None
    assert control.request(env.request('drain'))['result']['status'] == 'drained'
    assert control.request(env.request('retire'))['result']['retired']


def test_refused_terminal_readback_remains_blocked(tmp_path):
    env, initial, _ = setup_job(tmp_path, confirmed=False)
    from runtime.cell.coordinator.test_session import make_receipt_hex
    previous = hashlib.sha256(bytes.fromhex(initial)).digest()
    terminal = bytearray.fromhex(make_receipt_hex(job_id=bytes.fromhex(JOB_ID), sequence=1,
        command_digest=bytes(32), sensor_digest=bytes(32), origin_hash=previous))
    terminal[36:68] = previous
    env.ta.terminal = env.ta.receipt = terminal.hex()
    def refused():
        raise ValueError('abort terminal cannot be read back')
    env.ta.close_job = refused
    control = restart(env)
    assert control.request(env.request('close'))['error']['code'] == 'blocked'
    assert control.observe(JOB_ID)['result']['blocked_reason']
    assert not any(e.get('event') == 'close_job' for e in env.receipts.read_events(JOB_ID))


def test_unconfirmed_receipt0_with_nonzero_origin_blocks(tmp_path):
    env, initial, _ = setup_job(tmp_path, confirmed=False)
    raw = bytearray.fromhex(initial)
    raw[174] = 1
    env.receipts.path_for(JOB_ID).unlink()
    env.receipts.append(JOB_ID, {'event': 'begin_job', 'receipt': raw.hex(), 'client_pubkey': AUTH_PUBLIC_KEY})
    env.ta.receipt = raw.hex()
    control = restart(env)
    assert 'begin receipt' in control.observe(JOB_ID)['result']['blocked_reason']


def _crash_after_close_result(tmp_path, monkeypatch, provider_end):
    """Persist the real close intent and terminal, but lose the control reply."""
    env, _, _ = setup_job(tmp_path, confirmed=not provider_end)
    control = restart(env)
    env.runtime, env.control = control.runtime_lease, control
    control.session_factory = env.session
    request = env.request('close')
    save = control._save

    def crash_on_reply():
        action = control.data['actions'].get(request['action_id'])
        if action is not None and action['reply'] is not None:
            raise SystemExit('simulated process crash before reply save')
        save()

    monkeypatch.setattr(control, '_save', crash_on_reply)
    with pytest.raises(SystemExit, match='simulated process crash'):
        control.request(request)
    events = env.receipts.read_events(JOB_ID)
    assert events[-1]['event'] == 'close_job'
    assert events[-1].get('transition') == ('provider_end' if provider_end else None)
    assert env.ta.receipt == events[-1]['receipt']
    assert control.data['actions'][request['action_id']]['reply']['ok']
    return env, request, events[-1]['receipt']


@pytest.mark.parametrize('provider_end', [True, False], ids=['provider_end', 'closejob'])
def test_unfinished_close_recovers_saved_terminal_and_retires(tmp_path, monkeypatch, provider_end):
    env, request, terminal = _crash_after_close_result(tmp_path, monkeypatch, provider_end)
    control = restart(env)
    expected = {'ok': True, 'result': {'terminal_receipt': terminal}}
    assert control.observe(JOB_ID)['result']['blocked_reason'] is None
    assert control.request(request) == expected
    assert control.data['actions'][request['action_id']]['reply'] == expected
    assert restart(env).request(request) == expected
    assert env.ta.calls.count('provider_end') == int(provider_end)
    assert control.request(env.request('drain'))['result']['status'] == 'drained'
    assert control.request(env.request('retire'))['result']['retired']


@pytest.mark.parametrize('mismatch', ['different_terminal', 'wrong_job', 'not_closed'])
def test_unfinished_close_mismatch_stays_blocked(tmp_path, monkeypatch, mismatch):
    env, request, terminal = _crash_after_close_result(tmp_path, monkeypatch, provider_end=True)
    if mismatch == 'not_closed':
        env.ta.receipt = _receipt0_for(JOB_ID)
    else:
        altered = bytearray.fromhex(terminal)
        altered[0 if mismatch == 'wrong_job' else 206] ^= 1
        env.ta.receipt = altered.hex()
    control = restart(env)
    reason = control.observe(JOB_ID)['result']['blocked_reason']
    assert reason and ('terminal' in reason.lower() or 'job' in reason.lower())
    replay = control.request(request)['error']
    assert replay['code'] == 'blocked'
    assert 'terminal' in replay['message'].lower() or 'job' in replay['message'].lower()
    assert control.request(env.request('close'))['error']['code'] == 'blocked'
    assert control.request(env.request('drain'))['error']['code'] == 'blocked'


def test_unfinished_close_recovers_missing_terminal_from_closed_ta(tmp_path, monkeypatch):
    env, request, terminal = _crash_after_close_result(tmp_path, monkeypatch, provider_end=True)
    path = env.receipts.path_for(JOB_ID)
    path.write_bytes(b'\n'.join(path.read_bytes().splitlines()[:-1]) + b'\n')
    control = restart(env)
    assert control.request(request) == {'ok': True, 'result': {'terminal_receipt': terminal}}
    assert env.receipts.read_events(JOB_ID)[-1]['receipt'] == terminal
    assert control.request(env.request('drain'))['result']['status'] == 'drained'
    assert control.request(env.request('retire'))['result']['retired']


def test_opaque_legacy_unfinished_action_is_not_resolved(tmp_path, monkeypatch):
    env, request, _ = _crash_after_close_result(tmp_path, monkeypatch, provider_end=True)
    # Older stores retained only the opaque digest and reply; this does not
    # establish which operation produced the outstanding intent.
    path = env.control.path
    import json
    data = json.loads(path.read_text())
    action = data['actions'][request['action_id']]
    data['actions'][request['action_id']] = {'digest': action['digest'], 'reply': None}
    path.write_text(json.dumps(data))
    control = restart(env)
    assert control.observe(JOB_ID)['result']['blocked_reason']
    assert control.request(request)['error']['code'] == 'blocked'


def test_unfinished_non_close_with_close_digest_is_not_resolved(tmp_path, monkeypatch):
    env, _, _ = setup_job(tmp_path, confirmed=False)
    original = restart(env)
    env.runtime, env.control = original.runtime_lease, original
    original.session_factory = env.session
    close_request = env.request('close')
    assert original.request(close_request)['ok']
    drain_request = env.request('drain')
    # Caller-supplied digests are opaque; this is a real drain intent with a
    # close-shaped digest, rather than an edited close intent.
    drain_request['input_digest'] = close_request['input_digest']
    save = original._save
    def crash_on_reply():
        action = original.data['actions'].get(drain_request['action_id'])
        if action is not None and action['reply'] is not None:
            raise SystemExit('simulated process crash')
        save()
    monkeypatch.setattr(original, '_save', crash_on_reply)
    with pytest.raises(SystemExit, match='simulated process crash'):
        original.request(drain_request)
    control = restart(env)
    assert control.observe(JOB_ID)['result']['blocked_reason']
    assert control.request(drain_request)['error']['code'] == 'blocked'
    assert control.request(env.request('close'))['error']['code'] == 'blocked'


@pytest.mark.parametrize('readback', ['different', 'refused'])
def test_unfinished_close_requires_matching_close_readback(tmp_path, monkeypatch, readback):
    env, request, terminal = _crash_after_close_result(tmp_path, monkeypatch, provider_end=True)
    def close_readback():
        if readback == 'refused':
            raise ValueError('close readback refused')
        changed = bytearray.fromhex(terminal)
        changed[206] ^= 1
        return changed.hex()
    env.ta.close_job = close_readback
    control = restart(env)
    assert 'readback' in control.observe(JOB_ID)['result']['blocked_reason']
    assert control.request(request)['error']['code'] == 'blocked'
    assert control.request(env.request('drain'))['error']['code'] == 'blocked'


def test_recovered_reply_save_failure_remains_blocked_and_retries(tmp_path, monkeypatch):
    env, request, terminal = _crash_after_close_result(tmp_path, monkeypatch, provider_end=True)
    with monkeypatch.context() as patch:
        def fail_save(_self):
            raise OSError('disk failure')
        patch.setattr(CoordinatorControl, '_save', fail_save)
        control = restart(env)
        assert 'reply could not be stored' in control.observe(JOB_ID)['result']['blocked_reason']
        assert control.request(request)['error']['code'] == 'blocked'
        assert control.data['actions'][request['action_id']]['reply'] is None
    control = restart(env)
    assert control.request(request) == {'ok': True, 'result': {'terminal_receipt': terminal}}


def test_unfinished_close_with_customer_abort_uses_stored_ack(tmp_path, monkeypatch):
    env, _, accepted = setup_job(tmp_path)
    from protocol.abort.pending_abort import Q9AbortPendingAckV1, Q9_ABORT_REASON_CLIENT_EVIDENCE_REJECTED
    from runtime.cell.coordinator.test_session import make_receipt_hex
    previous = hashlib.sha256(bytes.fromhex(accepted)).digest()
    terminal = bytearray.fromhex(make_receipt_hex(job_id=bytes.fromhex(JOB_ID), sequence=1,
        command_digest=bytes(32), sensor_digest=bytes(32), origin_hash=previous))
    terminal[36:68] = previous
    ack = Q9AbortPendingAckV1(job_id=bytes.fromhex(JOB_ID), origin_hash=previous,
        abandoned_sequence=1, reason_code=Q9_ABORT_REASON_CLIENT_EVIDENCE_REJECTED,
        pending_receipt_hash=b'p' * 32, terminal_receipt_hash=hashlib.sha256(terminal).digest(),
        previous_confirmed_receipt_hash=previous, abort_authorization_hash=b'a' * 32,
        verifier_diagnostic_hash=b'd' * 32, elapsed_ms_since_job_start=1, ta_signature=b's' * 64)
    env.ta.receipt = terminal.hex()
    env.receipts.append(JOB_ID, {'event': 'prc_abort_pending_close', 'receipt': terminal.hex(),
                                  'q9_abort_ack_v1': ack.to_bytes().hex()})
    control = restart(env)
    request = env.request('close')
    save = control._save
    def crash_on_reply():
        action = control.data['actions'].get(request['action_id'])
        if action is not None and action['reply'] is not None:
            raise SystemExit('simulated crash')
        save()
    monkeypatch.setattr(control, '_save', crash_on_reply)
    with pytest.raises(SystemExit, match='simulated crash'):
        control.request(request)
    def refused():
        raise AssertionError('customer-abort close readback must not be called')
    env.ta.close_job = refused
    recovered = restart(env)
    assert recovered.request(request) == {'ok': True, 'result': {'terminal_receipt': terminal.hex()}}
    assert recovered.request(env.request('drain'))['result']['status'] == 'drained'
    assert recovered.request(env.request('retire'))['result']['retired']

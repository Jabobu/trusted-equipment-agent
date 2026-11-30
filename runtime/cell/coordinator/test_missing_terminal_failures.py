"""A missing terminal is recovered only from consistent TA readback."""
import pytest

from runtime.cell.coordinator.test_auth_session import JOB_ID
from runtime.cell.coordinator.test_restart_recovery import restart, setup_job


def crash_before_terminal_append(tmp_path, monkeypatch, *, confirmed):
    env, initial, accepted = setup_job(tmp_path, confirmed=confirmed)
    control = restart(env)
    env.runtime, env.control = control.runtime_lease, control
    control.session_factory = env.session
    request = env.request('close')
    append = env.receipts.append

    def crash(job_id, event):
        if event.get('event') == 'close_job':
            raise SystemExit('crash before terminal append')
        return append(job_id, event)

    with monkeypatch.context() as patch:
        patch.setattr(env.receipts, 'append', crash)
        with pytest.raises(SystemExit, match='crash before terminal append'):
            control.request(request)
    assert env.ta.receipt == env.ta.terminal
    assert not any(event.get('event') == 'close_job' for event in env.receipts.read_events(JOB_ID))
    return env, request, initial, accepted


@pytest.mark.parametrize('confirmed', [False, True], ids=['preconfirmation', 'accepted'])
@pytest.mark.parametrize('field', ['predecessor', 'origin', 'sequence', 'job'])
def test_missing_terminal_with_wrong_chain_stays_blocked(tmp_path, monkeypatch, confirmed, field):
    env, request, _, _ = crash_before_terminal_append(tmp_path, monkeypatch, confirmed=confirmed)
    terminal = bytearray.fromhex(env.ta.terminal)
    offsets = {'predecessor': 36, 'origin': 174, 'sequence': 32, 'job': 0}
    terminal[offsets[field]] ^= 1
    env.ta.receipt = env.ta.terminal = terminal.hex()
    control = restart(env)
    reason = control.observe(JOB_ID)['result']['blocked_reason']
    assert reason and any(word in reason.lower() for word in ('terminal', 'chain', 'job', 'receipt'))
    assert control.request(request)['error']['code'] == 'blocked'
    assert control.request(env.request('drain'))['error']['code'] == 'blocked'
    assert not any(event.get('event') == 'close_job' for event in env.receipts.read_events(JOB_ID))


def test_missing_customer_abort_terminal_readback_refused_stays_blocked(tmp_path, monkeypatch):
    env, request, _, _ = crash_before_terminal_append(tmp_path, monkeypatch, confirmed=True)
    # A customer-abort CLOSED state exposes its terminal through getstate, but
    # its nonzero abort authorization makes closejob readback fail.
    def refuse_close():
        env.ta.calls.append('close_job_abort_refused')
        raise ValueError('TA refused close readback for customer abort')
    env.ta.close_job = refuse_close
    control = restart(env)
    reason = control.observe(JOB_ID)['result']['blocked_reason']
    assert reason and ('readback' in reason.lower() or 'abort' in reason.lower())
    assert 'close_job_abort_refused' in env.ta.calls
    assert control.request(request)['error']['code'] == 'blocked'
    assert control.request(env.request('drain'))['error']['code'] == 'blocked'
    assert not any(event.get('event') == 'close_job' for event in env.receipts.read_events(JOB_ID))


def test_missing_terminal_readback_mismatch_stays_blocked(tmp_path, monkeypatch):
    env, request, _, _ = crash_before_terminal_append(tmp_path, monkeypatch, confirmed=False)
    def other_receipt():
        raw = bytearray.fromhex(env.ta.receipt)
        raw[206] ^= 1
        return raw.hex()
    env.ta.close_job = other_receipt
    control = restart(env)
    reason = control.observe(JOB_ID)['result']['blocked_reason']
    assert reason and ('readback' in reason.lower() or 'terminal' in reason.lower())
    assert control.request(request)['error']['code'] == 'blocked'
    assert not any(event.get('event') == 'close_job' for event in env.receipts.read_events(JOB_ID))


def test_missing_terminal_append_failure_retries_after_restart(tmp_path, monkeypatch):
    env, request, _, _ = crash_before_terminal_append(tmp_path, monkeypatch, confirmed=False)
    append = env.receipts.append
    def fail_terminal(job_id, event):
        if event.get('event') == 'close_job':
            raise OSError('receipt disk failure')
        return append(job_id, event)
    with monkeypatch.context() as patch:
        patch.setattr(env.receipts, 'append', fail_terminal)
        control = restart(env)
        assert control.observe(JOB_ID)['result']['blocked_reason']
        assert control.request(request)['error']['code'] == 'blocked'
    control = restart(env)
    assert control.request(request)['result']['terminal_receipt'] == env.ta.terminal
    events = env.receipts.read_events(JOB_ID)
    assert sum(event.get('event') == 'close_job' for event in events) == 1


def test_missing_terminal_rejects_confirmed_receipt0_different_from_begin(tmp_path, monkeypatch):
    import hashlib
    import json
    env, request, _, accepted = crash_before_terminal_append(tmp_path, monkeypatch, confirmed=True)
    altered = bytearray.fromhex(accepted)
    altered[206] ^= 1
    altered = altered.hex()
    path = env.receipts.path_for(JOB_ID)
    events = [json.loads(line) for line in path.read_text().splitlines()]
    next(event for event in events if event['event'] == 'confirm_state')['receipt'] = altered
    path.write_text(''.join(json.dumps(event) + '\n' for event in events))
    altered_hash = hashlib.sha256(bytes.fromhex(altered)).digest()
    terminal = bytearray.fromhex(env.ta.terminal)
    terminal[36:68] = terminal[174:206] = altered_hash
    env.ta.receipt = env.ta.terminal = terminal.hex()
    control = restart(env)
    reason = control.observe(JOB_ID)['result']['blocked_reason']
    assert reason and ('chain' in reason.lower() or 'receipt' in reason.lower())
    assert control.request(request)['error']['code'] == 'blocked'
    assert not any(event.get('event') == 'close_job' for event in env.receipts.read_events(JOB_ID))




def test_recorded_transition_wins_over_older_provider_end_intent(tmp_path, monkeypatch):
    env, _, _ = setup_job(tmp_path, confirmed=True)
    env.receipts.append(JOB_ID, {'event': 'provider_end_intent'})
    control = restart(env)
    env.runtime, env.control = control.runtime_lease, control
    control.session_factory = env.session
    request = env.request('close')
    append = env.receipts.append
    def crash(job_id, event):
        if event.get('event') == 'close_job':
            raise SystemExit('crash before terminal append')
        return append(job_id, event)
    with monkeypatch.context() as patch:
        patch.setattr(env.receipts, 'append', crash)
        with pytest.raises(SystemExit, match='crash before terminal append'):
            control.request(request)
    recovered = restart(env)
    assert recovered.request(request)['result']['terminal_receipt'] == env.ta.terminal
    assert env.receipts.read_events(JOB_ID)[-1]['transition'] == 'close_job'


def test_crash_after_readback_append_before_reply_save_recovers(tmp_path, monkeypatch):
    from runtime.cell.coordinator.control_socket import CoordinatorControl
    env, request, _, _ = crash_before_terminal_append(tmp_path, monkeypatch, confirmed=False)
    with monkeypatch.context() as patch:
        def fail_save(_self):
            raise OSError('activation disk failure')
        patch.setattr(CoordinatorControl, '_save', fail_save)
        control = restart(env)
        assert 'reply could not be stored' in control.observe(JOB_ID)['result']['blocked_reason']
        assert control.request(request)['error']['code'] == 'blocked'
    recovered = restart(env)
    assert recovered.request(request)['result']['terminal_receipt'] == env.ta.terminal
    assert sum(e.get('event') == 'close_job' for e in env.receipts.read_events(JOB_ID)) == 1


def test_pending_close_recovers_after_a_later_accepted_receipt(tmp_path, monkeypatch):
    import hashlib
    from runtime.cell.coordinator.test_session import make_receipt_hex
    env, _, receipt0 = setup_job(tmp_path, confirmed=True)
    origin = hashlib.sha256(bytes.fromhex(receipt0)).digest()
    accepted = bytearray.fromhex(make_receipt_hex(job_id=bytes.fromhex(JOB_ID), sequence=1,
        command_digest=b'c' * 32, sensor_digest=b's' * 32, origin_hash=origin))
    accepted[36:68] = origin
    accepted[270:334] = b'x' * 64
    accepted_hex = accepted.hex()
    env.receipts.append(JOB_ID, {'event': 'prc_receipt_confirmed', 'receipt': accepted_hex})
    env.ta.receipt = accepted_hex
    env.executor.helper.value = {'status': 3, 'sequence': 2, 'job_id': JOB_ID,
        'origin_hash': origin.hex(), 'previous_confirmed_receipt_hash': hashlib.sha256(accepted).hexdigest()}
    control = restart(env)
    env.runtime, env.control = control.runtime_lease, control
    control.session_factory = env.session
    request = env.request('close')
    append = env.receipts.append
    def crash(job_id, event):
        if event.get('event') == 'close_job':
            raise SystemExit('crash before terminal append')
        return append(job_id, event)
    with monkeypatch.context() as patch:
        patch.setattr(env.receipts, 'append', crash)
        with pytest.raises(SystemExit, match='crash before terminal append'):
            control.request(request)
    env.executor.helper.value = None
    recovered = restart(env)
    assert recovered.request(request)['result']['terminal_receipt'] == env.ta.terminal
    terminal = bytes.fromhex(env.ta.terminal)
    assert int.from_bytes(terminal[32:36], 'little') == 2
    assert terminal[36:68] == hashlib.sha256(accepted).digest()

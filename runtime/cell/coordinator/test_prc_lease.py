"""Unit tests with a labelled fake TA; these are not secure-world acceptance."""
import hashlib
import json
import struct
from types import SimpleNamespace

import pytest

from runtime.cell.coordinator.prc_lease import PrcLeaseError, PrcLeaseExecutor


def test_after_an_authenticated_report_the_ta_not_the_executor_refuses_further_work(tmp_path, monkeypatch):
    """E6-3: the executor keeps no copy of the operation state; the TA (here a fake
    that models AWAITING_CUSTOMER) refuses the next authorization and run."""
    import runtime.prc.lease_policy
    monkeypatch.setattr(runtime.prc.lease_policy, 'command_template', lambda *a: {'trajectory': [1], 'hold_steps': 0})
    command, report = b'fake signed command', b'fake signed report'
    class FakeTA:
        awaiting = False
        def begin_run(self, scenario):
            if self.awaiting: raise PrcLeaseError('secure call failed; protected state may be pending')
            return b'n' * 16
        def authorize(self, *args):
            if self.awaiting: raise PrcLeaseError('secure call failed; protected state may be pending')
            expected_id = hashlib.sha256(b'PRC-LEASE-EXECUTION-ID-V1\0' + hashlib.sha256(b'i' * 338).digest()).digest()[:16]
            assert repr(expected_id).encode() in args[3]
            return command
        def verify(self, original):
            assert original == report
            self.awaiting = True
            return struct.pack('>6I32s32s', 1, 1, 0, 0, 2, 2,
                               hashlib.sha256(command).digest(), hashlib.sha256(report).digest()) + b'r' * 334
    class FakeTransport:
        def __init__(self): self.kinds = []
        def call(self, request, request_path, response_path):
            request_path.write_bytes(request)
            kind = 'EXECUTE' if self.kinds.count('HELLO') > self.kinds.count('EXECUTE') and command in request else 'HELLO'
            self.kinds.append(kind)
            if kind == 'HELLO':
                response_path.write_bytes(b'hello')
                return {}
            response_path.write_bytes(b'response')
            return {'type': 'EVIDENCE', 'evidence': report}
    protocol = SimpleNamespace(encode=lambda obj: repr(obj).encode(), strict_decode=lambda *_: {})
    transport = FakeTransport()
    executor = PrcLeaseExecutor(FakeTA(), transport, protocol, None, None,
                                {'operations': [0, 1]}, tmp_path / 'archive')
    result = executor.dispatch(b'i' * 402, b'binding', b'runtime', 0)
    assert bytes.fromhex(result['command']) == command
    assert bytes.fromhex(result['report']) == report
    assert result['status'] == 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE'
    assert executor.state == 'READY'
    with pytest.raises(PrcLeaseError, match='secure call failed'):
        executor.dispatch(b'i' * 402, b'binding', b'runtime', 1)
    with pytest.raises(PrcLeaseError, match='secure call failed'):
        executor.begin_run('normal')
    assert transport.kinds.count('EXECUTE') == 1   # the refused second dispatch sent no EXECUTE


def test_executor_archives_the_original_result_by_execution_id(tmp_path, monkeypatch):
    import runtime.prc.lease_policy
    from protocol.prc.lease import derive_execution_id
    monkeypatch.setattr(runtime.prc.lease_policy, 'command_template', lambda *a: {'trajectory': [], 'hold_steps': 0})
    command, report = b'signed command', b'signed report'
    class FakeTA:
        def authorize(self, *_): return command
        def verify(self, _):
            return struct.pack('>6I32s32s', 1, 1, 0, 0, 1, 1,
                               hashlib.sha256(command).digest(), hashlib.sha256(report).digest()) + b'r' * 334
    class FakeTransport:
        def call(self, request, request_path, response_path):
            request_path.write_bytes(request)
            if command in request:
                response_path.write_bytes(b'response')
                return {'type': 'EVIDENCE', 'evidence': report}
            response_path.write_bytes(b'hello')
            return {}
    protocol = SimpleNamespace(encode=lambda obj: repr(obj).encode(), strict_decode=lambda *_: {})
    executor = PrcLeaseExecutor(FakeTA(), FakeTransport(), protocol, None, None,
                                {'operations': [0]}, tmp_path / 'archive')
    intent = b'i' * 402
    response = executor.dispatch(intent, b'binding', b'runtime', 0)
    execution_id = derive_execution_id(intent[:338]).hex()
    assert executor.get_result(execution_id) == response
    assert executor.get_result(execution_id, intent[20:52].hex()) == response
    assert executor.get_result(execution_id, 'ff' * 32) is None
    assert executor.get_result('00' * 16) is None
    assert len(list(executor.archive.glob('operation-' + execution_id + '-*/result.json'))) == 1


def test_executor_reopens_and_appends_to_retained_archive(tmp_path):
    from protocol.prc.lease import derive_execution_id
    archive = tmp_path / 'archive'
    executor = PrcLeaseExecutor(None, None, None, None, None, {}, archive)
    intent = b'i' * 402
    execution_id = derive_execution_id(intent[:338]).hex()
    operation = archive / ('operation-' + execution_id + '-' + 'a' * 32)
    operation.mkdir(mode=0o700)
    (operation / 'intent.bin').write_bytes(intent)
    files = {'hello': 'hello.cbor', 'binding': 'binding.cbor',
             'command': 'command.cbor', 'report': 'report.cbor'}
    for key, name in files.items():
        (operation / name).write_bytes(key.encode())
    (operation / 'ta-result.bin').write_bytes(b'x' * 88 + b'r' * 334)
    result = {key: key.encode().hex() for key in files}
    result.update(ta_result=(b'x' * 88).hex(), receipt=(b'r' * 334).hex(),
                  status='AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE')
    (operation / 'result.json').write_text(json.dumps(result))
    # A process may stop at any point during the next operation.
    (archive / ('operation-' + 'b' * 32 + '-' + 'c' * 32)).mkdir(mode=0o700)
    reopened = PrcLeaseExecutor(None, None, None, None, None, {}, archive)
    assert reopened.get_result(execution_id, intent[20:52].hex()) == result
    (archive / ('operation-' + 'd' * 32 + '-' + 'e' * 32)).mkdir(mode=0o700)
    assert len(list(executor.archive.iterdir())) == 3


@pytest.mark.parametrize('bad', ['foreign', 'file', 'symlink', 'intent', 'result'])
def test_executor_rejects_malformed_or_foreign_archive(tmp_path, bad):
    archive = tmp_path / 'archive'
    archive.mkdir(mode=0o700)
    if bad == 'foreign':
        (archive / 'unrelated').mkdir()
    else:
        operation = archive / ('operation-' + 'a' * 32 + '-' + 'b' * 32)
        operation.mkdir(mode=0o700)
        if bad == 'file':
            (operation / 'unrelated').write_text('foreign')
        elif bad == 'symlink':
            (operation / 'intent.bin').symlink_to(tmp_path / 'missing')
        elif bad == 'intent':
            (operation / 'intent.bin').write_bytes(b'invalid')
        else:
            (operation / 'result.json').write_text('{broken')
    with pytest.raises(ValueError, match='PRC archive'):
        PrcLeaseExecutor(None, None, None, None, None, {}, archive)


def test_a_failed_hello_moves_nothing_and_leaves_the_transport_usable():
    from runtime.prc.transport import ByteTransport
    class Protocol:
        @staticmethod
        def strict_decode(raw, _limit): return {'type': raw.decode()}
    class Future:
        def __init__(self, raw): self.raw = raw
        def done(self): return self.raw is not None
        def result(self): return SimpleNamespace(response=self.raw) if self.raw else None
    class Client:
        def __init__(self, replies): self.replies = list(replies)
        def call_async(self, request): return Future(self.replies.pop(0))
    rclpy = SimpleNamespace(spin_until_future_complete=lambda *a, **k: None)
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as tmp:
        t = ByteTransport(Client([None, b'HELLO']), None, lambda: SimpleNamespace(), rclpy, Protocol, lambda *a, **k: None)
        with pytest.raises(RuntimeError, match='HELLO failed; no work was dispatched'):
            t.call(b'HELLO', Path(tmp) / 'r1', Path(tmp) / 's1')
        assert t.pending is False
        assert t.call(b'HELLO', Path(tmp) / 'r2', Path(tmp) / 's2') == {'type': 'HELLO'}
        lease = ByteTransport(Client([None]), None, lambda: SimpleNamespace(), rclpy, Protocol, lambda *a, **k: None,
                              defer_to_ta=True)
        with pytest.raises(RuntimeError, match='UNKNOWN after possible dispatch'):
            lease.call(b'EXECUTE', Path(tmp) / 'r3', Path(tmp) / 's3')
        assert lease.pending is False   # the TA holds the unknown outcome (PENDING)


def test_failed_authorize_leaves_retry_to_the_ta(tmp_path, monkeypatch):
    """A failed authorization sent no EXECUTE, so the executor stays usable; the
    TA's own state (ACTIVE-only signing, IDLE/DONE-only begin_run) refuses work
    over a pending operation it may have committed (change request E5-4)."""
    import runtime.prc.lease_policy
    monkeypatch.setattr(runtime.prc.lease_policy, 'command_template', lambda *a: {'trajectory': [], 'hold_steps': 0})
    class FakeTA:
        def authorize(self, *_): raise PrcLeaseError('response lost')
    class FakeTransport:
        def call(self, request, request_path, response_path):
            request_path.write_bytes(request); response_path.write_bytes(b'hello'); return {}
    protocol = SimpleNamespace(encode=lambda obj: repr(obj).encode(), strict_decode=lambda *_: {})
    executor = PrcLeaseExecutor(FakeTA(), FakeTransport(), protocol, None, None,
                                {'operations': [0, 1]}, tmp_path / 'archive')
    with pytest.raises(PrcLeaseError, match='response lost'):
        executor.dispatch(b'i' * 402, b'binding', b'runtime', 0)
    assert executor.state == 'READY'
    with pytest.raises(PrcLeaseError, match='response lost'):   # reached the TA again, not the block
        executor.dispatch(b'i' * 402, b'binding', b'runtime', 1)
    assert len(list((tmp_path / 'archive').iterdir())) == 2
    assert not list((tmp_path / 'archive').glob('*/command.cbor'))


def test_a_lost_execute_response_is_held_by_the_ta_pending_state(tmp_path, monkeypatch):
    """E6-3: after an unknown EXECUTE outcome the TA is PENDING (a fake models it):
    the next dispatch is refused at the TA and no second EXECUTE is sent."""
    import runtime.prc.lease_policy
    monkeypatch.setattr(runtime.prc.lease_policy, 'command_template', lambda *a: {'trajectory': [], 'hold_steps': 0})
    class FakeTA:
        pending = False
        def authorize(self, *_):
            if self.pending: raise PrcLeaseError('secure call failed; protected state may be pending')
            self.pending = True
            return b'signed-command'
    class FakeTransport:
        executes = 0
        def call(self, request, request_path, response_path):
            if b'EXECUTE' in request:
                self.executes += 1
                raise PrcLeaseError('controller response lost')
            request_path.write_bytes(request); response_path.write_bytes(b'hello'); return {}
    protocol = SimpleNamespace(encode=lambda obj: repr(obj).encode(), strict_decode=lambda *_: {})
    transport = FakeTransport()
    executor = PrcLeaseExecutor(FakeTA(), transport, protocol, None, None,
                                {'operations': [0, 1]}, tmp_path / 'archive')
    with pytest.raises(PrcLeaseError, match='controller response lost'):
        executor.dispatch(b'i' * 402, b'binding', b'runtime', 0)
    with pytest.raises(PrcLeaseError, match='secure call failed'):
        executor.dispatch(b'i' * 402, b'binding', b'runtime', 1)
    assert transport.executes == 1 and executor.state == 'READY'


def test_authorize_uses_five_length_prefixed_original_buffers():
    from runtime.cell.coordinator.prc_lease import PrcLeaseHelper
    helper = object.__new__(PrcLeaseHelper)
    seen = []
    helper._call = lambda command, frame, limit: seen.append((command, frame, limit)) or b'wire'
    parts = (b'i' * 402, b'hello', b'binding', b'payload', b'runtime')
    assert helper.authorize(*parts) == b'wire'
    command, frame, limit = seen[0]
    assert command == 'authorize' and limit == 65536
    lengths = struct.unpack('>5I', frame[:20])
    assert lengths == tuple(map(len, parts))
    assert frame[20:] == b''.join(parts)


@pytest.mark.parametrize('size', [88, 422])
def test_helper_preserves_partial_and_receipt_report_shapes(size):
    from runtime.cell.coordinator.prc_lease import PrcLeaseHelper
    helper = object.__new__(PrcLeaseHelper)
    helper._call = lambda command, original, limit: b'v' * size
    assert len(helper.verify(b'signed report')) == size


def test_a_raising_event_log_never_interrupts_protected_work(tmp_path, monkeypatch, capsys):
    """B5: events follow helper.authorize and helper.verify; a telemetry failure must
    not leave the protected-state change without its persisted normal-world result."""
    import runtime.prc.lease_policy
    from protocol.prc.lease import derive_execution_id
    monkeypatch.setattr(runtime.prc.lease_policy, 'command_template', lambda *a: {'trajectory': [], 'hold_steps': 0})
    command, report = b'signed command', b'signed report'

    class FakeTA:
        def authorize(self, *_): return command
        def verify(self, _):
            return struct.pack('>6I32s32s', 1, 1, 0, 0, 1, 1,
                               hashlib.sha256(command).digest(), hashlib.sha256(report).digest()) + b'r' * 334

    class FakeTransport:
        def call(self, request, request_path, response_path):
            request_path.write_bytes(request)
            if command in request:
                response_path.write_bytes(b'response')
                return {'type': 'EVIDENCE', 'evidence': report}
            response_path.write_bytes(b'hello')
            return {}

    class RaisingLog:
        calls = 0
        def emit(self, event, **fields):
            RaisingLog.calls += 1
            raise OSError('disk full')

    protocol = SimpleNamespace(encode=lambda obj: repr(obj).encode(), strict_decode=lambda *_: {})
    executor = PrcLeaseExecutor(FakeTA(), FakeTransport(), protocol, None, None, {'operations': [0]},
                                tmp_path / 'archive', event_log=RaisingLog())
    intent = b'i' * 402
    response = executor.dispatch(intent, b'binding', b'runtime', 0)
    assert response['status'] == 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE'
    assert RaisingLog.calls == 8
    (operation,) = executor.archive.glob('operation-' + derive_execution_id(intent[:338]).hex() + '-*')
    assert (operation / 'command.cbor').read_bytes() == command
    assert len((operation / 'ta-result.bin').read_bytes()) == 422
    assert json.loads((operation / 'result.json').read_text()) == response
    assert executor.state == 'READY'
    assert 'EVENT_LOG_ERROR coordinator' in capsys.readouterr().err


def test_event_log_setup_failure_runs_the_coordinator_without_measurement(tmp_path, monkeypatch, capsys):
    import lab.measurement.event_log as event_log
    from runtime.cell.coordinator import prc_lease

    def broken(*a, **k):
        raise RuntimeError('cannot construct')

    assert prc_lease._measurement_log(None) is None
    monkeypatch.setattr(event_log, 'EventLog', broken)
    assert prc_lease._measurement_log(str(tmp_path / 'events.jsonl')) is None
    assert 'event log disabled' in capsys.readouterr().err
    monkeypatch.undo()
    blocked = tmp_path / 'file'
    blocked.write_text('x')
    log = prc_lease._measurement_log(str(blocked / 'sub' / 'events.jsonl'))
    assert log is not None and log.disabled
    log.emit('coordinator.prc_hello_start', operation_index=0)

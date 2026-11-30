"""Host-only fakes exercise framing and latches, not secure-world acceptance."""
import ast
import hashlib
import json
import socket
import threading
from types import SimpleNamespace

import pytest

from runtime.cell.coordinator.prc_lease import PrcLeaseExecutor
from runtime.cell.coordinator.server import CoordinatorRequestHandler, SessionPhase
from runtime.cell.coordinator.test_auth_session import _authenticate, _context, _session, Clock, JOB_ID
from runtime.cell.tee.ta.prc.tests.lab_withhold_response import WithholdOnce, FreshLossCustomer
from runtime.prc.transport import ByteTransport


class Protocol:
    @staticmethod
    def encode(value): return repr(value).encode()
    @staticmethod
    def strict_decode(value, _limit): return ast.literal_eval(value.decode())


class Client:
    def __init__(self, fail=False): self.calls, self.fail = [], fail
    def call_async(self, request):
        self.calls.append(bytes(request.request))
        kind = Protocol.strict_decode(self.calls[-1], 65664)['type']
        if kind == 'EXECUTE' and self.fail:
            raise OSError('actual transport failure')
        result = {'type': 'HELLO'} if kind == 'HELLO' else {'type': 'EVIDENCE', 'evidence': b'signed-report'}
        return SimpleNamespace(done=lambda: True, result=lambda: SimpleNamespace(response=Protocol.encode(result)))


def fake_handoff(intent,binding,runtime,job,origin,pubkey,hello,command):
    from cryptography.hazmat.primitives.asymmetric import ec
    return dict(signed_agreement=b'fake',signed_intent=intent,binding_raw=binding,runtime_json=runtime,
                job_id=job,origin=origin,customer_xy=pubkey,operation_index=0,receipt_sequence=1,
                hello_raw=hello,command_raw=command,authority_key=ec.derive_private_key(2,ec.SECP256R1()).public_key(),
                protocol=Protocol,expected_binding={},policy_fingerprint=b'p'*32,expected_static_sha256=b's'*32,
                request_raw=b'fake-request',expected_request_sha256=b'r'*32,expected_authority_key_sha256=b'a'*32)


def executor(tmp_path, monkeypatch, fail=False):
    import runtime.prc.lease_policy
    monkeypatch.setattr(runtime.prc.lease_policy, 'command_template', lambda *a: {'trajectory': [], 'hold_steps': 0})
    fake_client = Client(fail)
    inner = ByteTransport(fake_client, None, SimpleNamespace,
                          SimpleNamespace(spin_until_future_complete=lambda *a, **kw: None),
                          Protocol, lambda *a, **kw: None)
    wrapper = WithholdOnce(inner, Protocol, tmp_path / 'observer')
    pending = {'status': 3, 'sequence': 1, 'job_id': JOB_ID, 'origin_hash': '22'*32,
               'previous_confirmed_receipt_hash': '33'*32,
               'command_digest': hashlib.sha256(b'signed-command').hexdigest(),
               'report_digest': '00'*32, 'pending_receipt_hash': '00'*32}
    class FakeTA:
        verifies = 0
        def authorize(self, *_): return b'signed-command'
        def verify(self, *_): self.verifies += 1; raise AssertionError('must not verify')
        def pending(self): return pending
    ta = FakeTA()
    obj = PrcLeaseExecutor(ta, wrapper, Protocol, None, None, {'operations':[0]}, tmp_path/'archive')
    return obj, fake_client, ta, pending


def test_real_transport_once_fsync_and_fail_closed(tmp_path, monkeypatch):
    obj, client, ta, _ = executor(tmp_path, monkeypatch)
    with pytest.raises(RuntimeError, match='LAB: response withheld'):
        obj.dispatch(b'i'*402, Protocol.encode({}), b'{}', 0)
    assert [Protocol.strict_decode(c, 65664)['type'] for c in client.calls] == ['HELLO','EXECUTE']
    assert ta.verifies == 0 and obj.transport.latched and obj.transport.inner.pending
    captured = (tmp_path/'observer'/'withheld-response.cbor').read_bytes()
    assert Protocol.strict_decode(captured, 262272)['evidence'] == b'signed-report'
    assert (tmp_path/'observer'/'withheld-response.sha256').read_text().strip() == hashlib.sha256(captured).hexdigest()
    intent = json.loads((tmp_path/'observer'/'intent.json').read_text())
    assert intent['request_sha256'] == hashlib.sha256(client.calls[1]).hexdigest()
    with pytest.raises(RuntimeError, match='latched|pending'): obj.dispatch(b'i'*402, Protocol.encode({}), b'{}', 0)
    with pytest.raises(FileExistsError): WithholdOnce(obj.transport.inner, Protocol, tmp_path/'observer')
    assert len(client.calls) == 2 and ta.verifies == 0


def test_actual_transport_failure_is_not_synthetic_loss(tmp_path, monkeypatch):
    obj, client, ta, _ = executor(tmp_path, monkeypatch, fail=True)
    with pytest.raises(RuntimeError, match='UNKNOWN after possible dispatch'):
        obj.dispatch(b'i'*402, Protocol.encode({}), b'{}', 0)
    assert (tmp_path/'observer'/'intent.json').is_file()
    assert not (tmp_path/'observer'/'withheld-response.cbor').exists()
    assert len(client.calls) == 2 and obj.transport.latched and ta.verifies == 0


def test_observer_save_failure_stays_blocked(tmp_path, monkeypatch):
    from runtime.cell.tee.ta.prc.tests import lab_withhold_response as lab
    obj, client, ta, _ = executor(tmp_path, monkeypatch)
    original = lab._write_new
    def fail_response(path, data):
        if path.name == 'withheld-response.cbor': raise OSError('disk unavailable')
        return original(path, data)
    monkeypatch.setattr(lab, '_write_new', fail_response)
    with pytest.raises(OSError, match='disk unavailable'):
        obj.dispatch(b'i'*402, Protocol.encode({}), b'{}', 0)
    assert len(client.calls) == 2 and obj.transport.latched and ta.verifies == 0
    with pytest.raises(RuntimeError, match='latched|pending'): obj.dispatch(b'i'*402, Protocol.encode({}), b'{}', 0)


@pytest.mark.parametrize('field', ['job_id','origin_hash','previous_confirmed_receipt_hash',
                                  'sequence','command_digest','report_digest','pending_receipt_hash'])
def test_changed_protected_pending_never_reaches_signer(tmp_path, field, monkeypatch):
    from runtime.cell.tee.ta.prc.tests import lab_withhold_response as lab
    expected = {'status':3,'sequence':1,'job_id':'11'*32,'origin_hash':'22'*32,
                'previous_confirmed_receipt_hash':'33'*32,'command_digest':'44'*32,
                'report_digest':'00'*32,'pending_receipt_hash':'00'*32}
    altered = dict(expected); altered[field] = 2 if field == 'sequence' else '55'*32
    class FakeConnection:
        _sock, _rfile, _wfile, _auth_context_hash = object(), object(), object(), 'context'
        def __init__(self): self.calls=[]
        def request(self, request):
            self.calls.append(request['command'])
            if request['command'] == 'prc_dispatch':
                return {'ok':False,'error':'LAB: response withheld after possible dispatch; no retry'}
            return {'ok':True,'pending':altered}
    conn = FakeConnection()
    customer = FreshLossCustomer(conn, {k:v for k,v in expected.items() if k != 'command_digest'}, tmp_path/'customer-journal', b'x'*64)
    customer.dispatch_once({'command':'prc_dispatch','signed_intent':b'i'.hex(),'binding':b'b'.hex(),
                            'runtime':b'r'.hex(),'operation_index':0})
    monkeypatch.setattr(lab,'verify_command_handoff',lambda **_: expected['command_digest'])
    customer.bind_command(**fake_handoff(b'i',b'b',b'r',bytes.fromhex(expected['job_id']),
                          bytes.fromhex(expected['origin_hash']),b'x'*64,b'h',b'c'))
    class FakeCustomer:
        _conn=conn; _vk=SimpleNamespace(to_string=lambda: b'x'*64); _pending_prc_abort=None
        def abort_pending_prc(self, **_): return self._conn.request({'command':'get_prc_pending'})
    with pytest.raises(RuntimeError, match='protected pending differs'):
        customer.abort_with_explicit_customer(FakeCustomer())
    assert conn.calls == ['prc_dispatch','get_prc_pending']


@pytest.mark.parametrize('bad_ack',[False,True])
def test_completed_error_keeps_authenticated_framed_session(tmp_path, monkeypatch, bad_ack):
    from runtime.client.coordinator_client import CoordinatorConnection, ManufacturingClient
    from ecdsa import SigningKey, NIST256p
    from ecdsa.util import sigencode_string, sigdecode_string
    from dataclasses import replace
    from protocol.abort.pending_abort import Q9AbortPendingAuthorizationV1, Q9AbortPendingAckV1, Q9_ABORT_REASON_EVIDENCE_UNAVAILABLE
    from protocol.receipts.client_protocol import ReceiptV2, normalize_low_s, receipt_v2_full_hash, receipt_v2_signable_hash
    from runtime.cell.tee.ta.prc.tests import lab_withhold_response as lab
    clock = Clock(); context = _context(clock); session = _session(tmp_path, clock=clock, context=context)
    _, _, authenticated = _authenticate(session, context)
    obj, calls, ta, pending = executor(tmp_path, monkeypatch)
    receipt0 = ReceiptV2(job_id=bytes.fromhex(JOB_ID),sequence=0,prev_hash=bytes(32),command_digest=b'd'*32,
        policy_verdict=0,sensor_digest=bytes(32),post_fk_ok=False,timestamp_ms=0,origin_hash=bytes(32),
        jetson_sig=bytes(64),client_cosig=bytes(64))
    origin = receipt_v2_full_hash(receipt0); pending['origin_hash'] = pending['previous_confirmed_receipt_hash'] = origin.hex()
    session._prc_executor = obj
    session._runtime_lease.acquire(session._lease_owner, JOB_ID)
    session.phase = SessionPhase.JOB_ACTIVE
    session.job_id_hex, session.receipt0_hash_hex = JOB_ID, pending['origin_hash']
    monkeypatch.setattr(session, '_require_cached_open_for_active_work', lambda *_: None)
    seen = []
    key = SigningKey.generate(curve=NIST256p)
    device_key = SigningKey.from_secret_exponent(73,curve=NIST256p)
    def fake_abort(request):
        auth = Q9AbortPendingAuthorizationV1.from_bytes(bytes.fromhex(request['abort_authorization_v1']))
        assert auth.reason_code == Q9_ABORT_REASON_EVIDENCE_UNAVAILABLE
        assert key.verifying_key.verify_digest(auth.client_signature, auth.prehash(), sigdecode=sigdecode_string)
        assert auth.pending_command_digest.hex() == pending['command_digest']
        assert auth.pending_sensor_digest == auth.pending_receipt_hash == bytes(32)
        seen.append(auth)
        terminal=ReceiptV2(job_id=bytes.fromhex(JOB_ID),sequence=1,prev_hash=origin,command_digest=bytes(32),
            policy_verdict=0,sensor_digest=bytes(32),post_fk_ok=False,timestamp_ms=1,
            origin_hash=origin,jetson_sig=bytes(64),client_cosig=bytes(64))
        terminal.jetson_sig=normalize_low_s(device_key.sign_digest(receipt_v2_signable_hash(terminal),sigencode=sigencode_string))
        ack=Q9AbortPendingAckV1(job_id=auth.job_id,origin_hash=origin,abandoned_sequence=1,
            reason_code=auth.reason_code,pending_receipt_hash=auth.pending_receipt_hash,
            terminal_receipt_hash=receipt_v2_full_hash(terminal),previous_confirmed_receipt_hash=origin,
            abort_authorization_hash=auth.hash(),verifier_diagnostic_hash=auth.verifier_diagnostic_hash,
            elapsed_ms_since_job_start=1,ta_signature=bytes(64))
        ack=replace(ack,ta_signature=normalize_low_s(device_key.sign_digest(ack.prehash(),sigencode=sigencode_string)))
        ack_raw=ack.to_bytes()
        if bad_ack: ack_raw=ack_raw[:-1]+bytes([ack_raw[-1]^1])
        return {'ok':True,'terminal_receipt':terminal.to_hex(),'q9_abort_ack_v1':ack_raw.hex()}
    monkeypatch.setattr(session, '_handle_abort_pending_prc_receipt', fake_abort)
    left, right = socket.socketpair()
    server = SimpleNamespace(create_session=lambda: session)
    thread = threading.Thread(target=CoordinatorRequestHandler, args=(right, ('local', 0), server), daemon=True)
    thread.start()
    connection = CoordinatorConnection('local', 0, None, request_timeout_seconds=2)
    connection._sock, connection._rfile, connection._wfile = left, left.makefile('rb'), left.makefile('wb')
    connection._auth_next_counter = authenticated['next_request_counter']
    connection._auth_granted_scopes = tuple(authenticated['granted_scopes'])
    connection._auth_context_hash = context.context_hash
    customer = FreshLossCustomer(connection, {k:v for k,v in pending.items() if k != 'command_digest'}, tmp_path/'customer-journal', key.verifying_key.to_string())
    client = ManufacturingClient(connection,client_sk=key)
    client._job_id=bytes.fromhex(JOB_ID); client._sequence=1; client._receipts=[receipt0]
    client._jetson_pubkey=device_key.verifying_key.to_string()
    try:
        error = customer.dispatch_once({'command':'prc_dispatch', 'signed_intent': (b'i'*402).hex(),
                                    'binding': Protocol.encode({}).hex(), 'runtime': b'{}'.hex(), 'operation_index':0})
        assert not error['ok'] and error['error'] == 'LAB: response withheld after possible dispatch; no retry'
        assert pending['report_digest'] == pending['pending_receipt_hash'] == '00'*32
        monkeypatch.setattr(lab,'verify_command_handoff',lambda **_:pending['command_digest'])
        customer.bind_command(**fake_handoff(b'i'*402,Protocol.encode({}),b'{}',bytes.fromhex(JOB_ID),origin,
                              key.verifying_key.to_string(),b'h',b'signed-command'))
        if bad_ack:
            with pytest.raises(RuntimeError,match='acknowledgement signature invalid'):
                customer.abort_with_explicit_customer(client)
            assert not client._job_done and len(client._receipts)==1
            assert not (tmp_path/'customer-journal'/'verified-terminal.bin').exists()
        else:
            result = customer.abort_with_explicit_customer(client)
            assert result.to_bytes() == (tmp_path/'customer-journal'/'verified-terminal.bin').read_bytes() and len(seen) == 1
            assert client._job_done and client._job_id is None and len(client._receipts)==2
        assert (tmp_path/'customer-journal'/'abort-authorization.bin').read_bytes() == seen[0].to_bytes()
        with pytest.raises(RuntimeError): customer.abort_with_explicit_customer(client)
        assert len(calls.calls) == 2 and ta.verifies == 0
        assert session._authorization.next_request_counter == connection._auth_next_counter
    finally:
        connection.close(); thread.join(timeout=2)
        assert not thread.is_alive()


def test_timeout_or_unread_reply_never_authorizes_abort(tmp_path):
    from runtime.client.coordinator_client import CoordinatorConnection
    left, right = socket.socketpair()
    conn = CoordinatorConnection('local', 0, None, request_timeout_seconds=0.05)
    conn._sock, conn._rfile, conn._wfile = left, left.makefile('rb'), left.makefile('wb')
    conn._auth_next_counter = 1
    conn._auth_granted_scopes = ('work.submit',)
    conn._auth_context_hash = 'test-context'
    customer = FreshLossCustomer(conn, {}, tmp_path/'customer-journal', b'x'*64)
    try:
        with pytest.raises(TimeoutError): customer.dispatch_once({'command':'prc_dispatch'})
        with pytest.raises(RuntimeError, match='no completed fresh loss'):
            customer.abort_with_explicit_customer(None)
        right.settimeout(.1)
        wire = right.recv(4096)
        assert len(wire.splitlines()) == 1
        with pytest.raises(TimeoutError): right.recv(4096)
    finally:
        conn.close(); right.close()


def test_eof_after_dispatch_never_authorizes_abort(tmp_path):
    from runtime.client.coordinator_client import CoordinatorConnection
    left,right=socket.socketpair()
    received=[]
    def peer():
        with right.makefile('rb') as stream: received.append(stream.readline())
        right.close()
    thread=threading.Thread(target=peer,daemon=True);thread.start()
    conn=CoordinatorConnection('local',0,None,request_timeout_seconds=1)
    conn._sock,conn._rfile,conn._wfile=left,left.makefile('rb'),left.makefile('wb')
    conn._auth_next_counter=1;conn._auth_granted_scopes=('work.submit',);conn._auth_context_hash='test-context'
    customer=FreshLossCustomer(conn,{},tmp_path/'customer-journal',b'x'*64)
    try:
        with pytest.raises(ConnectionError,match='Server closed'):
            customer.dispatch_once({'command':'prc_dispatch'})
        with pytest.raises(RuntimeError,match='no completed fresh loss'):
            customer.abort_with_explicit_customer(None)
        assert len(received)==1 and json.loads(received[0])['command']=='prc_dispatch'
    finally:
        conn.close();thread.join(timeout=2)
        assert not thread.is_alive()

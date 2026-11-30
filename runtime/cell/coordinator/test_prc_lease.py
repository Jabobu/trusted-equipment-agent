"""Unit tests with a labelled fake TA; these are not secure-world acceptance."""
import hashlib
import json
import struct
from types import SimpleNamespace

import pytest

from runtime.cell.coordinator.prc_lease import PrcLeaseError, PrcLeaseExecutor
from runtime.cell.coordinator.server import CoordinatorProtocolError
from runtime.cell.coordinator.test_auth_session import _session


def test_prc_commands_require_authenticated_session_and_open(tmp_path):
    session = _session(tmp_path)
    for command in ('prc_begin_run', 'prc_dispatch'):
        with pytest.raises(CoordinatorProtocolError, match='requires MFG_COORD_AUTH'):
            session.handle_request({'command': command, 'request_counter': 0})
    with pytest.raises(CoordinatorProtocolError):
        session._handle_prc_begin_run({'scenario': 'normal'})
    with pytest.raises(CoordinatorProtocolError):
        session._handle_prc_dispatch({'signed_intent': '00', 'binding': '00', 'operation_index': 0})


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


def test_lost_confirmation_retries_identical_customer_signature(monkeypatch):
    from runtime.client import coordinator_client as module
    receipt = SimpleNamespace(job_id=b'j'*32, sequence=1, command_digest=b'c'*32,
                              sensor_digest=b's'*32, client_cosig=bytes(64))
    monkeypatch.setattr(module, 'receipt_full_hash', lambda _: b'h'*32)
    signatures = []
    monkeypatch.setattr(module, 'cosign_receipt', lambda *_: signatures.append(True) or b'x'*64)
    class Connection:
        def __init__(self): self.requests = []
        def request(self, request, **_kwargs):
            self.requests.append(request)
            if len(self.requests) == 1: raise TimeoutError('reply lost after commit')
            return {'ok': True}
    conn = Connection()
    client = module.ManufacturingClient(conn)
    client._receipts = [receipt]
    with pytest.raises(TimeoutError):
        client._cosign_current()
    assert receipt.client_cosig == bytes(64) and client._sequence == 0
    with pytest.raises(RuntimeError, match='pending protected transition'):
        client.close_job()
    client.retry_pending_confirmation()
    assert len(signatures) == 1 and conn.requests[0] == conn.requests[1]
    assert receipt.client_cosig == b'x'*64 and client._sequence == 2
    with pytest.raises(RuntimeError, match='No receipt confirmation'):
        client.retry_pending_confirmation()


def test_receipt0_binds_exact_customer_approved_scope(tmp_path, monkeypatch):
    from argparse import Namespace
    from cryptography.hazmat.primitives.asymmetric import ec
    from protocol.prc.lease import encode_agreement, sign
    from runtime.client.customer import live_session as actor
    from runtime.client.customer.test_live_session import receipt0, CLIENT_AUTH_PUBKEY
    # The unit fake is limited to the unrelated TA receipt signature; agreement
    # signature and expected scope are checked with real P-256 cryptography.
    monkeypatch.setattr(actor, 'verify_jetson_sig', lambda *_: True)
    job, policy = bytes.fromhex('01' * 32), b'p' * 32
    key = ec.derive_private_key(1, ec.SECP256R1())
    body = encode_agreement(job_id=job, customer_xy=CLIENT_AUTH_PUBKEY,
                            policy_fingerprint=policy, scope_mask=1)
    path = tmp_path / 'agreement'; path.write_bytes(body + sign(body, key))
    args = Namespace(prc_signed_agreement=str(path), prc_policy_fingerprint=policy.hex(), prc_scope_mask=1)
    signed = actor._load_prc_agreement(args, job, CLIENT_AUTH_PUBKEY)
    receipt = receipt0()
    receipt.command_digest = hashlib.sha256(job + CLIENT_AUTH_PUBKEY).digest()
    receipt.sensor_digest = hashlib.sha256(body).digest()
    actor._verify_receipt0(receipt, deal_id=job, client_pubkey=CLIENT_AUTH_PUBKEY,
                           jetson_pubkey=b'x' * 64, prc_agreement=signed)
    receipt.sensor_digest = b'x' * 32
    with pytest.raises(ValueError, match='does not bind'):
        actor._verify_receipt0(receipt, deal_id=job, client_pubkey=CLIENT_AUTH_PUBKEY,
                               jetson_pubkey=b'x' * 64, prc_agreement=signed)
    args.prc_scope_mask = 3
    with pytest.raises(ValueError, match='scope'):
        actor._load_prc_agreement(args, job, CLIENT_AUTH_PUBKEY)


@pytest.mark.parametrize('assessment,terminal,allowed', [
    ('CONFORMANT', 'COMPLETE', True), ('DEVIATED', 'COMPLETE', False),
    ('UNKNOWN', 'ABORTED', False),
])
def test_client_cosigns_only_complete_conformant_evidence(monkeypatch, assessment, terminal, allowed):
    from ecdsa import NIST256p, SigningKey
    from runtime.client.coordinator_client import ManufacturingClient
    import protocol.prc.lease as lease
    import runtime.prc.verification as verification
    client = object.__new__(ManufacturingClient)
    client._job_id, client._vk, client._sequence = b'j' * 32, SigningKey.generate(curve=NIST256p).verifying_key, 1
    client._receipts, client._signed_commands = [], []
    client._receipt0_hash = lambda: b'o' * 32
    monkeypatch.setattr(lease, 'verify_agreement', lambda *a, **k: {})
    monkeypatch.setattr(verification, 'verify_leased_pair', lambda **kw: (
        {'evidence_validation': 'VALID', 'motion_verdict': assessment}, {},
        {'terminal_state': terminal, 'partial': terminal != 'COMPLETE'}))
    receipt = SimpleNamespace(accepted=True, post_fk_ok=False, sensor_digest=hashlib.sha256(b'report').digest())
    from runtime.client import coordinator_client as client_module
    monkeypatch.setattr(client_module.Receipt, 'from_hex', lambda *_: receipt)
    client._validate_submitted_receipt = lambda *_: None
    signed = []
    client._cosign_current = lambda **kw: signed.append(True)
    response = {'status': 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE', 'command': b'command'.hex(),
                'report': b'report'.hex(), 'hello': '01', 'binding': '01', 'receipt': '01'}
    call = lambda: client.prc_verify_and_confirm(response, agreement=b'a' * 216,
        signed_intent=b'i' * 402, expected_policy=b'p' * 32, expected_binding={}, runtime=b'{}',
        authority_key=None, evidence_key=None, checker=None, protocol=None, fixture=None,
        scene_checker=None, program={}, expected_static_sha256=b's' * 32)
    if allowed:
        assert call() is receipt
        assert signed == [True]
    else:
        with pytest.raises(RuntimeError, match='not complete and conformant'):
            call()
        assert not signed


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


def test_prc_opening_requires_identical_predeposit_terms():
    from argparse import Namespace
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
    from protocol.prc.lease import sign
    from runtime.client.customer.live_session import _check_prc_opening_terms
    key = ec.derive_private_key(1, ec.SECP256R1())
    customer = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]
    job, terms = b'j' * 32, b't' * 32
    signed, policy = b'a' * 216, 'ab' * 32
    args = Namespace(prc_policy_fingerprint=policy, prc_scope_mask=1)
    record = {'schema_version': 'prc_lease_terms_v1', 'signed_agreement_hex': signed.hex(),
              'policy_fingerprint_hex': policy, 'scope_mask': 1,
              'original_rules_cid': '0x01', 'rules_cid': '0x02'}
    manifest = {'execution_profile': 'prc_lease_v1'}
    auth = {'execution_profile': 'prc_lease_v1', 'deal_terms_commitment': terms.hex(),
            'execution_profile_signature': sign(b'PRC-LEASE-PROFILE-V1\0' + job + terms, key).hex()}
    _check_prc_opening_terms(manifest, {'prc_lease': record}, auth, args, signed, job, customer)
    for changed_manifest, changed_state, changed_auth, agreement in (
        ({}, {'prc_lease': record}, auth, signed), (manifest, {}, auth, signed),
        (manifest, {'prc_lease': record}, auth, None), ({}, {}, {}, signed),
        (manifest, {'prc_lease': dict(record, scope_mask=3)}, auth, signed),
        (manifest, {'prc_lease': record}, auth, b'b' * 216),
        (manifest, {'prc_lease': record}, {}, signed),
        (manifest, {'prc_lease': record}, dict(auth, execution_profile_signature='00' * 64), signed),
    ):
        with pytest.raises(ValueError):
            _check_prc_opening_terms(changed_manifest, changed_state, changed_auth, args, agreement, job, customer)


@pytest.mark.parametrize('size', [88, 422])
def test_helper_preserves_partial_and_receipt_report_shapes(size):
    from runtime.cell.coordinator.prc_lease import PrcLeaseHelper
    helper = object.__new__(PrcLeaseHelper)
    helper._call = lambda command, original, limit: b'v' * size
    assert len(helper.verify(b'signed report')) == size


def test_normal_actor_confirms_a_before_dispatching_b(tmp_path, monkeypatch):
    """Fake coordinator/TA used only to verify client actor orchestration."""
    import json
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from protocol.prc.lease import encode_agreement, sign, parse_intent
    from runtime.client import prc_work
    key = ec.derive_private_key(1, ec.SECP256R1())
    xy = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]
    pub = lambda k: k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    command_der, evidence_der = pub(key), pub(ec.derive_private_key(2, ec.SECP256R1()))
    digest = lambda x: hashlib.sha256(x).hexdigest()
    descriptor = {'ta_command_public_der': command_der, 'controller_evidence_public_der': evidence_der,
                  'static_bindings': [[{'schema_version': 3}, {'schema_version': 3}], [], [], []],
                  'static_commands': [b'a', b'b']}
    fingerprint = b'p' * 32
    policy = {'descriptor': descriptor, 'ta_command_key_id_hex': digest(command_der),
              'controller_evidence_key_id_hex': digest(evidence_der)}
    monkeypatch.setattr(prc_work, 'pinned_scene', lambda *_: (tmp_path, None))
    monkeypatch.setattr(prc_work, 'require_lease_policy', lambda *_: (policy, fingerprint.hex()))
    monkeypatch.setattr(prc_work, 'trusted_identity_pins', lambda *_: {
        'ta_command_public_der_sha256': digest(command_der), 'controller_evidence_public_der_sha256': digest(evidence_der)})
    protocol = SimpleNamespace(encode=lambda x: repr(x).encode())
    scene = SimpleNamespace(read_configuration=lambda: ({}, {}))
    checker = SimpleNamespace(SceneChecker=lambda *a: object(), load_policy=lambda: {})
    monkeypatch.setattr(prc_work, 'modules', lambda: (protocol, None, None, scene, None, checker))
    runtime = tmp_path / 'runtime.json'; runtime.write_text('{"runtime_identity": {}}')
    spec = tmp_path / 'spec.json'; spec.write_text(json.dumps({
        'scene': 'scene', 'manifest': 'manifest', 'policy': 'policy', 'runtime_json': str(runtime),
        'scenario': 'normal', 'operations': [0, 1], 'controller_seq_min': 1,
        'controller_seq_max': 100, 'max_expiry_ns': 1000, 'output': str(tmp_path / 'archive')}))
    agreement = encode_agreement(job_id=b'j' * 32, customer_xy=xy, policy_fingerprint=fingerprint, scope_mask=3)
    class FakeClient:
        _job_id, _sequence = b'j' * 32, 1
        def __init__(self): self.events = []
        def _receipt0_hash(self): return b'o' * 32
        def prc_begin_run(self, scenario): return b'n' * 16
        def prc_dispatch(self, signed, binding, runtime, index, **kw):
            assert parse_intent(signed[:338])['receipt_sequence'] == index + 1
            self.events.append(('dispatch', index)); return {'ok': True}
        def prc_verify_and_confirm(self, response, **kw):
            self.events.append(('confirm', self._sequence - 1)); self._sequence += 1
            return SimpleNamespace(to_hex=lambda: 'aa')
    client = FakeClient()
    prc_work.run_prc_work(client, spec_path=spec, signed_agreement=agreement + sign(agreement, key),
                          customer_private_key_hex='01'.zfill(64))
    assert client.events == [('dispatch', 0), ('confirm', 0), ('dispatch', 1), ('confirm', 1)]


@pytest.mark.parametrize('verdict,should_abort', [('UNKNOWN', True), ('CONFORMANT', False)])
def test_fault_actor_only_aborts_expected_independently_verified_evidence(tmp_path, monkeypatch, verdict, should_abort):
    """The negative hook cannot enter receipt confirmation or abort on a wrong verdict."""
    import json
    from types import SimpleNamespace
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from ecdsa import NIST256p, SigningKey
    from protocol.prc.lease import encode_agreement, sign
    from runtime.client import prc_work
    import runtime.prc.verification as verification
    key = ec.derive_private_key(1, ec.SECP256R1())
    xy = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = b'p' * 32
    descriptor = {'ta_command_public_der': der, 'controller_evidence_public_der': der,
                  'static_bindings': [[], [], [], [{'schema_version': 3}]], 'static_commands': [b'a']}
    monkeypatch.setattr(prc_work, 'pinned_scene', lambda *_: (tmp_path, None))
    monkeypatch.setattr(prc_work, 'require_lease_policy', lambda *_: ({'descriptor': descriptor}, fingerprint.hex()))
    monkeypatch.setattr(prc_work, 'trusted_identity_pins', lambda *_: {})
    protocol = SimpleNamespace(encode=lambda x: repr(x).encode())
    scene = SimpleNamespace(read_configuration=lambda: ({}, {}))
    checker = SimpleNamespace(SceneChecker=lambda *a: object(), load_policy=lambda: {})
    monkeypatch.setattr(prc_work, 'modules', lambda: (protocol, None, None, scene, None, checker))
    monkeypatch.setattr(verification, 'verify_leased_pair', lambda **kw: (
        {'evidence_validation': 'VALID', 'motion_verdict': verdict}, {},
        {'terminal_state': 'ABORTED', 'partial': True}))
    runtime = tmp_path / 'runtime.json'; runtime.write_text('{"runtime_identity": {}}')
    spec = tmp_path / 'spec.json'; spec.write_text(json.dumps({
        'scene': 'scene', 'manifest': 'manifest', 'policy': 'policy', 'runtime_json': str(runtime),
        'scenario': 'incomplete', 'operations': [0], 'controller_seq_min': 1,
        'controller_seq_max': 100, 'max_expiry_ns': 1000, 'output': str(tmp_path / 'archive')}))
    agreement = encode_agreement(job_id=b'j' * 32, customer_xy=xy, policy_fingerprint=fingerprint, scope_mask=3)
    class FakeClient:
        _job_id, _sequence = b'j' * 32, 1
        _vk = SigningKey.from_secret_exponent(1, curve=NIST256p).get_verifying_key()
        def __init__(self): self.aborts = []
        def _receipt0_hash(self): return b'o' * 32
        def prc_begin_run(self, scenario): return b'n' * 16
        def prc_dispatch(self, *args, **kw):
            return {'ok': True, 'status': 'AUTHENTICATED_NON_EARNING_PENDING', 'hello':'01',
                    'binding':'02', 'command':'03', 'report':'04', 'receipt':''}
        def prc_verify_and_confirm(self, *args, **kw): raise AssertionError('negative must never co-sign')
        def abort_pending_prc(self, **kw): self.aborts.append(kw)
    class Recorder:
        def __init__(self): self.events = []
        def save(self, name, data): self.events.append(('save', name))
        def bind_authenticated_evidence(self, response): self.events.append(('bind', response['report']))
    client, recorder = FakeClient(), Recorder()
    def execute():
        return prc_work.run_prc_work(client, spec_path=spec, signed_agreement=agreement + sign(agreement, key),
            customer_private_key_hex='01'.zfill(64), fault_mode='incomplete', fault_recorder=recorder)
    if should_abort:
        assert execute() is True
        assert len(client.aborts) == 1 and client.aborts[0]['evidence_rejected'] is True
        assert recorder.events == [('save', 'independent-assessment.json'), ('bind', '04')]
    else:
        with pytest.raises(RuntimeError, match='does not match'):
            execute()
        assert client.aborts == [] and recorder.events == []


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

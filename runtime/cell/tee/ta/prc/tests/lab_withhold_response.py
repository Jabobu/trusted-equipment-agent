"""Opt-in lab-only fresh response withholding; never use for historical recovery.

Run as ``python -m ...lab_withhold_response --lab-observer-dir DIR -- <normal
coordinator.server arguments>``. This wraps the normal ByteTransport in memory;
the service endpoint and frozen coordinator release are unchanged. The retained
wire response is observer evidence only and must never be submitted to the TA.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import sys


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    _sync_dir(path.parent)


class WithholdOnce:
    def __init__(self, inner, protocol, directory):
        self.inner, self.protocol = inner, protocol
        self.directory = Path(directory)
        if not self.directory.is_absolute() or self.directory.parent.resolve() != self.directory.parent:
            raise ValueError('observer directory must have a canonical absolute parent')
        s = self.directory.parent.stat()
        if s.st_uid != os.getuid() or not stat.S_ISDIR(s.st_mode) or s.st_mode & 0o077:
            raise ValueError('observer parent must be owner-only')
        self.directory.mkdir(mode=0o700, exist_ok=False)
        _sync_dir(self.directory.parent)
        self.latched = False

    def call(self, request_raw, request_path, response_path):
        if self.latched:
            raise RuntimeError('LAB: uncertainty latched; no retry or progression')
        kind = self.protocol.strict_decode(request_raw, 65664).get('type')
        if kind != 'EXECUTE':
            return self.inner.call(request_raw, request_path, response_path)
        self.latched = True
        intent = {'version': 1, 'purpose': 'fresh-lab-withhold',
                  'request_sha256': hashlib.sha256(request_raw).hexdigest()}
        _write_new(self.directory / 'intent.json', (json.dumps(intent, sort_keys=True)+'\n').encode())
        # Exactly one underlying call; any exception is an actual uncertainty.
        response = self.inner.call(request_raw, request_path, response_path)
        if response.get('type') != 'EVIDENCE' or type(response.get('evidence')) is not bytes:
            raise RuntimeError('LAB: unexpected controller response; stop')
        original = Path(response_path).read_bytes()
        if self.protocol.strict_decode(original, 262272) != response:
            raise RuntimeError('LAB: retained response differs; stop')
        _write_new(self.directory / 'withheld-response.cbor', original)
        _write_new(self.directory / 'withheld-response.sha256',
                   (hashlib.sha256(original).hexdigest()+'\n').encode())
        raise RuntimeError('LAB: response withheld after possible dispatch; no retry')

    def consume_authenticated_evidence(self):
        if self.latched:
            raise RuntimeError('LAB: withheld evidence must never be consumed or replayed')
        return self.inner.consume_authenticated_evidence()


def verify_command_handoff(*, signed_agreement, signed_intent, job_id, origin, customer_xy,
                           policy_fingerprint, receipt_sequence, operation_index, expected_binding, runtime_json,
                           hello_raw, binding_raw, command_raw, authority_key, protocol,
                           expected_static_sha256, expected_authority_key_sha256, request_raw, expected_request_sha256):
    """Verify a fresh public command without inspecting or consuming its report."""
    from protocol.prc.lease import derive_execution_id, verify_agreement, verify_intent, verify_scene_binding
    from runtime.prc.lease_policy import static_command
    from cryptography.hazmat.primitives import serialization
    if len(signed_agreement) != 216 or len(signed_intent) != 402 or not 0 < len(command_raw) <= 65536:
        raise ValueError('invalid agreement, intent or command framing')
    authority_der = authority_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if hashlib.sha256(authority_der).digest() != expected_authority_key_sha256:
        raise ValueError('command authority differs from independently pinned identity')
    request = protocol.strict_decode(request_raw, 65664)
    if (hashlib.sha256(request_raw).digest() != expected_request_sha256 or type(request) is not dict or
            request.get('type') != 'EXECUTE' or request.get('command') != command_raw):
        raise ValueError('command differs from retained single forwarded request')
    agreement = signed_agreement[:152]
    verify_agreement(agreement, signed_agreement[152:], job_id=job_id,
                     customer_xy=customer_xy, policy_fingerprint=policy_fingerprint)
    intent = verify_intent(signed_intent[:338], signed_intent[338:], agreement,
                           job_id=job_id, receipt0_hash=origin, customer_xy=customer_xy,
                           policy_fingerprint=policy_fingerprint, receipt_sequence=receipt_sequence)
    if intent['operation_index'] != operation_index:
        raise ValueError('operation index differs from original dispatch')
    hello = protocol.strict_decode(hello_raw, 4096)
    binding = protocol.strict_decode(binding_raw, 4096)
    if protocol.encode(binding) != protocol.encode(expected_binding):
        raise ValueError('binding differs from independently reconstructed scene')
    if verify_scene_binding(intent, binding, runtime_json, protocol.encode) != binding_raw:
        raise ValueError('noncanonical or mismatched scene binding')
    command = protocol.verify_sign1(command_raw, authority_key)
    static_hash = hashlib.sha256(protocol.encode(static_command(command))).digest()
    if static_hash != intent['static_command_sha256'] or static_hash != expected_static_sha256:
        raise ValueError('command differs from signed intent or admitted profile')
    if (command['execution_id'] != derive_execution_id(signed_intent[:338]) or
            command['authorization_context_digest'] != intent['binding_sha256'] or
            command['boot_id'] != hello['boot_id'] or command['challenge'] != hello['challenge'] or
            command['sequence'] != hello['sequence_floor'] + 1 or
            not intent['controller_seq_min'] <= command['sequence'] <= intent['controller_seq_max'] or
            not 0 < command['expires_ns'] <= min(hello['expires_ns'], intent['max_expiry_ns'])):
        raise ValueError('command freshness or binding differs from signed intent and HELLO')
    return hashlib.sha256(command_raw).hexdigest()


class FreshLossCustomer:
    """One fresh dispatch on one connection; abort needs explicit signer consent.

    Caller supplies independently retained expected protected pending fields.
    Any real timeout/EOF/error before the exact completed lab response stops the
    flow. It never uses or submits the observer's withheld controller response.
    """
    def __init__(self, connection, expected, directory, customer_pubkey):
        self.connection, self.expected = connection, dict(expected)
        if 'command_digest' in self.expected:
            raise ValueError('command digest must come from verified dynamic handoff')
        if type(customer_pubkey) is not bytes or len(customer_pubkey) != 64:
            raise ValueError('expected customer P-256 public key')
        self.customer_pubkey = customer_pubkey
        self.stream = (connection._sock, connection._rfile, connection._wfile, connection._auth_context_hash)
        if any(value is None for value in self.stream):
            raise ValueError('connected authenticated stream required')
        self.directory = Path(directory)
        parent = self.directory.parent
        if not self.directory.is_absolute() or parent.resolve() != parent:
            raise ValueError('customer journal requires canonical absolute parent')
        s = parent.stat()
        if s.st_uid != os.getuid() or not stat.S_ISDIR(s.st_mode) or s.st_mode & 0o077:
            raise ValueError('customer journal parent must be owner-only')
        self.directory.mkdir(mode=0o700, exist_ok=False)
        _sync_dir(parent)
        self.attempted = False
        self.completed_loss = False
        self.abort_attempted = False
        self.handoff_attempted = False
        self.command_bound = False
        self.request = None

    def _check_stream(self):
        current = (self.connection._sock, self.connection._rfile, self.connection._wfile, self.connection._auth_context_hash)
        if any(current[i] is not self.stream[i] for i in range(3)) or current[3] != self.stream[3]:
            raise RuntimeError('LAB: authenticated stream changed; stop')

    def dispatch_once(self, request):
        if self.attempted or request.get('command') != 'prc_dispatch':
            raise RuntimeError('LAB: dispatch already attempted or invalid')
        self.attempted = True
        self._check_stream()
        self.request = dict(request)
        _write_new(self.directory/'dispatch.json', (json.dumps(request,sort_keys=True)+'\n').encode())
        response = self.connection.request(request)
        if (type(response) is dict and response.get('ok') is False and
                response.get('error') == 'LAB: response withheld after possible dispatch; no retry'):
            _write_new(self.directory/'dispatch-response.json', (json.dumps(response,sort_keys=True)+'\n').encode())
            self.completed_loss = True
        return response

    def bind_command(self, **handoff):
        if not self.completed_loss or self.handoff_attempted:
            raise RuntimeError('LAB: no completed fresh loss or handoff already attempted')
        self.handoff_attempted = True
        self._check_stream()
        if (handoff['signed_intent'].hex() != self.request['signed_intent'] or
                handoff['binding_raw'].hex() != self.request['binding'] or
                handoff['runtime_json'].hex() != self.request['runtime'] or
                handoff['job_id'].hex() != self.expected['job_id'] or
                handoff['origin'].hex() != self.expected['origin_hash'] or
                handoff['customer_xy'] != self.customer_pubkey or
                handoff['operation_index'] != self.request['operation_index'] or
                handoff['receipt_sequence'] != self.expected['sequence']):
            raise ValueError('handoff differs from original dispatch and expected lease')
        digest = verify_command_handoff(**handoff)
        from cryptography.hazmat.primitives import serialization
        public_der = handoff['authority_key'].public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        _write_new(self.directory/'signed-agreement.bin', handoff['signed_agreement'])
        _write_new(self.directory/'hello.cbor', handoff['hello_raw'])
        _write_new(self.directory/'command.cbor', handoff['command_raw'])
        _write_new(self.directory/'forwarded-request.cbor', handoff['request_raw'])
        _write_new(self.directory/'expected-binding.cbor', handoff['protocol'].encode(handoff['expected_binding']))
        _write_new(self.directory/'authority-public.der', public_der)
        provenance = {'job_id':handoff['job_id'].hex(), 'origin':handoff['origin'].hex(),
                      'customer_xy':handoff['customer_xy'].hex(), 'policy_fingerprint':handoff['policy_fingerprint'].hex(),
                      'receipt_sequence':handoff['receipt_sequence'], 'operation_index':handoff['operation_index'],
                      'expected_static_sha256':handoff['expected_static_sha256'].hex(),
                      'authority_der_sha256':hashlib.sha256(public_der).hexdigest(),
                      'forwarded_request_sha256':handoff['expected_request_sha256'].hex()}
        _write_new(self.directory/'handoff-context.json', (json.dumps(provenance,sort_keys=True)+'\n').encode())
        _write_new(self.directory/'command.sha256', (digest+'\n').encode())
        self.expected['command_digest'] = digest
        self.command_bound = True

    def abort_with_explicit_customer(self, client):
        from protocol.abort.pending_abort import Q9AbortPendingAuthorizationV1, Q9_ABORT_REASON_EVIDENCE_UNAVAILABLE
        if not self.completed_loss or not self.command_bound or self.abort_attempted:
            raise RuntimeError('LAB: no completed fresh loss and verified command, or abort already attempted')
        self.abort_attempted = True
        self._check_stream()
        if (client._conn is not self.connection or client._vk.to_string() != self.customer_pubkey or
                client._pending_prc_abort is not None):
            raise ValueError('customer or stream is not the original clean session')
        outer = self
        class GuardedConnection:
            phase = 0
            def request(self, request, **kwargs):
                outer._check_stream()
                command = request.get('command')
                if self.phase == 0 and command == 'get_prc_pending':
                    self.phase = 1
                    response = outer.connection.request(request, **kwargs)
                    if type(response) is not dict or response.get('ok') is not True or response.get('pending') != outer.expected:
                        raise RuntimeError('LAB: protected pending differs from expected')
                    pending = response['pending']
                    if pending.get('status') != 3 or pending.get('report_digest') != '00'*32 or pending.get('pending_receipt_hash') != '00'*32:
                        raise RuntimeError('LAB: not a fresh pre-report pending state')
                    _write_new(outer.directory/'pending.json', (json.dumps(pending,sort_keys=True)+'\n').encode())
                    return response
                if self.phase == 1 and command == 'abort_pending_prc_receipt':
                    self.phase = 2
                    raw = bytes.fromhex(request['abort_authorization_v1'])
                    auth = Q9AbortPendingAuthorizationV1.from_bytes(raw); pending = outer.expected
                    if (auth.reason_code != Q9_ABORT_REASON_EVIDENCE_UNAVAILABLE or
                            auth.job_id.hex() != pending['job_id'] or auth.origin_hash.hex() != pending['origin_hash'] or
                            auth.pending_sequence != pending['sequence'] or
                            auth.previous_confirmed_receipt_hash.hex() != pending['previous_confirmed_receipt_hash'] or
                            auth.pending_command_digest.hex() != pending['command_digest'] or
                            auth.pending_sensor_digest != bytes(32) or auth.pending_receipt_hash != bytes(32) or
                            auth.evidence_artifact_hash != bytes(32) or auth.verifier_diagnostic_hash != bytes(32) or
                            auth.client_auth_pubkey_hash != hashlib.sha256(outer.customer_pubkey).digest()):
                        raise ValueError('customer authorization differs from fresh pending state')
                    from ecdsa.util import sigdecode_string
                    if not client._vk.verify_digest(auth.client_signature, auth.prehash(), sigdecode=sigdecode_string):
                        raise ValueError('customer authorization signature invalid')
                    _write_new(outer.directory/'abort-authorization.bin', raw)
                    result = outer.connection.request(request, **kwargs)
                    _write_new(outer.directory/'abort-response.json', (json.dumps(result,sort_keys=True)+'\n').encode())
                    return result
                raise RuntimeError('LAB: unexpected abort flow or retry')
        guarded = GuardedConnection()
        client._conn = guarded
        try:
            terminal = client.abort_pending_prc(evidence_rejected=False)
            if guarded.phase != 2:
                raise RuntimeError('LAB: incomplete customer abort flow')
            _write_new(self.directory/'verified-terminal.bin', terminal.to_bytes())
            return terminal
        finally:
            client._conn = self.connection


def main():
    if len(sys.argv) < 5 or sys.argv[1] != '--lab-observer-dir' or sys.argv[3] != '--':
        raise SystemExit('use --lab-observer-dir ABSOLUTE_NEW_DIR -- <coordinator arguments>')
    observer = sys.argv[2]
    import runtime.prc.transport as transport
    original = transport.ByteTransport

    def factory(*args, **kwargs):
        protocol = args[4] if len(args) > 4 else kwargs['protocol']
        return WithholdOnce(original(*args, **kwargs), protocol, observer)

    transport.ByteTransport = factory
    sys.argv = ['coordinator.server', *sys.argv[4:]]
    runpy.run_module('coordinator.server', run_name='__main__')


if __name__ == '__main__':
    main()

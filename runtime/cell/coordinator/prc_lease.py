"""Normal-world transport to the lease execution TA; never signs on the host."""
from __future__ import annotations

import os
import json
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile


class PrcLeaseError(RuntimeError):
    """The secure call failed; protected state may have changed."""


class PrcLeaseHelper:
    def __init__(self, binary: str | Path, timeout: float = 45):  # 10 s TA lock wait + 30 s call + margin
        self.binary = Path(binary)
        if not self.binary.is_file() or timeout <= 0:
            raise ValueError("Lease PRC helper and positive timeout required")
        self.timeout = timeout

    def _call(self, command: str, data: bytes | str | None, limit: int) -> bytes:
        with tempfile.TemporaryDirectory(prefix="prc-lease-") as directory:
            root = Path(directory)
            output = root / "output"
            if isinstance(data, bytes):
                source = root / "input"
                with source.open("xb") as stream:
                    os.chmod(source, 0o600)
                    stream.write(data)
                arg = str(source)
            else:
                arg = data
            try:
                args = [str(self.binary), command]
                if data is not None:
                    args.append(arg)
                result = subprocess.run([*args, str(output)],
                                        capture_output=True, timeout=self.timeout, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise PrcLeaseError("secure call failed; protected state may be pending") from exc
            if result.returncode:
                raise PrcLeaseError("secure call failed; protected state may be pending")
            value = output.read_bytes()
            if not 0 < len(value) <= limit:
                raise PrcLeaseError("invalid secure response; protected state may be pending")
            return value

    def begin_job(self, signed_agreement: bytes) -> bytes:
        if len(signed_agreement) != 216:
            raise ValueError("signed PRC lease agreement must be 216 bytes")
        result = self._call("begin", signed_agreement, 334)
        if len(result) != 334:
            raise PrcLeaseError("invalid Receipt0 framing")
        return result

    def begin_run(self, scenario: str) -> bytes:
        if scenario not in ("normal", "missed_grasp", "obstructed", "incomplete"):
            raise ValueError("unsupported scenario")
        result = self._call("begin-run", scenario, 16)
        if len(result) != 16:
            raise PrcLeaseError("invalid nonce framing")
        return result

    def authorize(self, intent: bytes, hello: bytes, binding: bytes, payload: bytes, runtime: bytes) -> bytes:
        parts = (intent, hello, binding, payload, runtime)
        if len(intent) != 402 or any(not 0 < len(part) <= limit for part, limit in
                                     zip(parts, (402, 4096, 4096, 65536, 65536))):
            raise ValueError("invalid PRC authorization framing")
        frame = b"".join(struct.pack(">I", len(part)) for part in parts) + b"".join(parts)
        return self._call("authorize", frame, 65536)

    def verify(self, report: bytes) -> bytes:
        if not 0 < len(report) <= 262144:
            raise ValueError("invalid PRC report size")
        result = self._call("verify", report, 422)
        if len(result) not in (88, 422):
            raise PrcLeaseError("invalid PRC verification result")
        return result

    def pending(self) -> dict:
        """Read protected abort inputs without redispatching a command."""
        raw = self._call("pending", None, 200)
        if len(raw) != 200:
            raise PrcLeaseError("invalid protected pending-state framing")
        status, sequence = struct.unpack('<II', raw[:8])
        if status not in (3, 5, 6) or sequence == 0:
            raise PrcLeaseError("invalid protected pending-state status")
        names = ('job_id', 'origin_hash', 'previous_confirmed_receipt_hash',
                 'command_digest', 'report_digest', 'pending_receipt_hash')
        return {'status': status, 'sequence': sequence,
                **{name: raw[8+i*32:40+i*32].hex() for i, name in enumerate(names)}}


class PrcLeaseExecutor:
    """One authenticated operation over ROS, retaining the original signed bytes.

    The executor keeps no copy of the operation's state (change request E6-3).
    What may follow a dispatch is decided by the TA: it signs a command only from
    ACTIVE, begins a run only from IDLE/DONE, waits for the customer's confirmation
    (AWAITING_CUSTOMER) or abort (AWAITING_ABORT, PENDING), and after an abort
    refuses the same controller boot. ``state`` is READY or EXECUTING, the latter
    only while one dispatch holds the lock; ``get_local_state`` reports it.
    """
    def __init__(self, helper, transport, protocol, fixture, scene, program, archive, *, event_log=None):
        import threading
        self.helper, self.transport, self.protocol = helper, transport, protocol
        self.fixture, self.scene, self.program = fixture, scene, program
        self.archive = Path(archive)
        self._event_log = event_log
        if self.archive.is_symlink():
            raise ValueError('invalid PRC archive')
        if self.archive.exists():
            # Structural and ownership checks do not establish lease authority;
            # the rebuild's agreement with the TA and receipt store does.
            self._validate_archive()
        else:
            self.archive.mkdir(mode=0o700, parents=True, exist_ok=False)
        self._lock = threading.Lock()
        self.state = 'READY'

    def _emit(self, event: str, **fields) -> None:
        """Best-effort telemetry. Events follow protected TA calls whose outputs
        are persisted next, so a telemetry failure must never escape here."""
        if self._event_log is None:
            return
        try:
            self._event_log.emit(event, **fields)
        except Exception as exc:  # noqa: BLE001 - measurement never interrupts protected work
            try:
                print(f'EVENT_LOG_ERROR coordinator: {event}: {type(exc).__name__}: {exc}',
                      file=sys.stderr, flush=True)
            except Exception:  # noqa: BLE001
                pass

    def _validate_archive(self):
        from protocol.prc.lease import derive_execution_id

        def owned(path, directory=False):
            info = path.lstat()
            return (info.st_uid == os.getuid() and
                    (stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
                     if directory else stat.S_ISREG(info.st_mode)))

        names = {'hello-request.cbor', 'hello.cbor', 'intent.bin', 'binding.cbor',
                 'runtime.json', 'payload.cbor', 'command.cbor', 'request.cbor',
                 'response.cbor', 'report.cbor', 'ta-result.bin', 'result.json'}
        if not owned(self.archive, directory=True):
            raise ValueError('invalid or foreign PRC archive')
        for operation in self.archive.iterdir():
            match = re.fullmatch(r'operation-([0-9a-f]{32})-[0-9a-f]{32}', operation.name)
            if not match or not owned(operation, directory=True):
                raise ValueError('invalid or foreign PRC archive operation')
            for item in operation.iterdir():
                if item.name not in names or not owned(item):
                    raise ValueError('invalid or foreign PRC archive file')
            intent = operation / 'intent.bin'
            if intent.exists():
                raw = intent.read_bytes()
                if len(raw) != 402 or derive_execution_id(raw[:338]).hex() != match.group(1):
                    raise ValueError('invalid PRC archive intent')
            result = operation / 'result.json'
            if result.exists():
                try:
                    value = json.loads(result.read_bytes())
                    files = {'hello': 'hello.cbor', 'binding': 'binding.cbor',
                             'command': 'command.cbor', 'report': 'report.cbor'}
                    ta_result = (operation / 'ta-result.bin').read_bytes()
                    if (not intent.exists() or type(value) is not dict or
                            set(value) != {*files, 'ta_result', 'receipt', 'status'} or
                            any(value[key] != (operation / name).read_bytes().hex()
                                for key, name in files.items()) or
                            len(ta_result) not in (88, 422) or
                            value['ta_result'] != ta_result[:88].hex() or
                            value['receipt'] != ta_result[88:].hex() or
                            value['status'] != ('AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE'
                                                if len(ta_result) == 422 else 'AUTHENTICATED_NON_EARNING_PENDING')):
                        raise ValueError('invalid PRC archive result')
                except (OSError, ValueError, TypeError) as exc:
                    raise ValueError('invalid PRC archive result') from exc

    def begin_run(self, scenario):
        with self._lock:
            return self.helper.begin_run(scenario)

    def dispatch(self, intent, binding, runtime, operation_index):
        if type(operation_index) is not int or not 0 <= operation_index < len(self.program['operations']):
            raise ValueError("invalid operation index")
        if len(intent) != 402 or not 0 < len(binding) <= 4096 or not 0 < len(runtime) <= 65536:
            raise ValueError("invalid signed intent or binding")
        with self._lock:
            self.state = 'EXECUTING'
            try:
                return self._dispatch(intent, binding, runtime, operation_index)
            finally:
                self.state = 'READY'

    def _dispatch(self, intent, binding, runtime, operation_index):
        from runtime.prc.common import digest, write_new
        from runtime.prc.lease_policy import command_template
        from protocol.prc.lease import derive_execution_id
        execution_id = derive_execution_id(intent[:338])
        operation = self.archive / ("operation-" + execution_id.hex() + "-" + os.urandom(16).hex())
        operation.mkdir(mode=0o700)
        # HELLO does not dispatch work. The challenge is consumed by the TA.
        hello_request = self.protocol.encode({'version': 1, 'type': 'HELLO'})
        self._emit('coordinator.prc_hello_start', operation_index=operation_index)
        hello = self.transport.call(hello_request, operation / 'hello-request.cbor',
                                    operation / 'hello.cbor')
        self._emit('coordinator.prc_hello_done', operation_index=operation_index)
        hello_raw = (operation / 'hello.cbor').read_bytes()
        self.protocol.strict_decode(binding, 4096)
        payload = command_template(self.program, operation_index, hello, self.fixture, self.scene)
        payload['authorization_context_digest'] = bytes.fromhex(digest(binding))
        payload['execution_id'] = execution_id
        payload_raw = self.protocol.encode(payload)
        write_new(operation / 'intent.bin', intent)
        write_new(operation / 'binding.cbor', binding)
        write_new(operation / 'runtime.json', runtime)
        write_new(operation / 'payload.cbor', payload_raw)
        # Invocation may commit pending state even if the helper fails; the TA then
        # refuses further work until the customer aborts.
        self._emit('coordinator.ta_authorize_start', operation_index=operation_index)
        command = self.helper.authorize(intent, hello_raw, binding, payload_raw, runtime)
        self._emit('coordinator.ta_authorize_done', operation_index=operation_index)
        write_new(operation / 'command.cbor', command)
        request = self.protocol.encode({'version': 1, 'type': 'EXECUTE', 'command': command})
        self._emit('coordinator.controller_execute_start', operation_index=operation_index)
        response = self.transport.call(request, operation / 'request.cbor', operation / 'response.cbor')
        self._emit('coordinator.controller_execute_done', operation_index=operation_index)
        report = response.get('evidence') if response.get('type') == 'EVIDENCE' else None
        if type(report) is not bytes or not 0 < len(report) <= 262144:
            raise PrcLeaseError("UNKNOWN: no usable signed report")
        write_new(operation / 'report.cbor', report)
        self._emit('coordinator.ta_verify_start', operation_index=operation_index)
        result = self.helper.verify(report)
        self._emit('coordinator.ta_verify_done', operation_index=operation_index)
        write_new(operation / 'ta-result.bin', result)
        if len(result) not in (88, 422):
            raise PrcLeaseError("UNKNOWN: invalid secure report/receipt framing")
        assessment, receipt = result[:88], result[88:]
        version, terminal, partial, reason, captured, expected, command_hash, report_hash = struct.unpack('>6I32s32s', assessment)
        if (version != 1 or terminal not in (1, 2) or partial != (terminal == 2)
                or reason > 11 or command_hash.hex() != digest(command)
                or report_hash.hex() != digest(report)
                or expected != 1 + len(payload['trajectory']) + payload['hold_steps']
                or captured > expected or (terminal == 1 and (reason != 0 or captured != expected))
                or (terminal == 2 and reason == 0)):
            raise PrcLeaseError("UNKNOWN: inconsistent secure report result")
        if (terminal == 1) != bool(receipt):
            raise PrcLeaseError("UNKNOWN: receipt presence inconsistent with report state")
        # Report authentication alone is neither customer acceptance nor payment:
        # the TA now waits for the customer's confirmation or abort.
        response = {'hello': hello_raw.hex(), 'binding': binding.hex(), 'command': command.hex(),
                    'report': report.hex(), 'ta_result': assessment.hex(), 'receipt': receipt.hex(),
                    'status': ('AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE' if receipt else
                               'AUTHENTICATED_NON_EARNING_PENDING')}
        write_new(operation / 'result.json', json.dumps(response, sort_keys=True).encode())
        return response

    def get_result(self, execution_id, job_id=None):
        if (not isinstance(execution_id, str) or len(execution_id) != 32
                or any(ch not in '0123456789abcdef' for ch in execution_id)):
            raise ValueError('invalid execution id')
        for operation in self.archive.glob('operation-' + execution_id + '-*'):
            path = operation / 'result.json'
            if job_id is not None:
                intent_path = operation / 'intent.bin'
                if not intent_path.is_file() or intent_path.read_bytes()[20:52].hex() != job_id:
                    continue
            if path.is_file():
                return json.loads(path.read_text())
        return None


def require_lease_policy(path, protocol, fixture, scene, expected_fingerprint, trusted_pins):
    """Authenticate trusted identities, then reconstruct the whole v3 profile."""
    import importlib
    import json
    from runtime.prc.common import digest
    from runtime.prc.lease_policy import build_lease_descriptor

    document = json.loads(Path(path).read_bytes())
    if type(document) is not dict or set(document) != {'descriptor_cbor_hex', 'policy_fingerprint_sha256'}:
        raise ValueError('Invalid lease policy document')
    raw = bytes.fromhex(document['descriptor_cbor_hex'])
    descriptor = protocol.strict_decode(raw, 262144)
    if type(descriptor) is not dict or protocol.encode(descriptor) != raw:
        raise ValueError('Lease policy is noncanonical')
    if (type(expected_fingerprint) is not str or len(expected_fingerprint) != 64
            or document['policy_fingerprint_sha256'] != expected_fingerprint
            or digest(raw) != expected_fingerprint):
        raise ValueError('Lease policy differs from trusted fingerprint')
    evidence_der = descriptor.get('controller_evidence_public_der')
    command_der = descriptor.get('ta_command_public_der')
    if (type(trusted_pins) is not dict or type(evidence_der) is not bytes or type(command_der) is not bytes
            or digest(evidence_der) != trusted_pins.get('controller_evidence_public_der_sha256')
            or digest(command_der) != trusted_pins.get('ta_command_public_der_sha256')):
        raise ValueError('Lease policy identities do not match trusted setup')
    records = importlib.import_module('tools.scene_evidence')
    expected, _ = build_lease_descriptor(protocol, fixture, scene, records, evidence_der, command_der)
    if protocol.encode(expected) != raw:
        raise ValueError('Lease descriptor differs from trusted scene reconstruction')
    return {'controller_evidence_key_id_hex': expected['controller_evidence_key_id'].hex(),
            'ta_command_key_id_hex': expected['ta_command_key_id'].hex(),
            'descriptor': expected}, expected_fingerprint


def _measurement_log(path):
    """The opt-in coordinator event log, or None. Measurement is optional: a
    failure to set it up is reported and the coordinator runs without it."""
    if not path:
        return None
    try:
        from lab.measurement.event_log import EventLog
        return EventLog(path, 'coordinator')
    except Exception as exc:  # noqa: BLE001
        try:
            print(f'EVENT_LOG_ERROR coordinator: event log disabled: {type(exc).__name__}: {exc}',
                  file=sys.stderr, flush=True)
        except Exception:  # noqa: BLE001
            pass
        return None


def build_ros_executor(*, helper, scene_path, policy_path, policy_fingerprint, manifest, archive):
    """Create the real pinned Ethernet/ROS executor for the coordinator daemon."""
    from runtime.prc.common import modules, pinned_scene, trusted_identity_pins
    from runtime.prc.transport import ByteTransport, physical_transport
    root, _ = pinned_scene(scene_path, manifest)
    protocol, _, fixture, scene, _, _ = modules()
    identities = trusted_identity_pins(manifest)
    policy, fingerprint = require_lease_policy(policy_path, protocol, fixture, scene,
                                                policy_fingerprint, identities)
    physical_transport(manifest)
    import rclpy
    from prc_interfaces.srv import Exchange
    if rclpy.get_rmw_implementation_identifier() != 'rmw_fastrtps_cpp':
        raise ValueError("unexpected ROS middleware")
    rclpy.init(args=[])
    node = rclpy.create_node('prc_lease_coordinator')
    client = node.create_client(Exchange, '/prc/controller/exchange')
    if not client.wait_for_service(timeout_sec=15):
        node.destroy_node()
        rclpy.shutdown()
        raise PrcLeaseError("controller service unavailable before dispatch")
    # No digest or original wire bytes are written to a broad event log.
    transport = ByteTransport(client, node, Exchange.Request, rclpy, protocol, lambda *_a, **_k: None,
                              defer_to_ta=True)
    _, program = scene.read_configuration()
    event_log = _measurement_log(os.environ.get('LEASE_COORDINATOR_EVENT_LOG'))
    executor = PrcLeaseExecutor(PrcLeaseHelper(helper), transport, protocol, fixture, scene, program, archive,
                                event_log=event_log)
    executor.ros_node, executor.rclpy = node, rclpy
    return executor

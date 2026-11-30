"""Provider control of the coordinator's single lease."""
from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path
import socket
import socketserver
import stat
import struct
import subprocess
import tempfile
import threading
import time

from protocol.coordinator_control import (
    ControlContractError, decode_line, encode_line, validate_request,
    ERROR_BEGUN, ERROR_BLOCKED, ERROR_DIGEST_MISMATCH, ERROR_INVALID_REQUEST,
    ERROR_NOT_DRAINED, ERROR_OTHER_LEASE_ACTIVE, ERROR_REFUSED, ERROR_STALE_GENERATION,
    EXECUTOR_EXECUTING, EXECUTOR_NONE, EXECUTOR_READY,
    JOB_PHASE_CLOSED, JOB_PHASE_IDLE, JOB_PHASE_RETIRED,
    TA_LEASE_ACTIVE, TA_LEASE_CLOSED, TA_LEASE_NONE, TA_LEASE_RECEIPT0_PENDING,
    TA_LEASE_UNKNOWN, TA_PENDING_UNKNOWN,
)
from protocol.opening.coordinator_auth import canonicalize_scopes, validate_authorization_context
from protocol.receipts.client_protocol import ReceiptV2

try:
    from .prc_lease import PrcLeaseHelper
    from .tee_helper import TeeHelperError
except ImportError:
    from prc_lease import PrcLeaseHelper
    from tee_helper import TeeHelperError

MAX_REQUEST_BYTES = 1024 * 1024


def _encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def _error(code, message):
    return {'ok': False, 'error': {'code': code, 'message': message}}


def _ok(**result):
    return {'ok': True, 'result': result}


class CoordinatorControl:
    def __init__(self, directory, runtime_lease, receipt_store, tee_helper, prc_executor,
                 certificate_hash, protocol_error, session_factory=None, monotonic_time=time.monotonic):
        self.directory = Path(directory)
        existed = self.directory.exists()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.directory.is_symlink() or self.directory.stat().st_uid != os.getuid():
            raise ValueError('activation directory must belong to the coordinator')
        os.chmod(self.directory, 0o700)
        if not existed:
            parent_fd = os.open(self.directory.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
        self.path = self.directory / 'activations.json'
        self.runtime_lease = runtime_lease
        self.receipts = receipt_store
        self.tee = tee_helper
        self.executor = prc_executor
        self.certificate_hash = certificate_hash
        self.protocol_error = protocol_error
        self.session_factory = session_factory
        self._monotonic_time = monotonic_time
        self._customer_requests = {}
        self._lock = threading.RLock()
        self._mutations = threading.Lock()
        self._flight = None
        self._last_refusal = None
        self._storage_error = None
        if self.path.exists():
            self.data = json.loads(self.path.read_text(encoding='utf-8'))
            if (not isinstance(self.data, dict) or set(self.data) != {'current', 'generation', 'leases', 'actions'}
                    or not isinstance(self.data['leases'], dict) or not isinstance(self.data['actions'], dict)):
                raise ValueError('invalid coordinator activation store')
        else:
            self.data = {'current': None, 'generation': None, 'leases': {}, 'actions': {}}
        current = self.data['current']
        if current is not None and current not in self.data['leases']:
            raise ValueError('current coordinator activation is missing')
        # Older activations may predate their first receipt event. Materialize
        # their empty logs at startup so evidence queries remain read-only.
        for lease_id in self.data['leases']:
            self.receipts.ensure_log(lease_id)
        self._restart_blocked = None
        self._cleanup_block = None
        self._cleanup_pending = None
        if any(record.get('reply') is None for record in self.data['actions'].values()):
            self._storage_error = 'unfinished control action requires recovery'
        if current and self.data['leases'][current]['status'] != 'retired':
            self._customer_requests[current] = self._monotonic_time()
            self._rebuild(current)
        if self._storage_error:
            self._recover_unfinished_close()

    def _recover_unfinished_close(self):
        """Resolve a journalled close only from matching retained and TA evidence."""
        unfinished = [record for record in self.data['actions'].values() if record.get('reply') is None]
        if len(unfinished) != 1:
            return
        action = unfinished[0]
        # Old records contain only an unverified caller-supplied digest. They do
        # not establish which operation was invoked and cannot be reconciled.
        if action.get('op') != 'close':
            return
        lease_id = action.get('lease_id')
        if (not lease_id or lease_id != self.data['current'] or
                action.get('generation') != self.data['generation'] or
                self.data['leases'].get(lease_id, {}).get('status') == 'retired'):
            self._storage_error = 'unfinished close action lease or generation differs from activation'
            return
        missing_terminal = self._restart_blocked == 'terminal receipt missing after coordinator restart'
        if self._restart_blocked and not missing_terminal:
            self._storage_error = 'unfinished close: ' + self._restart_blocked
            return
        try:
            events = self.receipts.read_events(lease_id)
            event = next((e for e in reversed(events) if e.get('event') in
                          ('close_job', 'prc_abort_pending_close')), None)
            if event is None or not event.get('receipt'):
                receipt = self._readback_unfinished_close(lease_id, events, action)
                if receipt is None:
                    return
                self._restart_blocked = None
            else:
                _, terminal, receipt = self._history(lease_id)
                if not terminal or not receipt:
                    self._storage_error = 'unfinished close terminal receipt missing'
                    return
                current = self.tee.get_state()
                if current != receipt:
                    self._storage_error = 'unfinished close terminal receipt differs from TA getstate'
                    return
                # Customer aborts refuse close readback; the stored acknowledgement
                # was checked by _rebuild. Other CLOSED terminals allow closejob.
                if event['event'] == 'close_job' and self.tee.close_job() != receipt:
                    self._storage_error = 'unfinished close terminal receipt differs from TA close readback'
                    return
            action['reply'] = _ok(terminal_receipt=receipt)
            try:
                self._save()
            except Exception:
                action['reply'] = None
                self._storage_error = 'unfinished close reply could not be stored'
                return
            self._storage_error = None
        except Exception:
            self._storage_error = 'unfinished close terminal receipt or TA readback unavailable'

    def _readback_unfinished_close(self, lease_id, events, action):
        """Retain a missing terminal only after CLOSED readback and chain checks."""
        try:
            current_hex = self.tee.get_state()
            current = ReceiptV2.from_hex(current_hex)
        except Exception:
            self._storage_error = 'unfinished close TA state unavailable'
            return None
        if (current.job_id.hex() != lease_id or current.sequence == 0 or
                current.origin_hash == bytes(32) or current.command_digest != bytes(32) or
                current.sensor_digest != bytes(32) or current.client_cosig != bytes(64)):
            self._storage_error = 'unfinished close TA is not CLOSED for the activation job'
            return None
        try:
            readback = self.tee.close_job()
        except Exception:
            self._storage_error = 'unfinished close TA close readback refused or unavailable'
            return None
        if readback != current_hex:
            self._storage_error = 'unfinished close TA close readback differs from getstate'
            return None
        try:
            begin = next((e['receipt'] for e in events if e.get('event') in ('begin_job', 'begin_result')
                          and e.get('result', 'begun') == 'begun' and e.get('receipt')), None)
            confirmed = [e['receipt'] for e in events if e.get('event') in
                         ('confirm_state', 'prc_receipt_confirmed') and e.get('receipt')]
            unconfirmed = ReceiptV2.from_hex(begin)
            valid_begin = (unconfirmed.job_id.hex() == lease_id and unconfirmed.sequence == 0 and
                           unconfirmed.prev_hash == bytes(32) and unconfirmed.origin_hash == bytes(32) and
                           unconfirmed.client_cosig == bytes(64))
            if confirmed:
                initial = next((r for r in confirmed if ReceiptV2.from_hex(r).sequence == 0), None)
                last = ReceiptV2.from_hex(confirmed[-1])
                receipt0 = ReceiptV2.from_hex(initial) if initial is not None else None
                matches = (valid_begin and receipt0 is not None and receipt0.job_id.hex() == lease_id and
                           receipt0.client_cosig != bytes(64) and
                           bytes.fromhex(initial)[:270] == bytes.fromhex(begin)[:270] and
                           last.job_id.hex() == lease_id and
                           last.client_cosig != bytes(64) and current.sequence == last.sequence + 1 and
                           current.prev_hash == hashlib.sha256(bytes.fromhex(confirmed[-1])).digest() and
                           current.origin_hash == hashlib.sha256(bytes.fromhex(initial)).digest())
            else:
                initial_hash = hashlib.sha256(bytes.fromhex(begin)).digest()
                matches = (valid_begin and current.sequence == 1 and
                           current.prev_hash == initial_hash and current.origin_hash == initial_hash)
            if not matches:
                self._storage_error = 'unfinished close terminal receipt chain differs from retained receipts'
                return None
            transition = action.get('transition')
            if transition is None:
                # Older action records predate the selected transition. A
                # provider_end intent was retained immediately before its TA call.
                boundary = max((i for i, e in enumerate(events) if e.get('event') in
                                ('begin_job', 'begin_result', 'confirm_state', 'prc_receipt_confirmed')),
                               default=-1)
                transition = ('provider_end' if any(e.get('event') == 'provider_end_intent'
                                                     for e in events[boundary + 1:]) else 'close_job')
            if transition not in ('provider_end', 'close_job'):
                self._storage_error = 'unfinished close transition is invalid'
                return None
            record = {'event': 'close_job', 'receipt': current_hex, 'transition': transition}
            self.receipts.append(lease_id, record)
        except Exception:
            self._storage_error = 'unfinished close terminal chain or receipt storage unavailable'
            return None
        return current_hex

    def _save(self):
        fd, name = tempfile.mkstemp(prefix='.activation-', dir=self.directory)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(_encoded(self.data) + b'\n')
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.path)
            dir_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    def _blocked_reason(self):
        if self._storage_error:
            return self._storage_error
        if self._restart_blocked:
            return self._restart_blocked
        if self._cleanup_block:
            return 'operation pending at coordinator restart'
        return self.runtime_lease.job.blocked_reason

    def _rebuild(self, lease_id):
        """Restore only a job whose retained evidence agrees with protected state."""
        def fail(reason):
            self._restart_blocked = reason + ' after coordinator restart'

        try:
            events = self.receipts.read_events(lease_id)
            lease = self.data['leases'][lease_id]
            begin = next((e for e in events if e.get('event') in ('begin_job', 'begin_result')
                          and e.get('receipt') and e.get('result', 'begun') == 'begun'), None)
            if not begin:
                return fail('begin result missing')
            initial_hex = begin['receipt']
            initial = ReceiptV2.from_hex(initial_hex)
            if (initial.job_id.hex() != lease_id or initial.sequence != 0 or
                    initial.prev_hash != bytes(32) or initial.origin_hash != bytes(32) or
                    initial.client_cosig != bytes(64)):
                return fail('begin receipt differs from activation')
            current_hex = self.tee.get_state()
            current = ReceiptV2.from_hex(current_hex)
            if current.job_id.hex() != lease_id:
                return fail('TA job differs from activation')
            confirmed = [e['receipt'] for e in events if e.get('event') in
                         ('confirm_state', 'prc_receipt_confirmed') and e.get('receipt')]
            receipt0_hex = next((r for r in confirmed if ReceiptV2.from_hex(r).sequence == 0), None)
            terminal_event = next((e for e in reversed(events) if e.get('event') in
                                   ('close_job', 'prc_abort_pending_close')), None)
            is_terminal = (current.sequence > 0 and current.origin_hash != bytes(32)
                           and current.command_digest == bytes(32) and current.sensor_digest == bytes(32)
                           and current.client_cosig == bytes(64))
            pending = None
            if is_terminal:
                if not terminal_event:
                    return fail('terminal receipt missing')
                if terminal_event.get('receipt') != current_hex:
                    return fail('terminal receipt differs from TA')
                if confirmed:
                    if not receipt0_hex:
                        return fail('confirmed Receipt0 missing')
                    last = ReceiptV2.from_hex(confirmed[-1])
                    if (current.origin_hash != hashlib.sha256(bytes.fromhex(receipt0_hex)).digest() or
                            current.prev_hash != hashlib.sha256(bytes.fromhex(confirmed[-1])).digest() or
                            current.sequence != last.sequence + 1):
                        return fail('terminal receipt differs from accepted receipt or origin')
                if terminal_event['event'] == 'prc_abort_pending_close' and not terminal_event.get('q9_abort_ack_v1'):
                    return fail('abort acknowledgement missing')
                if terminal_event['event'] == 'prc_abort_pending_close':
                    from protocol.abort.pending_abort import Q9AbortPendingAckV1
                    try:
                        ack = Q9AbortPendingAckV1.from_bytes(bytes.fromhex(terminal_event['q9_abort_ack_v1']))
                        if (ack.job_id.hex() != lease_id or ack.origin_hash != current.origin_hash or
                                ack.terminal_receipt_hash != hashlib.sha256(bytes.fromhex(current_hex)).digest() or
                                ack.previous_confirmed_receipt_hash != current.prev_hash or
                                ack.abandoned_sequence != current.sequence):
                            return fail('abort acknowledgement differs from terminal')
                    except (ValueError, KeyError, TypeError):
                        return fail('abort acknowledgement invalid')
                self._history(lease_id)
                return
            if current.sequence == 0 and current.client_cosig == bytes(64):
                if (receipt0_hex or current_hex != initial_hex or current.prev_hash != bytes(32) or
                        current.origin_hash != bytes(32)):
                    return fail('unconfirmed Receipt0 differs from TA')
            else:
                if not receipt0_hex:
                    return fail('confirmed Receipt0 missing')
                receipt0 = ReceiptV2.from_hex(receipt0_hex)
                if (receipt0.job_id.hex() != lease_id or receipt0.client_cosig == bytes(64) or
                        bytes.fromhex(receipt0_hex)[:270] != bytes.fromhex(initial_hex)[:270]):
                    return fail('confirmed Receipt0 differs from begin result')
                origin = hashlib.sha256(bytes.fromhex(receipt0_hex)).digest()
                last_hex = confirmed[-1]
                last = ReceiptV2.from_hex(last_hex)
                if last.job_id.hex() != lease_id or last.client_cosig == bytes(64):
                    return fail('accepted receipt invalid')
                if self.executor is None and lease.get('lease_terms', {}).get('prc'):
                    return fail('protected pending state unavailable')
                pending = self._pending() if self.executor is not None else None
                if isinstance(pending, str):
                    return fail('protected pending state unavailable')
                if pending:
                    if pending['job_id'] != lease_id:
                        return fail('protected pending job differs from activation')
                    if (pending.get('origin_hash') != origin.hex() or
                            pending.get('previous_confirmed_receipt_hash') != hashlib.sha256(bytes.fromhex(last_hex)).hexdigest() or
                            pending.get('sequence') != last.sequence + 1):
                        return fail('pending receipt or origin differs from retained receipts')
                elif current_hex != last_hex:
                    return fail('TA receipt differs from last accepted receipt')
                if current.sequence > 0 and current.origin_hash != origin:
                    return fail('TA origin differs from confirmed Receipt0')
            context = validate_authorization_context(lease['activation']['authorization_context'],
                                                    expected_certificate_der_sha256=self.certificate_hash)
            job = self.runtime_lease.job
            job.job_id_hex = lease_id
            job.client_pubkey_hex = begin.get('client_pubkey')
            job.receipt0_hex = receipt0_hex or initial_hex
            job.receipt0_hash_hex = hashlib.sha256(bytes.fromhex(job.receipt0_hex)).hexdigest()
            job.receipt0_confirmed = receipt0_hex is not None
            job.latest_accepted_receipt = confirmed[-1] if confirmed else None
            job.channel_address = context.channel_address
            job.channel_instance_hex = lease.get('channel_instance_hex')
            job.prc_job = bool(pending or lease.get('lease_terms', {}).get('prc'))
            job.phase = (type(job.phase).WAITING_FOR_OPEN if receipt0_hex else type(job.phase).RECEIPT0_PENDING)
            opened = next((e.get('open_confirmation') for e in reversed(events)
                           if e.get('open_confirmed') is True and isinstance(e.get('open_confirmation'), dict)), None)
            if opened and receipt0_hex:
                try:
                    from .server import CachedOpenConfirmation
                except ImportError:
                    from server import CachedOpenConfirmation
                confirmation = CachedOpenConfirmation(
                    job_id_hex=opened['job_id'], channel_address=opened['channel_address'],
                    receipt0_hash_hex=opened['receipt0_hash'], latest_receipt_hash_hex=opened['latest_receipt_hash'],
                    detail='retained OPEN confirmation', source_command='restart', confirmed_at='')
                if (confirmation.job_id_hex != lease_id or confirmation.channel_address != job.channel_address or
                        confirmation.receipt0_hash_hex != job.receipt0_hash_hex):
                    return fail('OPEN confirmation differs from activation')
                job.open_confirmation = confirmation
                job.phase = type(job.phase).JOB_ACTIVE
            self.runtime_lease.acquire(object(), lease_id)
            if pending:
                self._cleanup_block = 'operation_pending_at_restart'
                self._cleanup_pending = pending
        except Exception:
            fail('receipt history or TA state unavailable')

    def authorization_snapshot(self):
        with self._lock:
            current = self.data['current']
            if not current or self._blocked_reason():
                raise ValueError('activation unavailable')
            lease = self.data['leases'][current]
            if lease['status'] not in ('active', 'draining'):
                raise ValueError('activation unavailable')
            activation = lease['activation']
            context = validate_authorization_context(
                activation['authorization_context'], expected_certificate_der_sha256=self.certificate_hash)
            return context, frozenset(activation['allowed_scopes']), lease['generation']

    def fence(self, authorization, command):
        with self._lock:
            current = self.data['current']
            lease = self.data['leases'].get(current)
            reason = self._blocked_reason()
            if not reason and (authorization is None or lease is None or
                               authorization.context.job_id != current or
                               authorization.generation != lease['generation']):
                reason = 'lease or activation generation is no longer current'
            if not reason and lease['status'] not in ('active', 'draining'):
                reason = 'lease is retired'
            if not reason and lease['status'] == 'draining' and command in {
                    'begin_job', 'prc_begin_run', 'prc_dispatch'}:
                reason = 'lease is draining'
            if not reason and command == 'confirm_state' and lease.get('refuse_confirm', False):
                reason = 'confirmation refused after channel close'
            if reason:
                self._last_refusal = reason
                raise self.protocol_error(reason)

    def refused(self, error):
        with self._lock:
            self._last_refusal = getattr(error, 'reason', None) or str(error) or 'customer request refused'

    def customer_request(self, authorization):
        with self._lock:
            self._customer_requests[authorization.context.job_id] = self._monotonic_time()

    def terms_activation(self):
        with self._lock:
            lease = self.data['leases'].get(self.data['current'])
            if not lease or lease['status'] != 'active':
                raise ValueError('activation unavailable')
            return lease['activation']

    def retain_terms(self, lease_id, terms, channel_instance_hex):
        with self._lock:
            if self.data['current'] != lease_id:
                raise ValueError('activation changed')
            lease = self.data['leases'][lease_id]
            encoded = _encoded(terms)
            digest = hashlib.sha256(encoded).hexdigest()
            if 'lease_terms_sha256' in lease and lease['lease_terms_sha256'] != digest:
                raise ValueError('lease terms differ from retained terms')
            if ('channel_instance_hex' in lease and
                    lease['channel_instance_hex'] != channel_instance_hex):
                raise ValueError('channel instance differs from retained instance')
            lease['lease_terms'] = json.loads(encoded)
            lease['lease_terms_sha256'] = digest
            lease['channel_instance_hex'] = channel_instance_hex
            self._save()

    def operation_started(self, command, request):
        operation = {'name': command}
        if command == 'prc_dispatch':
            try:
                from protocol.prc.lease import derive_execution_id
                intent = bytes.fromhex(request['signed_intent'])
                if len(intent) == 402:
                    operation = {'name': 'dispatch', 'execution_id': derive_execution_id(intent[:338]).hex()}
            except (ValueError, KeyError, TypeError):
                pass
        with self._lock:
            self._flight = operation

    def operation_finished(self):
        with self._lock:
            self._flight = None

    def _history(self, lease_id):
        used = unresolved = terminal = False
        events = self.receipts.read_events(lease_id)
        for event in events:
            name = event.get('event')
            if name == 'begin_intent':
                unresolved = True
            elif name == 'begin_result' and event.get('result') in ('not_invoked', 'not_applied'):
                unresolved = False
            elif name in ('begin_job', 'confirm_state', 'prc_receipt_confirmed') or (
                    name == 'begin_result' and event.get('result') == 'begun'):
                used, unresolved = True, False
            elif name in ('close_job', 'prc_abort_pending_close'):
                used, unresolved, terminal = True, False, True
        receipt = next((e.get('receipt') for e in reversed(events) if e.get('event') in
                        ('close_job', 'prc_abort_pending_close')), None)
        if terminal:
            value = ReceiptV2.from_hex(receipt)
            if (value.job_id.hex() != lease_id or value.sequence == 0 or value.origin_hash == bytes(32)
                    or value.command_digest != bytes(32) or value.sensor_digest != bytes(32)
                    or value.client_cosig != bytes(64)):
                raise ValueError('stored terminal receipt is invalid')
            if not any(e.get('event') in ('confirm_state', 'prc_receipt_confirmed') for e in events):
                begin = next((e.get('receipt') for e in events if e.get('event') in ('begin_job', 'begin_result')
                              and e.get('result', 'begun') == 'begun' and e.get('receipt')), None)
                if not begin:
                    raise ValueError('stored terminal has no begin receipt')
                begin_hash = hashlib.sha256(bytes.fromhex(begin)).digest()
                if value.sequence != 1 or value.origin_hash != begin_hash or value.prev_hash != begin_hash:
                    raise ValueError('stored pre-confirmation terminal does not match begin receipt')
        return used or unresolved, terminal, receipt

    def _pending(self):
        if self.executor is None:
            return None
        helper = self.executor.helper
        if isinstance(helper, PrcLeaseHelper):
            try:
                with tempfile.TemporaryDirectory(prefix='prc-pending-') as directory:
                    output = Path(directory) / 'output'
                    result = subprocess.run([str(helper.binary), 'pending', str(output)],
                                            capture_output=True, timeout=helper.timeout, check=False)
                    if result.returncode == 1 and result.stderr.startswith(
                            b'command 0xffff0007 origin 4; protected state may be pending\n'):
                        return None
                    if result.returncode != 0:
                        return 'protected pending state unavailable'
                    raw = output.read_bytes()
                if len(raw) != 200:
                    return 'protected pending state unavailable'
                status, sequence = struct.unpack('<II', raw[:8])
                if status not in (3, 5, 6) or sequence == 0:
                    return 'protected pending state unavailable'
                names = ('job_id', 'origin_hash', 'previous_confirmed_receipt_hash',
                         'command_digest', 'report_digest', 'pending_receipt_hash')
                return {'status': status, 'sequence': sequence,
                        **{name: raw[8+i*32:40+i*32].hex() for i, name in enumerate(names)}}
            except (OSError, subprocess.SubprocessError):
                return 'protected pending state unavailable'
        try:
            pending = helper.pending()
            if pending is None:
                return None
            if (isinstance(pending, dict) and pending.get('status') in (3, 5, 6)
                    and type(pending.get('sequence')) is int and pending['sequence'] > 0
                    and isinstance(pending.get('job_id'), str)):
                return pending
            return 'protected pending state unavailable'
        except Exception:
            return 'protected pending state unavailable'

    def _ta_state(self, terminal=False, expected_job=None):
        try:
            receipt = ReceiptV2.from_hex(self.tee.get_state())
        except TeeHelperError as exc:
            if (exc.command == 'getstate' and exc.returncode == 1 and
                    exc.details.lower() == 'getstate failed: 0xffff0007'):
                return (TA_LEASE_CLOSED if terminal else TA_LEASE_NONE), None
            return TA_LEASE_UNKNOWN, 'TA state unavailable'
        except Exception:
            return TA_LEASE_UNKNOWN, 'TA state unavailable'
        is_terminal = (receipt.sequence > 0 and receipt.origin_hash != bytes(32) and
                receipt.command_digest == bytes(32) and receipt.sensor_digest == bytes(32) and
                receipt.client_cosig == bytes(64))
        if (expected_job and receipt.job_id.hex() != expected_job
                and (not is_terminal or terminal)):
            return TA_LEASE_UNKNOWN, 'TA job differs from the activation'
        if (receipt.sequence == 0 and receipt.prev_hash == bytes(32) and
                receipt.origin_hash == bytes(32) and receipt.client_cosig == bytes(64)):
            return TA_LEASE_RECEIPT0_PENDING, 'receipt 0 awaits confirmation'
        if is_terminal:
            return TA_LEASE_CLOSED, None
        if receipt.client_cosig == bytes(64):
            return TA_LEASE_ACTIVE, 'receipt awaits confirmation'
        pending = self._pending() if self.runtime_lease.job.prc_job else None
        if isinstance(pending, dict) and expected_job and pending['job_id'] != expected_job:
            return TA_LEASE_UNKNOWN, 'protected pending job differs from the activation'
        return TA_LEASE_ACTIVE, pending

    def observe(self, lease_id):
        job = self.runtime_lease.job
        acquired = job.lock.acquire(blocking=False)
        try:
            with self._lock:
                current = self.data['current']
                lease = self.data['leases'].get(current)
                flight = self._flight
                if not acquired and flight is None:
                    flight = {'name': job.operation_in_flight or 'operation'}
                reason = self._blocked_reason()
                generation = self.data['generation']
                last_refusal = self._last_refusal
                last_request = self._customer_requests.get(lease_id)
                idle_seconds = None if last_request is None else max(0, int(self._monotonic_time() - last_request))
            target_current = current == lease_id
            used = False
            terminal = False
            if target_current:
                if acquired:
                    try:
                        used, terminal, _ = self._history(lease_id)
                    except Exception:
                        reason = reason or 'receipt history unavailable'
                else:
                    used = job.phase.value != 'IDLE' or flight['name'] in ('begin_job', 'close_job', 'close')
            if acquired:
                ta_state, ta_detail = self._ta_state(terminal=terminal, expected_job=current if target_current else None)
                pending = TA_PENDING_UNKNOWN
                if target_current and ta_state != TA_LEASE_UNKNOWN:
                    if job.prc_job and ta_state not in (TA_LEASE_NONE, TA_LEASE_CLOSED):
                        pending_read = ta_detail if isinstance(ta_detail, dict) else (
                            self._pending() if self.executor is not None else TA_PENDING_UNKNOWN)
                        if pending_read is None:
                            pending = None
                        elif isinstance(pending_read, dict) and pending_read.get('job_id') == lease_id:
                            pending = {'status': {3: 'pending', 5: 'awaiting_customer', 6: 'awaiting_abort'}[pending_read['status']],
                                       'sequence': pending_read['sequence']}
                    elif ta_detail is None:
                        pending = None
            else:
                ta_state = TA_LEASE_UNKNOWN
                pending = TA_PENDING_UNKNOWN
            if lease and lease['status'] == 'retired':
                phase = JOB_PHASE_RETIRED
            elif terminal and target_current:
                phase = JOB_PHASE_CLOSED
            else:
                phase = job.phase.value.lower() if job.phase.value != 'IDLE' else JOB_PHASE_IDLE
            state = getattr(self.executor, 'state', None)
            executor_state = (EXECUTOR_READY if state == 'READY' else
                              EXECUTOR_EXECUTING if state == 'EXECUTING' else EXECUTOR_NONE)
            return _ok(job_phase=phase, in_flight_operation=flight, begin_used=used,
                       ta_lease_state=ta_state, executor_state=executor_state,
                       generation=generation, last_refusal_reason=last_refusal, blocked_reason=reason,
                       customer_idle_seconds=idle_seconds, ta_pending=pending,
                       cleanup_block=self._cleanup_block if target_current else None)
        finally:
            if acquired:
                job.lock.release()

    def evidence(self, lease_id):
        # Receipt appends use the operation lock, not the control lock. Keep
        # both the parsed events and digest from a single read under that lock.
        with self.runtime_lease.job.lock:
            with self._lock:
                lease = self.data['leases'].get(lease_id)
                if lease is None:
                    return _error(ERROR_REFUSED, 'lease activation is unavailable')
                activation = json.loads(_encoded(lease))
            try:
                events, path, digest = self.receipts.evidence(lease_id)
            except (OSError, UnicodeError, ValueError, TypeError):
                return _error(ERROR_BLOCKED, 'receipt evidence unavailable')
            return _ok(activation=activation, receipt_events=events,
                       receipt_path=path, receipt_sha256=digest)

    def request(self, request):
        try:
            validate_request(request)
        except (ControlContractError, TypeError, ValueError) as exc:
            return _error(ERROR_INVALID_REQUEST, str(exc))
        if request['op'] == 'observe':
            return self.observe(request['lease_id'])
        if request['op'] == 'evidence':
            return self.evidence(request['lease_id'])
        with self._mutations:
            with self._lock:
                action = self.data['actions'].get(request['action_id'])
                if action is not None:
                    if (action['digest'] != request['input_digest'] or
                            ('op' in action and any(action.get(key) != request[key]
                                                   for key in ('op', 'lease_id', 'generation')))):
                        return _error(ERROR_DIGEST_MISMATCH, 'action id has a different request or input digest')
                    return action['reply'] or _error(ERROR_BLOCKED, self._blocked_reason() or
                                                    'control action outcome is unknown')
                if self._storage_error:
                    return _error(ERROR_BLOCKED, self._storage_error)
                action = {'digest': request['input_digest'], 'reply': None,
                          'op': request['op'], 'lease_id': request['lease_id'],
                          'generation': request['generation']}
                self.data['actions'][request['action_id']] = action
                try:
                    self._save()
                except Exception:
                    self._storage_error = 'control action intent could not be stored'
                    return _error(ERROR_BLOCKED, self._storage_error)
            try:
                reply = self._perform(request)
            except Exception:
                reply = _error(ERROR_BLOCKED, 'control operation outcome could not be established')
                with self._lock:
                    self._storage_error = reply['error']['message']
            with self._lock:
                if not reply['ok']:
                    self._last_refusal = reply['error']['message']
                action['reply'] = reply
                try:
                    self._save()
                except Exception:
                    self._storage_error = 'control action reply could not be stored'
                    action['reply'] = _error(ERROR_BLOCKED, self._storage_error)
                    return _error(ERROR_BLOCKED, self._storage_error)
            return reply

    def _perform(self, request):
        op, lease_id, generation = request['op'], request['lease_id'], request['generation']
        with self._lock:
            current_generation = self.data['generation']
            if current_generation is not None and generation < current_generation:
                return _error(ERROR_STALE_GENERATION, 'generation is older than the current generation')
            can_readback = self._restart_blocked == 'terminal receipt missing after coordinator restart'
            if self._blocked_reason() and not (op == 'close' and (self._cleanup_block or can_readback) and
                                                not self._storage_error and
                                                (not self._restart_blocked or can_readback) and
                                                not self.runtime_lease.job.blocked_reason):
                return _error(ERROR_BLOCKED, self._blocked_reason())
            current = self.data['current']
            if op != 'activate':
                if current != lease_id or generation != current_generation:
                    return _error(ERROR_REFUSED, 'lease or generation is not current')
                if self.data['leases'][current]['status'] == 'retired':
                    return _error(ERROR_REFUSED, 'lease is retired')
        if op == 'activate':
            return self._activate(request)
        if op == 'drain':
            return self._drain(lease_id, request.get('refuse_confirm', False))
        if op == 'close':
            return self._close(lease_id, request['action_id'])
        return self._retire(lease_id)

    def _activate(self, request):
        try:
            context = validate_authorization_context(
                request['authorization_context'], expected_certificate_der_sha256=self.certificate_hash)
            scopes = canonicalize_scopes(request['allowed_scopes'])
            if (context.job_id != request['lease_id'] or
                    context.deal_terms_commitment != request['terms_commitment']):
                raise ValueError('activation does not match the authorization context')
        except ValueError as exc:
            return _error(ERROR_INVALID_REQUEST, str(exc))
        fields = ('authorization_context', 'allowed_scopes', 'terms_commitment', 'commitment_inputs', 'policy_bounds')
        activation = {field: request[field] for field in fields}
        activation['allowed_scopes'] = list(scopes)
        activation_digest = hashlib.sha256(_encoded({'lease_id': request['lease_id'],
            'generation': request['generation'], **activation})).hexdigest()
        job = self.runtime_lease.job
        with job.lock:
            with self._lock:
                reason = self._blocked_reason()
                if reason:
                    return _error(ERROR_BLOCKED, reason)
                current = self.data['current']
                current_lease = self.data['leases'].get(current)
                if current and current != request['lease_id'] and current_lease['status'] != 'retired':
                    return _error(ERROR_OTHER_LEASE_ACTIVE, 'another lease is active')
                existing = self.data['leases'].get(request['lease_id'])
                if existing and existing['status'] != 'active':
                    return _error(ERROR_REFUSED, 'lease is draining or retired')
                if existing and existing['activation']['terms_commitment'] != activation['terms_commitment']:
                    return _error(ERROR_REFUSED, 'lease agreement cannot change between generations')
                if self.data['generation'] is not None and request['generation'] == self.data['generation']:
                    if not existing or existing['activation_digest'] != activation_digest:
                        return _error(ERROR_REFUSED, 'generation is already in use')
                    return _ok(activation_digest=activation_digest)
                if current != request['lease_id']:
                    ta_state, pending = self._ta_state()
                    if ta_state in (TA_LEASE_ACTIVE, TA_LEASE_RECEIPT0_PENDING):
                        return _error(ERROR_OTHER_LEASE_ACTIVE, 'TA holds an unfinished lease')
                    if ta_state == TA_LEASE_UNKNOWN or pending:
                        return _error(ERROR_BLOCKED, 'TA state does not permit activation')
                self.receipts.ensure_log(request['lease_id'])
                self.data['current'] = request['lease_id']
                self.data['generation'] = request['generation']
                retained = {k: existing[k] for k in ('lease_terms', 'lease_terms_sha256', 'channel_instance_hex') if k in existing} if existing else {}
                self.data['leases'][request['lease_id']] = {
                    'status': 'active', 'generation': request['generation'],
                    'activation': activation, 'activation_digest': activation_digest, **retained}
                try:
                    self._save()
                except Exception:
                    self._storage_error = 'activation could not be stored'
                    raise
                return _ok(activation_digest=activation_digest)

    def _drain(self, lease_id, refuse_confirm=False):
        with self._lock:
            self.data['leases'][lease_id]['status'] = 'draining'
            if refuse_confirm:
                self.data['leases'][lease_id]['refuse_confirm'] = True
            self._save()
            flight = self._flight
        job = self.runtime_lease.job
        if not job.lock.acquire(blocking=False):
            return _ok(status='pending', outstanding=flight or {'name': job.operation_in_flight or 'operation'})
        try:
            with self._lock:
                reason = self._blocked_reason()
            if reason:
                return _error(ERROR_BLOCKED, reason)
            used, terminal, _ = self._history(lease_id)
            ta_state, pending = self._ta_state(terminal=terminal, expected_job=lease_id)
            if ta_state == TA_LEASE_UNKNOWN or pending:
                return _ok(status='pending', outstanding=pending or 'TA state unavailable')
            return _ok(status='drained')
        finally:
            job.lock.release()

    def _close(self, lease_id, action_id):
        job = self.runtime_lease.job
        if not job.lock.acquire(blocking=False):
            return _error(ERROR_REFUSED, 'operation in progress')
        try:
            with self._lock:
                reason = self._blocked_reason()
                cleanup = getattr(self, '_cleanup_block', None) == 'operation_pending_at_restart'
                readback = reason == 'terminal receipt missing after coordinator restart'
            if reason and not (readback or (cleanup and reason == 'operation pending at coordinator restart')):
                return _error(ERROR_BLOCKED, reason)
            used, terminal, receipt = self._history(lease_id)
            if terminal and receipt:
                return _ok(terminal_receipt=receipt)
            ta_state, pending = self._ta_state(expected_job=lease_id)
            protected_pending = self._pending() if ta_state == TA_LEASE_ACTIVE and (job.prc_job or cleanup) else None
            if isinstance(protected_pending, dict) and protected_pending.get('job_id') != lease_id:
                return _error(ERROR_BLOCKED, 'protected pending job differs from the activation')
            if cleanup and (not isinstance(protected_pending, dict)
                            or protected_pending.get('job_id') != lease_id
                            or protected_pending.get('status') not in (3, 5, 6)
                            or any(protected_pending.get(k) != (getattr(self, '_cleanup_pending', None) or {}).get(k)
                                   for k in ('status', 'sequence', 'job_id'))):
                return _error(ERROR_BLOCKED, 'protected pending job or status differs from the activation')
            if isinstance(protected_pending, dict):
                events = self.receipts.read_events(lease_id)
                confirmed = [e['receipt'] for e in events if e.get('event') in
                             ('confirm_state', 'prc_receipt_confirmed') and e.get('receipt')]
                receipt0 = next((r for r in confirmed if ReceiptV2.from_hex(r).sequence == 0), None)
                if (not receipt0 or not confirmed
                        or protected_pending.get('origin_hash') != hashlib.sha256(bytes.fromhex(receipt0)).hexdigest()
                        or protected_pending.get('previous_confirmed_receipt_hash') != hashlib.sha256(bytes.fromhex(confirmed[-1])).hexdigest()
                        or protected_pending.get('sequence') != ReceiptV2.from_hex(confirmed[-1]).sequence + 1):
                    return _error(ERROR_BLOCKED, 'protected pending receipt differs from retained receipts')
            if ta_state == TA_LEASE_CLOSED and used:
                try:
                    current = self.tee.get_state()
                    if ReceiptV2.from_hex(current).job_id.hex() != lease_id:
                        return _error(ERROR_BLOCKED, 'TA job differs from the activation')
                    self.receipts.append(lease_id, {'event': 'close_readback_intent'})
                    receipt = self.tee.close_job()
                    if receipt != current:
                        raise ValueError('TA close readback differs from current receipt')
                    value = ReceiptV2.from_hex(receipt)
                    if (value.sequence == 0 or value.origin_hash == bytes(32)
                            or value.command_digest != bytes(32) or value.sensor_digest != bytes(32)
                            or value.client_cosig != bytes(64)):
                        raise ValueError('TA close readback is not a terminal receipt')
                    events = self.receipts.read_events(lease_id)
                    if not any(e.get('event') in ('confirm_state', 'prc_receipt_confirmed') for e in events):
                        begin = next((e.get('receipt') for e in events if e.get('event') in ('begin_job', 'begin_result')
                                      and e.get('result', 'begun') == 'begun' and e.get('receipt')), None)
                        if not begin:
                            raise ValueError('stored terminal has no begin receipt')
                        begin_hash = hashlib.sha256(bytes.fromhex(begin)).digest()
                        if value.sequence != 1 or value.origin_hash != begin_hash or value.prev_hash != begin_hash:
                            raise ValueError('TA terminal does not match begin receipt')
                    else:
                        confirmed = [e['receipt'] for e in events if e.get('event') in
                                     ('confirm_state', 'prc_receipt_confirmed') and e.get('receipt')]
                        last = ReceiptV2.from_hex(confirmed[-1])
                        receipt0 = next((r for r in confirmed if ReceiptV2.from_hex(r).sequence == 0), None)
                        if (not receipt0 or value.sequence != last.sequence + 1
                                or value.prev_hash != hashlib.sha256(bytes.fromhex(confirmed[-1])).digest()
                                or value.origin_hash != hashlib.sha256(bytes.fromhex(receipt0)).digest()):
                            raise ValueError('TA terminal does not match accepted receipts')
                    self.receipts.append(lease_id, {'event': 'close_job', 'receipt': receipt})
                    self._history(lease_id)
                except Exception as exc:
                    job.blocked_reason = 'terminal close readback could not be established'
                    return _error(ERROR_BLOCKED, str(exc) or job.blocked_reason)
                if readback:
                    self._restart_blocked = None
                return _ok(terminal_receipt=receipt)
            provider_end = (ta_state == TA_LEASE_RECEIPT0_PENDING or
                            isinstance(protected_pending, dict))
            if ta_state not in (TA_LEASE_ACTIVE, TA_LEASE_RECEIPT0_PENDING) or (pending and not provider_end):
                return _error(ERROR_REFUSED, 'TA lease is not active and clear of pending work')
            if not used or job.job_id_hex != lease_id or self.session_factory is None:
                return _error(ERROR_REFUSED, 'active job is unavailable')
            with self._lock:
                self.data['actions'][action_id]['transition'] = 'provider_end' if provider_end else 'close_job'
                try:
                    self._save()
                except Exception:
                    self._storage_error = 'close transition intent could not be stored'
                    return _error(ERROR_BLOCKED, self._storage_error)
            session = self.session_factory()
            session._operation.job = job
            self.operation_started('close', {})
            try:
                result = session._handle_close_job({}, provider=True, provider_end=provider_end)
            except Exception as exc:
                if job.phase.value == 'JOB_CLOSING' or not isinstance(exc, self.protocol_error):
                    job.blocked_reason = job.blocked_reason or 'provider close outcome is uncertain'
                return _error(ERROR_BLOCKED if job.blocked_reason else ERROR_REFUSED, str(exc) or 'close refused')
            finally:
                session._operation.job = None
                self.operation_finished()
            if cleanup:
                self._cleanup_block = None
                self._cleanup_pending = None
            return _ok(terminal_receipt=result['receipt'])
        finally:
            job.lock.release()

    def _retire(self, lease_id):
        job = self.runtime_lease.job
        with job.lock:
            job = self.runtime_lease.job
            with self._lock:
                reason = self._blocked_reason()
            if reason:
                return _error(ERROR_BLOCKED, reason)
            used, terminal, _ = self._history(lease_id)
            if used and not terminal:
                return _error(ERROR_BEGUN, 'lease has begun and is not closed')
            with self._lock:
                if self.data['leases'][lease_id]['status'] != 'draining':
                    return _error(ERROR_NOT_DRAINED, 'lease is not drained')
            ta_state, pending = self._ta_state(terminal=terminal, expected_job=lease_id)
            if ta_state not in (TA_LEASE_NONE, TA_LEASE_CLOSED) or pending:
                return _error(ERROR_NOT_DRAINED, 'TA lease is not closed or empty')
            with self._lock:
                self.data['leases'][lease_id]['status'] = 'retired'
            return _ok(retired=True)


class _ControlHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            credentials = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
            _, uid, _ = struct.unpack('3i', credentials)
            if uid != os.getuid():
                return
            self.request.settimeout(10)
            line = self.rfile.readline(MAX_REQUEST_BYTES + 1)
            if len(line) > MAX_REQUEST_BYTES:
                raise ControlContractError('request exceeds size limit')
            request = decode_line(line)
            reply = self.server.control.request(request)
        except (ControlContractError, OSError, ValueError) as exc:
            reply = _error(ERROR_INVALID_REQUEST, str(exc) or 'invalid request')
        try:
            self.wfile.write(encode_line(reply))
        except OSError:
            pass


class CoordinatorControlSocket(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path, control):
        self.path = Path(path)
        parent = self.path.parent
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if parent.is_symlink() or parent.stat().st_uid != os.getuid():
            raise ValueError('control socket directory must belong to the coordinator')
        os.chmod(parent, 0o700)
        try:
            entry = self.path.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(entry.st_mode) or entry.st_uid != os.getuid():
                raise ValueError('control socket path is occupied')
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                result = probe.connect_ex(str(self.path))
            if result != errno.ECONNREFUSED:
                raise OSError('control socket is already in use or cannot be checked')
            self.path.unlink()
        self.control = control
        super().__init__(str(self.path), _ControlHandler)
        os.chmod(self.path, 0o600)

    def server_close(self):
        super().server_close()
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass

"""Durable coordinator commands and bounded R2 session reconciliation.

The writer interception is deliberately below CoordinatorConnection.request:
its authenticated request counter is included in the exact frame journalled
before the first byte can leave the process. Reattachment uses a fresh counter,
but retains the command's signed payload byte for byte.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import time

from .recovery import recover_session


class SessionBlocked(RuntimeError):
    pass


_STEPS = {
    'begin_job': 'begin', 'confirm_open_onchain': 'confirm_open',
    'prc_dispatch': 'work', 'submit_work': 'work',
    'abort_pending_prc_receipt': 'abort',
    'close_job': 'close', 'prc_begin_run': 'run_nonce',
}


def _json(value):
    return json.dumps(value, sort_keys=True).encode('utf-8')


class JournalledConnection:
    """Wrap an authenticated connection; never dispatch an uncertain work twice."""

    def __init__(self, connection, store, lease_id, *, resume=False, open_check=None,
                 wait_seconds=0, poll_seconds=1):
        self.connection, self.store, self.lease_id = connection, store, lease_id
        self.resume, self.open_check = resume, open_check
        self.wait_seconds, self.poll_seconds = wait_seconds, poll_seconds
        self._history = []
        self._cursor = 0
        self._last_receipt = None
        self._execution_id = None
        self._reload()
        if self._history and not resume:
            raise SessionBlocked('session has a journal; use --resume')

    def __getattr__(self, name):
        return getattr(self.connection, name)

    def _reload(self):
        self._history = [r for r in self.store.records(self.lease_id)
                         if r['kind'] == 'intent' and r['evidence'].get('coordinator_command')]

    def _store_lease_id(self):
        resolve = getattr(self.store, 'canonical_lease_id', None)
        return resolve(self.lease_id) if resolve else self.lease_id

    def _append(self, intent, kind, evidence):
        return self.store.append(self.lease_id, action_id=intent['action_id'],
            step=intent['step'], kind=kind, input_digest=intent['input_digest'], evidence=evidence)

    def _answer(self, intent):
        rows = [r for r in self.store.records(self.lease_id)
                if r['action_id'] == intent['action_id'] and r['kind'] in ('result', 'resolved')]
        if not rows:
            return None
        evidence = rows[-1]['evidence']
        response = evidence.get('response')
        if isinstance(response, dict):
            return response
        if evidence.get('resolution') == 'completed':
            try:
                attached = json.loads(base64.b64decode(evidence['evidence_base64'], validate=True))
                response = attached.get('response') if isinstance(attached, dict) else None
                if isinstance(response, dict) and response.get('ok') is True:
                    return response
            except (KeyError, ValueError, TypeError, binascii.Error):
                pass
        # An operator declaration without a usable response does not create
        # coordinator evidence. Re-run the ordinary authority table.
        return None

    def _block(self, intent, reason):
        self._append(intent, 'blocked', {'reason': reason})
        with self.store.db:
            self.store.db.execute('UPDATE leases SET state=?,updated_at=CURRENT_TIMESTAMP WHERE lease_id=?',
                                  ('blocked: ' + reason, self._store_lease_id()))
        raise SessionBlocked(reason)

    def recover(self):
        """Run only get_state/get_prc_result before replaying any mutation."""
        pending = [r for r in self._history if self._answer(r) is None]
        if self._history and not pending:
            try:
                state = self.connection.request({'command': 'get_state'})
            except (ConnectionError, PermissionError, TimeoutError):
                self._block(self._history[-1], 'session_unavailable')
            if not state.get('ok'):
                self._block(self._history[-1], 'session_unavailable')
            if state.get('blocked') is True:
                self._block(self._history[-1], 'coordinator_blocked: ' + str(state.get('blocked_reason')))
            # A reattachment fence can block an already answered command.
            # Preserve its original answer and explicitly resolve the fence
            # once the authenticated coordinator reports it cleared.
            rows = self.store.records(self.lease_id)
            for intent in self._history:
                latest = next(r for r in reversed(rows) if r['action_id'] == intent['action_id'])
                if latest['kind'] == 'blocked':
                    self._append(intent, 'resolved', {'authority': 'coordinator', 'state': state,
                                                     'response': self._answer(intent)})
        for intent in pending:
            prior = self._unresolved_before(intent['sequence'])
            if prior:
                self._block(prior[0], 'earlier_action_uncertain')
            self._append(intent, 'uncertain', {'reason': 'interrupted coordinator command'})
            evidence = intent['evidence']
            result = None
            # Abort recovery asks for the operation result first, then checks
            # the coordinator state, as required by the recovery table.
            if intent['step'] == 'abort':
                result = self._query_prc_result(intent, evidence.get('execution_id'))
            try:
                state = self.connection.request({'command': 'get_state'})
            except (ConnectionError, PermissionError, TimeoutError):
                self._block(intent, 'session_unavailable')
            if not state.get('ok'):
                self._block(intent, 'session_unavailable')
            if intent['step'] == 'work':
                result = self._query_prc_result(intent, evidence.get('execution_id'))
            if intent['step'] == 'run_nonce':
                self._block(intent, 'operation_outcome_unknown')
            matches, unsigned = self._receipt_evidence(evidence, state)
            decision = recover_session(intent['step'], evidence, state, result,
                receipt_matches=matches, receipt_unsigned=unsigned)
            if decision.outcome in ('blocked', 'wait'):
                self._block(intent, decision.reason)
            if decision.outcome == 'retry':
                if decision.reason == 'repeat_open_chain_check':
                    if self.open_check is None:
                        self._block(intent, 'open_confirmation_unknown')
                    try:
                        self.open_check()
                    except (OSError, ValueError, RuntimeError):
                        self._block(intent, 'open_confirmation_unknown')
                response = self._send_recorded(intent)
            elif decision.outcome == 'verify_result':
                # The normal caller still verifies this response before signing
                # any report acceptance, exactly as for a response received live.
                response = result
            elif intent['step'] == 'close':
                response = {'ok': True, 'receipt': state.get('terminal_receipt')}
            elif intent['step'] == 'confirm_open':
                response = dict(state)
            else:
                response = {'ok': True}
            self._append(intent, 'resolved', {'authority': 'coordinator', 'response': response,
                                            'state': state, 'decision': decision.outcome})
        if self._history:
            # Do not clear a block while any earlier action still lacks an
            # authoritative result or resolution, including non-session work.
            rows = self.store.records(self.lease_id)
            completed = {r['action_id'] for r in rows if r['kind'] in ('result', 'resolved')}
            unresolved = [r for r in rows if r['kind'] == 'intent' and r['action_id'] not in completed]
            if not unresolved:
                with self.store.db:
                    self.store.db.execute(
                        "UPDATE leases SET state='running', updated_at=CURRENT_TIMESTAMP "
                        "WHERE lease_id=? AND state LIKE 'blocked: %'", (self._store_lease_id(),))

    def _query_prc_result(self, intent, execution_id):
        if not execution_id:
            return None
        until = time.monotonic() + self.wait_seconds
        while True:
            try:
                result = self.connection.request({'command': 'get_prc_result', 'execution_id': execution_id})
            except (ConnectionError, PermissionError, TimeoutError):
                self._block(intent, 'session_unavailable')
            if not result.get('ok'):
                self._block(intent, 'session_unavailable')
            if result.get('status') not in ('in_progress', 'pending_abort') or time.monotonic() >= until:
                return result
            time.sleep(min(self.poll_seconds, max(0, until - time.monotonic())))

    def _unresolved_before(self, sequence=None):
        rows = self.store.records(self.lease_id)
        complete = {r['action_id'] for r in rows if r['kind'] in ('result', 'resolved')}
        return [r for r in rows if r['kind'] == 'intent'
                and r['action_id'] not in complete
                and (sequence is None or r['sequence'] < sequence)]

    @staticmethod
    def _receipt_evidence(evidence, state):
        recorded = evidence.get('receipt')
        current = state.get('receipt')
        if not recorded or not current:
            return False, False
        from protocol.receipts.client_protocol import ReceiptV2
        try:
            saved = ReceiptV2.from_hex(recorded)
            actual = ReceiptV2.from_hex(current)
            signed = ReceiptV2.from_hex(recorded)
            signed.client_cosig = bytes.fromhex(evidence['payload']['client_cosig'])
            matches = actual.to_hex() == signed.to_hex()
            saved.client_cosig = bytes(64)
            unsigned = actual.to_hex() == saved.to_hex()
            return matches, unsigned
        except (ValueError, KeyError, TypeError):
            return False, False

    def _send_recorded(self, intent):
        # A new authenticated connection owns its request counter. Signed data
        # in payload is exactly the data stored with the original intent.
        payload = intent['evidence']['payload']
        return self._send(payload, intent, retry=True)

    def _send(self, payload, intent, *, retry=False, **kwargs):
        original = getattr(self.connection, '_wfile', None)
        owner = self

        class Writer:
            def write(self, frame):
                if retry:
                    owner._append(intent, 'uncertain', {'retry_frame_hex': frame.hex()})
                else:
                    intent['evidence']['wire_hex'] = frame.hex()
                    owner._append(intent, 'intent', intent['evidence'])
                return original.write(frame)

            def __getattr__(self, name):
                return getattr(original, name)

        if original is not None:
            self.connection._wfile = Writer()
        elif not retry:
            # Test doubles have no framing writer. Production always takes the
            # branch above, after the connection has added its auth counter.
            intent['evidence']['wire_hex'] = (_json(payload) + b'\n').hex()
            self._append(intent, 'intent', intent['evidence'])
        try:
            return self.connection.request(payload, **kwargs)
        finally:
            if original is not None:
                self.connection._wfile = original

    def request(self, payload, **kwargs):
        command = payload.get('command')
        step = _STEPS.get(command)
        if command == 'confirm_state':
            step = 'receipt0_cosign' if not any(r['step'] == 'receipt0_cosign' for r in self._history[:self._cursor]) else 'report_cosign'
        if step is None:
            response = self.connection.request(payload, **kwargs)
            if isinstance(response.get('receipt'), str):
                self._last_receipt = response['receipt']
            return response
        if self.resume and self._cursor < len(self._history):
            intent = self._history[self._cursor]
            if intent['evidence']['payload'] != payload:
                self._block(intent, 'session_command_mismatch')
            answer = self._answer(intent)
            if answer is None:
                self._block(intent, 'session_recovery_required')
            self._cursor += 1
            if answer.get('receipt'):
                self._last_receipt = answer['receipt']
            self._execution_id = intent['evidence'].get('execution_id') or self._execution_id
            return answer
        unresolved = self._unresolved_before()
        if unresolved:
            reason = ('session_recovery_required' if unresolved[0]['evidence'].get('coordinator_command')
                      else 'earlier_action_uncertain')
            self._block(unresolved[0], reason)
        evidence = {'coordinator_command': True, 'payload': dict(payload),
                    'job_id': self.lease_id, 'receipt': self._last_receipt}
        if command == 'prc_dispatch':
            from protocol.prc.lease import derive_execution_id
            self._execution_id = derive_execution_id(bytes.fromhex(payload['signed_intent'])[:338]).hex()
        if step in ('work', 'abort'):
            evidence['execution_id'] = self._execution_id
        encoded = _json(payload)
        intent = {'action_id': 'coordinator-' + str(len(self._history) + 1), 'step': step,
                  'input_digest': hashlib.sha256(encoded).hexdigest(), 'evidence': evidence}
        response = self._send(payload, intent, **kwargs)
        self._append(intent, 'result', {'response': response})
        self._reload()
        self._cursor = len(self._history)
        if isinstance(response.get('receipt'), str):
            self._last_receipt = response['receipt']
        return response

    def stored_payload(self, command):
        """Next replay payload, for restoring signatures before verification."""
        if self.resume and self._cursor < len(self._history):
            payload = self._history[self._cursor]['evidence']['payload']
            if payload.get('command') == command:
                return dict(payload)
        return None

    def saved_confirmation(self, receipt):
        """Restore a saved co-signature only for its original unsigned receipt."""
        payload = self.stored_payload('confirm_state')
        if payload is None:
            return None
        intent = self._history[self._cursor]
        from protocol.receipts.client_protocol import ReceiptV2
        try:
            saved = ReceiptV2.from_hex(intent['evidence']['receipt'])
            current = ReceiptV2.from_hex(receipt.to_hex())
            saved.client_cosig = bytes(64)
            current.client_cosig = bytes(64)
            if saved.to_bytes() != current.to_bytes():
                self._block(intent, 'receipt_confirmation_unknown')
            if len(bytes.fromhex(payload['client_cosig'])) != 64:
                self._block(intent, 'receipt_confirmation_unknown')
        except (KeyError, TypeError, ValueError):
            self._block(intent, 'receipt_confirmation_unknown')
        return payload

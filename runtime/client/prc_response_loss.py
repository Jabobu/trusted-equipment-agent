"""Lab-only response-loss closure on the customer's one authenticated session.

Used by ``customer/live_session.py --prc-response-loss JOURNAL`` against a
coordinator that runs under ``lab_withhold_response`` (the controller ran the
command, the coordinator kept its answer from the TA). The customer then holds
nothing but its own signed intent, so it recovers through the documented
non-earning path, ``ManufacturingClient.abort_pending_prc`` with reason
EVIDENCE_UNAVAILABLE, which takes the command digest from the TA's protected
pending statement.

Rules:
* exactly one dispatch; only the lab's exact completed error counts as the
  loss. Any other error, timeout or EOF stops without aborting;
* the abort waits for the customer's explicit decision to stop waiting (the
  ``GIVE_UP_WAITING`` file in the journal), bounded by a timeout that also
  stops without aborting;
* the pending statement must be a fresh pre-report state (PENDING, zero report
  and proposal digests) before anything is signed;
* no request is repeated.
The journal keeps what was sent and received; it never holds keys.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import time

LAB_WITHHELD_ERROR = 'LAB: response withheld after possible dispatch; no retry'
GIVE_UP_FILE = 'GIVE_UP_WAITING'
PRC_PENDING = 3
ZERO32 = '00' * 32


def _write_new(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, 'O_NOFOLLOW', 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _json(value) -> bytes:
    return (json.dumps(value, sort_keys=True) + '\n').encode()


def create_journal(path) -> Path:
    """A new owner-only directory under an owner-only parent."""
    journal = Path(path)
    parent = journal.parent
    if not journal.is_absolute() or parent.resolve() != parent:
        raise ValueError('response-loss journal needs a canonical absolute parent')
    s = parent.stat()
    if s.st_uid != os.getuid() or not stat.S_ISDIR(s.st_mode) or s.st_mode & 0o077:
        raise ValueError('response-loss journal parent must be owner-only')
    journal.mkdir(mode=0o700, exist_ok=False)
    return journal


class _Guard:
    """Allows get_prc_pending once, then abort_pending_prc_receipt once, and
    journals both; refuses anything else."""
    def __init__(self, connection, journal: Path):
        self.connection, self.journal, self.phase = connection, journal, 0

    def request(self, payload, **kwargs):
        command = payload.get('command') if isinstance(payload, dict) else None
        if self.phase == 0 and command == 'get_prc_pending':
            self.phase = 1
            response = self.connection.request(payload, **kwargs)
            pending = response.get('pending') if type(response) is dict and response.get('ok') is True else None
            if type(pending) is not dict:
                raise RuntimeError(f'get_prc_pending failed: {response!r:.200}')
            _write_new(self.journal / 'pending.json', _json(pending))
            if (pending.get('status') != PRC_PENDING or pending.get('report_digest') != ZERO32
                    or pending.get('pending_receipt_hash') != ZERO32):
                raise RuntimeError('LAB: protected state is not a fresh pre-report pending state; no abort signed')
            return response
        if self.phase == 1 and command == 'abort_pending_prc_receipt':
            self.phase = 2
            _write_new(self.journal / 'abort-authorization.bin', bytes.fromhex(payload['abort_authorization_v1']))
            response = self.connection.request(payload, **kwargs)
            _write_new(self.journal / 'abort-response.json', _json(response))
            return response
        raise RuntimeError(f'LAB: unexpected request {command!r} in the response-loss abort')


def dispatch_expecting_loss(client, journal: Path, *, signed_intent: bytes, binding: bytes, runtime: bytes,
                            operation_index: int, request_timeout_seconds: float) -> None:
    """Send the one dispatch. Returns only on the lab's exact completed loss."""
    if client._job_id is None or client._pending_confirmation is not None or client._pending_prc_abort is not None:
        raise RuntimeError('response-loss dispatch needs an active job with nothing pending')
    if len(signed_intent) != 402 or not 0 < len(binding) <= 4096 or not 0 < len(runtime) <= 65536:
        raise ValueError('Invalid PRC intent or binding')
    request = {'command': 'prc_dispatch', 'signed_intent': signed_intent.hex(), 'binding': binding.hex(),
               'runtime': runtime.hex(), 'operation_index': operation_index}
    _write_new(journal / 'dispatch.json', _json(request))
    response = client._conn.request(request, timeout_seconds=request_timeout_seconds)
    _write_new(journal / 'dispatch-response.json', _json(response))
    if not (type(response) is dict and response.get('ok') is False and response.get('error') == LAB_WITHHELD_ERROR):
        raise RuntimeError(f'LAB: dispatch did not end in the lab response loss; no abort: {response!r:.300}')


def wait_for_give_up(journal: Path, *, timeout_seconds: float, poll_seconds: float = 2.0) -> None:
    deadline = time.monotonic() + timeout_seconds
    while not (journal / GIVE_UP_FILE).exists():
        if time.monotonic() > deadline:
            raise RuntimeError(f'LAB: no {GIVE_UP_FILE} after {timeout_seconds}s; leaving the operation pending')
        time.sleep(poll_seconds)


def reconnect(client, journal: Path, open_connection) -> None:
    """Lab only (``--prc-response-loss-reconnect``): drop the stream the loss came on
    and continue on a new, freshly authenticated one, as a customer whose connection
    died would. The coordinator reattaches the new connection to the open job
    (change request E6-3)."""
    old = client._conn
    try:
        old.close()
    finally:
        client._conn = open_connection()
    _write_new(journal / 'reconnected.json', _json({'reconnected': True, 'at_ns': time.time_ns()}))


def abort_after_loss(client, journal: Path):
    """The production non-earning abort (EVIDENCE_UNAVAILABLE) on the client's current stream."""
    original = client._conn
    guard = _Guard(original, journal)
    client._conn = guard
    try:
        terminal = client.abort_pending_prc(evidence_rejected=False)
    finally:
        client._conn = original
    if guard.phase != 2:
        raise RuntimeError('LAB: incomplete response-loss abort')
    _write_new(journal / 'verified-terminal.bin', terminal.to_bytes())
    return terminal

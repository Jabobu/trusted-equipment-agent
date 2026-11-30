"""Explicit role-owned PRC negative-test recording on one existing session.

This module does not open connections, dispatch work, or decide to abort. It
records only the exact selected request and response values around the caller's
existing authenticated connection. A write failure stops the call before send
or stops the workflow after a response; this wrapper never retries.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat

from protocol.opening.coordinator_auth import SCOPE_STATE_READ, SCOPE_WORK_ABORT


def fault_scopes(existing: list[str]) -> list[str]:
    result = list(existing)
    for scope in (SCOPE_STATE_READ, SCOPE_WORK_ABORT):
        if scope not in result:
            result.append(scope)
    return result


def _durable_new(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, 'O_NOFOLLOW', 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _json_bytes(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


class PrcFaultRecorder:
    """Intercept selected calls without changing the underlying connection.

    Retains original authorization/receipt/ack byte fields, not a claim about
    verbatim TLS framing. Its output lives inside the primary private run.
    """
    def __init__(self, connection, primary_output: Path):
        self._connection = connection
        self._primary = Path(primary_output)
        self._dir = self._primary / 'non-earning-evidence'
        self._seen: set[str] = set()
        self.last_dispatch_response = None
        self.expected_pending = None

    def _ensure_dir(self):
        p = self._primary
        value = p.lstat()
        if (not stat.S_ISDIR(value.st_mode) or stat.S_ISLNK(value.st_mode)
                or value.st_uid != os.getuid() or stat.S_IMODE(value.st_mode) != 0o700
                or p.resolve() != p.absolute()):
            raise ValueError('primary evidence directory must be owner-only and non-symlink')
        if not self._dir.exists():
            self._dir.mkdir(mode=0o700)
            fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | getattr(os, 'O_NOFOLLOW', 0))
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        value = self._dir.lstat()
        if (not stat.S_ISDIR(value.st_mode) or stat.S_ISLNK(value.st_mode)
                or value.st_uid != os.getuid() or stat.S_IMODE(value.st_mode) != 0o700):
            raise ValueError('fault evidence directory is unsafe')

    def save(self, name: str, data: bytes):
        if not name or '/' in name or name in ('.', '..'):
            raise ValueError('invalid evidence name')
        self._ensure_dir()
        _durable_new(self._dir / name, data)

    def bind_authenticated_evidence(self, response):
        """Bind the subsequent pending statement to independently checked bytes."""
        from protocol.receipts.client_protocol import ReceiptV2, receipt_v2_full_hash
        receipt = response['receipt']
        self.expected_pending = {
            'command_digest': hashlib.sha256(bytes.fromhex(response['command'])).hexdigest(),
            'report_digest': hashlib.sha256(bytes.fromhex(response['report'])).hexdigest(),
            'pending_receipt_hash': (receipt_v2_full_hash(ReceiptV2.from_hex(receipt)).hex()
                                     if receipt else bytes(32).hex()),
        }

    def request(self, payload, *args, **kwargs):
        command = payload.get('command') if isinstance(payload, dict) else None
        tracked = command in {'prc_dispatch', 'get_prc_pending', 'abort_pending_prc_receipt'}
        if not tracked:
            return self._connection.request(payload, *args, **kwargs)
        if command in self._seen:
            raise RuntimeError('fault capture refuses a repeated protected request')
        self._seen.add(command)
        self.save(command + '.request.json', _json_bytes(payload))
        if command == 'abort_pending_prc_receipt':
            self.save('abort-authorization.bin', bytes.fromhex(payload['abort_authorization_v1']))
        response = self._connection.request(payload, *args, **kwargs)
        self.save(command + '.response.json', _json_bytes(response))
        if command == 'prc_dispatch':
            self.last_dispatch_response = response
            if response.get('receipt'):
                self.save('pending-proposal.bin', bytes.fromhex(response['receipt']))
        elif command == 'get_prc_pending' and response.get('ok'):
            self.save('pending-statement.json', _json_bytes(response['pending']))
            if self.expected_pending is None or any(response['pending'].get(k) != v for k, v in self.expected_pending.items()):
                raise RuntimeError('pending state does not match independently verified evidence')
        elif command == 'abort_pending_prc_receipt' and response.get('ok'):
            self.save('terminal-receipt.bin', bytes.fromhex(response['terminal_receipt']))
            self.save('abort-acknowledgement.bin', bytes.fromhex(response['q9_abort_ack_v1']))
        return response

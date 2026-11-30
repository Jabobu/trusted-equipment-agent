"""Read coordinator-owned evidence through the control socket."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .control import CoordinatorControlError


class CoordinatorEvidence:
    def __init__(self, coordinator):
        self.coordinator = coordinator

    def query(self, lease_id):
        reply = self.coordinator.request({'op': 'evidence', 'lease_id': lease_id})
        if not reply['ok']:
            error = reply['error']
            raise CoordinatorControlError(f"{error['code']}: {error['message']}")
        return reply['result']

    def activation(self, lease_id):
        return self.query(lease_id)['activation']

    def receipts(self, lease_id, evidence=None):
        evidence = self.query(lease_id) if evidence is None else evidence
        return b''.join((json.dumps(row) + '\n').encode() for row in evidence['receipt_events'])

    def verified_receipt_path(self, lease_id, evidence=None):
        evidence = self.query(lease_id) if evidence is None else evidence
        path = Path(evidence['receipt_path'])
        if hashlib.sha256(path.read_bytes()).hexdigest() != evidence['receipt_sha256']:
            raise OSError('receipt file digest mismatch; retry evidence read')
        return path

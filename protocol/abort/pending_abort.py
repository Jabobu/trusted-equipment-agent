# SPDX-License-Identifier: BSD-2-Clause
"""Canonical pending-abort authorization and ack byte helpers.

The wire names (magic bytes, signing domains) keep their original Q9 spelling:
the integrated TA checks the same bytes in prc_lease_session.c.
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from protocol.receipts.client_protocol import (
    HASH_SIZE,
    PUBKEY_SIZE,
    RECEIPT_V2_SIZE,
    SIG_SIZE,
    VERDICT_ACCEPT,
    ReceiptV2,
    receipt_v2_full_hash,
)


MAGIC_Q9_ABORT_AUTH_V1 = b"MFGQ9AB1"
MAGIC_Q9_ABORT_ACK_V1 = b"MFGQ9AK1"
DOMAIN_Q9_PENDING_ABORT_V1_CLIENT_SIG = (
    b"DOMAIN_Q9_PENDING_ABORT_V1_CLIENT_SIG"
)
DOMAIN_Q9_PENDING_ABORT_ACK_V1_TA_SIG = (
    b"DOMAIN_Q9_PENDING_ABORT_ACK_V1_TA_SIG"
)

Q9_ABORT_AUTH_VERSION = 1
Q9_ABORT_AUTH_SIGNED_SIZE = 356
Q9_ABORT_AUTH_SIZE = Q9_ABORT_AUTH_SIGNED_SIZE + SIG_SIZE
Q9_ABORT_AUTH_RESERVED_SIZE = 3
Q9_ABORT_ACK_VERSION = 1
Q9_ABORT_ACK_SIGNED_SIZE = 256
Q9_ABORT_ACK_SIZE = Q9_ABORT_ACK_SIGNED_SIZE + SIG_SIZE

Q9_ABORT_REASON_CLIENT_EVIDENCE_REJECTED = 1
Q9_ABORT_REASON_EVIDENCE_UNAVAILABLE = 2
Q9_ABORT_REASON_NAMES = {
    Q9_ABORT_REASON_CLIENT_EVIDENCE_REJECTED: "CLIENT_EVIDENCE_REJECTED",
    Q9_ABORT_REASON_EVIDENCE_UNAVAILABLE: "EVIDENCE_UNAVAILABLE",
}
_ALLOWED_REASONS = frozenset(Q9_ABORT_REASON_NAMES)

_AUTH_STRUCT = struct.Struct("<8sHHI32s32sIB3s32s32s32s32s32s32s32sQI32s")
_ACK_STRUCT = struct.Struct("<8sHHI32s32sII32s32s32s32s32sQ")

assert _AUTH_STRUCT.size == Q9_ABORT_AUTH_SIGNED_SIZE
assert _ACK_STRUCT.size == Q9_ABORT_ACK_SIGNED_SIZE


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def canonical_json_hash(value: Mapping[str, Any] | None) -> bytes:
    """Hash optional diagnostic JSON with a stable compact encoding."""
    if value is None:
        return b"\x00" * HASH_SIZE
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return sha256(encoded)


def q9_abort_authorization_prehash(signed_body: bytes) -> bytes:
    if len(signed_body) != Q9_ABORT_AUTH_SIGNED_SIZE:
        raise ValueError(
            "q9 abort authorization signed body must be "
            f"{Q9_ABORT_AUTH_SIGNED_SIZE} bytes"
        )
    return sha256(DOMAIN_Q9_PENDING_ABORT_V1_CLIENT_SIG + signed_body)


def q9_abort_ack_prehash(signed_body: bytes) -> bytes:
    if len(signed_body) != Q9_ABORT_ACK_SIGNED_SIZE:
        raise ValueError(
            f"q9 abort ack signed body must be {Q9_ABORT_ACK_SIGNED_SIZE} bytes"
        )
    return sha256(DOMAIN_Q9_PENDING_ABORT_ACK_V1_TA_SIG + signed_body)


def _bytes(label: str, value: bytes, expected_len: int) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError(f"{label} must be bytes")
    if len(value) != expected_len:
        raise ValueError(f"{label} must be {expected_len} bytes, got {len(value)}")
    return value


def _u32(label: str, value: int) -> int:
    if not isinstance(value, int):
        raise TypeError(f"{label} must be an int")
    if value < 0 or value >= (1 << 32):
        raise ValueError(f"{label} must fit uint32, got {value}")
    return value


def _u64(label: str, value: int) -> int:
    if not isinstance(value, int):
        raise TypeError(f"{label} must be an int")
    if value < 0 or value >= (1 << 64):
        raise ValueError(f"{label} must fit uint64, got {value}")
    return value


def _require_reason(value: int) -> int:
    reason = _u32("reason_code", value)
    if reason not in _ALLOWED_REASONS:
        raise ValueError(f"unsupported q9 abort reason_code {reason}")
    return reason


@dataclass(frozen=True)
class Q9AbortPendingAuthorizationV1:
    job_id: bytes
    origin_hash: bytes
    pending_sequence: int
    pending_verdict: int
    previous_confirmed_receipt_hash: bytes
    pending_command_digest: bytes
    pending_sensor_digest: bytes
    pending_receipt_hash: bytes
    evidence_artifact_hash: bytes
    verifier_diagnostic_hash: bytes
    client_nonce: bytes
    not_after_ms_since_job_start: int
    reason_code: int
    client_auth_pubkey_hash: bytes
    client_signature: bytes
    flags: int = 0

    def signed_body(self) -> bytes:
        if self.pending_sequence == 0:
            raise ValueError("pending_sequence must be nonzero")
        if self.pending_verdict != VERDICT_ACCEPT:
            raise ValueError("pending_verdict must be ACCEPT")
        flags = _u32("flags", self.flags)
        if flags > 0xFFFF:
            raise ValueError("flags must fit uint16")
        return _AUTH_STRUCT.pack(
            MAGIC_Q9_ABORT_AUTH_V1,
            Q9_ABORT_AUTH_VERSION,
            flags,
            Q9_ABORT_AUTH_SIGNED_SIZE,
            _bytes("job_id", self.job_id, HASH_SIZE),
            _bytes("origin_hash", self.origin_hash, HASH_SIZE),
            _u32("pending_sequence", self.pending_sequence),
            self.pending_verdict,
            b"\x00" * Q9_ABORT_AUTH_RESERVED_SIZE,
            _bytes(
                "previous_confirmed_receipt_hash",
                self.previous_confirmed_receipt_hash,
                HASH_SIZE,
            ),
            _bytes("pending_command_digest", self.pending_command_digest, HASH_SIZE),
            _bytes("pending_sensor_digest", self.pending_sensor_digest, HASH_SIZE),
            _bytes("pending_receipt_hash", self.pending_receipt_hash, HASH_SIZE),
            _bytes("evidence_artifact_hash", self.evidence_artifact_hash, HASH_SIZE),
            _bytes(
                "verifier_diagnostic_hash",
                self.verifier_diagnostic_hash,
                HASH_SIZE,
            ),
            _bytes("client_nonce", self.client_nonce, HASH_SIZE),
            _u64(
                "not_after_ms_since_job_start",
                self.not_after_ms_since_job_start,
            ),
            _require_reason(self.reason_code),
            _bytes("client_auth_pubkey_hash", self.client_auth_pubkey_hash, HASH_SIZE),
        )

    def prehash(self) -> bytes:
        return q9_abort_authorization_prehash(self.signed_body())

    def to_bytes(self) -> bytes:
        return self.signed_body() + _bytes(
            "client_signature",
            self.client_signature,
            SIG_SIZE,
        )

    def hash(self) -> bytes:
        return sha256(self.to_bytes())

    @classmethod
    def from_bytes(cls, data: bytes) -> "Q9AbortPendingAuthorizationV1":
        if len(data) != Q9_ABORT_AUTH_SIZE:
            raise ValueError(
                f"Q9AbortPendingAuthorizationV1 must be {Q9_ABORT_AUTH_SIZE} "
                f"bytes, got {len(data)}"
            )
        fields = _AUTH_STRUCT.unpack(data[:Q9_ABORT_AUTH_SIGNED_SIZE])
        (
            magic,
            version,
            flags,
            body_len,
            job_id,
            origin_hash,
            pending_sequence,
            pending_verdict,
            reserved,
            previous_confirmed_receipt_hash,
            pending_command_digest,
            pending_sensor_digest,
            pending_receipt_hash,
            evidence_artifact_hash,
            verifier_diagnostic_hash,
            client_nonce,
            not_after_ms_since_job_start,
            reason_code,
            client_auth_pubkey_hash,
        ) = fields
        if magic != MAGIC_Q9_ABORT_AUTH_V1:
            raise ValueError("bad q9 abort authorization magic")
        if version != Q9_ABORT_AUTH_VERSION:
            raise ValueError("unsupported q9 abort authorization version")
        if flags != 0:
            raise ValueError("q9 abort authorization flags must be zero")
        if body_len != Q9_ABORT_AUTH_SIGNED_SIZE:
            raise ValueError("q9 abort authorization body_len mismatch")
        if reserved != b"\x00" * Q9_ABORT_AUTH_RESERVED_SIZE:
            raise ValueError("q9 abort authorization reserved bytes must be zero")
        if pending_sequence == 0:
            raise ValueError("pending_sequence must be nonzero")
        if pending_verdict != VERDICT_ACCEPT:
            raise ValueError("pending_verdict must be ACCEPT")
        reason_code = _require_reason(reason_code)
        return cls(
            job_id=job_id,
            origin_hash=origin_hash,
            pending_sequence=pending_sequence,
            pending_verdict=pending_verdict,
            previous_confirmed_receipt_hash=previous_confirmed_receipt_hash,
            pending_command_digest=pending_command_digest,
            pending_sensor_digest=pending_sensor_digest,
            pending_receipt_hash=pending_receipt_hash,
            evidence_artifact_hash=evidence_artifact_hash,
            verifier_diagnostic_hash=verifier_diagnostic_hash,
            client_nonce=client_nonce,
            not_after_ms_since_job_start=not_after_ms_since_job_start,
            reason_code=reason_code,
            client_auth_pubkey_hash=client_auth_pubkey_hash,
            client_signature=data[Q9_ABORT_AUTH_SIGNED_SIZE:],
            flags=flags,
        )

    @classmethod
    def from_pending_receipt(
        cls,
        receipt: ReceiptV2,
        *,
        previous_confirmed_receipt_hash: bytes,
        client_auth_pubkey: bytes,
        signer: Callable[[bytes], bytes],
        evidence_artifact_hash: bytes | None = None,
        verifier_diagnostic_hash: bytes | None = None,
        client_nonce: bytes | None = None,
        not_after_ms_since_job_start: int = 0,
        reason_code: int = Q9_ABORT_REASON_CLIENT_EVIDENCE_REJECTED,
    ) -> "Q9AbortPendingAuthorizationV1":
        _bytes("previous_confirmed_receipt_hash", previous_confirmed_receipt_hash, HASH_SIZE)
        _bytes("client_auth_pubkey", client_auth_pubkey, PUBKEY_SIZE)
        unsigned = cls(
            job_id=receipt.job_id,
            origin_hash=receipt.origin_hash,
            pending_sequence=receipt.sequence,
            pending_verdict=receipt.policy_verdict,
            previous_confirmed_receipt_hash=previous_confirmed_receipt_hash,
            pending_command_digest=receipt.command_digest,
            pending_sensor_digest=receipt.sensor_digest,
            pending_receipt_hash=receipt_v2_full_hash(receipt),
            evidence_artifact_hash=(
                b"\x00" * HASH_SIZE
                if evidence_artifact_hash is None
                else _bytes("evidence_artifact_hash", evidence_artifact_hash, HASH_SIZE)
            ),
            verifier_diagnostic_hash=(
                b"\x00" * HASH_SIZE
                if verifier_diagnostic_hash is None
                else _bytes(
                    "verifier_diagnostic_hash",
                    verifier_diagnostic_hash,
                    HASH_SIZE,
                )
            ),
            client_nonce=(
                b"\x00" * HASH_SIZE
                if client_nonce is None
                else _bytes("client_nonce", client_nonce, HASH_SIZE)
            ),
            not_after_ms_since_job_start=not_after_ms_since_job_start,
            reason_code=reason_code,
            client_auth_pubkey_hash=sha256(client_auth_pubkey),
            client_signature=b"\x00" * SIG_SIZE,
        )
        signature = signer(unsigned.prehash())
        return cls(
            **{
                **unsigned.__dict__,
                "client_signature": _bytes("client_signature", signature, SIG_SIZE),
            }
        )


@dataclass(frozen=True)
class Q9AbortPendingAckV1:
    job_id: bytes
    origin_hash: bytes
    abandoned_sequence: int
    reason_code: int
    pending_receipt_hash: bytes
    terminal_receipt_hash: bytes
    previous_confirmed_receipt_hash: bytes
    abort_authorization_hash: bytes
    verifier_diagnostic_hash: bytes
    elapsed_ms_since_job_start: int
    ta_signature: bytes
    flags: int = 0

    def signed_body(self) -> bytes:
        flags = _u32("flags", self.flags)
        if flags > 0xFFFF:
            raise ValueError("flags must fit uint16")
        if self.abandoned_sequence == 0:
            raise ValueError("abandoned_sequence must be nonzero")
        return _ACK_STRUCT.pack(
            MAGIC_Q9_ABORT_ACK_V1,
            Q9_ABORT_ACK_VERSION,
            flags,
            Q9_ABORT_ACK_SIGNED_SIZE,
            _bytes("job_id", self.job_id, HASH_SIZE),
            _bytes("origin_hash", self.origin_hash, HASH_SIZE),
            _u32("abandoned_sequence", self.abandoned_sequence),
            _require_reason(self.reason_code),
            _bytes("pending_receipt_hash", self.pending_receipt_hash, HASH_SIZE),
            _bytes("terminal_receipt_hash", self.terminal_receipt_hash, HASH_SIZE),
            _bytes(
                "previous_confirmed_receipt_hash",
                self.previous_confirmed_receipt_hash,
                HASH_SIZE,
            ),
            _bytes("abort_authorization_hash", self.abort_authorization_hash, HASH_SIZE),
            _bytes(
                "verifier_diagnostic_hash",
                self.verifier_diagnostic_hash,
                HASH_SIZE,
            ),
            _u64("elapsed_ms_since_job_start", self.elapsed_ms_since_job_start),
        )

    def prehash(self) -> bytes:
        return q9_abort_ack_prehash(self.signed_body())

    def to_bytes(self) -> bytes:
        return self.signed_body() + _bytes(
            "ta_signature",
            self.ta_signature,
            SIG_SIZE,
        )

    def hash(self) -> bytes:
        return sha256(self.to_bytes())

    @classmethod
    def from_bytes(cls, data: bytes) -> "Q9AbortPendingAckV1":
        if len(data) != Q9_ABORT_ACK_SIZE:
            raise ValueError(
                f"Q9AbortPendingAckV1 must be {Q9_ABORT_ACK_SIZE} bytes, got {len(data)}"
            )
        fields = _ACK_STRUCT.unpack(data[:Q9_ABORT_ACK_SIGNED_SIZE])
        (
            magic,
            version,
            flags,
            body_len,
            job_id,
            origin_hash,
            abandoned_sequence,
            reason_code,
            pending_receipt_hash,
            terminal_receipt_hash,
            previous_confirmed_receipt_hash,
            abort_authorization_hash,
            verifier_diagnostic_hash,
            elapsed_ms_since_job_start,
        ) = fields
        if magic != MAGIC_Q9_ABORT_ACK_V1:
            raise ValueError("bad q9 abort ack magic")
        if version != Q9_ABORT_ACK_VERSION:
            raise ValueError("unsupported q9 abort ack version")
        if flags != 0:
            raise ValueError("q9 abort ack flags must be zero")
        if body_len != Q9_ABORT_ACK_SIGNED_SIZE:
            raise ValueError("q9 abort ack body_len mismatch")
        if abandoned_sequence == 0:
            raise ValueError("abandoned_sequence must be nonzero")
        reason_code = _require_reason(reason_code)
        return cls(
            job_id=job_id,
            origin_hash=origin_hash,
            abandoned_sequence=abandoned_sequence,
            reason_code=reason_code,
            pending_receipt_hash=pending_receipt_hash,
            terminal_receipt_hash=terminal_receipt_hash,
            previous_confirmed_receipt_hash=previous_confirmed_receipt_hash,
            abort_authorization_hash=abort_authorization_hash,
            verifier_diagnostic_hash=verifier_diagnostic_hash,
            elapsed_ms_since_job_start=elapsed_ms_since_job_start,
            ta_signature=data[Q9_ABORT_ACK_SIGNED_SIZE:],
            flags=flags,
        )

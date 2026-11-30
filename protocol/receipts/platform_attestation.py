"""Strict PlatformAttestationV1 parser and verifier."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ecdsa import BadSignatureError, NIST256p, VerifyingKey
from ecdsa.util import sigdecode_string

TRANSCRIPT_DOMAIN = b"MFG_PLATFORM_ATTESTATION_V1"
ATTESTATION_KEY_DOMAIN = b"MFG_ATTESTATION_KEY_V1"
LEASE_EXECUTION_TA_UUID = bytes.fromhex("877663a7e7d84e3d82f90c1b078f3075")
TRANSCRIPT_SIZE = 308
EVIDENCE_SIZE = 442
ALGORITHM_P256_SHA256 = 0x0002
PURPOSE_ENROLLMENT = 1
PURPOSE_REGISTRATION = 2
PURPOSE_OPENING = 3

_P256_ORDER = NIST256p.order
_P256_HALF_ORDER = _P256_ORDER // 2


class PlatformAttestationError(ValueError):
    """Raised when atomic platform evidence is malformed or invalid."""


@dataclass(frozen=True)
class PlatformAttestationEvidence:
    purpose: int
    challenge: bytes
    device_id: bytes
    attestation_key_id: bytes
    receipt_public_key: bytes
    ta_uuid: bytes
    ta_shdr_measurement: bytes
    ta_runtime_measurement: bytes
    tee_runtime_measurement: bytes
    attestation_public_key: bytes
    signature: bytes
    transcript: bytes
    evidence: bytes

    @property
    def transcript_hash(self) -> bytes:
        return hashlib.sha256(self.transcript).digest()

    @property
    def evidence_hash(self) -> bytes:
        return hashlib.sha256(self.evidence).digest()

    @classmethod
    def from_bytes(cls, evidence: bytes) -> PlatformAttestationEvidence:
        if len(evidence) != EVIDENCE_SIZE:
            raise PlatformAttestationError(
                f"platform evidence must be {EVIDENCE_SIZE} bytes"
            )
        transcript = bytes(evidence[:TRANSCRIPT_SIZE])
        if transcript[:27] != TRANSCRIPT_DOMAIN:
            raise PlatformAttestationError("platform-attestation domain mismatch")
        if int.from_bytes(transcript[27:29], "big") != 1:
            raise PlatformAttestationError("platform-attestation version mismatch")
        if int.from_bytes(transcript[29:33], "big") != TRANSCRIPT_SIZE:
            raise PlatformAttestationError("platform-attestation length mismatch")
        purpose = transcript[33]
        if purpose not in (PURPOSE_ENROLLMENT, PURPOSE_REGISTRATION, PURPOSE_OPENING):
            raise PlatformAttestationError("platform-attestation purpose unsupported")
        if transcript[34:36] != b"\x00\x00":
            raise PlatformAttestationError("platform-attestation reserved bytes nonzero")
        if transcript[196:212] != LEASE_EXECUTION_TA_UUID:
            raise PlatformAttestationError("Lease Execution TA UUID mismatch")
        if int.from_bytes(evidence[308:310], "big") != ALGORITHM_P256_SHA256:
            raise PlatformAttestationError("platform-attestation algorithm mismatch")
        if int.from_bytes(evidence[310:312], "big") != 64:
            raise PlatformAttestationError("platform-attestation key length mismatch")
        if int.from_bytes(evidence[376:378], "big") != 64:
            raise PlatformAttestationError("platform-attestation signature length mismatch")
        receipt_public_key = bytes(transcript[132:196])
        attestation_public_key = bytes(evidence[312:376])
        _parse_public_key(receipt_public_key, "receipt public key")
        verifying_key = _parse_public_key(
            attestation_public_key, "attestation public key"
        )
        signature = bytes(evidence[378:442])
        _require_low_s(signature)
        attestation_key_id = bytes(transcript[100:132])
        if attestation_key_id != compute_attestation_key_id(attestation_public_key):
            raise PlatformAttestationError("platform-attestation key ID mismatch")
        try:
            verifying_key.verify_digest(
                signature,
                hashlib.sha256(transcript).digest(),
                sigdecode=sigdecode_string,
            )
        except BadSignatureError as exc:
            raise PlatformAttestationError(
                "platform-attestation P-256 signature verification failed"
            ) from exc
        return cls(
            purpose=purpose,
            challenge=bytes(transcript[36:68]),
            device_id=bytes(transcript[68:100]),
            attestation_key_id=attestation_key_id,
            receipt_public_key=receipt_public_key,
            ta_uuid=bytes(transcript[196:212]),
            ta_shdr_measurement=bytes(transcript[212:244]),
            ta_runtime_measurement=bytes(transcript[244:276]),
            tee_runtime_measurement=bytes(transcript[276:308]),
            attestation_public_key=attestation_public_key,
            signature=signature,
            transcript=transcript,
            evidence=bytes(evidence),
        )

    @classmethod
    def from_hex(cls, evidence_hex: str) -> PlatformAttestationEvidence:
        try:
            evidence = bytes.fromhex(evidence_hex)
        except ValueError as exc:
            raise PlatformAttestationError("platform evidence is not hex") from exc
        return cls.from_bytes(evidence)


def compute_attestation_key_id(attestation_public_key: bytes) -> bytes:
    _parse_public_key(attestation_public_key, "attestation public key")
    return hashlib.sha256(
        ATTESTATION_KEY_DOMAIN
        + ALGORITHM_P256_SHA256.to_bytes(2, "big")
        + len(attestation_public_key).to_bytes(2, "big")
        + attestation_public_key
    ).digest()


def verify_platform_attestation(
    evidence: PlatformAttestationEvidence,
    *,
    expected_purpose: int,
    expected_challenge: bytes,
    expected_device_id: bytes | None = None,
    expected_attestation_key_id: bytes | None = None,
) -> None:
    if expected_purpose not in (
        PURPOSE_ENROLLMENT,
        PURPOSE_REGISTRATION,
        PURPOSE_OPENING,
    ):
        raise PlatformAttestationError("expected purpose is unsupported")
    if len(expected_challenge) != 32:
        raise PlatformAttestationError("expected challenge must be 32 bytes")
    if evidence.purpose != expected_purpose:
        raise PlatformAttestationError("platform-attestation purpose mismatch")
    if evidence.challenge != expected_challenge:
        raise PlatformAttestationError("platform-attestation challenge mismatch")
    if expected_device_id is not None and evidence.device_id != expected_device_id:
        raise PlatformAttestationError("platform-attestation device ID mismatch")
    if (expected_attestation_key_id is not None and
            evidence.attestation_key_id != expected_attestation_key_id):
        raise PlatformAttestationError("platform-attestation key ID mismatch")


def _parse_public_key(value: bytes, label: str) -> VerifyingKey:
    if len(value) != 64:
        raise PlatformAttestationError(f"{label} must be 64 bytes")
    try:
        return VerifyingKey.from_string(value, curve=NIST256p)
    except Exception as exc:
        raise PlatformAttestationError(f"{label} is not a valid P-256 point") from exc


def _require_low_s(signature: bytes) -> None:
    if len(signature) != 64:
        raise PlatformAttestationError("platform signature must be 64 bytes")
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not (1 <= r < _P256_ORDER and 1 <= s <= _P256_HALF_ORDER):
        raise PlatformAttestationError("platform signature must be canonical low-s")

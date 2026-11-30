"""Canonical Task 23B.2 opening request and authorization encodings."""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

from protocol.setup.signing import (
    sign_digest_hex,
    verify_digest_signature_hex,
)
from protocol.receipts.client_protocol import BN254_FIELD_MODULUS
from protocol.receipts.platform_attestation import _parse_public_key, _require_low_s

OPENING_REQUEST_DOMAIN = b"MFG_OPENING_REQUEST_V1"
OPENING_REQUEST_SIZE = 256
OPENING_AUTHORIZATION_DOMAIN = b"MFG_OPENING_AUTHORIZATION_V1"
OPENING_AUTHORIZATION_SIZE = 356


class AtomicOpeningError(ValueError):
    """Raised for malformed or inconsistent atomic opening artifacts."""


@dataclass(frozen=True)
class OpeningRequestV1:
    deal_id: bytes
    chain_context: bytes
    registry_address: bytes
    registry_root: bytes
    registered_cell_leaf: bytes
    client_authorization_public_key: bytes
    encoded: bytes

    @property
    def request_hash(self) -> bytes:
        return hashlib.sha256(self.encoded).digest()


@dataclass(frozen=True)
class OpeningAuthorizationV1:
    deal_id: bytes
    registry_root: bytes
    admission_profile_commitment: bytes
    device_binding_commitment: bytes
    cell_commitment: bytes
    availability_epoch_snapshot: bytes
    session_receipt_key_hash: bytes
    opening_request_hash: bytes
    opening_statement_hash: bytes
    platform_evidence_hash: bytes
    encoded: bytes

    @property
    def digest(self) -> bytes:
        return hashlib.sha256(self.encoded).digest()


def sample_deal_id() -> bytes:
    while True:
        candidate = secrets.token_bytes(32)
        value = int.from_bytes(candidate, "big")
        if 0 < value < BN254_FIELD_MODULUS:
            return candidate


def build_opening_request_v1(
    *,
    deal_id: bytes,
    chain_context: bytes,
    registry_address: bytes,
    registry_root: bytes,
    registered_cell_leaf: bytes,
    client_authorization_public_key: bytes,
) -> bytes:
    fields = [deal_id, chain_context, registry_address, registry_root, registered_cell_leaf]
    for index, value in enumerate(fields):
        _field(value, f"opening request field {index}")
    if int.from_bytes(deal_id, "big") == 0:
        raise AtomicOpeningError("opening request deal ID is zero")
    _parse_public_key(client_authorization_public_key, "client authorization key")
    encoded = bytearray(OPENING_REQUEST_SIZE)
    encoded[:22] = OPENING_REQUEST_DOMAIN
    encoded[22:24] = (1).to_bytes(2, "big")
    encoded[24:28] = OPENING_REQUEST_SIZE.to_bytes(4, "big")
    for index, value in enumerate(fields):
        encoded[32 + index * 32:64 + index * 32] = value
    encoded[192:256] = client_authorization_public_key
    return bytes(encoded)


def parse_opening_request_v1(encoded: bytes) -> OpeningRequestV1:
    if len(encoded) != OPENING_REQUEST_SIZE:
        raise AtomicOpeningError("OpeningRequestV1 must be 256 bytes")
    if encoded[:22] != OPENING_REQUEST_DOMAIN:
        raise AtomicOpeningError("OpeningRequestV1 domain mismatch")
    if int.from_bytes(encoded[22:24], "big") != 1:
        raise AtomicOpeningError("OpeningRequestV1 version mismatch")
    if int.from_bytes(encoded[24:28], "big") != OPENING_REQUEST_SIZE:
        raise AtomicOpeningError("OpeningRequestV1 length mismatch")
    if encoded[28:32] != b"\x00" * 4:
        raise AtomicOpeningError("OpeningRequestV1 reserved bytes nonzero")
    fields = [bytes(encoded[offset:offset + 32]) for offset in range(32, 192, 32)]
    for index, value in enumerate(fields):
        _field(value, f"opening request field {index}")
    if int.from_bytes(fields[0], "big") == 0:
        raise AtomicOpeningError("opening request deal ID is zero")
    client_key = bytes(encoded[192:256])
    _parse_public_key(client_key, "client authorization key")
    return OpeningRequestV1(*fields, client_key, bytes(encoded))


def build_opening_authorization_v1(
    *,
    deal_id: bytes,
    registry_root: bytes,
    admission_profile_commitment: bytes,
    device_binding_commitment: bytes,
    cell_commitment: bytes,
    availability_epoch_snapshot: bytes,
    session_receipt_key_hash: bytes,
    opening_request_hash: bytes,
    opening_statement_hash: bytes,
    platform_evidence_hash: bytes,
) -> bytes:
    fields = [
        deal_id,
        registry_root,
        admission_profile_commitment,
        device_binding_commitment,
        cell_commitment,
        availability_epoch_snapshot,
    ]
    for index, value in enumerate(fields):
        _field(value, f"opening authorization field {index}")
    if int.from_bytes(deal_id, "big") == 0:
        raise AtomicOpeningError("opening authorization deal ID is zero")
    hashes = [
        session_receipt_key_hash,
        opening_request_hash,
        opening_statement_hash,
        platform_evidence_hash,
    ]
    if any(len(value) != 32 for value in hashes):
        raise AtomicOpeningError("opening authorization hashes must be 32 bytes")
    encoded = bytearray(OPENING_AUTHORIZATION_SIZE)
    encoded[:28] = OPENING_AUTHORIZATION_DOMAIN
    encoded[28:30] = (1).to_bytes(2, "big")
    encoded[30:34] = OPENING_AUTHORIZATION_SIZE.to_bytes(4, "big")
    for index, value in enumerate(fields):
        encoded[36 + index * 32:68 + index * 32] = value
    for index, value in enumerate(hashes):
        encoded[228 + index * 32:260 + index * 32] = value
    return bytes(encoded)


def parse_opening_authorization_v1(encoded: bytes) -> OpeningAuthorizationV1:
    if len(encoded) != OPENING_AUTHORIZATION_SIZE:
        raise AtomicOpeningError("OpeningAuthorizationV1 must be 356 bytes")
    if encoded[:28] != OPENING_AUTHORIZATION_DOMAIN:
        raise AtomicOpeningError("OpeningAuthorizationV1 domain mismatch")
    if int.from_bytes(encoded[28:30], "big") != 1:
        raise AtomicOpeningError("OpeningAuthorizationV1 version mismatch")
    if int.from_bytes(encoded[30:34], "big") != OPENING_AUTHORIZATION_SIZE:
        raise AtomicOpeningError("OpeningAuthorizationV1 length mismatch")
    if encoded[34:36] != b"\x00\x00":
        raise AtomicOpeningError("OpeningAuthorizationV1 reserved bytes nonzero")
    fields = [bytes(encoded[offset:offset + 32]) for offset in range(36, 228, 32)]
    for index, value in enumerate(fields):
        _field(value, f"opening authorization field {index}")
    if int.from_bytes(fields[0], "big") == 0:
        raise AtomicOpeningError("opening authorization deal ID is zero")
    hashes = [bytes(encoded[offset:offset + 32]) for offset in range(228, 356, 32)]
    return OpeningAuthorizationV1(*fields, *hashes, bytes(encoded))


def sign_opening_authorization_v1(encoded: bytes, private_key_hex: str) -> str:
    parsed = parse_opening_authorization_v1(encoded)
    return sign_digest_hex(private_key_hex, parsed.digest)


def verify_opening_authorization_v1(
    encoded: bytes,
    signature: bytes,
    request: OpeningRequestV1,
) -> OpeningAuthorizationV1:
    parsed = parse_opening_authorization_v1(encoded)
    _require_low_s(signature)
    if parsed.deal_id != request.deal_id or parsed.registry_root != request.registry_root:
        raise AtomicOpeningError("opening authorization does not match request")
    if parsed.opening_request_hash != request.request_hash:
        raise AtomicOpeningError("opening authorization request hash mismatch")
    if not verify_digest_signature_hex(
        request.client_authorization_public_key.hex(),
        signature.hex(),
        parsed.digest,
    ):
        raise AtomicOpeningError("opening authorization signature invalid")
    return parsed


def _field(value: bytes, label: str) -> bytes:
    if len(value) != 32 or int.from_bytes(value, "big") >= BN254_FIELD_MODULUS:
        raise AtomicOpeningError(f"{label} is not a canonical BN254 field")
    return value

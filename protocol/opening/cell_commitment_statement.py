"""Canonical public verifier for TA-owned cell commitment statements."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from protocol.setup.signing import verify_digest_signature_hex

BN254_FIELD_MODULUS = (
    21888242871839275222246405745257275088548364400416034343698204186575808495617
)

STATEMENT_DOMAIN = b"MFG_CELL_COMMITMENT_V2"
STATEMENT_VERSION = 2
STATEMENT_BODY_BYTES = 240
STATEMENT_BYTES = 266
SIGNATURE_BYTES = 64
PURPOSE_REGISTRATION = 1
PURPOSE_OPENING = 2

REGISTRATION_CHALLENGE_DOMAIN = b"MFG_CELL_COMMIT_REG_V2"
OPENING_CHALLENGE_DOMAIN = b"MFG_CELL_COMMIT_OPEN_V2"
REGISTRATION_ATTESTATION_DOMAIN = b"MFG_REGISTRATION_ATTESTATION_V1"
OPENING_ATTESTATION_DOMAIN = b"MFG_OPENING_ATTESTATION_V1"

BODY_OFFSET = 26
PURPOSE_OFFSET = 0
CHAIN_CONTEXT_OFFSET = 8
REGISTRY_ADDRESS_OFFSET = 40
REGISTERED_CELL_LEAF_OFFSET = 72
CELL_COMMITMENT_OFFSET = 104
COMMITMENT_EPOCH_OFFSET = 136
CHALLENGE_OFFSET = 144
RECEIPT_KEY_HASH_OFFSET = 176
POLICY_CONTEXT_OFFSET = 208


class CellCommitmentStatementError(ValueError):
    """Raised when a commitment statement or binding is invalid."""


@dataclass(frozen=True)
class CellCommitmentStatement:
    purpose: int
    chain_context: bytes
    registry_address: bytes
    registered_cell_leaf: bytes
    cell_commitment: bytes
    commitment_epoch: int
    challenge: bytes
    receipt_public_key_hash: bytes
    policy_context: bytes
    statement: bytes

    @property
    def statement_hash(self) -> bytes:
        return hashlib.sha256(self.statement).digest()


def build_statement(
    *,
    purpose: int,
    chain_context: bytes,
    registry_address: bytes,
    registered_cell_leaf: bytes,
    cell_commitment: bytes,
    commitment_epoch: int,
    challenge: bytes,
    receipt_public_key_hash: bytes,
    policy_context: bytes,
) -> bytes:
    if purpose not in (PURPOSE_REGISTRATION, PURPOSE_OPENING):
        raise CellCommitmentStatementError("commitment statement purpose is unsupported")
    if commitment_epoch < 1 or commitment_epoch > 0xffff_ffff_ffff_ffff:
        raise CellCommitmentStatementError("commitment epoch must be in 1..2^64-1")
    if len(challenge) != 32:
        raise CellCommitmentStatementError("challenge must be 32 bytes")
    if len(receipt_public_key_hash) != 32:
        raise CellCommitmentStatementError("receipt_public_key_hash must be 32 bytes")

    body = bytearray(STATEMENT_BODY_BYTES)
    body[PURPOSE_OFFSET] = purpose
    body[CHAIN_CONTEXT_OFFSET : CHAIN_CONTEXT_OFFSET + 32] = _require_field(
        chain_context, "chain_context"
    )
    body[REGISTRY_ADDRESS_OFFSET : REGISTRY_ADDRESS_OFFSET + 32] = _require_field(
        registry_address, "registry_address"
    )
    body[
        REGISTERED_CELL_LEAF_OFFSET : REGISTERED_CELL_LEAF_OFFSET + 32
    ] = _require_field(registered_cell_leaf, "registered_cell_leaf")
    body[CELL_COMMITMENT_OFFSET : CELL_COMMITMENT_OFFSET + 32] = _require_field(
        cell_commitment, "cell_commitment"
    )
    body[
        COMMITMENT_EPOCH_OFFSET : COMMITMENT_EPOCH_OFFSET + 8
    ] = commitment_epoch.to_bytes(8, "big")
    body[CHALLENGE_OFFSET : CHALLENGE_OFFSET + 32] = challenge
    body[RECEIPT_KEY_HASH_OFFSET : RECEIPT_KEY_HASH_OFFSET + 32] = (
        receipt_public_key_hash
    )
    body[POLICY_CONTEXT_OFFSET : POLICY_CONTEXT_OFFSET + 32] = _require_field(
        policy_context, "policy_context"
    )
    statement = (
        STATEMENT_DOMAIN
        + STATEMENT_VERSION.to_bytes(2, "big")
        + STATEMENT_BODY_BYTES.to_bytes(2, "big")
        + bytes(body)
    )
    parse_statement(statement)
    return statement


def parse_statement(statement: bytes) -> CellCommitmentStatement:
    if len(statement) != STATEMENT_BYTES:
        raise CellCommitmentStatementError(
            f"commitment statement must be {STATEMENT_BYTES} bytes"
        )
    if statement[: len(STATEMENT_DOMAIN)] != STATEMENT_DOMAIN:
        raise CellCommitmentStatementError("commitment statement domain mismatch")
    if int.from_bytes(statement[22:24], "big") != STATEMENT_VERSION:
        raise CellCommitmentStatementError("commitment statement version mismatch")
    if int.from_bytes(statement[24:26], "big") != STATEMENT_BODY_BYTES:
        raise CellCommitmentStatementError("commitment statement body length mismatch")

    body = statement[BODY_OFFSET:]
    purpose = body[PURPOSE_OFFSET]
    if purpose not in (PURPOSE_REGISTRATION, PURPOSE_OPENING):
        raise CellCommitmentStatementError("commitment statement purpose is unsupported")
    if body[1:CHAIN_CONTEXT_OFFSET] != b"\x00" * 7:
        raise CellCommitmentStatementError("commitment statement reserved bytes must be zero")

    chain_context = _canonical_field(body, CHAIN_CONTEXT_OFFSET, "chain_context")
    registry_address = _canonical_field(
        body, REGISTRY_ADDRESS_OFFSET, "registry_address"
    )
    registered_cell_leaf = _canonical_field(
        body, REGISTERED_CELL_LEAF_OFFSET, "registered_cell_leaf"
    )
    cell_commitment = _canonical_field(
        body, CELL_COMMITMENT_OFFSET, "cell_commitment"
    )
    commitment_epoch = int.from_bytes(
        body[COMMITMENT_EPOCH_OFFSET : COMMITMENT_EPOCH_OFFSET + 8], "big"
    )
    if commitment_epoch == 0:
        raise CellCommitmentStatementError("commitment statement epoch must be nonzero")

    return CellCommitmentStatement(
        purpose=purpose,
        chain_context=chain_context,
        registry_address=registry_address,
        registered_cell_leaf=registered_cell_leaf,
        cell_commitment=cell_commitment,
        commitment_epoch=commitment_epoch,
        challenge=bytes(body[CHALLENGE_OFFSET : CHALLENGE_OFFSET + 32]),
        receipt_public_key_hash=bytes(
            body[RECEIPT_KEY_HASH_OFFSET : RECEIPT_KEY_HASH_OFFSET + 32]
        ),
        policy_context=_canonical_field(
            body, POLICY_CONTEXT_OFFSET, "policy_context"
        ),
        statement=bytes(statement),
    )


def verify_statement_signature(
    statement: bytes,
    signature: bytes,
    receipt_public_key: bytes,
) -> CellCommitmentStatement:
    parsed = parse_statement(statement)
    if len(signature) != SIGNATURE_BYTES:
        raise CellCommitmentStatementError(
            f"commitment statement signature must be {SIGNATURE_BYTES} bytes"
        )
    if len(receipt_public_key) != 64:
        raise CellCommitmentStatementError("receipt public key must be 64 bytes")
    if not verify_digest_signature_hex(
        receipt_public_key.hex(), signature.hex(), parsed.statement_hash
    ):
        raise CellCommitmentStatementError(
            "commitment statement signature does not verify under attested receipt key"
        )
    return parsed


def registration_challenge(registration_context_hash: bytes) -> bytes:
    if len(registration_context_hash) != 32:
        raise CellCommitmentStatementError("registration_context_hash must be 32 bytes")
    return hashlib.sha256(
        REGISTRATION_CHALLENGE_DOMAIN
        + registration_context_hash
    ).digest()


def opening_challenge(
    opening_request_hash: bytes,
    availability_epoch_snapshot: bytes,
) -> bytes:
    if len(opening_request_hash) != 32:
        raise CellCommitmentStatementError("opening_request_hash must be 32 bytes")
    return hashlib.sha256(
        OPENING_CHALLENGE_DOMAIN
        + opening_request_hash
        + _require_field(availability_epoch_snapshot, "availability_epoch_snapshot")
    ).digest()


def registration_platform_challenge(
    registration_context_hash: bytes,
    statement: bytes,
) -> bytes:
    if len(registration_context_hash) != 32:
        raise CellCommitmentStatementError("registration_context_hash must be 32 bytes")
    parsed = parse_statement(statement)
    return hashlib.sha256(
        REGISTRATION_ATTESTATION_DOMAIN
        + registration_context_hash
        + parsed.statement_hash
    ).digest()


def opening_platform_challenge(opening_request_hash: bytes, statement: bytes) -> bytes:
    if len(opening_request_hash) != 32:
        raise CellCommitmentStatementError("opening_request_hash must be 32 bytes")
    parsed = parse_statement(statement)
    return hashlib.sha256(
        OPENING_ATTESTATION_DOMAIN + opening_request_hash + parsed.statement_hash
    ).digest()


def _canonical_field(body: bytes, offset: int, name: str) -> bytes:
    return _require_field(bytes(body[offset : offset + 32]), name)


def _require_field(value: bytes, name: str) -> bytes:
    if len(value) != 32:
        raise CellCommitmentStatementError(f"{name} must be 32 bytes")
    if int.from_bytes(value, "big") >= BN254_FIELD_MODULUS:
        raise CellCommitmentStatementError(
            f"{name} is not a canonical BN254 field encoding"
        )
    return value

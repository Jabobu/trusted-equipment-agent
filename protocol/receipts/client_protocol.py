#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""
Client-side protocol helpers: receipt parsing/verification and receipt chain
integrity checking.

Legacy receipt-v1 wire format (270 bytes, little-endian; kept for labelled
legacy tests only, current production paths use receipt-v2 below):
  Offset  Size  Field
  ------  ----  -----
    0      32   job_id
   32       4   sequence (LE)
   36      32   prev_hash
   68      32   command_digest
  100       1   policy_verdict
  101      32   sensor_digest
  133       1   post_fk_ok
  134       8   timestamp_ms (LE)
  142      64   jetson_sig (ECDSA r||s)
  206      64   client_cosig (zeros until confirmed)
  ---
  270 total

Ref: lease_execution_ta.c.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from ecdsa import NIST256p, SigningKey, VerifyingKey, BadSignatureError
from ecdsa.util import sigencode_string, sigdecode_string


# --- Constants ---

RECEIPT_SIZE = 270
SIGNABLE_SIZE = 142  # legacy v1 bytes 0..141
RECEIPT_V2_SIZE = 334
RECEIPT_V2_SIGNABLE_SIZE = 206
HASH_SIZE = 32
SIG_SIZE = 64
JOB_ID_SIZE = 32
PUBKEY_SIZE = 64
FIELD32_SIZE = 32
P256_ORDER = NIST256p.order
P256_HALF_ORDER = P256_ORDER // 2

OFF_V2_RECEIPT_DOMAIN = 142
OFF_V2_ORIGIN_HASH = 174
OFF_V2_JETSON_SIG = 206
OFF_V2_CLIENT_COSIG = 270
RECEIPT_V2_DOMAIN = hashlib.sha256(b"JETSON_MFG_RECEIPT_V2").digest()

BN254_FIELD_MODULUS = (
    21888242871839275222246405745257275088548364400416034343698204186575808495617
)

# Policy verdict codes (from lease_execution_ta.h)
VERDICT_ACCEPT = 0
VERDICT_REJECT_FK = 1
VERDICT_REJECT_BOUNDS = 2
VERDICT_REJECT_VELOCITY = 3
VERDICT_REJECT_CONTINUITY = 4
VERDICT_REJECT_SIGNATURE = 5
VERDICT_ERROR_TIMEOUT = 6
VERDICT_ERROR_OUT_OF_MEMORY = 9

VERDICT_NAMES = {
    0: "ACCEPT",
    1: "REJECT_FK",
    2: "REJECT_BOUNDS",
    3: "REJECT_VELOCITY",
    4: "REJECT_CONTINUITY",
    5: "REJECT_SIGNATURE",
    6: "ERROR_TIMEOUT",
    7: "REJECT_ACCEL",
    8: "REJECT_JERK",
    9: "ERROR_OUT_OF_MEMORY",
}


# --- Receipt ---

@dataclass
class Receipt:
    """Parsed legacy receipt-v1 (270-byte wire format)."""
    job_id: bytes
    sequence: int
    prev_hash: bytes
    command_digest: bytes
    policy_verdict: int
    sensor_digest: bytes
    post_fk_ok: bool
    timestamp_ms: int
    jetson_sig: bytes
    client_cosig: bytes

    @classmethod
    def from_bytes(cls, data: bytes) -> Receipt:
        if len(data) != RECEIPT_SIZE:
            raise ValueError(f"Receipt must be {RECEIPT_SIZE} bytes, got {len(data)}")
        return cls(
            job_id=data[0:32],
            sequence=struct.unpack_from("<I", data, 32)[0],
            prev_hash=data[36:68],
            command_digest=data[68:100],
            policy_verdict=data[100],
            sensor_digest=data[101:133],
            post_fk_ok=bool(data[133]),
            timestamp_ms=struct.unpack_from("<Q", data, 134)[0],
            jetson_sig=data[142:206],
            client_cosig=data[206:270],
        )

    @classmethod
    def from_hex(cls, hex_str: str) -> Receipt:
        return cls.from_bytes(bytes.fromhex(hex_str))

    def to_bytes(self) -> bytes:
        buf = bytearray(RECEIPT_SIZE)
        buf[0:32] = self.job_id
        struct.pack_into("<I", buf, 32, self.sequence)
        buf[36:68] = self.prev_hash
        buf[68:100] = self.command_digest
        buf[100] = self.policy_verdict
        buf[101:133] = self.sensor_digest
        buf[133] = 1 if self.post_fk_ok else 0
        struct.pack_into("<Q", buf, 134, self.timestamp_ms)
        buf[142:206] = self.jetson_sig
        buf[206:270] = self.client_cosig
        return bytes(buf)

    def to_hex(self) -> str:
        return self.to_bytes().hex()

    @property
    def verdict_name(self) -> str:
        return VERDICT_NAMES.get(self.policy_verdict, f"UNKNOWN({self.policy_verdict})")

    @property
    def accepted(self) -> bool:
        return self.policy_verdict == VERDICT_ACCEPT


@dataclass
class ReceiptV2:
    """Parsed receipt-v2 wire format with signed domain and origin binding."""
    job_id: bytes
    sequence: int
    prev_hash: bytes
    command_digest: bytes
    policy_verdict: int
    sensor_digest: bytes
    post_fk_ok: bool
    timestamp_ms: int
    origin_hash: bytes
    jetson_sig: bytes
    client_cosig: bytes

    @classmethod
    def from_bytes(cls, data: bytes) -> ReceiptV2:
        if len(data) != RECEIPT_V2_SIZE:
            raise ValueError(
                f"ReceiptV2 must be {RECEIPT_V2_SIZE} bytes, got {len(data)}"
            )
        domain = data[OFF_V2_RECEIPT_DOMAIN:OFF_V2_ORIGIN_HASH]
        if domain != RECEIPT_V2_DOMAIN:
            raise ValueError("ReceiptV2 domain mismatch")
        return cls(
            job_id=data[0:32],
            sequence=struct.unpack_from("<I", data, 32)[0],
            prev_hash=data[36:68],
            command_digest=data[68:100],
            policy_verdict=data[100],
            sensor_digest=data[101:133],
            post_fk_ok=bool(data[133]),
            timestamp_ms=struct.unpack_from("<Q", data, 134)[0],
            origin_hash=data[OFF_V2_ORIGIN_HASH:OFF_V2_JETSON_SIG],
            jetson_sig=data[OFF_V2_JETSON_SIG:OFF_V2_CLIENT_COSIG],
            client_cosig=data[OFF_V2_CLIENT_COSIG:RECEIPT_V2_SIZE],
        )

    @classmethod
    def from_hex(cls, hex_str: str) -> ReceiptV2:
        return cls.from_bytes(bytes.fromhex(hex_str))

    def to_bytes(self) -> bytes:
        buf = bytearray(RECEIPT_V2_SIZE)
        buf[0:32] = self.job_id
        struct.pack_into("<I", buf, 32, self.sequence)
        buf[36:68] = self.prev_hash
        buf[68:100] = self.command_digest
        buf[100] = self.policy_verdict
        buf[101:133] = self.sensor_digest
        buf[133] = 1 if self.post_fk_ok else 0
        struct.pack_into("<Q", buf, 134, self.timestamp_ms)
        buf[OFF_V2_RECEIPT_DOMAIN:OFF_V2_ORIGIN_HASH] = RECEIPT_V2_DOMAIN
        buf[OFF_V2_ORIGIN_HASH:OFF_V2_JETSON_SIG] = self.origin_hash
        buf[OFF_V2_JETSON_SIG:OFF_V2_CLIENT_COSIG] = self.jetson_sig
        buf[OFF_V2_CLIENT_COSIG:RECEIPT_V2_SIZE] = self.client_cosig
        return bytes(buf)

    def to_hex(self) -> str:
        return self.to_bytes().hex()

    @property
    def accepted(self) -> bool:
        return self.policy_verdict == VERDICT_ACCEPT

    @property
    def verdict_name(self) -> str:
        return VERDICT_NAMES.get(self.policy_verdict, f"UNKNOWN({self.policy_verdict})")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def bytes32_to_field(data: bytes) -> int:
    """BN254 reduction of a 32-byte digest, matching Noir/Fr.fromBufferReduce."""
    if len(data) != FIELD32_SIZE:
        raise ValueError(f"bytes32_to_field input must be 32 bytes, got {len(data)}")
    return int.from_bytes(data, "big") % BN254_FIELD_MODULUS


def field32(value: int) -> bytes:
    """Exactly 32-byte big-endian BN254 field encoding."""
    if not isinstance(value, int):
        raise TypeError("field32 value must be an int")
    if value < 0 or value >= BN254_FIELD_MODULUS:
        raise ValueError("field32 value must be a canonical BN254 field element")
    return value.to_bytes(FIELD32_SIZE, "big")


def receipt_signable_hash(receipt: Receipt) -> bytes:
    """SHA-256 of the signable portion (first 142 bytes) — what the Jetson signs."""
    wire = receipt.to_bytes()
    return sha256(wire[:SIGNABLE_SIZE])


def receipt_full_hash(receipt: Receipt) -> bytes:
    """SHA-256 of the full legacy 270-byte receipt."""
    return sha256(receipt.to_bytes())


def receipt_v2_signable_hash(receipt: ReceiptV2) -> bytes:
    """SHA-256 of receipt-v2 bytes [0:206], the TA-signed prefix."""
    return sha256(receipt.to_bytes()[:RECEIPT_V2_SIGNABLE_SIZE])


def receipt_v2_full_hash(receipt: ReceiptV2) -> bytes:
    """SHA-256 of the full 334-byte receipt-v2."""
    return sha256(receipt.to_bytes())


def receipt_v2_full_hash_field(receipt: ReceiptV2) -> int:
    return bytes32_to_field(receipt_v2_full_hash(receipt))


def receipt_v2_open_chain_anchor_field(receipt: ReceiptV2) -> int:
    if receipt.sequence == 0:
        if receipt.prev_hash != b"\x00" * HASH_SIZE:
            raise ValueError("receipt-v2 sequence 0 prev_hash must be zero")
        if receipt.origin_hash != b"\x00" * HASH_SIZE:
            raise ValueError("receipt-v2 sequence 0 origin_hash must be zero")
        return receipt_v2_full_hash_field(receipt)
    if receipt.origin_hash == b"\x00" * HASH_SIZE:
        raise ValueError("receipt-v2 nonzero sequence origin_hash must be nonzero")
    return bytes32_to_field(receipt.origin_hash)


# --- Signature verification ---

def pubkey_from_raw(raw: bytes) -> VerifyingKey:
    """Create a VerifyingKey from raw x||y (64 bytes)."""
    if len(raw) != PUBKEY_SIZE:
        raise ValueError(f"Public key must be {PUBKEY_SIZE} bytes, got {len(raw)}")
    return VerifyingKey.from_string(raw, curve=NIST256p)


def verify_jetson_sig(receipt: Receipt, jetson_pubkey: bytes) -> bool:
    """Verify the Jetson's ECDSA signature on a receipt."""
    vk = pubkey_from_raw(jetson_pubkey)
    digest = receipt_signable_hash(receipt)
    try:
        vk.verify_digest(receipt.jetson_sig, digest, sigdecode=sigdecode_string)
        return True
    except BadSignatureError:
        return False


def verify_jetson_sig_v2(receipt: ReceiptV2, jetson_pubkey: bytes) -> bool:
    """Verify the Jetson's ECDSA signature on a receipt-v2."""
    if not signature_is_low_s(receipt.jetson_sig):
        return False
    vk = pubkey_from_raw(jetson_pubkey)
    digest = receipt_v2_signable_hash(receipt)
    try:
        vk.verify_digest(receipt.jetson_sig, digest, sigdecode=sigdecode_string)
        return True
    except BadSignatureError:
        return False


def verify_client_cosig(receipt: Receipt, client_pubkey: bytes) -> bool:
    """Verify the client's co-signature on a receipt."""
    if receipt.client_cosig == b"\x00" * SIG_SIZE:
        return False

    vk = pubkey_from_raw(client_pubkey)
    # Co-sig is over the receipt hash WITH client_cosig=zeros
    receipt_for_hash = Receipt(
        job_id=receipt.job_id,
        sequence=receipt.sequence,
        prev_hash=receipt.prev_hash,
        command_digest=receipt.command_digest,
        policy_verdict=receipt.policy_verdict,
        sensor_digest=receipt.sensor_digest,
        post_fk_ok=receipt.post_fk_ok,
        timestamp_ms=receipt.timestamp_ms,
        jetson_sig=receipt.jetson_sig,
        client_cosig=b"\x00" * SIG_SIZE,
    )
    digest = receipt_full_hash(receipt_for_hash)
    try:
        vk.verify_digest(receipt.client_cosig, digest, sigdecode=sigdecode_string)
        return True
    except BadSignatureError:
        return False


def _receipt_v2_cosig_digest(receipt: ReceiptV2) -> bytes:
    wire = bytearray(receipt.to_bytes())
    wire[OFF_V2_CLIENT_COSIG:RECEIPT_V2_SIZE] = b"\x00" * SIG_SIZE
    return sha256(bytes(wire))


def verify_client_cosig_v2(receipt: ReceiptV2, client_pubkey: bytes) -> bool:
    """Verify the client's co-signature on a receipt-v2."""
    if receipt.client_cosig == b"\x00" * SIG_SIZE:
        return False
    if not signature_is_low_s(receipt.client_cosig):
        return False

    vk = pubkey_from_raw(client_pubkey)
    try:
        vk.verify_digest(
            receipt.client_cosig,
            _receipt_v2_cosig_digest(receipt),
            sigdecode=sigdecode_string,
        )
        return True
    except BadSignatureError:
        return False


def normalize_low_s(signature: bytes) -> bytes:
    """Normalize raw P-256 r||s signatures for Noir-compatible verification."""
    if len(signature) != SIG_SIZE:
        raise ValueError(f"signature must be {SIG_SIZE} bytes, got {len(signature)}")
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not (1 <= r < P256_ORDER and 1 <= s < P256_ORDER):
        raise ValueError("signature r/s values are out of range")
    if s > P256_HALF_ORDER:
        s = P256_ORDER - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def signature_is_low_s(signature: bytes) -> bool:
    """Return true only for canonical raw P-256 low-s r||s signatures."""
    if len(signature) != SIG_SIZE:
        return False
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    return 1 <= r < P256_ORDER and 1 <= s <= P256_HALF_ORDER


# --- Co-signing ---

def cosign_receipt(receipt: Receipt, client_sk: SigningKey) -> bytes:
    """
    Produce a co-signature over the receipt (with client_cosig=zeros).
    Returns the 64-byte r||s signature.
    """
    # The TA expects the co-sig over SHA-256(full receipt with cosig=zeros)
    receipt_for_hash = Receipt(
        job_id=receipt.job_id,
        sequence=receipt.sequence,
        prev_hash=receipt.prev_hash,
        command_digest=receipt.command_digest,
        policy_verdict=receipt.policy_verdict,
        sensor_digest=receipt.sensor_digest,
        post_fk_ok=receipt.post_fk_ok,
        timestamp_ms=receipt.timestamp_ms,
        jetson_sig=receipt.jetson_sig,
        client_cosig=b"\x00" * SIG_SIZE,
    )
    digest = receipt_full_hash(receipt_for_hash)
    return normalize_low_s(client_sk.sign_digest(digest, sigencode=sigencode_string))


def cosign_receipt_v2(receipt: ReceiptV2, client_sk: SigningKey) -> bytes:
    """
    Produce a receipt-v2 co-signature over the 334-byte receipt with
    client_cosig bytes [270:334] zeroed.
    """
    return normalize_low_s(
        client_sk.sign_digest(_receipt_v2_cosig_digest(receipt), sigencode=sigencode_string)
    )


# --- Receipt chain verification ---

def verify_chain(receipts: list[Receipt], jetson_pubkey: bytes) -> list[str]:
    """
    Verify a list of receipts for chain integrity.
    Returns a list of error strings (empty = all good).
    """
    if not receipts:
        return []

    errors: list[str] = []
    expected_job_id = receipts[0].job_id

    for i, r in enumerate(receipts):
        # Verify Jetson signature
        if not verify_jetson_sig(r, jetson_pubkey):
            errors.append(f"Receipt {i} (seq={r.sequence}): invalid Jetson signature")

        # Verify all receipts share the same job_id
        if r.job_id != expected_job_id:
            errors.append(
                f"Receipt {i} (seq={r.sequence}): job_id mismatch — "
                f"expected {expected_job_id.hex()[:16]}..."
            )

        # Verify chain link
        if i == 0:
            if r.prev_hash != b"\x00" * HASH_SIZE:
                errors.append(f"Receipt 0: prev_hash should be zeros")
        else:
            # prev_hash should be SHA-256 of previous receipt (with co-sig)
            expected = receipt_full_hash(receipts[i - 1])
            if r.prev_hash != expected:
                errors.append(
                    f"Receipt {i} (seq={r.sequence}): chain break — "
                    f"prev_hash mismatch"
                )

        # Verify monotonic sequence
        if r.sequence != i:
            errors.append(
                f"Receipt {i}: expected sequence={i}, got {r.sequence}"
            )

    return errors


def verify_chain_v2(receipts: list[ReceiptV2], jetson_pubkey: bytes) -> list[str]:
    """
    Verify a receipt-v2 chain for signatures, monotonic sequence, prev_hash
    links, and stable receipt-zero origin binding.
    """
    if not receipts:
        return []

    errors: list[str] = []
    expected_job_id = receipts[0].job_id
    receipt0_hash = receipt_v2_full_hash(receipts[0])

    for i, r in enumerate(receipts):
        if not verify_jetson_sig_v2(r, jetson_pubkey):
            errors.append(f"Receipt {i} (seq={r.sequence}): invalid Jetson signature")

        if r.job_id != expected_job_id:
            errors.append(
                f"Receipt {i} (seq={r.sequence}): job_id mismatch — "
                f"expected {expected_job_id.hex()[:16]}..."
            )

        if i == 0:
            if r.prev_hash != b"\x00" * HASH_SIZE:
                errors.append("Receipt 0: prev_hash should be zeros")
            if r.origin_hash != b"\x00" * HASH_SIZE:
                errors.append("Receipt 0: origin_hash should be zeros")
        else:
            expected_prev = receipt_v2_full_hash(receipts[i - 1])
            if r.prev_hash != expected_prev:
                errors.append(
                    f"Receipt {i} (seq={r.sequence}): chain break — "
                    f"prev_hash mismatch"
                )
            if r.origin_hash != receipt0_hash:
                errors.append(
                    f"Receipt {i} (seq={r.sequence}): origin_hash mismatch"
                )

        if r.sequence != i:
            errors.append(
                f"Receipt {i}: expected sequence={i}, got {r.sequence}"
            )

    return errors


# --- Key management ---

def generate_keypair() -> tuple[SigningKey, VerifyingKey]:
    """Generate a new secp256r1 keypair for the client."""
    sk = SigningKey.generate(curve=NIST256p)
    return sk, sk.get_verifying_key()


def pubkey_to_raw(vk: VerifyingKey) -> bytes:
    """Export verifying key as raw x||y (64 bytes)."""
    return vk.to_string()


def pubkey_to_hex(vk: VerifyingKey) -> str:
    return pubkey_to_raw(vk).hex()



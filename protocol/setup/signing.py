"""P-256 signing helpers for signed setup messages."""

from __future__ import annotations

import hashlib
import re

from ecdsa import BadSignatureError, NIST256p, SigningKey, VerifyingKey
from ecdsa.util import sigdecode_string, sigencode_string

P256_PRIVATE_KEY_BYTES = 32
P256_PUBLIC_KEY_BYTES = 64
P256_SIGNATURE_BYTES = 64
P256_ORDER = NIST256p.order
P256_HALF_ORDER = P256_ORDER // 2

_LOWER_HEX_RE = re.compile(r"^[0-9a-f]+$")


class SigningError(ValueError):
    """Raised when P-256 key or signature material is malformed."""


def require_lower_hex(value: str, byte_length: int | None, field_name: str) -> None:
    """Validate lowercase hex with an optional exact byte length."""
    if not isinstance(value, str):
        raise SigningError(f"{field_name} must be a string")
    if value.startswith("0x"):
        raise SigningError(f"{field_name} must be lowercase hex without 0x prefix")
    if value != value.lower() or not _LOWER_HEX_RE.fullmatch(value):
        raise SigningError(f"{field_name} must be lowercase hex")
    if byte_length is not None and len(value) != byte_length * 2:
        raise SigningError(
            f"{field_name} must be {byte_length} bytes / {byte_length * 2} hex chars"
        )
    if byte_length is None and (len(value) == 0 or len(value) % 2 != 0):
        raise SigningError(f"{field_name} must be non-empty even-length hex")


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_keypair_hex() -> dict[str, str]:
    """Generate a fresh P-256 keypair as raw lowercase hex strings."""
    sk = SigningKey.generate(curve=NIST256p)
    return {
        "private_key": sk.to_string().hex(),
        "public_key": sk.get_verifying_key().to_string().hex(),
    }


def load_private_key_hex(private_key_hex: str) -> SigningKey:
    require_lower_hex(private_key_hex, P256_PRIVATE_KEY_BYTES, "private_key")
    try:
        return SigningKey.from_string(bytes.fromhex(private_key_hex), curve=NIST256p)
    except Exception as exc:  # ecdsa raises several ValueError-ish subclasses.
        raise SigningError(f"invalid P-256 private key: {exc}") from exc


def load_public_key_hex(public_key_hex: str) -> VerifyingKey:
    require_lower_hex(public_key_hex, P256_PUBLIC_KEY_BYTES, "public_key")
    try:
        return VerifyingKey.from_string(bytes.fromhex(public_key_hex), curve=NIST256p)
    except Exception as exc:
        raise SigningError(f"invalid P-256 public key: {exc}") from exc


def private_key_to_public_key_hex(private_key_hex: str) -> str:
    return load_private_key_hex(private_key_hex).get_verifying_key().to_string().hex()


def _normalize_low_s(signature: bytes) -> bytes:
    if len(signature) != P256_SIGNATURE_BYTES:
        raise SigningError("signature must be 64 bytes")
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not (1 <= r < P256_ORDER and 1 <= s < P256_ORDER):
        raise SigningError("signature r/s values are out of range")
    if s > P256_HALF_ORDER:
        s = P256_ORDER - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def signature_is_low_s(signature: bytes) -> bool:
    if len(signature) != P256_SIGNATURE_BYTES:
        return False
    s = int.from_bytes(signature[32:], "big")
    return 1 <= s <= P256_HALF_ORDER


def sign_digest(private_key_hex: str, digest: bytes) -> bytes:
    """Deterministically sign a 32-byte digest as raw low-s r||s bytes."""
    if len(digest) != 32:
        raise SigningError(f"digest must be 32 bytes, got {len(digest)}")
    sk = load_private_key_hex(private_key_hex)
    signature = sk.sign_digest_deterministic(digest, sigencode=sigencode_string)
    return _normalize_low_s(signature)


def sign_digest_hex(private_key_hex: str, digest: bytes) -> str:
    return sign_digest(private_key_hex, digest).hex()


def verify_digest_signature(public_key_hex: str, signature: bytes, digest: bytes) -> bool:
    """Verify a raw low-s P-256 signature over a 32-byte digest."""
    if len(digest) != 32:
        return False
    if len(signature) != P256_SIGNATURE_BYTES or not signature_is_low_s(signature):
        return False
    try:
        vk = load_public_key_hex(public_key_hex)
        vk.verify_digest(signature, digest, sigdecode=sigdecode_string)
        return True
    except (BadSignatureError, SigningError, ValueError):
        return False


def verify_digest_signature_hex(
    public_key_hex: str, signature_hex: str, digest: bytes
) -> bool:
    try:
        require_lower_hex(signature_hex, P256_SIGNATURE_BYTES, "signature")
        signature = bytes.fromhex(signature_hex)
    except SigningError:
        return False
    return verify_digest_signature(public_key_hex, signature, digest)

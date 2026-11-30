"""Canonical setup message encoding, hashing, and signatures."""

from __future__ import annotations

import json
import re
import ssl
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from .signing import (
    P256_PUBLIC_KEY_BYTES,
    P256_SIGNATURE_BYTES,
    SigningError,
    private_key_to_public_key_hex,
    require_lower_hex,
    sha256_bytes,
    sha256_hex,
    sign_digest_hex,
    verify_digest_signature_hex,
)

SCHEMA_VERSION = "distributed_comms_v2"

COMMON_FIELDS = (
    "schema_version",
    "message_type",
    "run_id",
    "deal_id",
    "from_role",
    "generated_at",
    "sender_pubkey",
    "signature",
)

MESSAGE_SPECS: dict[str, dict[str, Any]] = {
    "ProviderEndpoint": {
        "from_role": "cell",
        "fields": ("api_url", "tls_certificate_pem", "tls_spki_sha256",
                   "valid_from", "valid_until", "cell_address", "registry_address"),
    },
    "PackageWithdrawal": {
        "from_role": "client",
        "fields": ("opening_package_hash", "opening_request_hash", "cell_comms_pubkey"),
    },
    "PackageWithdrawalResult": {
        "from_role": "cell",
        "fields": ("opening_package_hash", "opening_request_hash", "client_comms_pubkey",
                   "withdrawal_hash", "outcome", "reason"),
    },
    "OpeningRequest": {
        "from_role": "client",
        "fields": ("opening_request_hex", "opening_request_hash"),
    },
    "OpeningPackage": {
        "from_role": "cell",
        "fields": (
            "opening_request_hash",
            "opening_request_hex",
            "registry_root",
            "admission_profile_commitment",
            "registered_cell_leaf",
            "cell_commitment",
            "device_binding_commitment",
            "availability_epoch_snapshot",
            "session_receipt_key_hash",
            "platform_evidence_hash",
            "cell_commitment_statement_hash",
            "platform_attestation_evidence_hex",
            "cell_commitment_statement_hex",
            "cell_commitment_statement_signature_hex",
            "commitment_epoch",
            "chain_context",
            "registry_address",
            "coordinator_tls_host",
            "coordinator_tls_port",
            "coordinator_tls_cert_pem",
        ),
    },
    "OpeningAuthorization": {
        "from_role": "client",
        "fields": (
            "opening_authorization_digest",
            "opening_authorization_commitment",
            "opening_authorization_hex",
            "client_authorization_signature",
            "deal_terms_commitment",
            "registry_merkle_path_json",
            "registry_merkle_index_bits_json",
        ),
    },
    "InitDepositNotice": {
        "from_role": "client",
        "fields": (
            "channel_address",
            "tx_hash",
            "deal_terms_commitment",
        ),
    },
    "Receipt0Ready": {
        "from_role": "client",
        "fields": (
            "channel_address",
            "job_id",
            "receipt_0_hex",
            "receipt_0_hash",
            "client_cosig",
        ),
    },
    "OpenAcceptedNotice": {
        "from_role": "cell",
        "fields": (
            "channel_address",
            "tx_hash",
            "public_inputs_hash",
        ),
    },
}

HEX_32_FIELDS = {
    "tls_spki_sha256",
    "cell_address",
    "opening_package_hash",
    "withdrawal_hash",
    "deal_id",
    "registry_root",
    "admission_profile_commitment",
    "registered_cell_leaf",
    "cell_commitment",
    "device_binding_commitment",
    "availability_epoch_snapshot",
    "session_receipt_key_hash",
    "opening_request_hash",
    "platform_evidence_hash",
    "cell_commitment_statement_hash",
    "chain_context",
    "registry_address",
    "opening_authorization_digest",
    "opening_authorization_commitment",
    "deal_terms_commitment",
    "channel_address",
    "tx_hash",
    "public_inputs_hash",
    "job_id",
    "receipt_0_hash",
}

HEX_64_FIELDS = {
    "cell_comms_pubkey",
    "client_comms_pubkey",
    "sender_pubkey",
    "signature",
    "client_authorization_signature",
    "cell_commitment_statement_signature_hex",
    "client_cosig",
}

HEX_EXACT_FIELDS = {
    "opening_request_hex": 256,
    "platform_attestation_evidence_hex": 442,
    "opening_authorization_hex": 356,
    "cell_commitment_statement_hex": 266,
    "receipt_0_hex": 334,
}

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_UTC_Z_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_HOST_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,253}$")


class MessageValidationError(ValueError):
    """Raised when a setup message is malformed."""


class SignatureVerificationError(MessageValidationError):
    """Raised when a signed setup message fails verification."""


def utc_now_z(now: datetime | None = None) -> str:
    """Return a UTC ISO-8601 timestamp with second precision and a Z suffix."""
    if now is None:
        now = datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now = now.astimezone(timezone.utc).replace(microsecond=0)
    return now.isoformat().replace("+00:00", "Z")


def canonical_json_text(
    message: Mapping[str, Any], *, include_signature: bool = True
) -> str:
    """Return the canonical UTF-8 JSON text used for message hashing/signing."""
    payload = _message_to_plain_dict(message)
    if not include_signature:
        payload.pop("signature", None)
    try:
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise MessageValidationError(f"message is not JSON-encodable: {exc}") from exc


def canonical_json_bytes(
    message: Mapping[str, Any], *, include_signature: bool = True
) -> bytes:
    return canonical_json_text(message, include_signature=include_signature).encode(
        "utf-8"
    )


def message_hash_bytes(message: Mapping[str, Any]) -> bytes:
    return sha256_bytes(canonical_json_bytes(message, include_signature=False))


def message_hash_hex(message: Mapping[str, Any]) -> str:
    return sha256_hex(canonical_json_bytes(message, include_signature=False))


def make_unsigned_message(
    message_type: str,
    *,
    run_id: str,
    deal_id: str,
    sender_pubkey: str,
    generated_at: str | None = None,
    **fields: str,
) -> dict[str, str]:
    """Build and shape-validate an unsigned message for later signing."""
    if message_type not in MESSAGE_SPECS:
        raise MessageValidationError(f"unsupported message_type: {message_type}")
    message: dict[str, str] = {
        "schema_version": SCHEMA_VERSION,
        "message_type": message_type,
        "run_id": run_id,
        "deal_id": deal_id,
        "from_role": MESSAGE_SPECS[message_type]["from_role"],
        "generated_at": generated_at or utc_now_z(),
        "sender_pubkey": sender_pubkey,
    }
    message.update(fields)
    validate_message_shape(message, require_signature=False)
    return message


def sign_message(
    message: Mapping[str, Any],
    private_key_hex: str,
    *,
    generated_at: str | None = None,
) -> dict[str, str]:
    """Return a signed copy of ``message``.

    If ``sender_pubkey`` is absent, it is derived from ``private_key_hex``.
    If present, it must match the private key.
    """
    public_key_hex = private_key_to_public_key_hex(private_key_hex)
    signed = _message_to_plain_dict(message)
    signed.pop("signature", None)
    signed.setdefault("sender_pubkey", public_key_hex)
    if signed["sender_pubkey"] != public_key_hex:
        raise MessageValidationError("sender_pubkey does not match private key")
    if generated_at is not None:
        signed["generated_at"] = generated_at
    validate_message_shape(signed, require_signature=False)
    signed["signature"] = sign_digest_hex(private_key_hex, message_hash_bytes(signed))
    validate_message_shape(signed, require_signature=True)
    return signed


def validate_message_shape(
    message: Mapping[str, Any],
    *,
    expected_run_id: str | None = None,
    expected_deal_id: str | None = None,
    expected_message_type: str | None = None,
    expected_from_role: str | None = None,
    require_signature: bool = True,
) -> None:
    payload = _message_to_plain_dict(message)
    message_type = payload.get("message_type")
    if expected_message_type is not None and message_type != expected_message_type:
        raise MessageValidationError(
            f"message_type mismatch: expected {expected_message_type}, got {message_type}"
        )
    if message_type not in MESSAGE_SPECS:
        raise MessageValidationError(f"unsupported message_type: {message_type}")

    spec = MESSAGE_SPECS[message_type]
    required_fields = set(COMMON_FIELDS) | set(spec["fields"])
    if not require_signature:
        required_fields.remove("signature")

    missing = sorted(field for field in required_fields if field not in payload)
    if missing:
        raise MessageValidationError(f"missing required field(s): {', '.join(missing)}")

    allowed_fields = required_fields if require_signature else required_fields | {"signature"}
    if message_type == "OpeningAuthorization":
        # Optional extension: absent on retained legacy artifacts. Both fields
        # are included in the ordinary canonical envelope signature.
        optional = {"execution_profile", "execution_profile_signature"}
        present = optional & set(payload)
        if present and present != optional:
            raise MessageValidationError("incomplete PRC execution profile extension")
        if present and (payload["execution_profile"] != "prc_lease_v1" or
                        not isinstance(payload["execution_profile_signature"], str) or
                        re.fullmatch(r"[0-9a-f]{128}", payload["execution_profile_signature"]) is None):
            raise MessageValidationError("invalid PRC execution profile extension")
        allowed_fields |= optional
    extras = sorted(field for field in payload if field not in allowed_fields)
    if extras:
        raise MessageValidationError(f"unknown field(s): {', '.join(extras)}")

    if payload["schema_version"] != SCHEMA_VERSION:
        raise MessageValidationError(
            f"schema_version must be exactly {SCHEMA_VERSION}"
        )
    if payload["from_role"] != spec["from_role"]:
        raise MessageValidationError(
            f"{message_type} must have from_role={spec['from_role']}"
        )
    if expected_from_role is not None and payload["from_role"] != expected_from_role:
        raise MessageValidationError(
            f"from_role mismatch: expected {expected_from_role}, got {payload['from_role']}"
        )
    if expected_run_id is not None and payload["run_id"] != expected_run_id:
        raise MessageValidationError(
            f"run_id mismatch: expected {expected_run_id}, got {payload['run_id']}"
        )
    if expected_deal_id is not None and payload["deal_id"] != expected_deal_id:
        raise MessageValidationError(
            f"deal_id mismatch: expected {expected_deal_id}, got {payload['deal_id']}"
        )

    _validate_run_id(payload["run_id"])
    _validate_generated_at(payload["generated_at"])
    _validate_hex_fields(payload, require_signature=require_signature)
    if message_type == "ProviderEndpoint":
        _validate_provider_endpoint(payload)
    if message_type == "OpeningRequest":
        _validate_opening_request(payload)
    if message_type == "OpeningPackage":
        _validate_commitment_epoch(payload["commitment_epoch"])
        _validate_opening_package_tls_fields(payload)
    if message_type == "PackageWithdrawalResult":
        if (payload["outcome"], payload["reason"]) not in (("withdrawn", ""), ("refused", "admitted")):
            raise MessageValidationError("invalid withdrawal outcome or reason")


def verify_signed_message(
    message: Mapping[str, Any],
    *,
    expected_run_id: str | None = None,
    expected_deal_id: str | None = None,
    expected_message_type: str | None = None,
    expected_from_role: str | None = None,
    expected_sender_pubkey: str | None = None,
) -> str:
    """Validate shape and signature, then return the signable message hash."""
    validate_message_shape(
        message,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_message_type=expected_message_type,
        expected_from_role=expected_from_role,
        require_signature=True,
    )
    if expected_sender_pubkey is not None:
        expected = expected_sender_pubkey.strip()
        _wrap_hex_error("expected_sender_pubkey", P256_PUBLIC_KEY_BYTES, expected)
        actual = str(message["sender_pubkey"])
        if actual != expected:
            raise SignatureVerificationError(
                f"sender_pubkey mismatch: expected {expected}, got {actual}"
            )
    digest = message_hash_bytes(message)
    if not verify_digest_signature_hex(
        str(message["sender_pubkey"]), str(message["signature"]), digest
    ):
        raise SignatureVerificationError("message signature verification failed")
    return digest.hex()


def _message_to_plain_dict(message: Mapping[str, Any]) -> dict[str, str]:
    if not isinstance(message, Mapping):
        raise MessageValidationError("message must be a JSON object")
    payload: dict[str, str] = {}
    for key, value in message.items():
        if not isinstance(key, str):
            raise MessageValidationError("message keys must be strings")
        if not isinstance(value, str):
            raise MessageValidationError(f"{key} must be a string")
        payload[key] = value
    return payload


def _validate_run_id(run_id: str) -> None:
    if not _RUN_ID_RE.fullmatch(run_id):
        raise MessageValidationError(
            "run_id must be 1-128 chars of A-Z, a-z, 0-9, _, ., :, or -"
        )


def _validate_commitment_epoch(value: str) -> None:
    if not value.isdigit():
        raise MessageValidationError("commitment_epoch must be a decimal u64")
    epoch = int(value)
    if epoch < 1 or epoch > 0xffff_ffff_ffff_ffff:
        raise MessageValidationError("commitment_epoch must be in 1..2^64-1")


def _validate_generated_at(generated_at: str) -> None:
    if not _UTC_Z_RE.fullmatch(generated_at):
        raise MessageValidationError("generated_at must be UTC ISO-8601 seconds with Z")
    try:
        datetime.strptime(generated_at, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError as exc:
        raise MessageValidationError("generated_at is not a valid UTC timestamp") from exc


def _validate_hex_fields(payload: Mapping[str, str], *, require_signature: bool) -> None:
    for field in HEX_32_FIELDS:
        if field in payload:
            _wrap_hex_error(field, 32, payload[field])
    for field in HEX_64_FIELDS:
        if field in payload and (require_signature or field != "signature"):
            byte_length = P256_PUBLIC_KEY_BYTES if field in (
                "sender_pubkey",
                "cell_comms_pubkey",
                "client_comms_pubkey",
                "client_authorization_pubkey",
            ) else P256_SIGNATURE_BYTES
            _wrap_hex_error(field, byte_length, payload[field])
    for field, byte_length in HEX_EXACT_FIELDS.items():
        if field in payload:
            _wrap_hex_error(field, byte_length, payload[field])


def _wrap_hex_error(field: str, byte_length: int, value: str) -> None:
    try:
        require_lower_hex(value, byte_length, field)
    except SigningError as exc:
        raise MessageValidationError(str(exc)) from exc


def _validate_opening_request(payload: Mapping[str, str]) -> None:
    from protocol.opening.atomic_protocol import parse_opening_request_v1

    encoded = bytes.fromhex(payload["opening_request_hex"])
    if sha256_hex(encoded) != payload["opening_request_hash"]:
        raise MessageValidationError("opening_request_hash does not match request")
    try:
        request = parse_opening_request_v1(encoded)
    except ValueError as exc:
        raise MessageValidationError(f"invalid opening request: {exc}") from exc
    if request.deal_id.hex() != payload["deal_id"]:
        raise MessageValidationError("opening request deal_id mismatch")


def _validate_opening_package_tls_fields(payload: Mapping[str, str]) -> None:
    host = payload["coordinator_tls_host"]
    if not _HOST_RE.fullmatch(host):
        raise MessageValidationError(
            "coordinator_tls_host must be 1-253 chars of A-Z, a-z, 0-9, _, ., :, or -"
        )

    port_text = payload["coordinator_tls_port"]
    if not port_text.isdigit():
        raise MessageValidationError("coordinator_tls_port must be a decimal port")
    port = int(port_text)
    if port < 1 or port > 65535:
        raise MessageValidationError("coordinator_tls_port must be in 1..65535")

    cert_pem = payload["coordinator_tls_cert_pem"]
    if len(cert_pem.encode("utf-8")) > 65536:
        raise MessageValidationError("coordinator_tls_cert_pem is too large")
    if "-----BEGIN CERTIFICATE-----" not in cert_pem:
        raise MessageValidationError(
            "coordinator_tls_cert_pem must contain a PEM certificate"
        )
    if "-----END CERTIFICATE-----" not in cert_pem:
        raise MessageValidationError(
            "coordinator_tls_cert_pem must contain a PEM certificate"
        )


def _validate_provider_endpoint(payload: Mapping[str, str]) -> None:
    try:
        url = urlsplit(payload["api_url"])
        port = url.port
    except ValueError as exc:
        raise MessageValidationError("invalid api_url") from exc
    if (url.scheme != "https" or not url.hostname or not _HOST_RE.fullmatch(url.hostname)
            or any(ord(c) <= 32 or ord(c) == 127 for c in payload["api_url"])
            or url.netloc.endswith(":") or url.username is not None
            or url.password is not None or url.path not in ("", "/")
            or url.query or url.fragment or (port is not None and not 1 <= port <= 65535)):
        raise MessageValidationError("api_url must be an HTTPS origin")
    cert = payload["tls_certificate_pem"]
    if (len(cert.encode("utf-8")) > 65536
            or cert.count("-----BEGIN CERTIFICATE-----") != 1
            or cert.count("-----END CERTIFICATE-----") != 1):
        raise MessageValidationError("tls_certificate_pem must contain one bounded PEM certificate")
    try:
        ssl.PEM_cert_to_DER_cert(cert.strip())
    except (ValueError, TypeError) as exc:
        raise MessageValidationError("tls_certificate_pem is invalid") from exc
    for field in ("valid_from", "valid_until"):
        try:
            _validate_generated_at(payload[field])
        except MessageValidationError as exc:
            raise MessageValidationError(f"invalid {field}: {exc}") from exc
    start = datetime.strptime(payload["valid_from"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    end = datetime.strptime(payload["valid_until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if start.year == 9999:
        anniversary = datetime.max.replace(tzinfo=timezone.utc)
    else:
        try:
            anniversary = start.replace(year=start.year + 1)
        except ValueError:
            anniversary = start.replace(year=start.year + 1, day=28)
    if end <= start or end > anniversary:
        raise MessageValidationError("ProviderEndpoint validity must be positive and at most one year")


def verify_provider_endpoint(
    message: Mapping[str, Any], *, expected_cell_comms_pubkey: str,
    now: datetime | None = None,
) -> str:
    """Verify a current endpoint against the independently trusted cell key."""
    _wrap_hex_error("expected_cell_comms_pubkey", P256_PUBLIC_KEY_BYTES, expected_cell_comms_pubkey)
    digest = verify_signed_message(
        message, expected_message_type="ProviderEndpoint", expected_from_role="cell",
        expected_sender_pubkey=expected_cell_comms_pubkey,
    )
    if now is None:
        now = datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise MessageValidationError("now must be timezone-aware")
    start = datetime.strptime(message["valid_from"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    end = datetime.strptime(message["valid_until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if not start <= now.astimezone(timezone.utc) < end:
        raise MessageValidationError("ProviderEndpoint is not currently valid")
    return digest

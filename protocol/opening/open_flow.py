"""Atomic-attestation distributed-open message wiring helpers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from protocol.setup.messages import (
    MessageValidationError,
    make_unsigned_message,
    message_hash_hex,
    sign_message,
    verify_signed_message,
)
from protocol.setup.signing import (
    P256_PUBLIC_KEY_BYTES,
    P256_SIGNATURE_BYTES,
    SigningError,
    private_key_to_public_key_hex,
    require_lower_hex,
    sha256_bytes,
    sign_digest_hex,
    verify_digest_signature_hex,
)
from protocol.opening.cell_commitment_statement import (
    PURPOSE_OPENING,
    STATEMENT_BYTES,
    CellCommitmentStatement,
    CellCommitmentStatementError,
    opening_challenge,
    opening_platform_challenge,
    verify_statement_signature,
)
from protocol.opening.atomic_protocol import (
    OPENING_AUTHORIZATION_SIZE,
    OPENING_REQUEST_SIZE,
    build_opening_authorization_v1,
    parse_opening_authorization_v1,
    parse_opening_request_v1,
    sign_opening_authorization_v1,
    verify_opening_authorization_v1,
)
from protocol.receipts.platform_attestation import (
    EVIDENCE_SIZE,
    PURPOSE_OPENING as PLATFORM_PURPOSE_OPENING,
    PlatformAttestationEvidence,
    verify_platform_attestation,
)

BN254_FIELD_MODULUS = (
    21888242871839275222246405745257275088548364400416034343698204186575808495617
)

PLATFORM_ATTESTATION_EVIDENCE_BYTES = EVIDENCE_SIZE
RECEIPT_V2_BYTES = 334
RECEIPT_V2_DOMAIN = hashlib.sha256(b"JETSON_MFG_RECEIPT_V2").digest()
RECEIPT_JOB_ID_OFF = 0
RECEIPT_SEQUENCE_OFF = 32
RECEIPT_PREV_HASH_OFF = 36
RECEIPT_COMMAND_DIGEST_OFF = 68
RECEIPT_VERDICT_OFF = 100
RECEIPT_SENSOR_DIGEST_OFF = 101
RECEIPT_POST_FK_VALID_OFF = 133
RECEIPT_DOMAIN_OFF = 142
RECEIPT_ORIGIN_HASH_OFF = 174
RECEIPT_TA_SIGNATURE_OFF = 206
RECEIPT_CLIENT_COSIG_OFF = 270

COORDINATOR_TLS_CERT_MAX_BYTES = 65536


class OpenFlowError(ValueError):
    """Raised when Phase 3 message wiring is inconsistent."""


@dataclass
class OpenFlowReport:
    """Structured preflight result for scripts and tests."""

    ok: bool = True
    checks: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    next_commands: list[str] = field(default_factory=list)

    def add_check(self, check: str) -> None:
        self.checks.append(check)

    def add_missing(self, item: str) -> None:
        self.ok = False
        self.missing.append(item)

    def add_next(self, command: str) -> None:
        self.next_commands.append(command)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checks": list(self.checks),
            "missing": list(self.missing),
            "next_commands": list(self.next_commands),
        }


def sha256_hex_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def bytes32_to_field_hex(data: bytes) -> str:
    if len(data) != 32:
        raise OpenFlowError(f"bytes32_to_field_hex expects 32 bytes, got {len(data)}")
    return (int.from_bytes(data, "big") % BN254_FIELD_MODULUS).to_bytes(32, "big").hex()


def field_hex_to_int(value: str, field_name: str) -> int:
    try:
        require_lower_hex(value, 32, field_name)
    except SigningError as exc:
        raise OpenFlowError(str(exc)) from exc
    number = int(value, 16)
    if number >= BN254_FIELD_MODULUS:
        raise OpenFlowError(f"{field_name} must be a canonical BN254 field element")
    return number


def field32(value: str, field_name: str) -> bytes:
    return field_hex_to_int(value, field_name).to_bytes(32, "big")


def session_receipt_key_hash_from_attestation_evidence_hex(evidence_hex: str) -> str:
    evidence = PlatformAttestationEvidence.from_hex(evidence_hex)
    return bytes32_to_field_hex(sha256_bytes(evidence.receipt_public_key))


def attested_receipt_pubkey_from_evidence_hex(evidence_hex: str) -> str:
    return PlatformAttestationEvidence.from_hex(evidence_hex).receipt_public_key.hex()


def opening_authorization_transcript_v3(package: Mapping[str, Any]) -> bytes:
    """Return the exact 356-byte OpeningAuthorizationV1 object.

    The historical function name remains only as a Python API symbol; no v3
    encoding is accepted or emitted.
    """
    value = package.get("opening_authorization_hex")
    if value is None:
        raise OpenFlowError("opening_authorization_hex is required")
    encoded = _hex_bytes(str(value), "opening_authorization_hex", OPENING_AUTHORIZATION_SIZE)
    parse_opening_authorization_v1(encoded)
    return encoded


def opening_transcript_hash_hex(package: Mapping[str, Any]) -> str:
    if "opening_authorization_hex" in package:
        return sha256_hex_bytes(opening_authorization_transcript_v3(package))
    request = _opening_request_from_package(package)
    return request.request_hash.hex()


def sign_opening_authorization_v3(
    package: Mapping[str, Any],
    client_authorization_private_key_hex: str,
) -> str:
    return sign_opening_authorization_v1(
        opening_authorization_transcript_v3(package),
        client_authorization_private_key_hex,
    )


def opening_authorization_hash_hex(client_authorization_signature_hex: str) -> str:
    try:
        require_lower_hex(
            client_authorization_signature_hex,
            P256_SIGNATURE_BYTES,
            "client_authorization_signature",
        )
    except SigningError as exc:
        raise OpenFlowError(str(exc)) from exc
    return bytes32_to_field_hex(sha256_bytes(bytes.fromhex(client_authorization_signature_hex)))


def make_opening_package(
    *,
    run_id: str,
    comms_private_key_hex: str,
    opening_request_hex: str,
    registry_root: str,
    admission_profile_commitment: str,
    registered_cell_leaf: str,
    cell_commitment: str,
    device_binding_commitment: str,
    availability_epoch_snapshot: str,
    session_receipt_key_hash: str | None = None,
    platform_evidence_hash: str | None = None,
    cell_commitment_statement_hash: str | None = None,
    platform_attestation_evidence_hex: str,
    cell_commitment_statement_hex: str,
    cell_commitment_statement_signature_hex: str,
    commitment_epoch: str | int,
    chain_context: str,
    registry_address: str,
    coordinator_tls_host: str,
    coordinator_tls_port: str | int,
    coordinator_tls_cert_pem: str,
    generated_at: str | None = None,
) -> dict[str, str]:
    """Build and sign one strict atomic OpeningPackage."""
    request_bytes = _hex_bytes(
        opening_request_hex, "opening_request_hex", OPENING_REQUEST_SIZE
    )
    request = parse_opening_request_v1(request_bytes)
    deal_id = request.deal_id.hex()
    if request.registry_root.hex() != registry_root:
        raise OpenFlowError("OpeningRequestV1 registry_root mismatch")
    if request.registered_cell_leaf.hex() != registered_cell_leaf:
        raise OpenFlowError("OpeningRequestV1 registered_cell_leaf mismatch")
    if request.chain_context.hex() != chain_context:
        raise OpenFlowError("OpeningRequestV1 chain_context mismatch")
    if request.registry_address.hex() != registry_address:
        raise OpenFlowError("OpeningRequestV1 registry_address mismatch")

    provided_attestation_hash = platform_evidence_hash
    provided_statement_hash = cell_commitment_statement_hash
    evidence = _hex_bytes(
        platform_attestation_evidence_hex,
        "platform_attestation_evidence_hex",
        PLATFORM_ATTESTATION_EVIDENCE_BYTES,
    )
    platform_evidence_hash = sha256_hex_bytes(evidence)
    if (
        provided_attestation_hash is not None
        and provided_attestation_hash != platform_evidence_hash
    ):
        raise OpenFlowError("platform_evidence_hash does not match evidence")
    derived_session_hash = session_receipt_key_hash_from_attestation_evidence_hex(
        platform_attestation_evidence_hex
    )
    if session_receipt_key_hash is None:
        session_receipt_key_hash = derived_session_hash
    elif session_receipt_key_hash != derived_session_hash:
        raise OpenFlowError(
            "session_receipt_key_hash does not match attestation evidence"
        )

    statement = _hex_bytes(
        cell_commitment_statement_hex,
        "cell_commitment_statement",
        STATEMENT_BYTES,
    )
    statement_hash = sha256_hex_bytes(statement)
    if provided_statement_hash is not None and provided_statement_hash != statement_hash:
        raise OpenFlowError(
            "cell_commitment_statement_hash does not match statement"
        )
    signature = _hex_bytes(
        cell_commitment_statement_signature_hex,
        "cell_commitment_statement_signature",
        P256_SIGNATURE_BYTES,
    )
    commitment_epoch_text = str(commitment_epoch)
    package_fields = {
        "deal_id": deal_id,
        "registry_root": registry_root,
        "admission_profile_commitment": admission_profile_commitment,
        "registered_cell_leaf": registered_cell_leaf,
        "cell_commitment": cell_commitment,
        "availability_epoch_snapshot": availability_epoch_snapshot,
        "chain_context": chain_context,
        "registry_address": registry_address,
        "commitment_epoch": commitment_epoch_text,
    }
    _verify_commitment_statement_matches_package(
        statement,
        signature,
        evidence,
        package_fields,
        request,
    )
    coordinator_tls_port_text = str(coordinator_tls_port)
    coordinator_tls_cert_pem = normalize_coordinator_tls_cert_pem(
        coordinator_tls_cert_pem
    )

    sender_pubkey = private_key_to_public_key_hex(comms_private_key_hex)
    unsigned = make_unsigned_message(
        "OpeningPackage",
        run_id=run_id,
        deal_id=deal_id,
        sender_pubkey=sender_pubkey,
        generated_at=generated_at,
        opening_request_hash=request.request_hash.hex(),
        opening_request_hex=opening_request_hex,
        registry_root=registry_root,
        admission_profile_commitment=admission_profile_commitment,
        registered_cell_leaf=registered_cell_leaf,
        cell_commitment=cell_commitment,
        device_binding_commitment=device_binding_commitment,
        availability_epoch_snapshot=availability_epoch_snapshot,
        session_receipt_key_hash=session_receipt_key_hash,
        platform_evidence_hash=platform_evidence_hash,
        cell_commitment_statement_hash=statement_hash,
        platform_attestation_evidence_hex=platform_attestation_evidence_hex,
        cell_commitment_statement_hex=cell_commitment_statement_hex,
        cell_commitment_statement_signature_hex=(
            cell_commitment_statement_signature_hex
        ),
        commitment_epoch=commitment_epoch_text,
        chain_context=chain_context,
        registry_address=registry_address,
        coordinator_tls_host=coordinator_tls_host,
        coordinator_tls_port=coordinator_tls_port_text,
        coordinator_tls_cert_pem=coordinator_tls_cert_pem,
    )
    _validate_package_fields_are_fields(unsigned)
    validate_opening_package_coordinator_tls_binding(unsigned)
    return sign_message(unsigned, comms_private_key_hex)


def verify_opening_package(
    package: Mapping[str, Any],
    *,
    expected_run_id: str | None = None,
    expected_deal_id: str | None = None,
    expected_sender_pubkey: str | None = None,
    platform_attestation_evidence_hex: str | None = None,
    cell_commitment_statement_hex: str | None = None,
    cell_commitment_statement_signature_hex: str | None = None,
) -> OpenFlowReport:
    report = OpenFlowReport()
    verify_signed_message(
        package,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_message_type="OpeningPackage",
        expected_from_role="cell",
        expected_sender_pubkey=expected_sender_pubkey,
    )
    _validate_package_fields_are_fields(package)
    report.add_check("OpeningPackage comms signature verified")

    request = _opening_request_from_package(package)
    if request.request_hash.hex() != package["opening_request_hash"]:
        raise OpenFlowError("opening_request_hash does not match OpeningRequestV1")
    if request.deal_id.hex() != package["deal_id"]:
        raise OpenFlowError("OpeningRequestV1 deal ID mismatch")
    for field_name, request_value in (
        ("registry_root", request.registry_root),
        ("registered_cell_leaf", request.registered_cell_leaf),
        ("chain_context", request.chain_context),
        ("registry_address", request.registry_address),
    ):
        if request_value.hex() != package[field_name]:
            raise OpenFlowError(f"OpeningRequestV1 {field_name} mismatch")
    report.add_check("OpeningRequestV1 encoding and package binding verified")

    if platform_attestation_evidence_hex is None:
        platform_attestation_evidence_hex = str(
            package["platform_attestation_evidence_hex"]
        )
    evidence = _hex_bytes(
        platform_attestation_evidence_hex,
        "platform_attestation_evidence_hex",
        PLATFORM_ATTESTATION_EVIDENCE_BYTES,
    )
    expected_hash = sha256_hex_bytes(evidence)
    if package["platform_evidence_hash"] != expected_hash:
        raise OpenFlowError("platform_evidence_hash does not match evidence")
    session_hash = session_receipt_key_hash_from_attestation_evidence_hex(
        platform_attestation_evidence_hex
    )
    if package["session_receipt_key_hash"] != session_hash:
        raise OpenFlowError(
            "session_receipt_key_hash does not match attested receipt key"
        )
    report.add_check("attestation evidence hash and session key hash verified")

    if cell_commitment_statement_hex is None:
        cell_commitment_statement_hex = str(
            package["cell_commitment_statement_hex"]
        )
    statement = _hex_bytes(
        cell_commitment_statement_hex,
        "cell_commitment_statement",
        STATEMENT_BYTES,
    )
    if package["cell_commitment_statement_hash"] != sha256_hex_bytes(statement):
        raise OpenFlowError(
            "cell_commitment_statement_hash does not match statement"
        )
    if cell_commitment_statement_signature_hex is None:
        cell_commitment_statement_signature_hex = str(
            package["cell_commitment_statement_signature_hex"]
        )
    statement_signature = _hex_bytes(
        cell_commitment_statement_signature_hex,
        "cell_commitment_statement_signature",
        P256_SIGNATURE_BYTES,
    )
    _verify_commitment_statement_matches_package(
        statement,
        statement_signature,
        evidence,
        package,
        request,
    )
    report.add_check(
        "atomic evidence, opening challenges, and statement signer verified"
    )
    validate_opening_package_coordinator_tls_binding(package)
    report.add_check("coordinator TLS endpoint and certificate binding verified")

    return report


def normalize_coordinator_tls_cert_pem(cert_pem: str) -> str:
    normalized = cert_pem.replace("\r\n", "\n").replace("\r", "\n").strip()
    if "-----BEGIN CERTIFICATE-----" not in normalized:
        raise OpenFlowError("coordinator_tls_cert_pem must contain a PEM certificate")
    if "-----END CERTIFICATE-----" not in normalized:
        raise OpenFlowError("coordinator_tls_cert_pem must contain a PEM certificate")
    encoded = normalized.encode("utf-8")
    if len(encoded) > COORDINATOR_TLS_CERT_MAX_BYTES:
        raise OpenFlowError("coordinator_tls_cert_pem is too large")
    return normalized + "\n"


def validate_opening_package_coordinator_tls_binding(
    package: Mapping[str, Any],
    *,
    expected_host: str | None = None,
    expected_port: str | int | None = None,
) -> tuple[str, str, str]:
    host = str(package.get("coordinator_tls_host", ""))
    if not host:
        raise OpenFlowError("coordinator_tls_host is missing")
    if any(ch.isspace() for ch in host):
        raise OpenFlowError("coordinator_tls_host must not contain whitespace")

    port = str(package.get("coordinator_tls_port", ""))
    if not port.isdigit():
        raise OpenFlowError("coordinator_tls_port must be a decimal port")
    port_int = int(port)
    if port_int < 1 or port_int > 65535:
        raise OpenFlowError("coordinator_tls_port must be in 1..65535")

    cert_pem = normalize_coordinator_tls_cert_pem(
        str(package.get("coordinator_tls_cert_pem", ""))
    )
    if expected_host is not None and host != expected_host:
        raise OpenFlowError(
            f"coordinator_tls_host mismatch: package={host} expected={expected_host}"
        )
    if expected_port is not None and port != str(expected_port):
        raise OpenFlowError(
            f"coordinator_tls_port mismatch: package={port} expected={expected_port}"
        )
    return host, port, cert_pem


def make_opening_authorization(
    package: Mapping[str, Any],
    *,
    comms_private_key_hex: str,
    client_authorization_private_key_hex: str,
    deal_terms_commitment: str,
    registry_merkle_path: list[str],
    registry_merkle_index_bits: list[bool],
    generated_at: str | None = None,
) -> dict[str, str]:
    """Verify an OpeningPackage and emit exact OpeningAuthorizationV1."""
    verify_opening_package(package)
    sender_pubkey = private_key_to_public_key_hex(comms_private_key_hex)
    request = _opening_request_from_package(package)
    if private_key_to_public_key_hex(client_authorization_private_key_hex) != (
        request.client_authorization_public_key.hex()
    ):
        raise OpenFlowError("client authorization private key does not match OpeningRequestV1")
    evidence = PlatformAttestationEvidence.from_hex(
        str(package["platform_attestation_evidence_hex"])
    )
    authorization_bytes = build_opening_authorization_v1(
        deal_id=request.deal_id,
        registry_root=request.registry_root,
        admission_profile_commitment=field32(
            str(package["admission_profile_commitment"]),
            "admission_profile_commitment",
        ),
        device_binding_commitment=field32(
            str(package["device_binding_commitment"]), "device_binding_commitment"
        ),
        cell_commitment=field32(str(package["cell_commitment"]), "cell_commitment"),
        availability_epoch_snapshot=field32(
            str(package["availability_epoch_snapshot"]),
            "availability_epoch_snapshot",
        ),
        session_receipt_key_hash=sha256_bytes(evidence.receipt_public_key),
        opening_request_hash=request.request_hash,
        opening_statement_hash=bytes.fromhex(
            str(package["cell_commitment_statement_hash"])
        ),
        platform_evidence_hash=bytes.fromhex(str(package["platform_evidence_hash"])),
    )
    client_signature = sign_opening_authorization_v1(
        authorization_bytes, client_authorization_private_key_hex
    )
    _validate_registry_path(registry_merkle_path, registry_merkle_index_bits)
    unsigned = make_unsigned_message(
        "OpeningAuthorization",
        run_id=str(package["run_id"]),
        deal_id=str(package["deal_id"]),
        sender_pubkey=sender_pubkey,
        generated_at=generated_at,
        opening_authorization_digest=sha256_hex_bytes(authorization_bytes),
        opening_authorization_commitment=opening_authorization_hash_hex(
            client_signature
        ),
        opening_authorization_hex=authorization_bytes.hex(),
        client_authorization_signature=client_signature,
        deal_terms_commitment=deal_terms_commitment,
        registry_merkle_path_json=_canonical_compact_json(registry_merkle_path),
        registry_merkle_index_bits_json=_canonical_compact_json(
            registry_merkle_index_bits
        ),
    )
    field_hex_to_int(deal_terms_commitment, "deal_terms_commitment")
    return sign_message(unsigned, comms_private_key_hex)


def verify_opening_authorization(
    package: Mapping[str, Any],
    authorization: Mapping[str, Any],
    *,
    expected_run_id: str | None = None,
    expected_deal_id: str | None = None,
    expected_sender_pubkey: str | None = None,
    client_authorization_pubkey_hex: str | None = None,
    expected_deal_terms_commitment: str | None = None,
) -> OpenFlowReport:
    report = OpenFlowReport()
    verify_signed_message(
        authorization,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_message_type="OpeningAuthorization",
        expected_from_role="client",
        expected_sender_pubkey=expected_sender_pubkey,
    )
    verify_opening_package(
        package,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
    )
    if authorization["run_id"] != package["run_id"]:
        raise OpenFlowError("OpeningAuthorization run_id differs from OpeningPackage")
    if authorization["deal_id"] != package["deal_id"]:
        raise OpenFlowError("OpeningAuthorization deal_id differs from OpeningPackage")
    field_hex_to_int(str(authorization["deal_terms_commitment"]), "deal_terms_commitment")
    if (
        expected_deal_terms_commitment is not None
        and authorization["deal_terms_commitment"] != expected_deal_terms_commitment
    ):
        raise OpenFlowError("deal_terms_commitment mismatch")

    request = _opening_request_from_package(package)
    auth_pubkey = request.client_authorization_public_key.hex()
    if (
        client_authorization_pubkey_hex is not None
        and auth_pubkey != client_authorization_pubkey_hex
    ):
        raise OpenFlowError("client_authorization_pubkey mismatch")
    authorization_bytes = _hex_bytes(
        str(authorization["opening_authorization_hex"]),
        "opening_authorization_hex",
        OPENING_AUTHORIZATION_SIZE,
    )
    signature = _hex_bytes(
        str(authorization["client_authorization_signature"]),
        "client_authorization_signature",
        P256_SIGNATURE_BYTES,
    )
    try:
        parsed = verify_opening_authorization_v1(
            authorization_bytes, signature, request
        )
    except ValueError as exc:
        raise OpenFlowError(str(exc)) from exc
    if authorization["opening_authorization_digest"] != parsed.digest.hex():
        raise OpenFlowError("opening_authorization_digest mismatch")
    if authorization["opening_authorization_commitment"] != (
        opening_authorization_hash_hex(signature.hex())
    ):
        raise OpenFlowError("opening_authorization_commitment mismatch")
    _verify_authorization_matches_package(parsed, package)
    path, bits = _authorization_registry_path(authorization)
    _validate_registry_path(path, bits)
    report.add_check("OpeningAuthorizationV1, signature, and Registry path shape verified")
    return report


def make_init_deposit_notice(
    *,
    run_id: str,
    deal_id: str,
    comms_private_key_hex: str,
    channel_address: str,
    tx_hash: str,
    deal_terms_commitment: str,
    generated_at: str | None = None,
) -> dict[str, str]:
    sender_pubkey = private_key_to_public_key_hex(comms_private_key_hex)
    unsigned = make_unsigned_message(
        "InitDepositNotice",
        run_id=run_id,
        deal_id=deal_id,
        sender_pubkey=sender_pubkey,
        generated_at=generated_at,
        channel_address=channel_address,
        tx_hash=tx_hash,
        deal_terms_commitment=deal_terms_commitment,
    )
    field_hex_to_int(deal_terms_commitment, "deal_terms_commitment")
    return sign_message(unsigned, comms_private_key_hex)


def verify_init_deposit_notice(
    authorization: Mapping[str, Any],
    notice: Mapping[str, Any],
    *,
    expected_run_id: str | None = None,
    expected_deal_id: str | None = None,
    expected_sender_pubkey: str | None = None,
) -> OpenFlowReport:
    report = OpenFlowReport()
    verify_signed_message(
        notice,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_message_type="InitDepositNotice",
        expected_from_role="client",
        expected_sender_pubkey=expected_sender_pubkey,
    )
    if notice["run_id"] != authorization["run_id"]:
        raise OpenFlowError("InitDepositNotice run_id differs from authorization")
    if notice["deal_id"] != authorization["deal_id"]:
        raise OpenFlowError("InitDepositNotice deal_id differs from authorization")
    if notice["deal_terms_commitment"] != authorization["deal_terms_commitment"]:
        raise OpenFlowError("InitDepositNotice deal_terms_commitment differs from authorization")
    report.add_check("InitDepositNotice signature and deal terms binding verified")
    report.add_missing("local chain read proving init_and_deposit tx_hash landed")
    report.add_missing("local chain read proving channel address/deal_terms_commitment match")
    return report


def receipt0_hash_hex(receipt_0_hex: str) -> str:
    receipt = _hex_bytes(receipt_0_hex, "receipt_0", RECEIPT_V2_BYTES)
    return bytes32_to_field_hex(sha256_bytes(receipt))


def make_receipt0_ready(
    *,
    run_id: str,
    deal_id: str,
    comms_private_key_hex: str,
    channel_address: str,
    job_id: str,
    client_authorization_pubkey: str,
    receipt_0_hex: str,
    receipt_0_hash: str | None = None,
    client_cosig: str | None = None,
    generated_at: str | None = None,
) -> dict[str, str]:
    """Build a signed client notice carrying the live CMD_BEGIN_JOB receipt."""
    receipt = _hex_bytes(receipt_0_hex, "receipt_0", RECEIPT_V2_BYTES)
    if receipt_0_hash is None:
        receipt_0_hash = receipt0_hash_hex(receipt_0_hex)
    if client_cosig is None:
        client_cosig = receipt[RECEIPT_CLIENT_COSIG_OFF : RECEIPT_CLIENT_COSIG_OFF + 64].hex()
    _validate_pubkey(client_authorization_pubkey, "client_authorization_pubkey")
    _validate_receipt0_shape(
        receipt=receipt,
        deal_id=deal_id,
        job_id=job_id,
        client_authorization_pubkey=client_authorization_pubkey,
        expected_receipt_hash=receipt_0_hash,
        expected_client_cosig=client_cosig,
    )
    sender_pubkey = private_key_to_public_key_hex(comms_private_key_hex)
    unsigned = make_unsigned_message(
        "Receipt0Ready",
        run_id=run_id,
        deal_id=deal_id,
        sender_pubkey=sender_pubkey,
        generated_at=generated_at,
        channel_address=channel_address,
        job_id=job_id,
        receipt_0_hex=receipt_0_hex,
        receipt_0_hash=receipt_0_hash,
        client_cosig=client_cosig,
    )
    return sign_message(unsigned, comms_private_key_hex)


def verify_receipt0_ready(
    package: Mapping[str, Any],
    authorization: Mapping[str, Any],
    init_notice: Mapping[str, Any],
    receipt0_ready: Mapping[str, Any],
    *,
    expected_run_id: str | None = None,
    expected_deal_id: str | None = None,
    expected_sender_pubkey: str | None = None,
) -> OpenFlowReport:
    """Verify Receipt0Ready against the package/auth/init sequence."""
    report = OpenFlowReport()
    verify_signed_message(
        receipt0_ready,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_message_type="Receipt0Ready",
        expected_from_role="client",
        expected_sender_pubkey=expected_sender_pubkey,
    )
    if receipt0_ready["run_id"] != authorization["run_id"]:
        raise OpenFlowError("Receipt0Ready run_id differs from authorization")
    if receipt0_ready["deal_id"] != authorization["deal_id"]:
        raise OpenFlowError("Receipt0Ready deal_id differs from authorization")
    if receipt0_ready["channel_address"] != init_notice["channel_address"]:
        raise OpenFlowError("Receipt0Ready channel_address differs from init notice")
    request = _opening_request_from_package(package)
    client_authorization_pubkey = request.client_authorization_public_key.hex()
    receipt = _hex_bytes(str(receipt0_ready["receipt_0_hex"]), "receipt_0", RECEIPT_V2_BYTES)
    _validate_receipt0_shape(
        receipt=receipt,
        deal_id=str(authorization["deal_id"]),
        job_id=str(receipt0_ready["job_id"]),
        client_authorization_pubkey=client_authorization_pubkey,
        expected_receipt_hash=str(receipt0_ready["receipt_0_hash"]),
        expected_client_cosig=str(receipt0_ready["client_cosig"]),
    )
    _verify_receipt0_signatures(
        receipt,
        client_authorization_pubkey=client_authorization_pubkey,
        receipt_pubkey=attested_receipt_pubkey_from_evidence_hex(
            str(package["platform_attestation_evidence_hex"])
        ),
    )
    report.add_check("Receipt0Ready signature, digest, and receipt-0 proof inputs verified")
    return report


def make_open_accepted_notice(
    *,
    run_id: str,
    deal_id: str,
    comms_private_key_hex: str,
    channel_address: str,
    tx_hash: str,
    public_inputs_hash: str,
    generated_at: str | None = None,
) -> dict[str, str]:
    sender_pubkey = private_key_to_public_key_hex(comms_private_key_hex)
    unsigned = make_unsigned_message(
        "OpenAcceptedNotice",
        run_id=run_id,
        deal_id=deal_id,
        sender_pubkey=sender_pubkey,
        generated_at=generated_at,
        channel_address=channel_address,
        tx_hash=tx_hash,
        public_inputs_hash=public_inputs_hash,
    )
    return sign_message(unsigned, comms_private_key_hex)


def verify_open_accepted_notice(
    receipt0_ready: Mapping[str, Any],
    accepted_notice: Mapping[str, Any],
    *,
    expected_run_id: str | None = None,
    expected_deal_id: str | None = None,
    expected_sender_pubkey: str | None = None,
) -> OpenFlowReport:
    report = OpenFlowReport()
    verify_signed_message(
        accepted_notice,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_message_type="OpenAcceptedNotice",
        expected_from_role="cell",
        expected_sender_pubkey=expected_sender_pubkey,
    )
    if accepted_notice["run_id"] != receipt0_ready["run_id"]:
        raise OpenFlowError("OpenAcceptedNotice run_id differs from Receipt0Ready")
    if accepted_notice["deal_id"] != receipt0_ready["deal_id"]:
        raise OpenFlowError("OpenAcceptedNotice deal_id differs from Receipt0Ready")
    if accepted_notice["channel_address"] != receipt0_ready["channel_address"]:
        raise OpenFlowError("OpenAcceptedNotice channel_address differs from Receipt0Ready")
    report.add_check("OpenAcceptedNotice signature and channel binding verified")
    report.add_missing("local chain read proving open tx_hash landed")
    report.add_missing("local chain read proving channel status is OPEN")
    report.add_missing("local PXE/query proving SessionKeyNote exists for cell owner")
    return report


def phase3_preflight(
    *,
    package: Mapping[str, Any] | None = None,
    authorization: Mapping[str, Any] | None = None,
    init_notice: Mapping[str, Any] | None = None,
    receipt0_ready: Mapping[str, Any] | None = None,
    accepted_notice: Mapping[str, Any] | None = None,
    expected_run_id: str | None = None,
    expected_deal_id: str | None = None,
    platform_attestation_evidence_hex: str | None = None,
    cell_commitment_statement_hex: str | None = None,
    cell_commitment_statement_signature_hex: str | None = None,
    client_authorization_pubkey_hex: str | None = None,
    expected_cell_comms_pubkey_hex: str | None = None,
    expected_client_comms_pubkey_hex: str | None = None,
) -> OpenFlowReport:
    report = OpenFlowReport()
    if package is None:
        report.add_missing("OpeningPackage")
        report.add_next("Jetson: produce OpeningPackage with the cell command surface")
        return report

    package_report = verify_opening_package(
        package,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_sender_pubkey=expected_cell_comms_pubkey_hex,
        platform_attestation_evidence_hex=platform_attestation_evidence_hex,
        cell_commitment_statement_hex=cell_commitment_statement_hex,
        cell_commitment_statement_signature_hex=(
            cell_commitment_statement_signature_hex
        ),
    )
    report.checks.extend(package_report.checks)
    report.missing.extend(package_report.missing)
    report.ok = report.ok and package_report.ok

    if authorization is None:
        report.add_missing("OpeningAuthorization")
        report.add_next("Customer: produce OpeningAuthorization with the client command surface")
        return report

    auth_report = verify_opening_authorization(
        package,
        authorization,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_sender_pubkey=expected_client_comms_pubkey_hex,
        client_authorization_pubkey_hex=client_authorization_pubkey_hex,
    )
    report.checks.extend(auth_report.checks)

    if init_notice is None:
        report.add_missing("InitDepositNotice")
        report.add_next(
            "Customer: run Aztec init/deposit, then submit InitDepositNotice"
        )
        return report

    init_report = verify_init_deposit_notice(
        authorization,
        init_notice,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_sender_pubkey=expected_client_comms_pubkey_hex,
    )
    report.checks.extend(init_report.checks)
    report.missing.extend(init_report.missing)
    report.ok = report.ok and init_report.ok

    if receipt0_ready is None:
        report.add_missing("Receipt0Ready")
        report.add_next(
            "Customer: request CMD_BEGIN_JOB, co-sign receipt-0, then record Receipt0Ready"
        )
        return report

    receipt0_report = verify_receipt0_ready(
        package,
        authorization,
        init_notice,
        receipt0_ready,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_sender_pubkey=expected_client_comms_pubkey_hex,
    )
    report.checks.extend(receipt0_report.checks)

    if accepted_notice is None:
        report.add_missing("OpenAcceptedNotice")
        report.add_next(
            "Jetson: verify init tx and Receipt0Ready, run occupy_for_open + "
            "accept_and_open_channel, then post OpenAcceptedNotice"
        )
        return report

    accepted_report = verify_open_accepted_notice(
        receipt0_ready,
        accepted_notice,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_sender_pubkey=expected_cell_comms_pubkey_hex,
    )
    report.checks.extend(accepted_report.checks)
    report.missing.extend(accepted_report.missing)
    report.ok = report.ok and accepted_report.ok
    return report


def _validate_receipt0_shape(
    *,
    receipt: bytes,
    deal_id: str,
    job_id: str,
    client_authorization_pubkey: str,
    expected_receipt_hash: str,
    expected_client_cosig: str,
) -> None:
    if len(receipt) != RECEIPT_V2_BYTES:
        raise OpenFlowError(f"receipt_0 must be {RECEIPT_V2_BYTES} bytes")
    field_hex_to_int(job_id, "job_id")
    if job_id != deal_id:
        raise OpenFlowError("Receipt0Ready job_id must equal deal_id")
    if receipt[RECEIPT_JOB_ID_OFF : RECEIPT_JOB_ID_OFF + 32].hex() != job_id:
        raise OpenFlowError("receipt_0.job_id must equal Receipt0Ready job_id")
    sequence = int.from_bytes(
        receipt[RECEIPT_SEQUENCE_OFF : RECEIPT_SEQUENCE_OFF + 4], "little"
    )
    if sequence != 0:
        raise OpenFlowError("receipt_0 sequence must be 0")
    if receipt[RECEIPT_PREV_HASH_OFF : RECEIPT_PREV_HASH_OFF + 32] != b"\x00" * 32:
        raise OpenFlowError("receipt_0 prev_hash must be zero")
    if receipt[RECEIPT_DOMAIN_OFF:RECEIPT_ORIGIN_HASH_OFF] != RECEIPT_V2_DOMAIN:
        raise OpenFlowError("receipt_0 receipt-v2 domain mismatch")
    if receipt[RECEIPT_ORIGIN_HASH_OFF:RECEIPT_TA_SIGNATURE_OFF] != b"\x00" * 32:
        raise OpenFlowError("receipt_0 origin_hash must be zero")
    expected_command_digest = sha256_bytes(
        bytes.fromhex(job_id) + bytes.fromhex(client_authorization_pubkey)
    )
    command_digest = receipt[
        RECEIPT_COMMAND_DIGEST_OFF : RECEIPT_COMMAND_DIGEST_OFF + 32
    ]
    if command_digest != expected_command_digest:
        raise OpenFlowError(
            "receipt_0 command_digest must be SHA256(job_id || client_authorization_pubkey)"
        )
    if receipt[RECEIPT_VERDICT_OFF] != 0:
        raise OpenFlowError("receipt_0 verdict must be ACCEPT")
    sensor_digest = receipt[
        RECEIPT_SENSOR_DIGEST_OFF : RECEIPT_SENSOR_DIGEST_OFF + 32
    ]
    if sensor_digest == b"\x00" * 32:
        raise OpenFlowError("receipt_0 sensor_digest must be nonzero")
    if receipt[RECEIPT_POST_FK_VALID_OFF] != 0:
        raise OpenFlowError("receipt_0 post_fk_valid must be false")
    if receipt0_hash_hex(receipt.hex()) != expected_receipt_hash:
        raise OpenFlowError("Receipt0Ready receipt_0_hash does not match receipt_0")
    client_cosig = receipt[
        RECEIPT_CLIENT_COSIG_OFF : RECEIPT_CLIENT_COSIG_OFF + P256_SIGNATURE_BYTES
    ].hex()
    if client_cosig != expected_client_cosig:
        raise OpenFlowError("Receipt0Ready client_cosig does not match receipt_0")


def _verify_receipt0_signatures(
    receipt: bytes,
    *,
    client_authorization_pubkey: str,
    receipt_pubkey: str,
) -> None:
    ta_signed = receipt[:RECEIPT_TA_SIGNATURE_OFF]
    ta_signature = receipt[
        RECEIPT_TA_SIGNATURE_OFF : RECEIPT_TA_SIGNATURE_OFF + P256_SIGNATURE_BYTES
    ].hex()
    if not verify_digest_signature_hex(
        receipt_pubkey,
        ta_signature,
        sha256_bytes(ta_signed),
    ):
        raise OpenFlowError("receipt_0 TA signature does not verify")

    cosig_zeroed = bytearray(receipt)
    for i in range(RECEIPT_CLIENT_COSIG_OFF, RECEIPT_CLIENT_COSIG_OFF + P256_SIGNATURE_BYTES):
        cosig_zeroed[i] = 0
    client_cosig = receipt[
        RECEIPT_CLIENT_COSIG_OFF : RECEIPT_CLIENT_COSIG_OFF + P256_SIGNATURE_BYTES
    ].hex()
    if not verify_digest_signature_hex(
        client_authorization_pubkey,
        client_cosig,
        sha256_bytes(bytes(cosig_zeroed)),
    ):
        raise OpenFlowError("receipt_0 client co-signature does not verify")


def _validate_package_fields_are_fields(package: Mapping[str, Any]) -> None:
    for name in (
        "deal_id",
        "registry_root",
        "admission_profile_commitment",
        "device_binding_commitment",
        "cell_commitment",
        "availability_epoch_snapshot",
        "session_receipt_key_hash",
        "chain_context",
        "registry_address",
    ):
        field_hex_to_int(str(package[name]), name)
    field_hex_to_int(str(package["registered_cell_leaf"]), "registered_cell_leaf")
    if package["registered_cell_leaf"] == "00" * 32:
        raise OpenFlowError("registered_cell_leaf must be non-zero")


def _verify_commitment_statement_matches_package(
    statement: bytes,
    signature: bytes,
    evidence_bytes: bytes,
    package: Mapping[str, Any],
    request: Any,
) -> CellCommitmentStatement:
    try:
        evidence = PlatformAttestationEvidence.from_bytes(evidence_bytes)
    except ValueError as exc:
        raise OpenFlowError(str(exc)) from exc
    try:
        parsed = verify_statement_signature(
            statement,
            signature,
            evidence.receipt_public_key,
        )
    except CellCommitmentStatementError as exc:
        raise OpenFlowError(str(exc)) from exc

    if parsed.purpose != PURPOSE_OPENING:
        raise OpenFlowError("commitment statement purpose must be opening")
    expected_fields = {
        "chain_context": parsed.chain_context,
        "registry_address": parsed.registry_address,
        "registered_cell_leaf": parsed.registered_cell_leaf,
        "cell_commitment": parsed.cell_commitment,
        "admission_profile_commitment": parsed.policy_context,
    }
    for name, actual in expected_fields.items():
        expected = field32(str(package[name]), name)
        if actual != expected:
            raise OpenFlowError(
                f"commitment statement {name} does not match OpeningPackage"
            )

    epoch_text = str(package["commitment_epoch"])
    if not epoch_text.isdigit():
        raise OpenFlowError("commitment_epoch must be a decimal u64")
    if parsed.commitment_epoch != int(epoch_text):
        raise OpenFlowError(
            "commitment statement epoch does not match OpeningPackage"
        )

    receipt_public_key_hash = sha256_bytes(evidence.receipt_public_key)
    if parsed.receipt_public_key_hash != receipt_public_key_hash:
        raise OpenFlowError(
            "commitment statement receipt key hash does not match attestation"
        )
    expected_challenge = opening_challenge(
        request.request_hash,
        field32(
            str(package["availability_epoch_snapshot"]),
            "availability_epoch_snapshot",
        ),
    )
    if parsed.challenge != expected_challenge:
        raise OpenFlowError("commitment statement opening challenge mismatch")

    try:
        verify_platform_attestation(
            evidence,
            expected_purpose=PLATFORM_PURPOSE_OPENING,
            expected_challenge=opening_platform_challenge(
                request.request_hash, statement
            ),
        )
    except ValueError as exc:
        raise OpenFlowError(str(exc)) from exc
    return parsed


def _opening_request_from_package(package: Mapping[str, Any]):
    encoded = _hex_bytes(
        str(package["opening_request_hex"]),
        "opening_request_hex",
        OPENING_REQUEST_SIZE,
    )
    try:
        return parse_opening_request_v1(encoded)
    except ValueError as exc:
        raise OpenFlowError(str(exc)) from exc


def _verify_authorization_matches_package(parsed: Any, package: Mapping[str, Any]) -> None:
    field_bindings = (
        (parsed.registry_root, "registry_root"),
        (parsed.admission_profile_commitment, "admission_profile_commitment"),
        (parsed.device_binding_commitment, "device_binding_commitment"),
        (parsed.cell_commitment, "cell_commitment"),
        (parsed.availability_epoch_snapshot, "availability_epoch_snapshot"),
    )
    for actual, name in field_bindings:
        if actual.hex() != package[name]:
            raise OpenFlowError(f"OpeningAuthorizationV1 {name} mismatch")
    evidence = PlatformAttestationEvidence.from_hex(
        str(package["platform_attestation_evidence_hex"])
    )
    hash_bindings = (
        (parsed.session_receipt_key_hash, sha256_bytes(evidence.receipt_public_key), "session receipt-key hash"),
        (parsed.opening_statement_hash, bytes.fromhex(str(package["cell_commitment_statement_hash"])), "statement hash"),
        (parsed.platform_evidence_hash, bytes.fromhex(str(package["platform_evidence_hash"])), "evidence hash"),
    )
    for actual, expected, name in hash_bindings:
        if actual != expected:
            raise OpenFlowError(f"OpeningAuthorizationV1 {name} mismatch")


def _authorization_registry_path(authorization: Mapping[str, Any]) -> tuple[list[Any], list[Any]]:
    try:
        path = json.loads(str(authorization["registry_merkle_path_json"]))
        bits = json.loads(str(authorization["registry_merkle_index_bits_json"]))
    except (KeyError, json.JSONDecodeError) as exc:
        raise OpenFlowError("OpeningAuthorization Registry path JSON is invalid") from exc
    if not isinstance(path, list) or not isinstance(bits, list):
        raise OpenFlowError("OpeningAuthorization Registry path values must be arrays")
    return path, bits


def _validate_registry_path(path: list[Any], bits: list[Any]) -> None:
    if len(path) != 8 or len(bits) != 8:
        raise OpenFlowError("Registry membership path must have depth 8")
    for index, value in enumerate(path):
        field_hex_to_int(str(value), f"registry_merkle_path[{index}]")
    if any(type(value) is not bool for value in bits):
        raise OpenFlowError("Registry Merkle index bits must be booleans")


def _canonical_compact_json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _validate_pubkey(value: str, field_name: str) -> None:
    try:
        require_lower_hex(value, P256_PUBLIC_KEY_BYTES, field_name)
    except SigningError as exc:
        raise OpenFlowError(str(exc)) from exc


def _hex_bytes(value: str, field_name: str, byte_length: int | None = None) -> bytes:
    try:
        require_lower_hex(value, byte_length, field_name)
    except SigningError as exc:
        raise OpenFlowError(str(exc)) from exc
    return bytes.fromhex(value)

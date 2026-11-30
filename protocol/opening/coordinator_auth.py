"""Authenticated manufacturing-coordinator session protocol.

This is a normal-world defense-in-depth boundary. It authenticates remote
coordinator callers but does not protect the public TEEC surface from
compromised Jetson root.
"""

from __future__ import annotations

import hashlib
import json
import os
import ssl
import struct
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from protocol.setup.messages import canonical_json_bytes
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
from protocol.opening.open_flow import (
    opening_transcript_hash_hex,
    normalize_coordinator_tls_cert_pem,
    verify_init_deposit_notice,
    verify_opening_authorization,
    verify_opening_package,
)
from protocol.opening.atomic_protocol import parse_opening_request_v1


AUTH_CONTEXT_SCHEMA = "mfg_coord_auth_context_v1"
AUTH_CONTEXT_DOMAIN = "MFG_COORD_AUTH_CONTEXT_V1"
AUTH_SCHEMA_VERSION = "mfg_coord_auth_v1"
AUTH_TRANSCRIPT_DOMAIN = b"MFG_COORD_AUTH_V1"
AUTH_TRANSCRIPT_VERSION = 1
AUTH_CHALLENGE_BYTES = 32
AUTH_INITIAL_COUNTER = 1
AUTH_MAX_U64 = 0xFFFF_FFFF_FFFF_FFFF
AUTH_CONTEXT_UNAVAILABLE_ERROR = "coordinator authorization context unavailable"

AUTH_CHALLENGE_FIELDS = frozenset(
    {
        "auth_schema_version",
        "challenge",
        "context_hash",
        "granted_scopes",
        "issued_at",
        "challenge_expires_at",
        "session_expires_at",
        "initial_counter",
        "transcript_hash",
    }
)

SCOPE_STATE_READ = "state.read"
SCOPE_JOB_BEGIN = "job.begin"
SCOPE_JOB_OPEN = "job.open"
SCOPE_WORK_SUBMIT = "work.submit"
SCOPE_WORK_ABORT = "work.abort"
SCOPE_JOB_CLOSE = "job.close"

ALL_AUTH_SCOPES = (
    SCOPE_STATE_READ,
    SCOPE_JOB_BEGIN,
    SCOPE_JOB_OPEN,
    SCOPE_WORK_SUBMIT,
    SCOPE_WORK_ABORT,
    SCOPE_JOB_CLOSE,
)
_SCOPE_BITS = {scope: 1 << index for index, scope in enumerate(ALL_AUTH_SCOPES)}

PREAUTH_COMMANDS = frozenset(
    {
        "get_pubkey",
        "attest",
        "auth_challenge",
        "auth_response",
    }
)

AUTHENTICATED_COMMAND_SCOPES: dict[str, str] = {
    "get_local_state": SCOPE_STATE_READ,
    "get_state": SCOPE_STATE_READ,
    "begin_job": SCOPE_JOB_BEGIN,
    "confirm_state": SCOPE_JOB_OPEN,
    "confirm_open_onchain": SCOPE_JOB_OPEN,
    "refresh_open_status": SCOPE_JOB_OPEN,
    "prc_begin_run": SCOPE_WORK_SUBMIT,
    "prc_dispatch": SCOPE_WORK_SUBMIT,
    "get_prc_pending": SCOPE_STATE_READ,
    "get_prc_result": SCOPE_STATE_READ,
    "abort_pending_prc_receipt": SCOPE_WORK_ABORT,
    "close_job": SCOPE_JOB_CLOSE,
}

ALL_COORDINATOR_COMMANDS = frozenset(PREAUTH_COMMANDS) | frozenset(
    AUTHENTICATED_COMMAND_SCOPES
)

_CONTEXT_FIELDS = frozenset(
    {
        "schema_version",
        "domain",
        "generated_at",
        "expires_at",
        "run_id",
        "deal_id",
        "job_id",
        "channel_address",
        "opening_transcript_hash",
        "opening_package_sha256",
        "opening_authorization_sha256",
        "init_deposit_notice_sha256",
        "deal_terms_commitment",
        "client_authorization_pubkey",
        "expected_cell_comms_pubkey",
        "expected_client_comms_pubkey",
        "coordinator_tls_host",
        "coordinator_tls_port",
        "coordinator_certificate_der_sha256",
        "context_hash",
    }
)


class CoordinatorAuthError(ValueError):
    """Raised when coordinator authentication material is invalid."""


@dataclass(frozen=True)
class CoordinatorAuthorizationContext:
    schema_version: str
    domain: str
    generated_at: str
    expires_at: str
    run_id: str
    deal_id: str
    job_id: str
    channel_address: str
    opening_transcript_hash: str
    opening_package_sha256: str
    opening_authorization_sha256: str
    init_deposit_notice_sha256: str
    deal_terms_commitment: str
    client_authorization_pubkey: str
    expected_cell_comms_pubkey: str
    expected_client_comms_pubkey: str
    coordinator_tls_host: str
    coordinator_tls_port: str
    coordinator_certificate_der_sha256: str
    context_hash: str

    @property
    def expires_at_epoch(self) -> int:
        return _parse_utc_z(self.expires_at, "expires_at")

    def to_dict(self) -> dict[str, str]:
        return {
            field: str(getattr(self, field))
            for field in sorted(_CONTEXT_FIELDS)
        }


@dataclass(frozen=True)
class CoordinatorAuthTranscript:
    challenge: bytes
    certificate_der_sha256: bytes
    opening_transcript_hash: bytes
    context_hash: bytes
    run_id: str
    deal_id: bytes
    job_id: bytes
    channel_address: bytes
    client_authorization_pubkey: bytes
    requested_scopes: tuple[str, ...]
    granted_scopes: tuple[str, ...]
    issued_at: int
    challenge_expires_at: int
    session_expires_at: int
    initial_counter: int

    def encode(self) -> bytes:
        run_id_bytes = self.run_id.encode("utf-8")
        if not 1 <= len(run_id_bytes) <= 128:
            raise CoordinatorAuthError("run_id UTF-8 length must be in 1..128")
        return b"".join(
            (
                AUTH_TRANSCRIPT_DOMAIN,
                struct.pack(">H", AUTH_TRANSCRIPT_VERSION),
                self.challenge,
                self.certificate_der_sha256,
                self.opening_transcript_hash,
                self.context_hash,
                struct.pack(">H", len(run_id_bytes)),
                run_id_bytes,
                self.deal_id,
                self.job_id,
                self.channel_address,
                self.client_authorization_pubkey,
                struct.pack(">Q", scope_mask(self.requested_scopes)),
                struct.pack(">Q", scope_mask(self.granted_scopes)),
                struct.pack(">Q", self.issued_at),
                struct.pack(">Q", self.challenge_expires_at),
                struct.pack(">Q", self.session_expires_at),
                struct.pack(">Q", self.initial_counter),
            )
        )

    def digest(self) -> bytes:
        return sha256_bytes(self.encode())

    def challenge_fields(self) -> dict[str, Any]:
        """Return only fields required to reconstruct the transcript locally."""
        return {
            "auth_schema_version": AUTH_SCHEMA_VERSION,
            "challenge": self.challenge.hex(),
            "context_hash": self.context_hash.hex(),
            "granted_scopes": list(self.granted_scopes),
            "issued_at": self.issued_at,
            "challenge_expires_at": self.challenge_expires_at,
            "session_expires_at": self.session_expires_at,
            "initial_counter": self.initial_counter,
            "transcript_hash": self.digest().hex(),
        }


def certificate_der_from_pem(certificate_pem: str) -> bytes:
    normalized = normalize_coordinator_tls_cert_pem(certificate_pem)
    try:
        return ssl.PEM_cert_to_DER_cert(normalized)
    except ValueError as exc:
        raise CoordinatorAuthError("coordinator certificate PEM is invalid") from exc


def certificate_der_sha256_hex(certificate_pem: str) -> str:
    return hashlib.sha256(certificate_der_from_pem(certificate_pem)).hexdigest()


def certificate_file_der_sha256_hex(path: Path | str) -> str:
    try:
        certificate_pem = Path(path).read_text(encoding="ascii")
    except OSError as exc:
        raise CoordinatorAuthError(f"cannot read coordinator certificate: {exc}") from exc
    return certificate_der_sha256_hex(certificate_pem)


def build_authorization_context(
    opening_package: Mapping[str, Any],
    opening_authorization: Mapping[str, Any],
    init_deposit_notice: Mapping[str, Any],
    *,
    expected_run_id: str,
    expected_deal_id: str,
    expected_cell_comms_pubkey: str,
    expected_client_comms_pubkey: str,
    coordinator_certificate_pem: str,
    generated_at: datetime | None = None,
    valid_for_seconds: int = 86_400,
) -> CoordinatorAuthorizationContext:
    """Verify the opening artifacts and return a strict public context."""
    if valid_for_seconds < 1 or valid_for_seconds > 7 * 86_400:
        raise CoordinatorAuthError("context validity must be in 1..604800 seconds")
    _require_public_key(expected_cell_comms_pubkey, "expected_cell_comms_pubkey")
    _require_public_key(expected_client_comms_pubkey, "expected_client_comms_pubkey")
    _require_hex32(expected_deal_id, "expected_deal_id")

    verify_opening_package(
        opening_package,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_sender_pubkey=expected_cell_comms_pubkey,
    )
    verify_opening_authorization(
        opening_package,
        opening_authorization,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_sender_pubkey=expected_client_comms_pubkey,
    )
    verify_init_deposit_notice(
        opening_authorization,
        init_deposit_notice,
        expected_run_id=expected_run_id,
        expected_deal_id=expected_deal_id,
        expected_sender_pubkey=expected_client_comms_pubkey,
    )

    package_cert_hash = certificate_der_sha256_hex(
        str(opening_package["coordinator_tls_cert_pem"])
    )
    actual_cert_hash = certificate_der_sha256_hex(coordinator_certificate_pem)
    if package_cert_hash != actual_cert_hash:
        raise CoordinatorAuthError(
            "OpeningPackage coordinator certificate differs from configured certificate"
        )

    if opening_authorization["deal_terms_commitment"] != init_deposit_notice[
        "deal_terms_commitment"
    ]:
        raise CoordinatorAuthError("deal terms commitment mismatch")
    channel_address = _normalized_hex32(
        init_deposit_notice["channel_address"], "channel_address"
    )
    if generated_at is None:
        generated_at = datetime.fromtimestamp(
            _parse_utc_z(
                str(init_deposit_notice["generated_at"]),
                "InitDepositNotice.generated_at",
            ),
            tz=timezone.utc,
        )
    now = generated_at.astimezone(timezone.utc).replace(microsecond=0)
    expires = now + timedelta(seconds=valid_for_seconds)

    payload: dict[str, str] = {
        "schema_version": AUTH_CONTEXT_SCHEMA,
        "domain": AUTH_CONTEXT_DOMAIN,
        "generated_at": _format_utc_z(now),
        "expires_at": _format_utc_z(expires),
        "run_id": expected_run_id,
        "deal_id": expected_deal_id,
        "job_id": expected_deal_id,
        "channel_address": channel_address,
        "opening_transcript_hash": opening_transcript_hash_hex(opening_package),
        "opening_package_sha256": _artifact_sha256(opening_package),
        "opening_authorization_sha256": _artifact_sha256(opening_authorization),
        "init_deposit_notice_sha256": _artifact_sha256(init_deposit_notice),
        "deal_terms_commitment": str(
            opening_authorization["deal_terms_commitment"]
        ),
        "client_authorization_pubkey": parse_opening_request_v1(
            bytes.fromhex(str(opening_package["opening_request_hex"]))
        ).client_authorization_public_key.hex(),
        "expected_cell_comms_pubkey": expected_cell_comms_pubkey,
        "expected_client_comms_pubkey": expected_client_comms_pubkey,
        "coordinator_tls_host": str(opening_package["coordinator_tls_host"]),
        "coordinator_tls_port": str(opening_package["coordinator_tls_port"]),
        "coordinator_certificate_der_sha256": actual_cert_hash,
    }
    payload["context_hash"] = _context_hash(payload)
    return validate_authorization_context(payload)


def validate_authorization_context(
    value: Mapping[str, Any],
    *,
    expected_certificate_der_sha256: str | None = None,
    now_epoch: int | None = None,
) -> CoordinatorAuthorizationContext:
    if not isinstance(value, Mapping):
        raise CoordinatorAuthError("authorization context must be a JSON object")
    if set(value) != _CONTEXT_FIELDS:
        missing = sorted(_CONTEXT_FIELDS - set(value))
        extras = sorted(set(value) - _CONTEXT_FIELDS)
        detail = []
        if missing:
            detail.append("missing=" + ",".join(missing))
        if extras:
            detail.append("unknown=" + ",".join(extras))
        raise CoordinatorAuthError(
            "authorization context fields are not exact: " + " ".join(detail)
        )
    if any(not isinstance(item, str) for item in value.values()):
        raise CoordinatorAuthError("authorization context values must be strings")
    data = {key: str(value[key]) for key in _CONTEXT_FIELDS}
    if data["schema_version"] != AUTH_CONTEXT_SCHEMA:
        raise CoordinatorAuthError("authorization context schema mismatch")
    if data["domain"] != AUTH_CONTEXT_DOMAIN:
        raise CoordinatorAuthError("authorization context domain mismatch")
    _require_hex32(data["deal_id"], "deal_id")
    _require_hex32(data["job_id"], "job_id")
    if data["job_id"] != data["deal_id"]:
        raise CoordinatorAuthError("job_id must equal deal_id")
    for field in (
        "channel_address",
        "opening_transcript_hash",
        "opening_package_sha256",
        "opening_authorization_sha256",
        "init_deposit_notice_sha256",
        "deal_terms_commitment",
        "coordinator_certificate_der_sha256",
        "context_hash",
    ):
        _require_hex32(data[field], field)
    for field in (
        "client_authorization_pubkey",
        "expected_cell_comms_pubkey",
        "expected_client_comms_pubkey",
    ):
        _require_public_key(data[field], field)
    if not data["run_id"] or len(data["run_id"].encode("utf-8")) > 128:
        raise CoordinatorAuthError("run_id must be 1..128 UTF-8 bytes")
    if not data["coordinator_tls_host"] or any(
        ch.isspace() for ch in data["coordinator_tls_host"]
    ):
        raise CoordinatorAuthError("coordinator TLS host is invalid")
    if not data["coordinator_tls_port"].isdigit() or not (
        1 <= int(data["coordinator_tls_port"]) <= 65535
    ):
        raise CoordinatorAuthError("coordinator TLS port is invalid")

    generated_epoch = _parse_utc_z(data["generated_at"], "generated_at")
    expires_epoch = _parse_utc_z(data["expires_at"], "expires_at")
    if expires_epoch <= generated_epoch:
        raise CoordinatorAuthError("authorization context expiry is not after generation")
    if expires_epoch - generated_epoch > 7 * 86_400:
        raise CoordinatorAuthError("authorization context validity exceeds seven days")
    now = int(datetime.now(timezone.utc).timestamp()) if now_epoch is None else now_epoch
    if generated_epoch > now + 300:
        raise CoordinatorAuthError("authorization context generation is in the future")
    if now >= expires_epoch:
        raise CoordinatorAuthError("authorization context is expired")
    if expected_certificate_der_sha256 is not None:
        _require_hex32(
            expected_certificate_der_sha256,
            "expected_certificate_der_sha256",
        )
        if data["coordinator_certificate_der_sha256"] != expected_certificate_der_sha256:
            raise CoordinatorAuthError("authorization context certificate hash mismatch")
    expected_hash = _context_hash(
        {key: value for key, value in data.items() if key != "context_hash"}
    )
    if data["context_hash"] != expected_hash:
        raise CoordinatorAuthError("authorization context hash mismatch")
    return CoordinatorAuthorizationContext(**data)


def load_authorization_context(
    path: Path | str,
    *,
    expected_certificate_der_sha256: str,
    now_epoch: int | None = None,
) -> CoordinatorAuthorizationContext:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise CoordinatorAuthError(f"authorization context not found: {path}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise CoordinatorAuthError(f"authorization context is unreadable: {exc}") from exc
    return validate_authorization_context(
        data,
        expected_certificate_der_sha256=expected_certificate_der_sha256,
        now_epoch=now_epoch,
    )


def write_authorization_context(
    path: Path | str,
    context: CoordinatorAuthorizationContext,
) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=destination.parent,
        prefix=destination.name + ".",
        suffix=".tmp",
        delete=False,
    )
    temporary = Path(handle.name)
    try:
        with handle:
            json.dump(context.to_dict(), handle, sort_keys=True, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()


def canonicalize_scopes(scopes: Iterable[str]) -> tuple[str, ...]:
    if isinstance(scopes, (str, bytes)):
        raise CoordinatorAuthError("scopes must be an array of scope names")
    values = list(scopes)
    if not values:
        raise CoordinatorAuthError("at least one authentication scope is required")
    if any(not isinstance(scope, str) for scope in values):
        raise CoordinatorAuthError("scope names must be strings")
    if len(set(values)) != len(values):
        raise CoordinatorAuthError("scope names must not be duplicated")
    unknown = sorted(set(values) - set(ALL_AUTH_SCOPES))
    if unknown:
        raise CoordinatorAuthError("unknown authentication scope(s): " + ", ".join(unknown))
    return tuple(scope for scope in ALL_AUTH_SCOPES if scope in values)


def scope_mask(scopes: Iterable[str]) -> int:
    canonical = canonicalize_scopes(scopes)
    mask = 0
    for scope in canonical:
        mask |= _SCOPE_BITS[scope]
    return mask


def make_auth_transcript(
    context: CoordinatorAuthorizationContext,
    *,
    challenge_hex: str,
    requested_scopes: Iterable[str],
    granted_scopes: Iterable[str],
    issued_at: int,
    challenge_expires_at: int,
    session_expires_at: int,
    initial_counter: int = AUTH_INITIAL_COUNTER,
) -> CoordinatorAuthTranscript:
    challenge = _hex_bytes(challenge_hex, AUTH_CHALLENGE_BYTES, "challenge")
    requested = canonicalize_scopes(requested_scopes)
    granted = canonicalize_scopes(granted_scopes)
    if not set(granted).issubset(requested):
        raise CoordinatorAuthError("granted scopes must be a subset of requested scopes")
    for name, value in (
        ("issued_at", issued_at),
        ("challenge_expires_at", challenge_expires_at),
        ("session_expires_at", session_expires_at),
        ("initial_counter", initial_counter),
    ):
        _require_u64(value, name)
    if challenge_expires_at <= issued_at:
        raise CoordinatorAuthError("challenge expiry must be after issue time")
    if session_expires_at < challenge_expires_at:
        raise CoordinatorAuthError("session expiry must not precede challenge expiry")
    return CoordinatorAuthTranscript(
        challenge=challenge,
        certificate_der_sha256=bytes.fromhex(
            context.coordinator_certificate_der_sha256
        ),
        opening_transcript_hash=bytes.fromhex(context.opening_transcript_hash),
        context_hash=bytes.fromhex(context.context_hash),
        run_id=context.run_id,
        deal_id=bytes.fromhex(context.deal_id),
        job_id=bytes.fromhex(context.job_id),
        channel_address=bytes.fromhex(context.channel_address),
        client_authorization_pubkey=bytes.fromhex(
            context.client_authorization_pubkey
        ),
        requested_scopes=requested,
        granted_scopes=granted,
        issued_at=issued_at,
        challenge_expires_at=challenge_expires_at,
        session_expires_at=session_expires_at,
        initial_counter=initial_counter,
    )


def transcript_from_challenge_response(
    response: Mapping[str, Any],
    context: CoordinatorAuthorizationContext,
    *,
    peer_certificate_der_sha256: str,
    requested_scopes: Iterable[str],
    now_epoch: int | None = None,
) -> CoordinatorAuthTranscript:
    expected_response_fields = AUTH_CHALLENGE_FIELDS | {"ok"}
    if set(response) != expected_response_fields:
        missing = sorted(expected_response_fields - set(response))
        extras = sorted(set(response) - expected_response_fields)
        detail = []
        if missing:
            detail.append("missing=" + ",".join(missing))
        if extras:
            detail.append("unknown=" + ",".join(extras))
        raise CoordinatorAuthError(
            "authentication challenge response fields are not exact: "
            + " ".join(detail)
        )
    if response.get("ok") is not True:
        raise CoordinatorAuthError("coordinator authentication challenge failed")
    if response.get("auth_schema_version") != AUTH_SCHEMA_VERSION:
        raise CoordinatorAuthError("coordinator authentication schema mismatch")
    if response.get("context_hash") != context.context_hash:
        raise CoordinatorAuthError("authentication challenge context_hash mismatch")
    if peer_certificate_der_sha256 != context.coordinator_certificate_der_sha256:
        raise CoordinatorAuthError("TLS peer certificate differs from authorization context")
    transcript = make_auth_transcript(
        context,
        challenge_hex=str(response.get("challenge", "")),
        requested_scopes=requested_scopes,
        granted_scopes=_response_scopes(response, "granted_scopes"),
        issued_at=_response_u64(response, "issued_at"),
        challenge_expires_at=_response_u64(response, "challenge_expires_at"),
        session_expires_at=_response_u64(response, "session_expires_at"),
        initial_counter=_response_u64(response, "initial_counter"),
    )
    if response.get("transcript_hash") != transcript.digest().hex():
        raise CoordinatorAuthError("authentication transcript hash mismatch")
    now = int(datetime.now(timezone.utc).timestamp()) if now_epoch is None else now_epoch
    if now >= transcript.challenge_expires_at:
        raise CoordinatorAuthError("authentication challenge is expired")
    return transcript


def sign_auth_transcript(
    transcript: CoordinatorAuthTranscript,
    client_authorization_private_key: str,
) -> str:
    public_key = private_key_to_public_key_hex(client_authorization_private_key)
    if public_key != transcript.client_authorization_pubkey.hex():
        raise CoordinatorAuthError(
            "client authorization private key does not match authentication context"
        )
    return sign_digest_hex(client_authorization_private_key, transcript.digest())


def verify_auth_transcript_signature(
    transcript: CoordinatorAuthTranscript,
    signature_hex: str,
) -> bool:
    try:
        require_lower_hex(signature_hex, P256_SIGNATURE_BYTES, "signature")
    except SigningError:
        return False
    return verify_digest_signature_hex(
        transcript.client_authorization_pubkey.hex(),
        signature_hex,
        transcript.digest(),
    )


def _artifact_sha256(message: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        canonical_json_bytes(message, include_signature=True)
    ).hexdigest()


def _context_hash(payload: Mapping[str, str]) -> str:
    return hashlib.sha256(
        json.dumps(
            dict(payload),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


def _format_utc_z(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _parse_utc_z(value: str, name: str) -> int:
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except (TypeError, ValueError) as exc:
        raise CoordinatorAuthError(f"{name} must be UTC ISO-8601 seconds with Z") from exc
    return int(parsed.timestamp())


def _normalized_hex32(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise CoordinatorAuthError(f"{name} must be a string")
    normalized = value.removeprefix("0x")
    _require_hex32(normalized, name)
    return normalized


def _require_hex32(value: str, name: str) -> None:
    try:
        require_lower_hex(value, 32, name)
    except SigningError as exc:
        raise CoordinatorAuthError(str(exc)) from exc


def _require_public_key(value: str, name: str) -> None:
    try:
        require_lower_hex(value, P256_PUBLIC_KEY_BYTES, name)
    except SigningError as exc:
        raise CoordinatorAuthError(str(exc)) from exc


def _hex_bytes(value: str, size: int, name: str) -> bytes:
    try:
        require_lower_hex(value, size, name)
    except SigningError as exc:
        raise CoordinatorAuthError(str(exc)) from exc
    return bytes.fromhex(value)


def _require_u64(value: Any, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CoordinatorAuthError(f"{name} must be an integer")
    if value < 0 or value > AUTH_MAX_U64:
        raise CoordinatorAuthError(f"{name} must be a u64")


def _response_u64(response: Mapping[str, Any], field: str) -> int:
    value = response.get(field)
    _require_u64(value, field)
    return int(value)


def _response_scopes(response: Mapping[str, Any], field: str) -> tuple[str, ...]:
    value = response.get(field)
    if not isinstance(value, list):
        raise CoordinatorAuthError(f"{field} must be an array")
    return canonicalize_scopes(value)

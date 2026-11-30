from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import secrets
import shlex
import socketserver
import ssl
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence

from protocol.opening.coordinator_auth import (
    ALL_AUTH_SCOPES,
    AUTHENTICATED_COMMAND_SCOPES,
    AUTH_CHALLENGE_BYTES,
    AUTH_CONTEXT_UNAVAILABLE_ERROR,
    AUTH_INITIAL_COUNTER,
    AUTH_MAX_U64,
    ALL_COORDINATOR_COMMANDS,
    PREAUTH_COMMANDS,
    CoordinatorAuthError,
    CoordinatorAuthorizationContext,
    CoordinatorAuthTranscript,
    canonicalize_scopes,
    certificate_file_der_sha256_hex,
    make_auth_transcript,
    verify_auth_transcript_signature,
)

from protocol.receipts.client_protocol import (
    ReceiptV2,
    receipt_v2_full_hash,
)
from protocol.abort.pending_abort import (
    Q9AbortPendingAckV1,
    Q9AbortPendingAuthorizationV1,
    sha256 as protocol_sha256,
)

try:
    from .prc_lease import PrcLeaseError
    from .receipt_store import PxeQueue, ReceiptStore
    from .tee_helper import (
        TeeHelper,
        TeeHelperError,
        default_tee_helper_command_prefix,
        default_tee_helper_path,
    )
except ImportError:
    from prc_lease import PrcLeaseError
    from receipt_store import PxeQueue, ReceiptStore
    from tee_helper import (
        TeeHelper,
        TeeHelperError,
        default_tee_helper_command_prefix,
        default_tee_helper_path,
    )


LOGGER = logging.getLogger("coordinator")

DEFAULT_OPEN_STATUS_TIMEOUT_SECONDS = 45.0
DEFAULT_INITIALIZATION_TIMEOUT_SECONDS = 90.0
INITIALIZATION_REQUEST_SCHEMA = "manufacturing_initialization_request/v1"
INITIALIZATION_RESULT_SCHEMA = "manufacturing_initialization_result/v1"
DEFAULT_AUTH_CHALLENGE_TTL_SECONDS = 30
DEFAULT_AUTH_SESSION_TTL_SECONDS = 900
DEFAULT_OPERATION_WAIT_SECONDS = 30.0
RECEIPT_V2_SIZE = 334
RECEIPT_V2_JOB_ID_OFF = 0
RECEIPT_V2_JOB_ID_END = 32
RECEIPT_V2_SEQUENCE_OFF = 32
RECEIPT_V2_SEQUENCE_END = 36
RECEIPT_V2_COMMAND_DIGEST_OFF = 68
RECEIPT_V2_COMMAND_DIGEST_END = 100
RECEIPT_V2_VERDICT_OFF = 100
RECEIPT_V2_DOMAIN_OFF = 142
RECEIPT_V2_ORIGIN_HASH_OFF = 174
RECEIPT_V2_ORIGIN_HASH_END = 206
RECEIPT_V2_CLIENT_COSIG_OFF = 270
RECEIPT_V2_DOMAIN = hashlib.sha256(b"JETSON_MFG_RECEIPT_V2").digest()
RECEIPT_V2_SENSOR_DIGEST_OFF = 101
RECEIPT_V2_SENSOR_DIGEST_END = 133
BN254_FIELD_MODULUS = (
    21888242871839275222246405745257275088548364400416034343698204186575808495617
)


def _elapsed_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)


def _now_z() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


class SessionPhase(str, Enum):
    IDLE = "IDLE"
    RECEIPT0_PENDING = "RECEIPT0_PENDING"
    WAITING_FOR_OPEN = "WAITING_FOR_OPEN"
    JOB_ACTIVE = "JOB_ACTIVE"
    JOB_CLOSING = "JOB_CLOSING"


class CoordinatorProtocolError(ValueError):
    def __init__(
        self,
        message: str,
        *,
        response_fields: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.response_fields = dict(response_fields or {})


class LeaseTermsRefusal(CoordinatorProtocolError):
    def __init__(self, reason: str):
        super().__init__("lease terms refused")
        self.reason = reason


@dataclass(frozen=True)
class JobContext:
    job_id_hex: str
    client_pubkey_hex: str
    receipt0_hex: str
    receipt0_hash_hex: str
    channel_address: str
    channel_instance_hex: str | None
    receipt0_confirmed: bool


@dataclass(frozen=True)
class OpenStatus:
    is_open: bool
    detail: str = ""


@dataclass(frozen=True)
class ChannelInitialization:
    channel_address: str
    channel_instance_sha256: str
    channel_public_keys_sha256: str
    detail: str = "Channel key imported into Cell PXE"
    deal_terms_commitment: str | None = None
    token_contract_class_id: str | None = None


@dataclass(frozen=True)
class CachedOpenConfirmation:
    job_id_hex: str
    channel_address: str
    receipt0_hash_hex: str
    latest_receipt_hash_hex: str
    detail: str
    source_command: str
    confirmed_at: str

    def to_response(self) -> dict[str, str]:
        return {
            "job_id": self.job_id_hex,
            "channel_address": self.channel_address,
            "receipt0_hash": self.receipt0_hash_hex,
            "latest_receipt_hash": self.latest_receipt_hash_hex,
            "detail": self.detail,
            "source_command": self.source_command,
            "confirmed_at": self.confirmed_at,
        }


class OpenStatusProvider(Protocol):
    def get_open_status(self, context: JobContext) -> OpenStatus:
        ...


class ChannelInitializer(Protocol):
    def initialize_channel(
        self,
        *,
        channel_address: str,
        channel_instance_hex: str,
        channel_decryption_key: str,
        token_address: str | None = None,
    ) -> ChannelInitialization:
        ...


class AuthorizationContextProvider(Protocol):
    def load(self) -> CoordinatorAuthorizationContext:
        ...


@dataclass(frozen=True)
class PendingCoordinatorAuthorization:
    context: CoordinatorAuthorizationContext
    transcript: CoordinatorAuthTranscript
    monotonic_deadline: float
    generation: int | None = None


@dataclass
class AuthorizedCoordinatorSession:
    context: CoordinatorAuthorizationContext
    granted_scopes: frozenset[str]
    wall_expires_at: int
    monotonic_deadline: float
    next_request_counter: int
    generation: int | None = None


@dataclass
class CoordinatorJob:
    """The lease's job and its accepted operations, independent of connections."""
    phase: SessionPhase = SessionPhase.IDLE
    job_id_hex: str | None = None
    client_pubkey_hex: str | None = None
    receipt0_hex: str | None = None
    receipt0_hash_hex: str | None = None
    channel_address: str | None = None
    channel_instance_hex: str | None = None
    receipt0_confirmed: bool = False
    open_confirmation: Any = None
    prc_job: bool = False
    lock: Any = field(default_factory=threading.Lock, repr=False)
    operation_in_flight: str | None = None
    blocked_reason: str | None = None
    prc_results: dict[str, dict[str, Any]] = field(default_factory=dict)
    latest_accepted_receipt: str | None = None
    prc_abort_replay: Any = None


class CoordinatorRuntimeLease:
    """Process-local owner of the single TA job served by this coordinator."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._owner: object | None = None
        self._job_id_hex: str | None = None
        self.job = CoordinatorJob()

    def view(self, owner: object) -> CoordinatorJob | None:
        """The job, for the connection attached to it; None for any other."""
        with self._lock:
            return self.job if self._owner is not None and self._owner is owner else None

    def reattach(self, owner: object, job_id_hex: str) -> bool:
        """Attach ``owner`` to the open job when its authenticated context names it.
        The previously attached connection loses access (it has ended, or is stale)."""
        with self._lock:
            if (self._owner is None or self._job_id_hex != job_id_hex
                    or (self.job.phase == SessionPhase.IDLE
                        and self.job.operation_in_flight != "begin_job"
                        and self.job.blocked_reason is None)):
                return False
            self._owner = owner
            return True

    def acquire(self, owner: object, job_id_hex: str) -> None:
        with self._lock:
            if self._owner is not None and self._owner is not owner:
                raise CoordinatorProtocolError(
                    f"another coordinator session already owns active job {self._job_id_hex}"
                )
            self._owner = owner
            self._job_id_hex = job_id_hex

    def release(self, owner: object) -> None:
        with self._lock:
            if self._owner is owner:
                self._owner = None
                self._job_id_hex = None
                self.job = CoordinatorJob(lock=self.job.lock)

    def operation_job(self, owner: object, command: str) -> CoordinatorJob:
        with self._lock:
            if self._owner is not None and self._owner is not owner:
                raise CoordinatorProtocolError(
                    f"{command} rejected: another coordinator session owns active job {self._job_id_hex}"
                )
            return self.job

    def release_job(self, job: CoordinatorJob) -> None:
        with self._lock:
            if self.job is job:
                self._owner = None
                self._job_id_hex = None
                self.job = CoordinatorJob(lock=job.lock)

    def check_operation_job(self, owner: object, job: CoordinatorJob, command: str) -> None:
        with self._lock:
            if self.job is not job or (self._owner is not None and self._owner is not owner):
                raise CoordinatorProtocolError(f"{command} rejected: connection is no longer attached to the job")

    def reject_if_other_active(self, owner: object, command: str) -> None:
        with self._lock:
            if self._owner is not None and self._owner is not owner:
                raise CoordinatorProtocolError(
                    f"{command} rejected: another coordinator session owns active job {self._job_id_hex}"
                )


def _bytes32_field_hex(value: str) -> str:
    return f"{int(value, 16) % BN254_FIELD_MODULUS:064x}"


def _normalized_hex(value: Any, *, expected_len: int) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower().removeprefix("0x")
    try:
        bytes.fromhex(normalized)
    except ValueError:
        return None
    return normalized if len(normalized) == expected_len else None


def _normalized_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower().removeprefix("0x")
    return normalized or None


class CommandOpenStatusProvider:
    """Call a direct Aztec status helper before post-open TA work."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        node_url: str,
        wallet_alias: str,
        workdir: str,
        timeout_seconds: float,
    ):
        if not command:
            raise ValueError("Aztec OPEN status command cannot be empty")
        if not node_url:
            raise ValueError("Aztec OPEN status provider requires a node URL")
        if not wallet_alias:
            raise ValueError("Aztec OPEN status provider requires a wallet alias")
        if not workdir:
            raise ValueError("Aztec OPEN status provider requires a workdir")
        if timeout_seconds <= 0:
            raise ValueError("Aztec OPEN status timeout must be positive")
        self.command = list(command)
        self.node_url = node_url
        self.wallet_alias = wallet_alias
        self.workdir = workdir
        self.timeout_seconds = timeout_seconds

    def get_open_status(self, context: JobContext) -> OpenStatus:
        argv = [
            *self.command,
            "--node",
            self.node_url,
            "--wallet-alias",
            self.wallet_alias,
            "--channel-address",
            self._address_arg(context.channel_address),
            "--expected-receipt0-hash",
            context.receipt0_hash_hex,
            "--job-id",
            context.job_id_hex,
        ]
        if context.channel_instance_hex is None:
            return OpenStatus(False, "direct OPEN provider requires channel_instance_hex")
        argv.extend(["--channel-instance-hex", context.channel_instance_hex])
        env = dict(os.environ)
        env["AZTEC_NODE_URL"] = self.node_url
        env["AZTEC_TSX_WORKDIR"] = self.workdir

        try:
            completed = subprocess.run(
                argv,
                check=False,
                capture_output=True,
                text=True,
                env=env,
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(
                f"Aztec OPEN status provider timed out after {self.timeout_seconds:g}s"
            ) from exc
        except OSError as exc:
            raise OSError(f"Aztec OPEN status provider unavailable: {exc}") from exc

        if completed.returncode != 0:
            detail = self._short_output(completed.stderr) or self._short_output(
                completed.stdout
            )
            return OpenStatus(
                False,
                f"Aztec OPEN status provider exited {completed.returncode}: {detail}",
            )

        data = self._last_json_object(completed.stdout)
        if data is None:
            return OpenStatus(False, "Aztec OPEN status provider returned no JSON object")

        channel_address = _normalized_text(data.get("channel_address"))
        if channel_address != context.channel_address:
            return OpenStatus(
                False,
                "direct OPEN provider channel mismatch: "
                f"expected {context.channel_address}, got {channel_address}",
            )

        latest_receipt_hash = _normalized_hex(
            data.get("latest_receipt_hash"),
            expected_len=64,
        )
        expected_latest = _bytes32_field_hex(context.receipt0_hash_hex)
        if latest_receipt_hash != expected_latest:
            return OpenStatus(
                False,
                "direct OPEN provider latest_receipt_hash mismatch: "
                f"expected {expected_latest}, got {latest_receipt_hash}",
            )

        status = data.get("status_label") or data.get("status")
        if data.get("is_open") is not True:
            return OpenStatus(False, f"direct OPEN provider reports not open: {status}")
        return OpenStatus(True, f"direct Aztec provider reports {status}")

    @staticmethod
    def _address_arg(value: str) -> str:
        return value if value.startswith("0x") else f"0x{value}"

    @staticmethod
    def _last_json_object(stdout: str) -> Mapping[str, Any] | None:
        for line in reversed(stdout.splitlines()):
            text = line.strip()
            if not text:
                continue
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(data, Mapping):
                return data
        return None

    @staticmethod
    def _short_output(value: str, *, limit: int = 500) -> str:
        text = " ".join(value.strip().split())
        if len(text) > limit:
            return text[: limit - 3] + "..."
        return text


class CommandChannelInitializer:
    """Import a TLS-delivered Channel key into the persistent Cell PXE."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        node_url: str,
        wallet_alias: str,
        workdir: str,
        timeout_seconds: float,
    ):
        if not command:
            raise ValueError("Channel initialization command cannot be empty")
        if not node_url:
            raise ValueError("Channel initializer requires a node URL")
        if not wallet_alias:
            raise ValueError("Channel initializer requires a wallet alias")
        if not workdir:
            raise ValueError("Channel initializer requires a workdir")
        if timeout_seconds <= 0:
            raise ValueError("Channel initialization timeout must be positive")
        self.command = list(command)
        self.node_url = node_url
        self.wallet_alias = wallet_alias
        self.workdir = workdir
        self.timeout_seconds = timeout_seconds

    def initialize_channel(
        self,
        *,
        channel_address: str,
        channel_instance_hex: str,
        channel_decryption_key: str,
        token_address: str | None = None,
    ) -> ChannelInitialization:
        argv = [
            *self.command,
            "--node",
            self.node_url,
            "--wallet-alias",
            self.wallet_alias,
            "--channel-address",
            CommandOpenStatusProvider._address_arg(channel_address),
            "--channel-instance-hex",
            channel_instance_hex,
        ]
        stdin_payload = json.dumps(
            {
                "schema_version": INITIALIZATION_REQUEST_SCHEMA,
                "channel_decryption_key": channel_decryption_key,
                **({"token_address": token_address} if token_address is not None else {}),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        env = dict(os.environ)
        env["AZTEC_NODE_URL"] = self.node_url
        env["AZTEC_TSX_WORKDIR"] = self.workdir
        try:
            completed = subprocess.run(
                argv,
                input=stdin_payload,
                check=False,
                capture_output=True,
                text=True,
                env=env,
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(
                "Channel initialization timed out before protected job start"
            ) from exc
        except OSError as exc:
            raise OSError(f"Channel initializer unavailable: {exc}") from exc

        if completed.returncode != 0:
            detail = CommandOpenStatusProvider._short_output(
                completed.stderr
            ) or CommandOpenStatusProvider._short_output(completed.stdout)
            detail = detail.replace(channel_decryption_key, "[redacted-channel-key]")
            raise RuntimeError(
                f"Channel initializer exited {completed.returncode}: {detail}"
            )

        data = CommandOpenStatusProvider._last_json_object(completed.stdout)
        if data is None:
            raise RuntimeError("Channel initializer returned no JSON object")
        if data.get("schema_version") != INITIALIZATION_RESULT_SCHEMA:
            raise RuntimeError("Channel initializer returned an unexpected schema")
        normalized_channel = _normalized_text(data.get("channel_address"))
        if normalized_channel != channel_address:
            raise RuntimeError("Channel initializer returned a different Channel address")
        instance_sha256 = _normalized_hex(
            data.get("channel_instance_sha256"), expected_len=64
        )
        expected_instance_sha256 = hashlib.sha256(
            bytes.fromhex(channel_instance_hex)
        ).hexdigest()
        if instance_sha256 != expected_instance_sha256:
            raise RuntimeError("Channel initializer returned a different instance binding")
        public_keys_sha256 = _normalized_hex(
            data.get("channel_public_keys_sha256"), expected_len=64
        )
        if public_keys_sha256 is None:
            raise RuntimeError("Channel initializer omitted its public-key binding")
        if data.get("channel_secret_imported") is not True:
            raise RuntimeError("Channel initializer did not confirm key import")
        if data.get("public_keys_match") is not True:
            raise RuntimeError("Channel initializer did not confirm public-key equality")
        return ChannelInitialization(
            channel_address=normalized_channel,
            channel_instance_sha256=instance_sha256,
            channel_public_keys_sha256=public_keys_sha256,
            deal_terms_commitment=_normalized_hex(data.get("deal_terms_commitment"), expected_len=64),
            token_contract_class_id=_normalized_hex(data.get("token_contract_class_id"), expected_len=64),
        )


class CommandTermsChecker:
    def __init__(self, command: Sequence[str], *, workdir: str, timeout_seconds: float):
        self.command = list(command)
        self.workdir = workdir
        self.timeout_seconds = timeout_seconds

    def check(self, payload: Mapping[str, Any]) -> None:
        env = dict(os.environ)
        env["AZTEC_TSX_WORKDIR"] = self.workdir
        try:
            completed = subprocess.run(self.command, input=json.dumps(payload), check=False,
                capture_output=True, text=True, env=env, timeout=self.timeout_seconds)
            data = CommandOpenStatusProvider._last_json_object(completed.stdout)
        except (OSError, subprocess.SubprocessError, ValueError, TypeError):
            raise LeaseTermsRefusal("T1-T3: terms checker unavailable") from None
        if completed.returncode != 0 or not isinstance(data, Mapping):
            raise LeaseTermsRefusal("T1-T3: terms checker failed")
        if data.get("ok") is not True:
            reason = data.get("reason")
            if not isinstance(reason, str) or not reason.startswith(("T1:", "T2:", "T3:")):
                reason = "T1-T3: terms checker refused"
            raise LeaseTermsRefusal(reason[:200])


def _check_terms_policy(terms: Mapping[str, Any], bounds: Mapping[str, Any]) -> None:
    try:
        prc = terms.get("prc")
        if prc is not None:
            scope = prc["scope_mask"]
            allowed = bounds["allowed_prc_scope_mask"]
            if (type(scope) is not int or scope not in (1, 2, 3) or
                    type(allowed) is not int or allowed not in (1, 2, 3) or scope & ~allowed):
                raise LeaseTermsRefusal("T4: PRC scope outside policy")
        escrow = int(terms["escrow_amount"], 16)
        transitions = int(terms["max_transitions"], 16)
        limits = [bounds[name] for name in ("min_escrow", "max_escrow", "min_transitions", "max_transitions")]
        if any(type(value) is not int or value < 0 for value in limits):
            raise ValueError("invalid policy bounds")
        if not limits[0] <= escrow <= limits[1]:
            raise LeaseTermsRefusal("T4: escrow outside policy")
        if not limits[2] <= transitions <= limits[3]:
            raise LeaseTermsRefusal("T4: maximum transitions outside policy")
    except LeaseTermsRefusal:
        raise
    except (KeyError, TypeError, ValueError, OverflowError):
        raise LeaseTermsRefusal("T4: lease terms outside policy or policy invalid") from None


def _job_field(name: str, default: Any) -> property:
    """Use the captured operation job, or the connection's authorized view."""
    def get(self):
        job = getattr(self._operation, 'job', None) or self._runtime_lease.view(self._lease_owner)
        return getattr(job, name) if job is not None else default

    def put(self, value):
        job = getattr(self._operation, 'job', None) or self._runtime_lease.view(self._lease_owner)
        if job is None:
            raise CoordinatorProtocolError("this connection is not attached to the coordinator's job")
        setattr(job, name, value)
    return property(get, put)


class CoordinatorSession:
    """Per-connection coordinator state machine. Authentication is per
    connection; the job is the process's (``CoordinatorJob``)."""

    phase = _job_field('phase', SessionPhase.IDLE)
    job_id_hex = _job_field('job_id_hex', None)
    client_pubkey_hex = _job_field('client_pubkey_hex', None)
    receipt0_hex = _job_field('receipt0_hex', None)
    receipt0_hash_hex = _job_field('receipt0_hash_hex', None)
    channel_address = _job_field('channel_address', None)
    channel_instance_hex = _job_field('channel_instance_hex', None)
    receipt0_confirmed = _job_field('receipt0_confirmed', False)
    _open_confirmation = _job_field('open_confirmation', None)
    _prc_job = _job_field('prc_job', False)
    _prc_abort_replay = _job_field('prc_abort_replay', None)

    def __init__(
        self,
        tee_helper: TeeHelper,
        receipt_store: ReceiptStore,
        pxe_queue: PxeQueue | None = None,
        open_status_provider: OpenStatusProvider | None = None,
        channel_initializer: ChannelInitializer | None = None,
        runtime_lease: CoordinatorRuntimeLease | None = None,
        authorization_context_provider: AuthorizationContextProvider | None = None,
        coordinator_certificate_der_sha256: str | None = None,
        allowed_auth_scopes: Sequence[str] = ALL_AUTH_SCOPES,
        auth_challenge_ttl_seconds: int = DEFAULT_AUTH_CHALLENGE_TTL_SECONDS,
        auth_session_ttl_seconds: int = DEFAULT_AUTH_SESSION_TTL_SECONDS,
        wall_time: Callable[[], float] = time.time,
        monotonic_time: Callable[[], float] = time.monotonic,
        challenge_bytes: Callable[[int], bytes] = secrets.token_bytes,
        prc_executor: Any | None = None,
        operation_wait_seconds: float = DEFAULT_OPERATION_WAIT_SECONDS,
        terms_checker: CommandTermsChecker | None = None,
        prc_policy_fingerprint: str | None = None,
    ):
        self._tee_helper = tee_helper
        self._prc_executor = prc_executor
        self._receipt_store = receipt_store
        self._pxe_queue = pxe_queue
        self._open_status_provider = open_status_provider
        self._channel_initializer = channel_initializer
        self._terms_checker = terms_checker
        self._prc_policy_fingerprint = prc_policy_fingerprint
        self._runtime_lease = runtime_lease or CoordinatorRuntimeLease()
        self._lease_owner = object()
        self._operation = threading.local()
        if operation_wait_seconds <= 0:
            raise ValueError("operation wait must be positive")
        self._operation_wait_seconds = operation_wait_seconds
        self._authorization_context_provider = authorization_context_provider
        self._coordinator_certificate_der_sha256 = (
            coordinator_certificate_der_sha256
        )
        self._allowed_auth_scopes = frozenset(
            canonicalize_scopes(allowed_auth_scopes)
        )
        if auth_challenge_ttl_seconds < 1 or auth_challenge_ttl_seconds > 300:
            raise ValueError("auth challenge TTL must be in 1..300 seconds")
        if auth_session_ttl_seconds < auth_challenge_ttl_seconds:
            raise ValueError("auth session TTL must not be shorter than challenge TTL")
        if auth_session_ttl_seconds > 86_400:
            raise ValueError("auth session TTL must not exceed 86400 seconds")
        self._auth_challenge_ttl_seconds = auth_challenge_ttl_seconds
        self._auth_session_ttl_seconds = auth_session_ttl_seconds
        self._wall_time = wall_time
        self._monotonic_time = monotonic_time
        self._challenge_bytes = challenge_bytes
        self._pending_authorization: PendingCoordinatorAuthorization | None = None
        self._authorization: AuthorizedCoordinatorSession | None = None
        self.attest_evidence_hex: str | None = None
        self.attest_purpose: str | None = None
        self.attest_challenge_hex: str | None = None

    def handle_request(self, request: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(request, Mapping):
            raise CoordinatorProtocolError("request must be a JSON object")

        command = request.get("command")
        if not isinstance(command, str):
            raise CoordinatorProtocolError("request.command must be a string")

        handlers = {
            "get_pubkey": self._handle_get_pubkey,
            "attest": self._handle_attest,
            "auth_challenge": self._handle_auth_challenge,
            "auth_response": self._handle_auth_response,
            "begin_job": self._handle_begin_job,
            "prc_begin_run": self._handle_prc_begin_run,
            "prc_dispatch": self._handle_prc_dispatch,
            "get_prc_pending": self._handle_get_prc_pending,
            "get_prc_result": self._handle_get_prc_result,
            "abort_pending_prc_receipt": self._handle_abort_pending_prc_receipt,
            "confirm_open_onchain": self._handle_confirm_open_onchain,
            "refresh_open_status": self._handle_refresh_open_status,
            "get_local_state": self._handle_get_local_state,
            "get_state": self._handle_get_state,
            "confirm_state": self._handle_confirm_state,
            "close_job": self._handle_close_job,
        }
        if set(handlers) != ALL_COORDINATOR_COMMANDS:
            raise RuntimeError("coordinator command authentication table is incomplete")
        handler = handlers.get(command)
        if handler is None:
            raise CoordinatorProtocolError(f"unsupported command: {command}")

        control = self._authorization_context_provider
        try:
            self._authorize_request(command, request)
        except Exception as exc:
            if hasattr(control, 'refused'):
                control.refused(exc)
            raise
        locked_commands = {
            "get_pubkey", "attest",
            "begin_job", "confirm_state", "confirm_open_onchain", "refresh_open_status",
            "prc_begin_run", "prc_dispatch", "get_prc_pending",
            "abort_pending_prc_receipt", "close_job",
        }
        if command not in locked_commands:
            try:
                if command not in PREAUTH_COMMANDS and hasattr(control, 'fence'):
                    control.fence(self._authorization, command)
                return handler(request)
            except Exception as exc:
                if hasattr(control, 'refused'):
                    control.refused(exc)
                raise
        job = (self._runtime_lease.job if command in PREAUTH_COMMANDS else
               self._runtime_lease.operation_job(self._lease_owner, command))
        if not job.lock.acquire(timeout=self._operation_wait_seconds):
            raise CoordinatorProtocolError("operation in progress")
        flight_started = False
        try:
            if command not in PREAUTH_COMMANDS:
                # The request may have waited for the lock past its session's deadline.
                self._authorize_request(command, request, after_wait=True)
            if hasattr(control, 'fence') and command not in PREAUTH_COMMANDS:
                control.fence(self._authorization, command)
            try:
                if command not in PREAUTH_COMMANDS:
                    self._runtime_lease.check_operation_job(self._lease_owner, job, command)
            except CoordinatorProtocolError:
                if command == "close_job":
                    terminal = self._stored_terminal_receipt()
                    if terminal is not None:
                        return {"ok": True, "state": SessionPhase.IDLE.value,
                                "job_id": self._authorization.context.job_id, "receipt": terminal}
                raise
            if job.blocked_reason is not None:
                raise CoordinatorProtocolError(f"job blocked: {job.blocked_reason}")
            if command not in PREAUTH_COMMANDS:
                self._operation.job = job
            job.operation_in_flight = command
            if hasattr(control, 'operation_started'):
                control.operation_started(command, request)
                flight_started = True
            return handler(request)
        except Exception as exc:
            if hasattr(control, 'refused'):
                control.refused(exc)
            raise
        finally:
            if flight_started:
                control.operation_finished()
            job.operation_in_flight = None
            self._operation.job = None
            job.lock.release()

    def _ok(self, **payload: Any) -> dict[str, Any]:
        response = {"ok": True, "state": self.phase.value}
        response.update(payload)
        return response

    def _require_authorization_current(self, authorization: AuthorizedCoordinatorSession) -> None:
        """Refuse once the session or its authorization context has expired.

        Reads the clocks only; the request counter is not touched, so the check
        can run again after a request has waited for the job lock."""
        now_wall = int(self._wall_time())
        if (
            now_wall >= authorization.wall_expires_at
            or now_wall >= authorization.context.expires_at_epoch
            or self._monotonic_time() >= authorization.monotonic_deadline
        ):
            self._authorization = None
            raise CoordinatorProtocolError("coordinator authorization session expired")

    def _authorize_request(
        self,
        command: str,
        request: Mapping[str, Any],
        *,
        after_wait: bool = False,
    ) -> None:
        """Authenticate a request. With ``after_wait`` (a request that waited for
        the job lock) only the session and context deadlines are checked again;
        the request counter was already consumed."""
        if command in PREAUTH_COMMANDS:
            if "request_counter" in request:
                raise CoordinatorProtocolError(
                    f"{command} must not carry an authenticated request counter"
                )
            return

        required_scope = AUTHENTICATED_COMMAND_SCOPES.get(command)
        if required_scope is None:
            raise CoordinatorProtocolError(
                f"coordinator command has no authentication classification: {command}"
            )
        authorization = self._authorization
        if authorization is None:
            raise CoordinatorProtocolError(
                f"{command} requires MFG_COORD_AUTH_V1 authentication"
            )
        self._require_authorization_current(authorization)
        if after_wait:
            return
        if hasattr(self._authorization_context_provider, 'customer_request'):
            self._authorization_context_provider.customer_request(authorization)
        if required_scope not in authorization.granted_scopes:
            raise CoordinatorProtocolError(
                f"{command} requires ungranted scope {required_scope}"
            )

        counter = request.get("request_counter")
        if isinstance(counter, bool) or not isinstance(counter, int):
            raise CoordinatorProtocolError("request.request_counter must be an integer")
        if counter < 0 or counter > AUTH_MAX_U64:
            raise CoordinatorProtocolError(
                "request.request_counter must be an unsigned 64-bit integer"
            )
        if counter != authorization.next_request_counter:
            raise CoordinatorProtocolError(
                "request counter mismatch: expected "
                f"{authorization.next_request_counter}, got {counter}"
            )
        if authorization.next_request_counter >= AUTH_MAX_U64:
            self._authorization = None
            raise CoordinatorProtocolError("coordinator request counter exhausted")

        authorization.next_request_counter += 1
        if command == "begin_job":
            self._require_authenticated_begin_job_context(
                request,
                authorization.context,
            )

    def _require_authenticated_begin_job_context(
        self,
        request: Mapping[str, Any],
        context: CoordinatorAuthorizationContext,
    ) -> None:
        job_id = self._normalized_request_hex(request, "job_id", 32)
        client_pubkey = self._normalized_request_hex(request, "client_pubkey", 64)
        channel_address = self._normalized_request_hex(
            request,
            "channel_address",
            32,
        )
        if job_id != context.job_id:
            raise CoordinatorProtocolError("begin_job job_id differs from authorized context")
        if client_pubkey != context.client_authorization_pubkey:
            raise CoordinatorProtocolError(
                "begin_job client_pubkey differs from authorized context"
            )
        if channel_address != context.channel_address:
            raise CoordinatorProtocolError(
                "begin_job channel_address differs from authorized context"
            )

    @staticmethod
    def _normalized_request_hex(
        request: Mapping[str, Any],
        field: str,
        byte_length: int,
    ) -> str:
        value = request.get(field)
        if not isinstance(value, str):
            raise CoordinatorProtocolError(f"request.{field} must be a hex string")
        normalized = value.removeprefix("0x")
        if (
            normalized != normalized.lower()
            or len(normalized) != byte_length * 2
            or any(ch not in "0123456789abcdef" for ch in normalized)
        ):
            raise CoordinatorProtocolError(
                f"request.{field} must be {byte_length}-byte lowercase hex"
            )
        return normalized

    def _handle_auth_challenge(self, request: Mapping[str, Any]) -> dict[str, Any]:
        if self._authorization is not None:
            raise CoordinatorProtocolError("connection is already authenticated")
        raw_scopes = request.get("requested_scopes")
        if not isinstance(raw_scopes, list):
            raise CoordinatorProtocolError("request.requested_scopes must be an array")
        try:
            requested_scopes = canonicalize_scopes(raw_scopes)
        except CoordinatorAuthError as exc:
            raise CoordinatorProtocolError(str(exc)) from exc
        provider = self._authorization_context_provider
        if provider is None or self._coordinator_certificate_der_sha256 is None:
            raise CoordinatorProtocolError(AUTH_CONTEXT_UNAVAILABLE_ERROR)
        try:
            if hasattr(provider, 'authorization_snapshot'):
                context, activation_scopes, generation = provider.authorization_snapshot()
            else:
                context, activation_scopes, generation = provider.load(), self._allowed_auth_scopes, None
            if not isinstance(context, CoordinatorAuthorizationContext):
                raise CoordinatorAuthError("provider returned an invalid context")
            if (
                context.coordinator_certificate_der_sha256
                != self._coordinator_certificate_der_sha256
            ):
                raise CoordinatorAuthError(
                    "authorization context does not match coordinator certificate"
                )
        except Exception:
            raise CoordinatorProtocolError(
                AUTH_CONTEXT_UNAVAILABLE_ERROR
            ) from None
        granted_scopes = tuple(
            scope for scope in requested_scopes
            if scope in self._allowed_auth_scopes and scope in activation_scopes
        )
        if not granted_scopes:
            raise CoordinatorProtocolError("server policy grants none of the requested scopes")

        challenge = self._challenge_bytes(AUTH_CHALLENGE_BYTES)
        if not isinstance(challenge, bytes) or len(challenge) != AUTH_CHALLENGE_BYTES:
            raise CoordinatorProtocolError("coordinator challenge generator failed")
        issued_at = int(self._wall_time())
        challenge_expires_at = min(
            issued_at + self._auth_challenge_ttl_seconds,
            context.expires_at_epoch,
        )
        session_expires_at = min(
            issued_at + self._auth_session_ttl_seconds,
            context.expires_at_epoch,
        )
        try:
            transcript = make_auth_transcript(
                context,
                challenge_hex=challenge.hex(),
                requested_scopes=requested_scopes,
                granted_scopes=granted_scopes,
                issued_at=issued_at,
                challenge_expires_at=challenge_expires_at,
                session_expires_at=session_expires_at,
                initial_counter=AUTH_INITIAL_COUNTER,
            )
        except CoordinatorAuthError as exc:
            raise CoordinatorProtocolError(str(exc)) from exc
        self._pending_authorization = PendingCoordinatorAuthorization(
            context=context,
            transcript=transcript,
            monotonic_deadline=(
                self._monotonic_time() + self._auth_challenge_ttl_seconds
            ),
            generation=generation,
        )
        return {"ok": True, **transcript.challenge_fields()}

    def _handle_auth_response(self, request: Mapping[str, Any]) -> dict[str, Any]:
        if self._authorization is not None:
            raise CoordinatorProtocolError("connection is already authenticated")
        pending = self._pending_authorization
        self._pending_authorization = None
        if pending is None:
            raise CoordinatorProtocolError("no pending coordinator challenge")
        if (
            self._monotonic_time() >= pending.monotonic_deadline
            or int(self._wall_time()) >= pending.transcript.challenge_expires_at
        ):
            raise CoordinatorProtocolError("coordinator challenge expired")
        challenge = self._normalized_request_hex(
            request,
            "challenge",
            AUTH_CHALLENGE_BYTES,
        )
        if challenge != pending.transcript.challenge.hex():
            raise CoordinatorProtocolError("coordinator challenge mismatch")
        signature = request.get("signature")
        if not isinstance(signature, str) or not verify_auth_transcript_signature(
            pending.transcript,
            signature,
        ):
            raise CoordinatorProtocolError(
                "coordinator authentication signature verification failed"
            )
        remaining_seconds = max(
            0,
            pending.transcript.session_expires_at - int(self._wall_time()),
        )
        if remaining_seconds == 0:
            raise CoordinatorProtocolError("coordinator authorization session expired")
        self._authorization = AuthorizedCoordinatorSession(
            context=pending.context,
            granted_scopes=frozenset(pending.transcript.granted_scopes),
            wall_expires_at=pending.transcript.session_expires_at,
            monotonic_deadline=self._monotonic_time() + remaining_seconds,
            next_request_counter=pending.transcript.initial_counter,
            generation=pending.generation,
        )
        if hasattr(self._authorization_context_provider, 'fence'):
            try:
                self._authorization_context_provider.fence(self._authorization, 'auth_response')
            except CoordinatorProtocolError:
                self._authorization = None
                raise
        # A connection authenticated for the job the coordinator already holds (the
        # customer reconnected after its stream dropped) reattaches to it (E6-3).
        reattached = self._runtime_lease.reattach(self._lease_owner, pending.context.job_id)
        if reattached:
            LOGGER.warning("connection reattached to open job %s in phase %s",
                           pending.context.job_id, self.phase.value)
        return self._ok(
            authenticated=True,
            context_hash=pending.context.context_hash,
            granted_scopes=list(pending.transcript.granted_scopes),
            session_expires_at=pending.transcript.session_expires_at,
            next_request_counter=pending.transcript.initial_counter,
        )

    def _handle_prc_begin_run(self, request: Mapping[str, Any]) -> dict[str, Any]:
        self._require_cached_open_for_active_work("prc_begin_run")
        if self._prc_executor is None:
            raise CoordinatorProtocolError("PRC lease execution is not configured")
        scenario = request.get("scenario")
        if not isinstance(scenario, str):
            raise CoordinatorProtocolError("scenario must be a string")
        try:
            return self._ok(nonce=self._prc_executor.begin_run(scenario).hex())
        except RuntimeError as exc:
            raise CoordinatorProtocolError(str(exc)) from exc

    def _handle_get_prc_pending(self, request: Mapping[str, Any]) -> dict[str, Any]:
        del request
        self._require_phase(SessionPhase.JOB_ACTIVE)
        if self._prc_executor is None:
            raise CoordinatorProtocolError("PRC lease execution is not configured")
        try:
            pending = self._prc_executor.helper.pending()
        except RuntimeError as exc:
            raise CoordinatorProtocolError(str(exc)) from exc
        if pending['job_id'] != self._current_job_id() or pending['origin_hash'] != self.receipt0_hash_hex:
            raise CoordinatorProtocolError("PRC pending state does not match active lease")
        return self._ok(pending=pending)

    def _handle_get_prc_result(self, request: Mapping[str, Any]) -> dict[str, Any]:
        execution_id = self._normalized_request_hex(request, "execution_id", 16)
        job = self._runtime_lease.view(self._lease_owner)
        result = job.prc_results.get(execution_id) if job is not None else None
        if (result is not None and result.get('status') not in ('in_progress', 'pending_abort', 'unknown')
                and self._prc_executor is not None and hasattr(self._prc_executor, 'get_result')):
            archived = self._prc_executor.get_result(execution_id, job.job_id_hex)
            if archived is not None:
                result = archived
        elif (job is None and self._authorization is not None and self._prc_executor is not None
              and hasattr(self._prc_executor, 'get_result')):
            result = self._prc_executor.get_result(execution_id, self._authorization.context.job_id)
        return self._ok(**(dict(result) if result is not None else {"status": "unknown"}))

    def _handle_prc_dispatch(self, request: Mapping[str, Any]) -> dict[str, Any]:
        self._require_cached_open_for_active_work("prc_dispatch")
        if self._prc_executor is None:
            raise CoordinatorProtocolError("PRC lease execution is not configured")
        intent = bytes.fromhex(self._require_hex(request, "signed_intent"))
        binding = bytes.fromhex(self._require_hex(request, "binding"))
        runtime = bytes.fromhex(self._require_hex(request, "runtime"))
        index = request.get("operation_index")
        from protocol.prc.lease import derive_execution_id
        if len(intent) != 402:
            raise CoordinatorProtocolError("invalid signed intent")
        execution_id = derive_execution_id(intent[:338]).hex()
        job = self._operation.job
        previous = job.prc_results.get(execution_id)
        if previous is not None:
            if previous.get('status') in ('in_progress', 'pending_abort', 'unknown'):
                raise CoordinatorProtocolError(f"operation {previous['status']}")
            return self._ok(**previous)
        job.prc_results[execution_id] = {'status': 'in_progress'}
        try:
            result = self._prc_executor.dispatch(intent, binding, runtime, index)
        except RuntimeError as exc:
            job.prc_results[execution_id] = {'status': 'pending_abort'}
            raise CoordinatorProtocolError(str(exc)) from exc
        except OSError:
            job.prc_results[execution_id] = {'status': 'unknown'}
            job.blocked_reason = "PRC operation evidence could not be stored"
            raise
        except Exception:
            job.prc_results[execution_id] = {'status': 'unknown'}
            raise
        try:
            fields = ('hello', 'binding', 'command', 'report', 'ta_result', 'receipt', 'status')
            if not isinstance(result, dict) or any(not isinstance(result.get(name), str) for name in fields):
                raise CoordinatorProtocolError("PRC verification payload is incomplete")
            if not all(result[name] for name in fields if name != 'receipt'):
                raise CoordinatorProtocolError("PRC verification payload is incomplete")
            for name in fields[:-1]:
                bytes.fromhex(result[name])
            expected_status = ('AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE' if result['receipt'] else
                               'AUTHENTICATED_NON_EARNING_PENDING')
            if result['status'] != expected_status:
                raise CoordinatorProtocolError("PRC verification payload status is inconsistent")
            if result['receipt']:
                receipt = self._receipt_v2_fields(result['receipt'])
                if (receipt['job_id'].hex() != self._current_job_id()
                        or receipt['origin_hash'].hex() != self.receipt0_hash_hex
                        or receipt['command_digest'] != hashlib.sha256(bytes.fromhex(result['command'])).digest()
                        or receipt['sensor_digest'] != hashlib.sha256(bytes.fromhex(result['report'])).digest()):
                    raise CoordinatorProtocolError("PRC receipt does not match active lease and original evidence")
        except (ValueError, TypeError, KeyError):
            job.prc_results[execution_id] = {'status': 'pending_abort'}
            raise
        job.prc_results[execution_id] = dict(result)
        return self._ok(**result)

    def _handle_abort_pending_prc_receipt(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Forward the original customer authorization to protected pending abort.

        The TA checks the pending state, signature and original digest fields;
        the coordinator checks its active context and the returned statement.
        No normal-world evidence assessment can authorize an earning receipt.
        """
        auth_hex = self._require_hex(request, "abort_authorization_v1")
        if self._prc_abort_replay is not None:
            if auth_hex == self._prc_abort_replay['auth']:
                return self._finish_prc_abort()
            raise CoordinatorProtocolError("different PRC abort authorization after closure")
        if self.phase == SessionPhase.IDLE and self._authorization is not None:
            try:
                auth = Q9AbortPendingAuthorizationV1.from_bytes(bytes.fromhex(auth_hex))
            except ValueError as exc:
                raise CoordinatorProtocolError(str(exc)) from exc
            job_id = self._authorization.context.job_id
            events = self._receipt_store.read_events(job_id)
            event = next((row for row in reversed(events) if row.get('event') == 'prc_abort_pending_close'), None)
            if event is not None:
                ack = Q9AbortPendingAckV1.from_bytes(bytes.fromhex(event['q9_abort_ack_v1']))
                if auth.job_id.hex() != job_id or ack.abort_authorization_hash != auth.hash():
                    raise CoordinatorProtocolError("different PRC abort authorization after closure")
                return {"ok": True, "state": SessionPhase.IDLE.value, "job_id": job_id,
                        "status": "ABORTED_PENDING_AND_CLOSED", "terminal_receipt": event['receipt'],
                        "terminal_receipt_sha256": event['terminal_receipt_sha256'],
                        "q9_abort_ack_v1": event['q9_abort_ack_v1'],
                        "abandoned_receipt_sha256": event['abandoned_receipt_sha256']}
        self._require_cached_open_for_active_work("abort_pending_prc_receipt")
        if self._prc_executor is None:
            raise CoordinatorProtocolError("PRC lease execution is not configured")
        try:
            auth = Q9AbortPendingAuthorizationV1.from_bytes(bytes.fromhex(auth_hex))
        except ValueError as exc:
            raise CoordinatorProtocolError(str(exc)) from exc
        if (auth.job_id.hex() != self._current_job_id()
                or auth.origin_hash.hex() != self.receipt0_hash_hex
                or self.client_pubkey_hex is None
                or auth.client_auth_pubkey_hash != protocol_sha256(bytes.fromhex(self.client_pubkey_hex))):
            raise CoordinatorProtocolError("PRC abort authorization does not match active lease")
        job = self._operation.job
        result = self._abort_with_reconciliation(auth_hex, auth, prc=True)
        job.blocked_reason = "PRC abort outcome is uncertain"
        terminal_hex, ack_hex = self._abort_result(result)
        terminal = ReceiptV2.from_hex(terminal_hex)
        ack = Q9AbortPendingAckV1.from_bytes(bytes.fromhex(ack_hex))
        terminal_hash = receipt_v2_full_hash(terminal)
        if (terminal.job_id != auth.job_id or terminal.origin_hash != auth.origin_hash
                or terminal.sequence != auth.pending_sequence
                or terminal.prev_hash != auth.previous_confirmed_receipt_hash
                or terminal.command_digest != bytes(32) or terminal.sensor_digest != bytes(32)
                or terminal.policy_verdict != 0 or terminal.post_fk_ok or terminal.client_cosig != bytes(64)
                or ack.job_id != auth.job_id or ack.origin_hash != auth.origin_hash
                or ack.abandoned_sequence != auth.pending_sequence or ack.reason_code != auth.reason_code
                or ack.pending_receipt_hash != auth.pending_receipt_hash
                or ack.previous_confirmed_receipt_hash != auth.previous_confirmed_receipt_hash
                or ack.terminal_receipt_hash != terminal_hash
                or ack.abort_authorization_hash != auth.hash()
                or ack.verifier_diagnostic_hash != auth.verifier_diagnostic_hash):
            raise CoordinatorProtocolError("PRC abort terminal or acknowledgement mismatch")
        job_id = self._current_job_id()
        replay_result = self._ok(job_id=job_id, status="ABORTED_PENDING_AND_CLOSED",
            terminal_receipt=terminal_hex, terminal_receipt_sha256=terminal_hash.hex(),
            q9_abort_ack_v1=ack_hex, abandoned_receipt_sha256=auth.pending_receipt_hash.hex(),
            state=SessionPhase.IDLE.value)
        self._prc_abort_replay = {'auth':auth_hex, 'result':replay_result, 'job_id':job_id,
            'terminal':terminal_hex, 'extra':{'terminal_receipt_sha256':terminal_hash.hex(),
                'q9_abort_ack_v1':ack_hex, 'abandoned_receipt_sha256':auth.pending_receipt_hash.hex(),
                'abandoned_sequence':auth.pending_sequence, 'reason_code':auth.reason_code},
            'stored':False, 'queued':False, 'closed':False}
        response = self._finish_prc_abort()
        job.blocked_reason = None
        return response

    def _finish_prc_abort(self) -> dict[str, Any]:
        pending = self._prc_abort_replay
        assert pending is not None
        event = 'prc_abort_pending_close'
        try:
            if not pending['stored']:
                # An interrupted append may already have reached disk.
                existing = self._receipt_store.read_events(pending['job_id'])
                if not any(row.get('event') == event and row.get('receipt') == pending['terminal']
                           and row.get('q9_abort_ack_v1') == pending['extra']['q9_abort_ack_v1'] for row in existing):
                    self._receipt_store.append(pending['job_id'], {'event':event,'receipt':pending['terminal'],**pending['extra']})
                pending['stored'] = True
            if not pending['queued'] and self._pxe_queue is not None:
                self._pxe_queue.enqueue(pending['job_id'],event,pending['terminal'],pending['extra'])
        except Exception:
            self._operation.job.blocked_reason = "abort terminal receipt could not be stored after TA transition"
            raise
        pending['queued'] = True
        if not pending['closed']:
            self.phase = SessionPhase.IDLE
            self._clear_job_context()
            self._runtime_lease.release_job(self._operation.job)
            pending['closed'] = True
        return dict(pending['result'])

    def _current_job_id(self) -> str:
        if self.job_id_hex is None:
            raise CoordinatorProtocolError("no active job")
        return self.job_id_hex

    def _current_job_context(self) -> JobContext:
        if (
            self.job_id_hex is None
            or self.client_pubkey_hex is None
            or self.receipt0_hex is None
            or self.receipt0_hash_hex is None
            or self.channel_address is None
        ):
            raise CoordinatorProtocolError("no active job context")
        return JobContext(
            job_id_hex=self.job_id_hex,
            client_pubkey_hex=self.client_pubkey_hex,
            receipt0_hex=self.receipt0_hex,
            receipt0_hash_hex=self.receipt0_hash_hex,
            channel_address=self.channel_address,
            channel_instance_hex=self.channel_instance_hex,
            receipt0_confirmed=self.receipt0_confirmed,
        )

    def _require_phase(self, *allowed: SessionPhase) -> None:
        if self.phase not in allowed:
            expected = ", ".join(phase.value for phase in allowed)
            raise CoordinatorProtocolError(
                f"command not allowed in state {self.phase.value}; expected {expected}"
            )

    def _require_hex(self, request: Mapping[str, Any], field: str) -> str:
        value = request.get(field)
        if not isinstance(value, str):
            raise CoordinatorProtocolError(f"request.{field} must be a hex string")
        return value.strip().lower()

    def _ta_snapshot(self, *, prc: bool) -> tuple[tuple[str, Any], tuple[str, Any] | None]:
        try:
            receipt = self._tee_helper.get_state()
            ReceiptV2.from_hex(receipt)
            receipt_state = ("value", receipt)
        except TeeHelperError as exc:
            prefix = "getstate failed: 0x"
            details = exc.details.lower()
            try:
                if exc.command != "getstate" or exc.returncode != 1 or not details.startswith(prefix):
                    raise ValueError
                receipt_state = ("refused", int(details[len(prefix):], 16))
            except ValueError:
                receipt_state = ("unreadable", None)
        except Exception:
            receipt_state = ("unreadable", None)
        pending_state = None
        if prc:
            try:
                pending = self._prc_executor.helper.pending()
                if not isinstance(pending, Mapping):
                    raise ValueError("invalid PRC pending state")
                pending_state = ("value", dict(pending))
            except Exception as exc:
                refused_or_unavailable = (isinstance(exc, PrcLeaseError) and exc.__cause__ is None
                    and str(exc) == "secure call failed; protected state may be pending")
                if not refused_or_unavailable:
                    pending_state = ("unreadable", None)
                elif receipt_state == ("refused", 0xffff0007):
                    pending_state = ("refused", "no_lease")
                elif receipt_state[0] == "value":
                    receipt = ReceiptV2.from_hex(receipt_state[1])
                    if (receipt.sequence == 0 and receipt.prev_hash == bytes(32)
                            and receipt.origin_hash == bytes(32) and receipt.client_cosig == bytes(64)):
                        pending_state = ("refused", "receipt0_pending")
                    elif (receipt.sequence > 0 and receipt.origin_hash != bytes(32)
                          and receipt.command_digest == bytes(32) and receipt.sensor_digest == bytes(32)
                          and receipt.client_cosig == bytes(64)):
                        pending_state = ("refused", "terminal_receipt")
                    else:
                        pending_state = ("unreadable", None)
                else:
                    pending_state = ("unreadable", None)
        return receipt_state, pending_state

    @staticmethod
    def _same_ta_snapshot(before: tuple, after: tuple) -> bool:
        return before == after and all(part is None or part[0] != "unreadable" for part in before)

    def _abort_with_reconciliation(self, auth_hex: str, auth: Q9AbortPendingAuthorizationV1, *, prc: bool) -> Any:
        before = self._ta_snapshot(prc=prc)
        try:
            return self._tee_helper.abort_pending_close(auth_hex)
        except Exception:
            after = self._ta_snapshot(prc=prc)
            if self._same_ta_snapshot(before, after):
                raise
            if (prc and before[0][0] == "value" and before[1] is not None and before[1][0] == "value"
                    and after[0][0] == "value" and after[1] is not None and after[1][0] == "refused"):
                try:
                    terminal = ReceiptV2.from_hex(after[0][1])
                    if (terminal.job_id == auth.job_id and terminal.origin_hash == auth.origin_hash
                            and terminal.sequence == auth.pending_sequence and terminal.prev_hash == auth.previous_confirmed_receipt_hash
                            and terminal.command_digest == bytes(32) and terminal.sensor_digest == bytes(32)
                            and terminal.policy_verdict == 0 and not terminal.post_fk_ok and terminal.client_cosig == bytes(64)):
                        result = self._tee_helper.abort_pending_close(auth_hex)
                        if self._abort_result(result)[0] == after[0][1]:
                            return result
                except Exception:
                    pass
            self._operation.job.blocked_reason = "abort outcome is uncertain"
            raise

    def _log_receipt_event(self, event: str, receipt_hex: str, **extra: Any) -> None:
        job_id = self._current_job_id()
        try:
            self._receipt_store.append(job_id, {"event": event, "receipt": receipt_hex, **extra})
            if self._pxe_queue is not None:
                self._pxe_queue.enqueue(job_id, event, receipt_hex, extra)
        except Exception:
            self._operation.job.blocked_reason = f"{event} evidence could not be stored after TA transition"
            raise

    @staticmethod
    def _receipt_with_client_cosig(receipt_hex: str, client_cosig_hex: str) -> str:
        receipt = bytearray(bytes.fromhex(receipt_hex))
        client_cosig = bytes.fromhex(client_cosig_hex)
        if len(client_cosig) != 64:
            raise CoordinatorProtocolError("client_cosig must be 64 bytes")
        if len(receipt) != RECEIPT_V2_SIZE:
            raise CoordinatorProtocolError(
                f"receipt-v2 required for client co-signature, got {len(receipt)} bytes"
            )
        domain = receipt[RECEIPT_V2_DOMAIN_OFF:RECEIPT_V2_ORIGIN_HASH_OFF]
        if bytes(domain) != RECEIPT_V2_DOMAIN:
            raise CoordinatorProtocolError("receipt-v2 domain mismatch")
        cosig_offset = RECEIPT_V2_CLIENT_COSIG_OFF
        receipt[cosig_offset:cosig_offset + 64] = client_cosig
        return bytes(receipt).hex()

    def _require_cached_open_for_active_work(self, command: str) -> None:
        self._require_phase(SessionPhase.WAITING_FOR_OPEN, SessionPhase.JOB_ACTIVE)
        if not self.receipt0_confirmed:
            raise CoordinatorProtocolError(
                f"{command} requires receipt 0 to be confirmed before OPEN"
            )
        if self._open_confirmation is None:
            raise CoordinatorProtocolError(
                f"{command} requires cached OPEN_CONFIRMED; run confirm_open_onchain first"
            )
        mismatch = self._open_confirmation_mismatch(self._current_job_context())
        if mismatch is not None:
            raise CoordinatorProtocolError(
                f"{command} cached OPEN_CONFIRMED mismatch: {mismatch}"
            )
        if self.phase == SessionPhase.WAITING_FOR_OPEN:
            self.phase = SessionPhase.JOB_ACTIVE

    def _confirm_open_from_provider(self, command: str) -> dict[str, Any]:
        self._require_phase(SessionPhase.WAITING_FOR_OPEN, SessionPhase.JOB_ACTIVE)
        if not self.receipt0_confirmed:
            raise CoordinatorProtocolError(
                f"{command} requires receipt 0 to be confirmed before OPEN"
            )
        if self._open_status_provider is None:
            raise CoordinatorProtocolError(
                f"{command} requires a configured OPEN status provider"
            )
        context = self._current_job_context()
        try:
            status = self._open_status_provider.get_open_status(context)
        except Exception as exc:
            raise CoordinatorProtocolError(
                f"{command} could not read OPEN status: {exc}"
            ) from exc
        if not status.is_open:
            detail = f": {status.detail}" if status.detail else ""
            raise CoordinatorProtocolError(
                f"{command} requires confirmed OPEN status{detail}"
            )

        confirmation = CachedOpenConfirmation(
            job_id_hex=context.job_id_hex,
            channel_address=context.channel_address,
            receipt0_hash_hex=context.receipt0_hash_hex,
            latest_receipt_hash_hex=_bytes32_field_hex(context.receipt0_hash_hex),
            detail=status.detail,
            source_command=command,
            confirmed_at=_now_z(),
        )
        self._open_confirmation = confirmation
        if self.phase == SessionPhase.WAITING_FOR_OPEN:
            self.phase = SessionPhase.JOB_ACTIVE
        self._receipt_store.append(
            self._current_job_id(),
            {
                "event": command,
                "open_confirmed": True,
                "open_confirmation": confirmation.to_response(),
            },
        )
        return self._ok(
            job_id=self._current_job_id(),
            open_confirmed=True,
            open_confirmation=confirmation.to_response(),
        )

    def _open_confirmation_mismatch(self, context: JobContext) -> str | None:
        confirmation = self._open_confirmation
        if confirmation is None:
            return "missing"
        if confirmation.job_id_hex != context.job_id_hex:
            return (
                "job_id expected "
                f"{context.job_id_hex}, got {confirmation.job_id_hex}"
            )
        if confirmation.channel_address != context.channel_address:
            return (
                "channel_address expected "
                f"{context.channel_address}, got {confirmation.channel_address}"
            )
        if confirmation.receipt0_hash_hex != context.receipt0_hash_hex:
            return (
                "receipt0_hash expected "
                f"{context.receipt0_hash_hex}, got {confirmation.receipt0_hash_hex}"
            )
        return None

    def _cached_open_response(self) -> dict[str, str] | None:
        if self._open_confirmation is None:
            return None
        mismatch = self._open_confirmation_mismatch(self._current_job_context())
        if mismatch is not None:
            return None
        return self._open_confirmation.to_response()

    def _clear_job_context(self) -> None:
        self.job_id_hex = None
        self.client_pubkey_hex = None
        self.receipt0_hex = None
        self.receipt0_hash_hex = None
        self.channel_address = None
        self.channel_instance_hex = None
        self.receipt0_confirmed = False
        self._open_confirmation = None
        self._prc_job = False

    def _handle_get_pubkey(self, request: Mapping[str, Any]) -> dict[str, Any]:
        del request
        pubkey_hex = self._tee_helper.get_pubkey()
        return self._ok(pubkey=pubkey_hex)

    def _handle_attest(self, request: Mapping[str, Any]) -> dict[str, Any]:
        self._require_phase(SessionPhase.IDLE)
        self._runtime_lease.reject_if_other_active(self._lease_owner, "attest")

        purpose = request.get("purpose")
        if purpose not in {"enrollment", "registration", "opening"}:
            raise CoordinatorProtocolError(
                "request.purpose must be enrollment, registration, or opening"
            )
        challenge_hex = self._require_hex(request, "challenge")

        evidence_hex = self._tee_helper.attest(purpose, challenge_hex)
        self.attest_evidence_hex = evidence_hex
        self.attest_purpose = purpose
        self.attest_challenge_hex = challenge_hex
        return self._ok(
            evidence=evidence_hex,
            purpose=purpose,
            challenge=challenge_hex,
        )

    def _handle_begin_job(self, request: Mapping[str, Any]) -> dict[str, Any]:
        self._require_phase(SessionPhase.IDLE)
        self._prc_abort_replay = None
        job_id_hex = self._receipt_store.normalize_job_id(self._require_hex(request, "job_id"))
        client_pubkey_hex = self._require_hex(request, "client_pubkey")
        self._runtime_lease.acquire(self._lease_owner, job_id_hex)
        job = self._operation.job
        job.job_id_hex = job_id_hex
        try:
            events = self._receipt_store.read_events(job_id_hex)
        except Exception:
            job.blocked_reason = "begin history could not be read"
            raise
        unresolved = False
        used = False
        terminal = False
        for event in events:
            name = event.get("event")
            if name == "begin_intent":
                unresolved = True
            elif name == "begin_result" and event.get("result") in {"not_invoked", "not_applied"}:
                unresolved = False
            elif name in {"begin_job", "confirm_state", "prc_receipt_confirmed"} or (
                    name == "begin_result" and event.get("result") == "begun"):
                used = True
            elif name in {"close_job", "prc_abort_pending_close"}:
                used = terminal = True
        if used:
            if terminal:
                self._runtime_lease.release_job(job)
            else:
                job.blocked_reason = "begin_job already consumed; unfinished lease requires recovery"
            raise CoordinatorProtocolError("begin_job already consumed for this job")
        if unresolved:
            try:
                receipt_hex = self._tee_helper.get_state()
                receipt = ReceiptV2.from_hex(receipt_hex)
                matches = (receipt.job_id.hex() == job_id_hex and receipt.sequence == 0
                           and receipt.prev_hash == bytes(32) and receipt.origin_hash == bytes(32))
            except Exception:
                matches = False
            if not matches:
                job.blocked_reason = "unfinished begin intent without matching TA Receipt0"
                raise CoordinatorProtocolError(f"job blocked: {job.blocked_reason}")
            try:
                self._receipt_store.append(job_id_hex, {
                    "event": "begin_job", "result": "begun", "receipt": receipt_hex,
                    "client_pubkey": client_pubkey_hex, "reconciled": True,
                })
            except Exception:
                job.blocked_reason = "reconciled begin result could not be stored"
                raise
            job.blocked_reason = "begin_job already consumed; unfinished lease requires recovery"
            raise CoordinatorProtocolError("begin_job already consumed for this job")

        invoked = False
        not_applied = False
        try:
            self._receipt_store.append(job_id_hex, {"event": "begin_intent"})
            control = self._authorization_context_provider
            activation = control.terms_activation() if hasattr(control, 'terms_activation') else None
            agreement_hex = None
            terms = request.get("lease_terms")
            if activation is not None:
                if not isinstance(terms, Mapping):
                    raise LeaseTermsRefusal("T1: lease terms missing")
                if self._prc_executor is not None and not isinstance(terms.get("prc"), Mapping):
                    raise LeaseTermsRefusal("T1: PRC terms missing")
                if terms.get("prc") is not None and self._prc_executor is None:
                    raise LeaseTermsRefusal("T1: PRC execution is not configured")
                try:
                    agreement_hex = self._optional_hex(request, "prc_signed_agreement")
                except CoordinatorProtocolError:
                    raise LeaseTermsRefusal("T1: invalid PRC agreement") from None
                if self._terms_checker is None:
                    raise LeaseTermsRefusal("T1-T3: terms checker unavailable")
                self._terms_checker.check({"job_id": job_id_hex, "client_pubkey": client_pubkey_hex,
                    "prc_signed_agreement": request.get("prc_signed_agreement"), "policy_fingerprint": self._prc_policy_fingerprint,
                    "lease_terms": terms, "commitment_inputs": activation['commitment_inputs'],
                    "terms_commitment": activation['terms_commitment']})
                _check_terms_policy(terms, activation['policy_bounds'])
            channel_address = request.get("channel_address")
            if self._open_status_provider is not None and not isinstance(channel_address, str):
                raise CoordinatorProtocolError(
                    "begin_job requires channel_address when OPEN status gating is configured"
                )
            normalized_channel = (
                channel_address.strip().lower().removeprefix("0x")
                if isinstance(channel_address, str) else ""
            )
            if self._open_status_provider is not None and not normalized_channel:
                raise CoordinatorProtocolError("begin_job.channel_address must be non-empty")
            channel_instance_hex = self._optional_hex(request, "channel_instance_hex")
            initialization: ChannelInitialization | None = None
            if self._channel_initializer is not None:
                if request.get("message_type") != "InitializationRequest":
                    raise CoordinatorProtocolError("begin_job requires message_type=InitializationRequest")
                if request.get("schema_version") != INITIALIZATION_REQUEST_SCHEMA:
                    raise CoordinatorProtocolError(f"begin_job requires schema_version={INITIALIZATION_REQUEST_SCHEMA}")
                if channel_instance_hex is None:
                    raise CoordinatorProtocolError("Initialization Request requires channel_instance_hex")
                channel_decryption_key = self._optional_hex(request, "channel_decryption_key")
                if channel_decryption_key is None or len(channel_decryption_key) != 64:
                    raise CoordinatorProtocolError("Initialization Request channel_decryption_key must be 32-byte hex")
                channel_key_scalar = int(channel_decryption_key, 16)
                if channel_key_scalar == 0 or channel_key_scalar >= BN254_FIELD_MODULUS:
                    raise CoordinatorProtocolError(
                        "Initialization Request channel_decryption_key must be a nonzero BN254 field element"
                    )
                try:
                    initialization = self._channel_initializer.initialize_channel(
                        channel_address=normalized_channel,
                        channel_instance_hex=channel_instance_hex,
                        channel_decryption_key=channel_decryption_key,
                        **({"token_address": terms.get("token_address")} if activation is not None else {}),
                    )
                except Exception:
                    if activation is not None:
                        raise LeaseTermsRefusal("T5: channel initialization or commitment read failed") from None
                    raise
            if activation is not None:
                actual = _normalized_hex(getattr(initialization, 'deal_terms_commitment', None), expected_len=64)
                expected = _normalized_hex(activation['terms_commitment'], expected_len=64)
                if actual is None:
                    raise LeaseTermsRefusal("T5: channel terms commitment unreadable")
                if actual != expected:
                    raise LeaseTermsRefusal("T5: channel terms commitment mismatch")
                token_class = _normalized_hex(getattr(initialization, "token_contract_class_id", None), expected_len=64)
                if token_class is None:
                    raise LeaseTermsRefusal("T5: token contract class unreadable")
                classes = activation["policy_bounds"].get("accepted_token_classes")
                if not isinstance(classes, list) or token_class not in [
                    _normalized_hex(value, expected_len=64) for value in classes
                ]:
                    raise LeaseTermsRefusal("T5: token contract class outside policy")
                try:
                    control.retain_terms(job_id_hex, terms, channel_instance_hex)
                except Exception:
                    raise LeaseTermsRefusal("T5: validated lease terms could not be retained") from None
            else:
                agreement_hex = self._optional_hex(request, "prc_signed_agreement")
            if agreement_hex is None:
                before = self._ta_snapshot(prc=False)
                invoked = True
                try:
                    receipt_hex = self._tee_helper.begin_job(job_id_hex, client_pubkey_hex)
                except Exception:
                    after = self._ta_snapshot(prc=False)
                    if self._same_ta_snapshot(before, after):
                        not_applied = True
                        raise
                    if (before[0][0] != "unreadable" and after[0][0] == "value" and after[0] != before[0]
                            and self._is_receipt0_for_job(after[0][1], job_id_hex)):
                        receipt_hex = after[0][1]
                    else:
                        raise
            else:
                agreement = bytes.fromhex(agreement_hex)
                if (len(agreement) != 216 or agreement[:23] != b"PRC-LEASE-AGREEMENT-V1\0"
                        or agreement[23:55].hex() != job_id_hex
                        or agreement[55:119].hex() != client_pubkey_hex):
                    raise CoordinatorProtocolError("PRC agreement differs from authenticated job context")
                if self._prc_executor is None:
                    raise CoordinatorProtocolError("PRC lease execution is not configured")
                before = self._ta_snapshot(prc=True)
                invoked = True
                try:
                    receipt_hex = self._prc_executor.helper.begin_job(agreement).hex()
                except Exception:
                    after = self._ta_snapshot(prc=True)
                    if self._same_ta_snapshot(before, after):
                        not_applied = True
                        raise
                    if (before[0][0] != "unreadable" and before[1][0] != "unreadable"
                            and after[0][0] == "value" and after[1][0] != "unreadable" and after[0] != before[0]
                            and self._is_receipt0_for_job(after[0][1], job_id_hex)):
                        receipt_hex = after[0][1]
                    else:
                        raise
        except Exception as exc:
            if invoked and not not_applied:
                job.blocked_reason = "begin helper outcome is uncertain"
            else:
                try:
                    event = {"event": "begin_result", "result": "not_applied" if not_applied else "not_invoked"}
                    if isinstance(exc, LeaseTermsRefusal):
                        event["reason"] = exc.reason
                    self._receipt_store.append(job_id_hex, event)
                except Exception:
                    job.blocked_reason = "begin failure result could not be stored"
                    raise
                self._runtime_lease.release_job(job)
            raise
        try:
            self.job_id_hex = job_id_hex
            self._prc_job = agreement_hex is not None
            self.client_pubkey_hex = client_pubkey_hex
            self.receipt0_hex = receipt_hex
            self.receipt0_hash_hex = hashlib.sha256(bytes.fromhex(receipt_hex)).hexdigest()
            self.channel_address = normalized_channel
            self.channel_instance_hex = channel_instance_hex
            self.receipt0_confirmed = False
            self.phase = SessionPhase.RECEIPT0_PENDING
            self._log_receipt_event(
                "begin_job", receipt_hex, result="begun", client_pubkey=client_pubkey_hex
            )
        except Exception:
            job.blocked_reason = "begin result could not be stored after TA transition"
            raise
        initialization_response = None
        if initialization is not None:
            initialization_response = {
                "status": "CHANNEL_KEY_IMPORTED",
                "channel_address": initialization.channel_address,
                "channel_instance_sha256": initialization.channel_instance_sha256,
                "channel_public_keys_sha256": initialization.channel_public_keys_sha256,
            }
        return self._ok(
            job_id=job_id_hex,
            receipt=receipt_hex,
            initialization=initialization_response,
        )

    @staticmethod
    def _is_receipt0_for_job(receipt_hex: str, job_id: str) -> bool:
        receipt = ReceiptV2.from_hex(receipt_hex)
        return (receipt.job_id.hex() == job_id and receipt.sequence == 0
                and receipt.prev_hash == bytes(32) and receipt.origin_hash == bytes(32))

    @staticmethod
    def _abort_result(result: Any) -> tuple[str, str]:
        if not isinstance(result, Mapping):
            raise CoordinatorProtocolError(
                "abort_pending_close must return a JSON object"
            )
        receipt_hex = result.get("terminal_receipt")
        ack_hex = result.get("q9_abort_ack_v1")
        status = result.get("status")
        if not isinstance(receipt_hex, str):
            raise CoordinatorProtocolError("abort result missing terminal_receipt")
        if not isinstance(ack_hex, str):
            raise CoordinatorProtocolError("abort result missing q9_abort_ack_v1")
        if status != "ABORTED_PENDING_AND_CLOSED":
            raise CoordinatorProtocolError(
                "abort result status must be ABORTED_PENDING_AND_CLOSED"
            )
        return (
            receipt_hex.strip().lower().removeprefix("0x"),
            ack_hex.strip().lower().removeprefix("0x"),
        )

    @staticmethod
    def _receipt_v2_is_accepted(receipt_hex: str) -> bool:
        try:
            receipt = bytes.fromhex(receipt_hex)
        except ValueError as exc:
            raise CoordinatorProtocolError("receipt must be hex") from exc
        if len(receipt) != RECEIPT_V2_SIZE:
            raise CoordinatorProtocolError(
                f"receipt-v2 required, got {len(receipt)} bytes"
            )
        return receipt[100] == 0

    @staticmethod
    def _receipt_v2_fields(receipt_hex: str) -> dict[str, Any]:
        try:
            receipt = bytes.fromhex(receipt_hex)
        except ValueError as exc:
            raise CoordinatorProtocolError("receipt must be hex") from exc
        if len(receipt) != RECEIPT_V2_SIZE:
            raise CoordinatorProtocolError(
                f"receipt-v2 required, got {len(receipt)} bytes"
            )
        domain = receipt[RECEIPT_V2_DOMAIN_OFF:RECEIPT_V2_ORIGIN_HASH_OFF]
        if domain != RECEIPT_V2_DOMAIN:
            raise CoordinatorProtocolError("receipt-v2 domain mismatch")
        return {
            "job_id": receipt[RECEIPT_V2_JOB_ID_OFF:RECEIPT_V2_JOB_ID_END],
            "sequence": int.from_bytes(
                receipt[RECEIPT_V2_SEQUENCE_OFF:RECEIPT_V2_SEQUENCE_END],
                "little",
            ),
            "command_digest": receipt[
                RECEIPT_V2_COMMAND_DIGEST_OFF:RECEIPT_V2_COMMAND_DIGEST_END
            ],
            "accepted": receipt[RECEIPT_V2_VERDICT_OFF] == 0,
            "sensor_digest": receipt[
                RECEIPT_V2_SENSOR_DIGEST_OFF:RECEIPT_V2_SENSOR_DIGEST_END
            ],
            "origin_hash": receipt[
                RECEIPT_V2_ORIGIN_HASH_OFF:RECEIPT_V2_ORIGIN_HASH_END
            ],
        }

    def _handle_confirm_open_onchain(
        self,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        del request
        return self._confirm_open_from_provider("confirm_open_onchain")

    def _handle_refresh_open_status(
        self,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        del request
        return self._confirm_open_from_provider("refresh_open_status")

    def _handle_get_local_state(self, request: Mapping[str, Any]) -> dict[str, Any]:
        del request
        job = self._runtime_lease.view(self._lease_owner)
        payload: dict[str, Any] = {
            "open_confirmed": job is not None and job.open_confirmation is not None,
            "open_confirmation": None,
            "operation_in_flight": job.operation_in_flight if job is not None else None,
            "blocked": job is not None and job.blocked_reason is not None,
            "blocked_reason": job.blocked_reason if job is not None else None,
        }
        if job is not None and job.job_id_hex is not None:
            payload["job_id"] = job.job_id_hex
        if self._prc_executor is not None:
            payload["executor_state"] = getattr(self._prc_executor, "state", None)
        payload["local_state_source"] = "coordinator_session"
        if job is not None and job.lock.acquire(blocking=False):
            try:
                self._operation.job = job
                if job.open_confirmation is not None and job.job_id_hex is not None:
                    payload["open_confirmation"] = self._cached_open_response()
                    payload["open_confirmed"] = payload["open_confirmation"] is not None
                if (job.blocked_reason is None and self._runtime_lease.view(self._lease_owner) is job
                        and job.phase in {SessionPhase.WAITING_FOR_OPEN, SessionPhase.JOB_ACTIVE}):
                    payload["receipt"] = self._tee_helper.get_state()
                    payload["local_state_source"] = "coordinator_session+tee_getstate"
            finally:
                self._operation.job = None
                job.lock.release()
        if job is None and self._authorization is not None:
            terminal = self._stored_terminal_receipt()
            if terminal is not None:
                payload["terminal_receipt"] = terminal
        return {"ok": True, "state": job.phase.value if job is not None else SessionPhase.IDLE.value, **payload}

    def _stored_terminal_receipt(self) -> str | None:
        if self._authorization is None:
            return None
        events = self._receipt_store.read_events(self._authorization.context.job_id)
        return next((event.get("receipt") for event in reversed(events)
                     if event.get("event") in {"close_job", "prc_abort_pending_close"}), None)

    def _handle_get_state(self, request: Mapping[str, Any]) -> dict[str, Any]:
        return self._handle_get_local_state(request)

    def _handle_confirm_state(self, request: Mapping[str, Any]) -> dict[str, Any]:
        started = time.monotonic()
        phase_before = self.phase
        scope = (
            "receipt0"
            if phase_before == SessionPhase.RECEIPT0_PENDING
            else "active"
        )
        job_id_before = self.job_id_hex or ""
        LOGGER.info(
            "confirm_state start scope=%s phase=%s job_id=%s receipt0_confirmed=%s",
            scope,
            phase_before.value,
            job_id_before,
            self.receipt0_confirmed,
        )
        self._require_phase(SessionPhase.RECEIPT0_PENDING, SessionPhase.JOB_ACTIVE)
        if self.phase == SessionPhase.JOB_ACTIVE:
            self._require_cached_open_for_active_work("confirm_state")
        client_cosig_hex = self._require_hex(request, "client_cosig")
        try:
            if len(bytes.fromhex(client_cosig_hex)) != 64:
                raise ValueError
        except ValueError as exc:
            raise CoordinatorProtocolError("client_cosig must be 64 bytes of hex") from exc

        tee_started = time.monotonic()
        before = self._ta_snapshot(prc=self._prc_job)
        confirmed_after_error = None
        try:
            self._tee_helper.confirm_state(client_cosig_hex)
        except Exception:
            after = self._ta_snapshot(prc=self._prc_job)
            if self._same_ta_snapshot(before, after):
                raise
            if before[0][0] == "value" and after[0][0] == "value":
                try:
                    expected = self._receipt_with_client_cosig(before[0][1], client_cosig_hex)
                    previous = ReceiptV2.from_hex(before[0][1])
                    pending_matches = True
                    if self._prc_job:
                        pending_matches = after[1] is not None and after[1][0] == "refused"
                        if self.phase == SessionPhase.RECEIPT0_PENDING:
                            pending_matches = pending_matches and before[1] == ("refused", "receipt0_pending")
                        else:
                            pending = before[1][1] if before[1] is not None and before[1][0] == "value" else {}
                            pending_matches = pending_matches and (
                                pending.get('status') == 5 and pending.get('job_id') == self._current_job_id()
                                and pending.get('origin_hash') == self.receipt0_hash_hex
                                and pending.get('sequence') == previous.sequence
                                and pending.get('pending_receipt_hash') == receipt_v2_full_hash(previous).hex())
                    if (expected == after[0][1] and previous.client_cosig == bytes(64)
                            and previous.job_id.hex() == self._current_job_id()
                            and (self.phase != SessionPhase.RECEIPT0_PENDING or before[0][1] == self.receipt0_hex)
                            and pending_matches):
                        confirmed_after_error = after[0][1]
                except (ValueError, CoordinatorProtocolError):
                    pass
            if confirmed_after_error is None:
                self._operation.job.blocked_reason = "confirmation helper outcome is uncertain"
                raise
        tee_elapsed_ms = _elapsed_ms(tee_started)
        try:
            if self.phase == SessionPhase.RECEIPT0_PENDING:
                if self.receipt0_hex is None:
                    raise CoordinatorProtocolError("receipt 0 is missing")
                self.receipt0_hex = self._receipt_with_client_cosig(self.receipt0_hex, client_cosig_hex)
                self.receipt0_hash_hex = hashlib.sha256(bytes.fromhex(self.receipt0_hex)).hexdigest()
                self.receipt0_confirmed = True
                self.phase = SessionPhase.WAITING_FOR_OPEN
                confirmed_hex = self.receipt0_hex
                self._receipt_store.append(self._current_job_id(), {
                    "event": "confirm_state", "client_cosig": client_cosig_hex,
                    "receipt": confirmed_hex, "receipt0_hash": self.receipt0_hash_hex,
                })
            else:
                confirmed_hex = confirmed_after_error or self._tee_helper.get_state()
                confirmed = ReceiptV2.from_hex(confirmed_hex)
                if (confirmed.job_id.hex() != self._current_job_id()
                        or confirmed.sequence == 0 or confirmed.origin_hash.hex() != self.receipt0_hash_hex
                        or confirmed.client_cosig.hex() != client_cosig_hex):
                    raise CoordinatorProtocolError("protected confirmation readback mismatch")
                self._receipt_store.append(self._current_job_id(), {
                    "event": "prc_receipt_confirmed" if self._prc_job else "confirm_state",
                    "receipt": confirmed_hex, "client_cosig": client_cosig_hex,
                    "receipt_sha256": receipt_v2_full_hash(confirmed).hex(), "sequence": confirmed.sequence,
                })
            self._operation.job.latest_accepted_receipt = confirmed_hex
        except Exception:
            self._operation.job.blocked_reason = "confirmed receipt could not be retained after TA transition"
            raise
        response = self._ok(job_id=self._current_job_id(), status="ok")
        LOGGER.info(
            "confirm_state done scope=%s job_id=%s phase_before=%s phase_after=%s "
            "tee_helper_elapsed_ms=%d total_elapsed_ms=%d",
            scope,
            response["job_id"],
            phase_before.value,
            self.phase.value,
            tee_elapsed_ms,
            _elapsed_ms(started),
        )
        return response

    def _handle_close_job(self, request: Mapping[str, Any], *, provider: bool = False,
                          provider_end: bool = False) -> dict[str, Any]:
        del request
        if self.phase == SessionPhase.IDLE:
            terminal = self._stored_terminal_receipt()
            if terminal is not None:
                return self._ok(job_id=self._authorization.context.job_id, receipt=terminal)
        if provider:
            self._require_phase(SessionPhase.RECEIPT0_PENDING, SessionPhase.WAITING_FOR_OPEN, SessionPhase.JOB_ACTIVE)
            if not self.receipt0_confirmed and not provider_end:
                raise CoordinatorProtocolError("close_job requires confirmed receipt 0")
        else:
            self._require_cached_open_for_active_work("close_job")

        job = self._operation.job
        accepted = job.latest_accepted_receipt or self.receipt0_hex
        try:
            events = self._receipt_store.read_events(self._current_job_id())
        except Exception:
            job.blocked_reason = "last accepted receipt could not be read from the receipt store"
            raise
        pre_confirmation = provider_end and not self.receipt0_confirmed
        stored = next((event.get("receipt") for event in reversed(events) if event.get("event") in
                       ({"begin_job", "begin_result"} if pre_confirmation else {"confirm_state", "prc_receipt_confirmed"})
                       and event.get("receipt") and event.get("result", "begun") == "begun"), None)
        if not accepted or stored != accepted:
            job.blocked_reason = "last accepted receipt is not in the receipt store"
            raise CoordinatorProtocolError(f"job blocked: {job.blocked_reason}")
        if provider:
            try:
                current_receipt = self._tee_helper.get_state()
            except Exception as exc:
                raise CoordinatorProtocolError("TA receipt is unavailable") from exc
            if (not provider_end or pre_confirmation) and current_receipt != accepted:
                job.blocked_reason = "TA current receipt differs from the last stored accepted receipt"
                raise CoordinatorProtocolError(f"job blocked: {job.blocked_reason}")

        previous_phase = self.phase
        self.phase = SessionPhase.JOB_CLOSING
        job_id = self._current_job_id()
        if provider_end:
            try:
                self._receipt_store.append(job_id, {"event": "provider_end_intent"})
            except Exception:
                self.phase = previous_phase
                job.blocked_reason = "provider end intent could not be stored"
                raise
        try:
            receipt_hex = self._tee_helper.provider_end() if provider_end else self._tee_helper.close_job()
        except Exception:
            if provider_end:
                job.blocked_reason = "provider end outcome is uncertain"
            else:
                self.phase = previous_phase if provider else SessionPhase.JOB_ACTIVE
            raise

        try:
            if provider_end:
                terminal = ReceiptV2.from_hex(receipt_hex)
                prior = ReceiptV2.from_hex(accepted)
                prior_hash = receipt_v2_full_hash(prior)
                expected_origin = prior_hash if prior.sequence == 0 else prior.origin_hash
                if (terminal.job_id != prior.job_id or terminal.sequence != prior.sequence + 1
                        or terminal.prev_hash != prior_hash or terminal.origin_hash != expected_origin
                        or terminal.command_digest != bytes(32) or terminal.sensor_digest != bytes(32)
                        or terminal.client_cosig != bytes(64)):
                    raise CoordinatorProtocolError("provider end terminal receipt mismatch")
            self._log_receipt_event("close_job", receipt_hex,
                                    **({"transition": "provider_end"} if provider_end else {}))
        except Exception:
            job.blocked_reason = "terminal receipt could not be stored after TA close"
            raise
        self.phase = SessionPhase.IDLE
        self._clear_job_context()
        self._runtime_lease.release_job(job)
        return self._ok(job_id=job_id, receipt=receipt_hex)

    @staticmethod
    def _optional_hex(request: Mapping[str, Any], field: str) -> str | None:
        value = request.get(field)
        if value is None:
            return None
        if not isinstance(value, str):
            raise CoordinatorProtocolError(f"request.{field} must be a hex string")
        normalized = value.strip().lower().removeprefix("0x")
        if len(normalized) == 0:
            return None
        try:
            bytes.fromhex(normalized)
        except ValueError as exc:
            raise CoordinatorProtocolError(
                f"request.{field} must be a hex string"
            ) from exc
        if len(normalized) % 2 != 0:
            raise CoordinatorProtocolError(
                f"request.{field} must contain an even number of hex characters"
            )
        return normalized


class CoordinatorTlsServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        ssl_context: ssl.SSLContext,
        tee_helper_path: Path | str,
        tee_helper_command_prefix: Sequence[str] | str | None,
        receipt_store: ReceiptStore,
        pxe_queue: PxeQueue | None,
        channel_initializer: ChannelInitializer,
        open_status_provider: OpenStatusProvider | None = None,
        runtime_lease: CoordinatorRuntimeLease | None = None,
        authorization_context_provider: AuthorizationContextProvider | None = None,
        coordinator_certificate_der_sha256: str | None = None,
        allowed_auth_scopes: Sequence[str] = ALL_AUTH_SCOPES,
        auth_challenge_ttl_seconds: int = DEFAULT_AUTH_CHALLENGE_TTL_SECONDS,
        auth_session_ttl_seconds: int = DEFAULT_AUTH_SESSION_TTL_SECONDS,
        prc_executor: Any | None = None,
        operation_wait_seconds: float = DEFAULT_OPERATION_WAIT_SECONDS,
        terms_checker: CommandTermsChecker | None = None,
        prc_policy_fingerprint: str | None = None,
    ):
        self.prc_executor = prc_executor
        self.terms_checker = terms_checker
        self.prc_policy_fingerprint = prc_policy_fingerprint
        self.ssl_context = ssl_context
        self.tee_helper_path = Path(tee_helper_path)
        self.tee_helper_command_prefix = tee_helper_command_prefix
        self.receipt_store = receipt_store
        self.pxe_queue = pxe_queue
        self.open_status_provider = open_status_provider
        self.channel_initializer = channel_initializer
        self.runtime_lease = runtime_lease or CoordinatorRuntimeLease()
        self.authorization_context_provider = authorization_context_provider
        self.coordinator_certificate_der_sha256 = coordinator_certificate_der_sha256
        self.allowed_auth_scopes = tuple(allowed_auth_scopes)
        self.auth_challenge_ttl_seconds = auth_challenge_ttl_seconds
        self.auth_session_ttl_seconds = auth_session_ttl_seconds
        self.operation_wait_seconds = operation_wait_seconds
        super().__init__(server_address, CoordinatorRequestHandler)

    def get_request(self):
        sock, addr = super().get_request()
        try:
            tls_sock = self.ssl_context.wrap_socket(sock, server_side=True)
        except Exception:
            sock.close()
            raise
        return tls_sock, addr

    def handle_error(self, request: Any, client_address: Any) -> None:
        del request
        peer = str(client_address[0]) if client_address else "<unknown>"
        LOGGER.warning("coordinator connection setup failed from %s", peer)

    def create_session(self) -> CoordinatorSession:
        return CoordinatorSession(
            tee_helper=TeeHelper(
                self.tee_helper_path,
                command_prefix=self.tee_helper_command_prefix,
            ),
            receipt_store=self.receipt_store,
            pxe_queue=self.pxe_queue,
            open_status_provider=self.open_status_provider,
            channel_initializer=self.channel_initializer,
            runtime_lease=self.runtime_lease,
            authorization_context_provider=self.authorization_context_provider,
            coordinator_certificate_der_sha256=(
                self.coordinator_certificate_der_sha256
            ),
            allowed_auth_scopes=self.allowed_auth_scopes,
            auth_challenge_ttl_seconds=self.auth_challenge_ttl_seconds,
            auth_session_ttl_seconds=self.auth_session_ttl_seconds,
            prc_executor=self.prc_executor,
            terms_checker=self.terms_checker,
            prc_policy_fingerprint=self.prc_policy_fingerprint,
            operation_wait_seconds=self.operation_wait_seconds,
        )


class CoordinatorRequestHandler(socketserver.StreamRequestHandler):
    MAX_REQUEST_BYTES = 1024 * 1024

    def setup(self) -> None:
        super().setup()
        self.session = self.server.create_session()

    def handle(self) -> None:
        peer = f"{self.client_address[0]}:{self.client_address[1]}"
        LOGGER.info("connection opened from %s", peer)

        while True:
            raw_line = self.rfile.readline(self.MAX_REQUEST_BYTES + 1)
            if not raw_line:
                break
            request_started = time.monotonic()
            command = "<invalid>"

            if len(raw_line) > self.MAX_REQUEST_BYTES:
                self._write_response(
                    {
                        "ok": False,
                        "error": "request exceeds maximum size",
                        "state": self.session.phase.value,
                    },
                    command="<too-large>",
                    handler_elapsed_ms=_elapsed_ms(request_started),
                )
                break

            try:
                request = json.loads(raw_line.decode("utf-8"))
                if isinstance(request, Mapping):
                    raw_command = request.get("command")
                    if isinstance(raw_command, str):
                        command = raw_command
                response = self.session.handle_request(request)
            except (CoordinatorProtocolError, TeeHelperError, ValueError) as exc:
                response = {
                    "ok": False,
                    "error": str(exc),
                    "state": self.session.phase.value,
                }
                if isinstance(exc, CoordinatorProtocolError) and exc.response_fields:
                    response.update(exc.response_fields)
                if isinstance(exc, TeeHelperError) and exc.diagnostic is not None:
                    response["tee_helper_diagnostic"] = exc.diagnostic
            except Exception:
                LOGGER.exception("unexpected coordinator error")
                response = {
                    "ok": False,
                    "error": "internal server error",
                    "state": self.session.phase.value,
                }

            self._write_response(
                response,
                command=command,
                handler_elapsed_ms=_elapsed_ms(request_started),
            )

        LOGGER.info("connection closed from %s", peer)

    def _write_response(
        self,
        response: Mapping[str, Any],
        *,
        command: str,
        handler_elapsed_ms: int,
    ) -> None:
        started = time.monotonic()
        body = json.dumps(dict(response), sort_keys=True)
        body_bytes = body.encode("utf-8")
        self.wfile.write(body_bytes + b"\n")
        self.wfile.flush()
        LOGGER.info(
            "response write command=%s ok=%s state=%s response_bytes=%d "
            "handler_elapsed_ms=%d write_elapsed_ms=%d",
            command,
            response.get("ok"),
            response.get("state"),
            len(body_bytes),
            handler_elapsed_ms,
            _elapsed_ms(started),
        )


def build_tls_context(certfile: Path | str, keyfile: Path | str) -> ssl.SSLContext:
    if not hasattr(ssl.TLSVersion, "TLSv1_3"):
        raise RuntimeError("Python/OpenSSL build does not expose TLS 1.3 support")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
    context.options |= ssl.OP_NO_COMPRESSION
    return context


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Manufacturing coordinator daemon")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host")
    parser.add_argument("--port", type=int, default=9443, help="Bind port")
    parser.add_argument("--prc-helper")
    parser.add_argument("--prc-scene")
    parser.add_argument("--prc-policy")
    parser.add_argument("--prc-policy-fingerprint")
    parser.add_argument("--prc-manifest")
    parser.add_argument("--prc-archive")
    parser.add_argument("--certfile", required=True, help="TLS certificate path")
    parser.add_argument("--keyfile", required=True, help="TLS private key path")
    parser.add_argument(
        "--tee-helper",
        default=str(default_tee_helper_path()),
        help="Path to the manufacturing tee_helper binary",
    )
    parser.add_argument(
        "--tee-helper-prefix",
        default=None,
        help=(
            "Optional command prefix for tee_helper invocations, parsed with "
            "shlex and executed without a shell. Defaults to "
            "COORDINATOR_TEE_HELPER_PREFIX. Example for a sudoers-configured "
            "Jetson: 'sudo -n'."
        ),
    )
    parser.add_argument(
        "--receipt-dir",
        default="./receipts",
        help="Append-only job receipt directory",
    )
    parser.add_argument("--control-socket", help="Provider control Unix socket path")
    parser.add_argument("--activation-dir", help="Stable coordinator activation directory")
    parser.add_argument(
        "--pxe-queue",
        default="./pxe_queue.jsonl",
        help="Append-only PXE queue file",
    )
    parser.add_argument(
        "--auth-scopes",
        default=os.environ.get(
            "COORDINATOR_AUTH_SCOPES",
            ",".join(ALL_AUTH_SCOPES),
        ),
        help=(
            "Comma-separated server policy scopes. Defaults to "
            "COORDINATOR_AUTH_SCOPES or the complete current scope set."
        ),
    )
    parser.add_argument(
        "--auth-challenge-ttl",
        type=int,
        default=int(
            os.environ.get(
                "COORDINATOR_AUTH_CHALLENGE_TTL_SECONDS",
                str(DEFAULT_AUTH_CHALLENGE_TTL_SECONDS),
            )
        ),
        help="One-use authentication challenge lifetime in seconds",
    )
    parser.add_argument(
        "--auth-session-ttl",
        type=int,
        default=int(
            os.environ.get(
                "COORDINATOR_AUTH_SESSION_TTL_SECONDS",
                str(DEFAULT_AUTH_SESSION_TTL_SECONDS),
            )
        ),
        help="Maximum authenticated connection lifetime in seconds",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity",
    )
    parser.add_argument(
        "--aztec-open-status-command",
        default=None,
        help=(
            "Command prefix for direct Aztec OPEN checks. Defaults to "
            "COORDINATOR_AZTEC_OPEN_STATUS_COMMAND."
        ),
    )
    parser.add_argument(
        "--aztec-open-status-script",
        default=None,
        help=(
            "Optional script argument appended to --aztec-open-status-command. "
            "Defaults to COORDINATOR_AZTEC_OPEN_STATUS_SCRIPT."
        ),
    )
    parser.add_argument(
        "--aztec-node-url",
        default=None,
        help=(
            "Aztec node URL for direct OPEN checks. Defaults to AZTEC_NODE_URL; "
            "required when the direct provider is configured."
        ),
    )
    parser.add_argument(
        "--aztec-wallet-alias",
        default=None,
        help=(
            "Existing wallet alias for direct OPEN checks. Defaults to "
            "COORDINATOR_AZTEC_WALLET_ALIAS."
        ),
    )
    parser.add_argument(
        "--aztec-open-status-workdir",
        default=None,
        help=(
            "Working directory for Aztec wallet/PXE state used by direct OPEN "
            "checks. Defaults to COORDINATOR_AZTEC_OPEN_STATUS_WORKDIR; "
            "required when the direct provider is configured."
        ),
    )
    parser.add_argument(
        "--open-status-timeout",
        type=float,
        default=None,
        help=(
            "Seconds before direct explicit OPEN checks fail closed. Defaults to "
            f"COORDINATOR_OPEN_STATUS_TIMEOUT or {DEFAULT_OPEN_STATUS_TIMEOUT_SECONDS:g}."
        ),
    )
    parser.add_argument(
        "--aztec-channel-initialization-script",
        default=None,
        help=(
            "Script appended to the Aztec command for TLS Initialization "
            "Requests. Defaults to COORDINATOR_AZTEC_CHANNEL_INITIALIZATION_SCRIPT."
        ),
    )
    parser.add_argument(
        "--aztec-terms-check-script", default=None,
        help="Wallet-free lease terms validation script appended to the Aztec command.",
    )
    parser.add_argument(
        "--initialization-timeout",
        type=float,
        default=None,
        help=(
            "Seconds before Channel key import fails closed. Defaults to "
            f"COORDINATOR_INITIALIZATION_TIMEOUT or {DEFAULT_INITIALIZATION_TIMEOUT_SECONDS:g}."
        ),
    )
    return parser.parse_args()


def build_open_status_provider(args: argparse.Namespace) -> OpenStatusProvider:
    aztec_command = args.aztec_open_status_command or os.environ.get(
        "COORDINATOR_AZTEC_OPEN_STATUS_COMMAND"
    )
    aztec_script = args.aztec_open_status_script or os.environ.get(
        "COORDINATOR_AZTEC_OPEN_STATUS_SCRIPT"
    )
    if aztec_command:
        command = shlex.split(aztec_command)
        if aztec_script:
            command.append(aztec_script)
        node_url = args.aztec_node_url or os.environ.get("AZTEC_NODE_URL")
        if not node_url:
            raise ValueError(
                "direct Aztec OPEN provider requires --aztec-node-url or AZTEC_NODE_URL"
            )
        wallet_alias = args.aztec_wallet_alias or os.environ.get(
            "COORDINATOR_AZTEC_WALLET_ALIAS"
        )
        workdir = args.aztec_open_status_workdir or os.environ.get(
            "COORDINATOR_AZTEC_OPEN_STATUS_WORKDIR"
        )
        if not workdir:
            raise ValueError(
                "direct Aztec OPEN provider requires "
                "--aztec-open-status-workdir or "
                "COORDINATOR_AZTEC_OPEN_STATUS_WORKDIR"
            )
        timeout_raw = args.open_status_timeout
        if timeout_raw is None:
            timeout_raw = float(
                os.environ.get(
                    "COORDINATOR_OPEN_STATUS_TIMEOUT",
                    str(DEFAULT_OPEN_STATUS_TIMEOUT_SECONDS),
                )
            )
        return CommandOpenStatusProvider(
            command,
            node_url=node_url,
            wallet_alias=wallet_alias or "",
            workdir=workdir,
            timeout_seconds=timeout_raw,
        )

    raise ValueError(
        "coordinator requires --aztec-open-status-command or "
        "COORDINATOR_AZTEC_OPEN_STATUS_COMMAND"
    )


def build_channel_initializer(args: argparse.Namespace) -> ChannelInitializer:
    aztec_command = getattr(args, "aztec_open_status_command", None) or os.environ.get(
        "COORDINATOR_AZTEC_OPEN_STATUS_COMMAND"
    )
    aztec_script = getattr(
        args, "aztec_channel_initialization_script", None
    ) or os.environ.get("COORDINATOR_AZTEC_CHANNEL_INITIALIZATION_SCRIPT")
    if not aztec_command:
        raise ValueError(
            "Channel initializer requires --aztec-open-status-command or "
            "COORDINATOR_AZTEC_OPEN_STATUS_COMMAND"
        )
    if not aztec_script:
        raise ValueError(
            "Channel initializer requires --aztec-channel-initialization-script or "
            "COORDINATOR_AZTEC_CHANNEL_INITIALIZATION_SCRIPT"
        )
    command = shlex.split(aztec_command)
    command.append(aztec_script)
    node_url = getattr(args, "aztec_node_url", None) or os.environ.get("AZTEC_NODE_URL")
    wallet_alias = getattr(args, "aztec_wallet_alias", None) or os.environ.get(
        "COORDINATOR_AZTEC_WALLET_ALIAS"
    )
    workdir = getattr(args, "aztec_open_status_workdir", None) or os.environ.get(
        "COORDINATOR_AZTEC_OPEN_STATUS_WORKDIR"
    )
    if not node_url or not wallet_alias or not workdir:
        raise ValueError(
            "Channel initializer requires node URL, Cell wallet alias, and PXE workdir"
        )
    timeout_raw = getattr(args, "initialization_timeout", None)
    if timeout_raw is None:
        timeout_raw = float(
            os.environ.get(
                "COORDINATOR_INITIALIZATION_TIMEOUT",
                str(DEFAULT_INITIALIZATION_TIMEOUT_SECONDS),
            )
        )
    return CommandChannelInitializer(
        command,
        node_url=node_url,
        wallet_alias=wallet_alias,
        workdir=workdir,
        timeout_seconds=timeout_raw,
    )


def build_terms_checker(args: argparse.Namespace) -> CommandTermsChecker | None:
    script = getattr(args, "aztec_terms_check_script", None)
    if not script:
        return None
    prefix = getattr(args, "aztec_open_status_command", None) or os.environ.get("COORDINATOR_AZTEC_OPEN_STATUS_COMMAND")
    workdir = getattr(args, "aztec_open_status_workdir", None) or os.environ.get("COORDINATOR_AZTEC_OPEN_STATUS_WORKDIR")
    if not prefix or not workdir:
        raise ValueError("terms checker requires the Aztec command and workdir")
    command = shlex.split(prefix)
    if "--wallet-lock" in command:
        index = command.index("--wallet-lock")
        if index + 1 >= len(command):
            raise ValueError("Aztec wallet lock has no path")
        del command[index:index + 2]
    timeout = getattr(args, "open_status_timeout", None) or DEFAULT_OPEN_STATUS_TIMEOUT_SECONDS
    return CommandTermsChecker([*command, script], workdir=workdir, timeout_seconds=timeout)


def main() -> None:
    args = parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    ssl_context = build_tls_context(args.certfile, args.keyfile)
    receipt_store = ReceiptStore(args.receipt_dir)
    pxe_queue = PxeQueue(args.pxe_queue)
    open_status_provider = build_open_status_provider(args)
    channel_initializer = build_channel_initializer(args)
    terms_checker = build_terms_checker(args)
    certificate_der_sha256 = certificate_file_der_sha256_hex(args.certfile)
    # Only the provider's control socket activates a lease context; without it
    # authentication and every stateful command fail closed.
    authorization_context_provider = None
    try:
        allowed_auth_scopes = canonicalize_scopes(
            scope.strip()
            for scope in args.auth_scopes.split(",")
            if scope.strip()
        )
    except CoordinatorAuthError as exc:
        raise SystemExit(f"invalid coordinator auth scope policy: {exc}") from exc

    prc_values = (args.prc_helper, args.prc_scene, args.prc_policy,
                  args.prc_policy_fingerprint, args.prc_manifest, args.prc_archive)
    if any(prc_values) and not all(prc_values):
        raise SystemExit("all --prc-* options are required when PRC is configured")
    prc_executor = None
    if all(prc_values):
        try:
            from .prc_lease import build_ros_executor
        except ImportError:
            from prc_lease import build_ros_executor
        prc_executor = build_ros_executor(helper=args.prc_helper, scene_path=args.prc_scene,
            policy_path=args.prc_policy, policy_fingerprint=args.prc_policy_fingerprint,
            manifest=args.prc_manifest, archive=args.prc_archive)

    if bool(args.control_socket) != bool(args.activation_dir):
        raise SystemExit("--control-socket and --activation-dir must be supplied together")
    runtime_lease = CoordinatorRuntimeLease()
    control = None
    if args.control_socket:
        try:
            from .control_socket import CoordinatorControl, CoordinatorControlSocket
        except ImportError:
            from control_socket import CoordinatorControl, CoordinatorControlSocket
        control = CoordinatorControl(
            args.activation_dir, runtime_lease, receipt_store,
            TeeHelper(args.tee_helper, command_prefix=(args.tee_helper_prefix
                if args.tee_helper_prefix is not None else default_tee_helper_command_prefix())),
            prc_executor, certificate_der_sha256, CoordinatorProtocolError)
        authorization_context_provider = control

    server = CoordinatorTlsServer(
        (args.host, args.port),
        ssl_context=ssl_context,
        prc_executor=prc_executor,
        tee_helper_path=args.tee_helper,
        tee_helper_command_prefix=(
            args.tee_helper_prefix
            if args.tee_helper_prefix is not None
            else default_tee_helper_command_prefix()
        ),
        receipt_store=receipt_store,
        pxe_queue=pxe_queue,
        open_status_provider=open_status_provider,
        channel_initializer=channel_initializer,
        terms_checker=terms_checker,
        prc_policy_fingerprint=args.prc_policy_fingerprint,
        runtime_lease=runtime_lease,
        authorization_context_provider=authorization_context_provider,
        coordinator_certificate_der_sha256=certificate_der_sha256,
        allowed_auth_scopes=allowed_auth_scopes,
        auth_challenge_ttl_seconds=args.auth_challenge_ttl,
        auth_session_ttl_seconds=args.auth_session_ttl,
    )

    control_socket = None
    control_thread = None
    if control is not None:
        control.session_factory = server.create_session
        try:
            control_socket = CoordinatorControlSocket(args.control_socket, control)
        except Exception:
            server.server_close()
            raise
        control_thread = threading.Thread(target=control_socket.serve_forever, daemon=True)
        control_thread.start()

    LOGGER.info(
        "listening on %s:%d auth_context_configured=%s auth_scope_count=%d",
        args.host,
        args.port,
        authorization_context_provider is not None,
        len(allowed_auth_scopes),
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        LOGGER.info("shutting down")
    finally:
        if control_socket is not None:
            control_socket.shutdown()
            control_socket.server_close()
            control_thread.join()
        server.server_close()
        if prc_executor is not None:
            prc_executor.ros_node.destroy_node()
            prc_executor.rclpy.shutdown()


if __name__ == "__main__":
    main()

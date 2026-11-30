from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from protocol.setup.signing import private_key_to_public_key_hex, sign_digest_hex
from protocol.opening.coordinator_auth import (
    ALL_AUTH_SCOPES,
    AUTHENTICATED_COMMAND_SCOPES,
    AUTH_CHALLENGE_FIELDS,
    AUTH_CONTEXT_UNAVAILABLE_ERROR,
    AUTH_MAX_U64,
    ALL_COORDINATOR_COMMANDS,
    PREAUTH_COMMANDS,
    CoordinatorAuthorizationContext,
    sign_auth_transcript,
    transcript_from_challenge_response,
    validate_authorization_context,
)
from runtime.cell.coordinator.receipt_store import ReceiptStore
from runtime.cell.coordinator.server import (
    CoordinatorProtocolError,
    CoordinatorRuntimeLease,
    CoordinatorSession,
    SessionPhase,
)
from runtime.cell.coordinator.test_session import FakeTeeHelper


AUTH_PRIVATE_KEY = "03" * 32
AUTH_PUBLIC_KEY = private_key_to_public_key_hex(AUTH_PRIVATE_KEY)
JOB_ID = "ab" * 32
CHANNEL_ADDRESS = "34" * 32
CERTIFICATE_HASH = "56" * 32


class StaticContextProvider:
    def __init__(self, context: CoordinatorAuthorizationContext):
        self.context = context
        self.calls = 0

    def load(self) -> CoordinatorAuthorizationContext:
        self.calls += 1
        return self.context


class Clock:
    def __init__(self):
        self.wall = int(datetime.now(timezone.utc).timestamp())
        self.monotonic = 1000.0

    def wall_time(self) -> float:
        return float(self.wall)

    def monotonic_time(self) -> float:
        return self.monotonic

    def advance(self, seconds: int) -> None:
        self.wall += seconds
        self.monotonic += seconds


def _context(clock: Clock, certificate_hash: str = CERTIFICATE_HASH):
    generated = datetime.fromtimestamp(clock.wall, tz=timezone.utc)
    expires = generated + timedelta(hours=1)
    payload = {
        "schema_version": "mfg_coord_auth_context_v1",
        "domain": "MFG_COORD_AUTH_CONTEXT_V1",
        "generated_at": generated.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run_id": "coordinator-auth-session-01",
        "deal_id": JOB_ID,
        "job_id": JOB_ID,
        "channel_address": CHANNEL_ADDRESS,
        "opening_transcript_hash": "10" * 32,
        "opening_package_sha256": "11" * 32,
        "opening_authorization_sha256": "12" * 32,
        "init_deposit_notice_sha256": "13" * 32,
        "deal_terms_commitment": "14" * 32,
        "client_authorization_pubkey": AUTH_PUBLIC_KEY,
        "expected_cell_comms_pubkey": private_key_to_public_key_hex("01" * 32),
        "expected_client_comms_pubkey": private_key_to_public_key_hex("02" * 32),
        "coordinator_tls_host": "jetson-manufacturing-cell",
        "coordinator_tls_port": "9443",
        "coordinator_certificate_der_sha256": certificate_hash,
    }
    payload["context_hash"] = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return validate_authorization_context(payload, now_epoch=clock.wall)


def _session(
    tmp_path: Path,
    *,
    clock: Clock | None = None,
    context: CoordinatorAuthorizationContext | None = None,
    certificate_hash: str = CERTIFICATE_HASH,
    challenge_byte: int = 0x42,
    scopes=ALL_AUTH_SCOPES,
    runtime_lease: CoordinatorRuntimeLease | None = None,
    operation_wait_seconds: float = 30.0,
) -> CoordinatorSession:
    active_clock = clock or Clock()
    active_context = context or _context(active_clock)
    return CoordinatorSession(
        FakeTeeHelper(),
        ReceiptStore(tmp_path / f"receipts-{challenge_byte}"),
        authorization_context_provider=StaticContextProvider(active_context),
        coordinator_certificate_der_sha256=certificate_hash,
        allowed_auth_scopes=scopes,
        auth_challenge_ttl_seconds=30,
        auth_session_ttl_seconds=120,
        wall_time=active_clock.wall_time,
        monotonic_time=active_clock.monotonic_time,
        challenge_bytes=lambda length: bytes([challenge_byte]) * length,
        runtime_lease=runtime_lease,
        operation_wait_seconds=operation_wait_seconds,
    )


def _authenticate(
    session: CoordinatorSession,
    context: CoordinatorAuthorizationContext,
    *,
    requested_scopes=ALL_AUTH_SCOPES,
    private_key: str = AUTH_PRIVATE_KEY,
):
    challenge = session.handle_request(
        {
            "command": "auth_challenge",
            "requested_scopes": list(requested_scopes),
        }
    )
    transcript = transcript_from_challenge_response(
        challenge,
        context,
        peer_certificate_der_sha256=context.coordinator_certificate_der_sha256,
        requested_scopes=requested_scopes,
        now_epoch=challenge["issued_at"],
    )
    signature = sign_auth_transcript(transcript, private_key)
    response = session.handle_request(
        {
            "command": "auth_response",
            "challenge": transcript.challenge.hex(),
            "signature": signature,
        }
    )
    assert response["authenticated"] is True
    return challenge, transcript, response


def _begin_request(counter: int = 1):
    return {
        "command": "begin_job",
        "job_id": JOB_ID,
        "client_pubkey": AUTH_PUBLIC_KEY,
        "channel_address": CHANNEL_ADDRESS,
        "request_counter": counter,
    }


def test_every_command_has_one_explicit_authentication_classification() -> None:
    assert PREAUTH_COMMANDS.isdisjoint(AUTHENTICATED_COMMAND_SCOPES)
    assert PREAUTH_COMMANDS | set(AUTHENTICATED_COMMAND_SCOPES) == ALL_COORDINATOR_COMMANDS
    assert PREAUTH_COMMANDS == {
        "get_pubkey",
        "attest",
        "auth_challenge",
        "auth_response",
    }


def test_pre_auth_allowlist_works_and_every_other_command_fails_closed(tmp_path: Path) -> None:
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    assert session.handle_request({"command": "get_pubkey"})["ok"]
    assert session.handle_request({
        "command": "attest",
        "purpose": "enrollment",
        "challenge": "01" * 32,
    })["ok"]

    for command in AUTHENTICATED_COMMAND_SCOPES:
        with pytest.raises(CoordinatorProtocolError, match="requires MFG_COORD_AUTH_V1"):
            session.handle_request({"command": command})


def test_auth_challenge_response_is_minimal_and_discloses_no_run_metadata(
    tmp_path: Path,
) -> None:
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    challenge = session.handle_request(
        {
            "command": "auth_challenge",
            "requested_scopes": ["job.begin", "job.open"],
        }
    )

    assert set(challenge) == AUTH_CHALLENGE_FIELDS | {"ok"}
    assert challenge["ok"] is True
    assert challenge["context_hash"] == context.context_hash
    assert challenge["granted_scopes"] == ["job.begin", "job.open"]
    for forbidden in (
        "state",
        "run_id",
        "deal_id",
        "job_id",
        "channel_address",
        "client_authorization_pubkey",
        "opening_transcript_hash",
        "coordinator_certificate_der_sha256",
        "expected_cell_comms_pubkey",
        "expected_client_comms_pubkey",
        "opening_package_sha256",
        "opening_authorization_sha256",
        "init_deposit_notice_sha256",
        "requested_scopes",
    ):
        assert forbidden not in challenge


def test_absent_authorization_provider_is_exactly_generic_and_idle(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    session = CoordinatorSession(
        FakeTeeHelper(),
        ReceiptStore(tmp_path / "provider-absent-receipts"),
        authorization_context_provider=None,
        coordinator_certificate_der_sha256=CERTIFICATE_HASH,
    )
    with caplog.at_level("DEBUG"), pytest.raises(CoordinatorProtocolError) as error:
        session.handle_request(
            {"command": "auth_challenge", "requested_scopes": ["job.begin"]}
        )
    assert str(error.value) == AUTH_CONTEXT_UNAVAILABLE_ERROR
    assert session.phase.value == "IDLE"
    assert caplog.text == ""


def test_absent_certificate_binding_is_exactly_generic_without_provider_load(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    clock = Clock()
    provider = StaticContextProvider(_context(clock))
    session = CoordinatorSession(
        FakeTeeHelper(),
        ReceiptStore(tmp_path / "certificate-absent-receipts"),
        authorization_context_provider=provider,
        coordinator_certificate_der_sha256=None,
    )
    with caplog.at_level("DEBUG"), pytest.raises(CoordinatorProtocolError) as error:
        session.handle_request(
            {"command": "auth_challenge", "requested_scopes": ["job.begin"]}
        )
    assert str(error.value) == AUTH_CONTEXT_UNAVAILABLE_ERROR
    assert provider.calls == 0
    assert session.phase.value == "IDLE"
    assert caplog.text == ""


@pytest.mark.parametrize(
    "challenge_request,expected_error",
    [
        ({"command": "auth_challenge"}, "request.requested_scopes must be an array"),
        (
            {"command": "auth_challenge", "requested_scopes": "job.begin"},
            "request.requested_scopes must be an array",
        ),
        (
            {"command": "auth_challenge", "requested_scopes": []},
            "at least one authentication scope is required",
        ),
        (
            {"command": "auth_challenge", "requested_scopes": ["unknown.scope"]},
            "unknown authentication scope(s): unknown.scope",
        ),
        (
            {
                "command": "auth_challenge",
                "requested_scopes": ["job.begin", "job.begin"],
            },
            "scope names must not be duplicated",
        ),
        (
            {"command": "auth_challenge", "requested_scopes": [7]},
            "scope names must be strings",
        ),
    ],
    ids=["missing", "not-array", "empty", "unknown", "duplicate", "non-string"],
)
def test_scope_validation_precedes_absent_provider_state(
    tmp_path: Path,
    challenge_request: dict[str, object],
    expected_error: str,
) -> None:
    session = CoordinatorSession(
        FakeTeeHelper(),
        ReceiptStore(tmp_path / "scope-validation-receipts"),
        authorization_context_provider=None,
        coordinator_certificate_der_sha256=None,
    )
    with pytest.raises(CoordinatorProtocolError) as error:
        session.handle_request(challenge_request)
    assert str(error.value) == expected_error
    assert session.phase.value == "IDLE"


def test_happy_authentication_binds_begin_job_and_counters(tmp_path: Path) -> None:
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    _, _, auth = _authenticate(session, context)
    assert auth["next_request_counter"] == 1
    for invalid_counter in (-1, AUTH_MAX_U64 + 1):
        with pytest.raises(CoordinatorProtocolError, match="unsigned 64-bit"):
            session.handle_request(
                {
                    "command": "get_local_state",
                    "request_counter": invalid_counter,
                }
            )
    begin = session.handle_request(_begin_request())
    assert begin["ok"]
    assert begin["job_id"] == JOB_ID

    with pytest.raises(CoordinatorProtocolError, match="counter mismatch"):
        session.handle_request(
            {"command": "get_local_state", "request_counter": 1}
        )
    with pytest.raises(CoordinatorProtocolError, match="counter mismatch"):
        session.handle_request(
            {"command": "get_local_state", "request_counter": 3}
        )
    with pytest.raises(CoordinatorProtocolError, match="must be an integer"):
        session.handle_request(
            {"command": "get_local_state", "request_counter": "2"}
        )
    assert session.handle_request(
        {"command": "get_local_state", "request_counter": 2}
    )["ok"]


def test_request_counter_exhaustion_invalidates_session(tmp_path: Path) -> None:
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    _authenticate(session, context)
    assert session._authorization is not None
    session._authorization.next_request_counter = AUTH_MAX_U64

    with pytest.raises(CoordinatorProtocolError, match="counter exhausted"):
        session.handle_request(
            {
                "command": "get_local_state",
                "request_counter": AUTH_MAX_U64,
            }
        )
    with pytest.raises(CoordinatorProtocolError, match="requires MFG_COORD_AUTH_V1"):
        session.handle_request(
            {"command": "get_local_state", "request_counter": 1}
        )


@pytest.mark.parametrize(
    "field,value,error",
    [
        ("job_id", "aa" * 32, "job_id differs"),
        ("client_pubkey", private_key_to_public_key_hex("22" * 32), "client_pubkey differs"),
        ("channel_address", "35" * 32, "channel_address differs"),
    ],
)
def test_begin_job_requires_exact_authenticated_context(
    tmp_path: Path,
    field: str,
    value: str,
    error: str,
) -> None:
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    _authenticate(session, context)
    request = _begin_request()
    request[field] = value
    with pytest.raises(CoordinatorProtocolError, match=error):
        session.handle_request(request)


def test_self_chosen_key_and_failed_response_consume_challenge(tmp_path: Path) -> None:
    clock = Clock()
    context = _context(clock)
    session = _session(tmp_path, clock=clock, context=context)
    challenge = session.handle_request(
        {"command": "auth_challenge", "requested_scopes": ["job.begin"]}
    )
    transcript = transcript_from_challenge_response(
        challenge,
        context,
        peer_certificate_der_sha256=CERTIFICATE_HASH,
        requested_scopes=("job.begin",),
        now_epoch=clock.wall,
    )
    attacker_signature = sign_digest_hex("22" * 32, transcript.digest())
    with pytest.raises(CoordinatorProtocolError, match="signature verification failed"):
        session.handle_request(
            {
                "command": "auth_response",
                "challenge": transcript.challenge.hex(),
                "signature": attacker_signature,
            }
        )
    with pytest.raises(CoordinatorProtocolError, match="no pending"):
        session.handle_request(
            {
                "command": "auth_response",
                "challenge": transcript.challenge.hex(),
                "signature": sign_auth_transcript(transcript, AUTH_PRIVATE_KEY),
            }
        )


def test_response_replay_same_connection_and_second_connection_fail(tmp_path: Path) -> None:
    clock = Clock()
    context = _context(clock)
    first = _session(tmp_path, clock=clock, context=context, challenge_byte=0x42)
    _, first_transcript, _ = _authenticate(first, context)
    replay = {
        "command": "auth_response",
        "challenge": first_transcript.challenge.hex(),
        "signature": sign_auth_transcript(first_transcript, AUTH_PRIVATE_KEY),
    }
    with pytest.raises(CoordinatorProtocolError, match="already authenticated"):
        first.handle_request(replay)

    second = _session(tmp_path, clock=clock, context=context, challenge_byte=0x43)
    second.handle_request(
        {"command": "auth_challenge", "requested_scopes": list(ALL_AUTH_SCOPES)}
    )
    with pytest.raises(CoordinatorProtocolError, match="challenge mismatch"):
        second.handle_request(replay)


def test_wrong_server_certificate_and_scope_are_rejected(tmp_path: Path) -> None:
    clock = Clock()
    context = _context(clock)
    wrong_cert_session = _session(
        tmp_path,
        clock=clock,
        context=context,
        certificate_hash="57" * 32,
    )
    with pytest.raises(CoordinatorProtocolError) as error:
        wrong_cert_session.handle_request(
            {"command": "auth_challenge", "requested_scopes": ["job.begin"]}
        )
    assert str(error.value) == AUTH_CONTEXT_UNAVAILABLE_ERROR

    begin_only = _session(
        tmp_path,
        clock=clock,
        context=context,
        challenge_byte=0x44,
        scopes=("job.begin",),
    )
    _authenticate(begin_only, context, requested_scopes=("job.begin", "state.read"))
    begin_only.handle_request(_begin_request())
    with pytest.raises(CoordinatorProtocolError, match="ungranted scope"):
        begin_only.handle_request(
            {"command": "get_state", "request_counter": 2}
        )


def test_challenge_and_session_expiry_use_monotonic_deadlines(tmp_path: Path) -> None:
    clock = Clock()
    context = _context(clock)
    challenge_session = _session(
        tmp_path,
        clock=clock,
        context=context,
        challenge_byte=0x45,
    )
    challenge = challenge_session.handle_request(
        {"command": "auth_challenge", "requested_scopes": ["job.begin"]}
    )
    transcript = transcript_from_challenge_response(
        challenge,
        context,
        peer_certificate_der_sha256=CERTIFICATE_HASH,
        requested_scopes=("job.begin",),
        now_epoch=clock.wall,
    )
    clock.advance(31)
    with pytest.raises(CoordinatorProtocolError, match="challenge expired"):
        challenge_session.handle_request(
            {
                "command": "auth_response",
                "challenge": transcript.challenge.hex(),
                "signature": sign_auth_transcript(transcript, AUTH_PRIVATE_KEY),
            }
        )

    fresh_clock = Clock()
    fresh_context = _context(fresh_clock)
    session = _session(
        tmp_path,
        clock=fresh_clock,
        context=fresh_context,
        challenge_byte=0x46,
    )
    _authenticate(session, fresh_context)
    fresh_clock.advance(121)
    with pytest.raises(CoordinatorProtocolError, match="session expired"):
        session.handle_request(_begin_request())


def test_concurrent_session_cannot_own_same_job_and_reconnect_is_not_resume(
    tmp_path: Path,
) -> None:
    clock = Clock()
    context = _context(clock)
    lease = CoordinatorRuntimeLease()
    first = _session(
        tmp_path,
        clock=clock,
        context=context,
        challenge_byte=0x47,
        runtime_lease=lease,
    )
    second = _session(
        tmp_path,
        clock=clock,
        context=context,
        challenge_byte=0x48,
        runtime_lease=lease,
    )
    _authenticate(first, context)
    _authenticate(second, context)
    assert first.handle_request(_begin_request())["ok"]
    with pytest.raises(CoordinatorProtocolError, match="another coordinator session"):
        second.handle_request(_begin_request())

    reconnect = _session(
        tmp_path,
        clock=clock,
        context=context,
        challenge_byte=0x49,
        runtime_lease=lease,
    )
    with pytest.raises(CoordinatorProtocolError, match="requires MFG_COORD_AUTH_V1"):
        reconnect.handle_request(
            {"command": "get_local_state", "request_counter": 1}
        )


def test_a_new_connection_for_the_open_job_reattaches_and_the_old_one_loses_it(tmp_path):
    """E6-3: the job belongs to the process; a dropped stream does not strand it."""
    clock = Clock()
    context = _context(clock)
    lease = CoordinatorRuntimeLease()
    first = _session(tmp_path / "a", clock=clock, context=context, runtime_lease=lease, challenge_byte=0x41)
    lease.acquire(first._lease_owner, JOB_ID)
    first.phase = SessionPhase.JOB_ACTIVE
    first.job_id_hex = JOB_ID
    second = _session(tmp_path / "b", clock=clock, context=context, runtime_lease=lease, challenge_byte=0x43)
    assert second.phase == SessionPhase.IDLE and second.job_id_hex is None
    _authenticate(second, context)
    assert (second.phase, second.job_id_hex) == (SessionPhase.JOB_ACTIVE, JOB_ID)
    assert (first.phase, first.job_id_hex) == (SessionPhase.IDLE, None)
    with pytest.raises(CoordinatorProtocolError, match="not attached"):
        first.job_id_hex = "cd" * 32


def test_a_connection_for_another_job_cannot_attach_or_begin(tmp_path):
    lease = CoordinatorRuntimeLease()
    holder = object()
    lease.acquire(holder, "cd" * 32)
    lease.job.phase = SessionPhase.JOB_ACTIVE
    assert lease.reattach(object(), JOB_ID) is False
    with pytest.raises(CoordinatorProtocolError, match="another coordinator session"):
        lease.acquire(object(), JOB_ID)
    lease.release(holder)
    assert lease.job.phase == SessionPhase.IDLE and lease.view(holder) is None

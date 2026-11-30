from __future__ import annotations

from pathlib import Path
import sys


REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from protocol.opening.coordinator_auth import (
    AUTHENTICATED_COMMAND_SCOPES,
    AUTH_CHALLENGE_FIELDS,
    AUTH_CONTEXT_UNAVAILABLE_ERROR,
    ALL_COORDINATOR_COMMANDS,
    PREAUTH_COMMANDS,
)


def read_text(path: str) -> str:
    return (REPO_ROOT / path).read_text(encoding="utf-8")


def test_pre_authentication_allowlist_is_small_and_exhaustive() -> None:
    assert PREAUTH_COMMANDS == {
        "get_pubkey",
        "attest",
        "auth_challenge",
        "auth_response",
    }
    assert PREAUTH_COMMANDS.isdisjoint(AUTHENTICATED_COMMAND_SCOPES)
    assert PREAUTH_COMMANDS | set(AUTHENTICATED_COMMAND_SCOPES) == ALL_COORDINATOR_COMMANDS
    assert "begin_job" in AUTHENTICATED_COMMAND_SCOPES
    assert "confirm_state" in AUTHENTICATED_COMMAND_SCOPES
    assert "confirm_open_onchain" in AUTHENTICATED_COMMAND_SCOPES
    assert "refresh_open_status" in AUTHENTICATED_COMMAND_SCOPES
    assert "submit_command" not in AUTHENTICATED_COMMAND_SCOPES
    assert "prc_dispatch" in AUTHENTICATED_COMMAND_SCOPES
    assert "abort_pending_prc_receipt" in AUTHENTICATED_COMMAND_SCOPES
    assert "submit_q9_pickplace" not in AUTHENTICATED_COMMAND_SCOPES
    assert "abort_pending_q9_receipt" not in AUTHENTICATED_COMMAND_SCOPES
    assert "close_job" in AUTHENTICATED_COMMAND_SCOPES


def test_server_enforces_authentication_before_dispatch_without_tls_exporter() -> None:
    source = read_text("runtime/cell/coordinator/server.py")
    # Every handler call in handle_request comes after the authorization check.
    body = source[source.index("    def handle_request("):]
    body = body[: body.index("\n    def ", 1)]
    authorize = body.index("self._authorize_request(command, request)")
    calls = [i for i in range(len(body)) if body.startswith("handler(request)", i)]
    assert calls and all(authorize < call for call in calls)
    assert "MFG_COORD_AUTH_V1 authentication" in source
    assert "request counter mismatch" in source
    assert "begin_job client_pubkey differs from authorized context" in source
    assert "export_keying_material" not in source
    assert "bearer" not in source.lower()


def test_precontext_provider_errors_are_generic_and_probe_is_no_key_raw_tls() -> None:
    server = read_text("runtime/cell/coordinator/server.py")
    probe = read_text(
        "runtime/client/coordinator_precontext_probe.py"
    )
    assert AUTH_CONTEXT_UNAVAILABLE_ERROR == (
        "coordinator authorization context unavailable"
    )
    assert "AUTH_CONTEXT_UNAVAILABLE_ERROR" in server
    # Both context sources (the file provider and the control-socket activation)
    # load inside one try whose failure is the generic error.
    load = server[server.index("def _handle_auth_challenge"):]
    load = load[load.index("        try:"): load.index("        granted_scopes")]
    assert "provider.load()" in load and "provider.authorization_snapshot()" in load
    assert "except Exception:" in load and "AUTH_CONTEXT_UNAVAILABLE_ERROR" in load
    assert "coordinator authorization context is not configured" not in server
    challenge_handler = server[server.index("def _handle_auth_challenge") :]
    assert challenge_handler.index('request.get("requested_scopes")') < (
        challenge_handler.index("provider = self._authorization_context_provider")
    )
    assert "auth_context=%s" not in server
    assert "cert_sha256=%s" not in server
    assert "auth_context_configured=%s" in server
    assert "coordinator connection setup failed" in server
    assert "AUTH_CONTEXT_UNAVAILABLE_ERROR" in probe
    assert "AUTHENTICATED_COMMAND_SCOPES" in probe
    assert "TLSv1_3" in probe
    assert "TLSv1_2" in probe
    assert "CERTIFICATE_HASH_MISMATCH" in probe
    assert "CLASSIFIED_RESPONSE_LEAKAGE" in probe
    assert "AUTH_CONTEXT_RESPONSE_LEAKAGE" in probe
    assert "private-key" not in probe
    assert "client_authorization_private_key" not in probe
    assert '"challenge":' not in probe


def test_genuine_context_checkpoint_is_normalized_disposable_and_non_mutating() -> None:
    checkpoint = read_text(
        "runtime/client/coordinator_auth_checkpoint.py"
    )
    assert "mfg_coord_auth_checkpoint_v1" in checkpoint
    assert "build_authorization_context(" in checkpoint
    assert "transcript_from_challenge_response(" in checkpoint
    assert "sign_auth_transcript(" in checkpoint
    assert "sign_digest_hex(" in checkpoint
    assert "DISPOSABLE_CONNECTION_COUNT = 6" in checkpoint
    assert '"classified_dispatch_count": 0' in checkpoint
    assert '"mutating_command_count": 0' in checkpoint
    assert '"command": "begin_job"' not in checkpoint
    assert '"command": "confirm_state"' not in checkpoint
    assert '"command": "submit_command"' not in checkpoint
    assert '"command": "close_job"' not in checkpoint
    assert "print(private" not in checkpoint
    assert "print(signature" not in checkpoint
    assert "print(transcript" not in checkpoint
    assert "print(challenge" not in checkpoint
    assert "peer-controlled detail" in checkpoint


def test_unauthenticated_challenge_surface_is_metadata_minimal() -> None:
    assert AUTH_CHALLENGE_FIELDS == {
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
    assert AUTH_CHALLENGE_FIELDS.isdisjoint(
        {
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
        }
    )


def test_context_is_local_artifact_derived_and_contains_no_secret_fields() -> None:
    source = read_text("protocol/opening/coordinator_auth.py")
    assert "verify_opening_package(" in source
    assert "verify_opening_authorization(" in source
    assert "verify_init_deposit_notice(" in source
    assert "expected_cell_comms_pubkey" in source
    assert "expected_client_comms_pubkey" in source
    assert "coordinator_certificate_der_sha256" in source
    context_fields = source[source.index("_CONTEXT_FIELDS") : source.index(")\n\n\nclass CoordinatorAuthError")]
    assert "private_key" not in context_fields
    assert '"signature"' not in context_fields
    assert '"challenge"' not in context_fields
    assert '"token"' not in context_fields


def test_client_job_entrypoints_require_exact_opening_context_and_pins() -> None:
    live = read_text("runtime/client/customer/live_session.py")
    for source in (live,):
        assert '"--opening-package"' in source
        assert '"--opening-authorization"' in source
        assert '"--init-deposit-notice"' in source
        assert '"--expected-cell-comms-pubkey"' in source
        assert '"--expected-client-comms-pubkey"' in source
        assert "build_authorization_context(" in source
        assert "conn.authenticate(" in source
    assert "COORDINATOR_AUTH_CONTEXT_HASH" in live
    assert "COORDINATOR_AUTH_SCOPES" in live
    assert "AUTH_PRIVATE_KEY=" not in live
    assert "AUTH_SIGNATURE=" not in live

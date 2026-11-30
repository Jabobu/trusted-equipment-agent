from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import sys
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from protocol.setup.signing import private_key_to_public_key_hex
from protocol.opening.coordinator_auth import (
    ALL_AUTH_SCOPES,
    SCOPE_JOB_BEGIN,
    build_authorization_context,
    certificate_file_der_sha256_hex,
)
from protocol.opening.open_flow import (
    make_init_deposit_notice,
    make_opening_authorization,
    make_opening_package,
)
from protocol.opening.test_open_flow import (
    AUTH_CLIENT_KEY,
    COMMS_CELL_KEY,
    COMMS_CLIENT_KEY,
    commitment_statement_hex,
    commitment_statement_signature_hex,
    evidence_hex,
    f,
    opening_request_hex,
)
from runtime.cell.coordinator.control_socket import CoordinatorControl
from runtime.cell.coordinator.receipt_store import ReceiptStore
from runtime.cell.coordinator.server import (
    CoordinatorProtocolError,
    CoordinatorRuntimeLease,
    CoordinatorSession,
    CoordinatorTlsServer,
    SessionPhase,
    build_tls_context as build_server_tls_context,
)
from runtime.cell.coordinator.tee_helper import TeeHelperError
from runtime.cell.coordinator.test_session import FakeTeeHelper
from runtime.client.coordinator_client import CoordinatorConnection, build_tls_context
from runtime.client.coordinator_auth_checkpoint import (
    AUTHENTICATED_CONNECTION_COUNT,
    DISPOSABLE_CONNECTION_COUNT,
    OUTPUT_SCHEMA,
    AuthCheckpointError,
    _client_auth_private_key_hex,
    failure_output,
    main,
    run_auth_checkpoint,
)


SENTINEL = "peer-controlled-secret-sentinel"


class StaticContextProvider:
    def __init__(self, context):
        self.context = context

    def load(self):
        return self.context


class TrackingTlsServer(CoordinatorTlsServer):
    def __init__(self, *args, context, fault: str | None = None, provider=None, **kwargs):
        self.context = context
        self.provider = provider
        self.fault = fault
        self.sessions: list[CoordinatorSession] = []
        self.tee_helpers: list[FakeTeeHelper] = []
        kwargs.setdefault("channel_initializer", None)
        super().__init__(*args, **kwargs)

    def create_session(self):
        tee = FakeTeeHelper()
        session = CoordinatorSession(
            tee,
            self.receipt_store,
            runtime_lease=self.runtime_lease,
            authorization_context_provider=self.provider or StaticContextProvider(self.context),
            coordinator_certificate_der_sha256=(
                self.coordinator_certificate_der_sha256
            ),
        )
        self.tee_helpers.append(tee)
        self.sessions.append(session)
        if self.fault is None:
            return session
        return FaultSession(session, self.fault)


class FaultSession:
    def __init__(self, session: CoordinatorSession, fault: str):
        self.session = session
        self.fault = fault

    @property
    def phase(self) -> SessionPhase:
        return self.session.phase

    def handle_request(self, request):
        command = request.get("command") if isinstance(request, dict) else None
        if self.fault == "leaking-wrong-key" and command == "auth_response":
            return {
                "ok": False,
                "error": SENTINEL,
                "state": "IDLE",
                "detail": SENTINEL,
            }
        return self.session.handle_request(request)


@pytest.fixture
def auth_material(tmp_path: Path):
    private_key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "coordinator-loopback")]
    )
    now = datetime.now(timezone.utc).replace(microsecond=0)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(17)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )
    cert_path = tmp_path / "coordinator.crt"
    key_path = tmp_path / "coordinator.key"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    certificate_pem = cert_path.read_text(encoding="ascii")
    generated_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    package = make_opening_package(
        run_id="phase5-auth-checkpoint-current-01",
        comms_private_key_hex=COMMS_CELL_KEY,
        opening_request_hex=opening_request_hex(),
        registry_root=f(2),
        admission_profile_commitment=f(5),
        registered_cell_leaf=f(3),
        cell_commitment=f(4),
        device_binding_commitment=f(7),
        availability_epoch_snapshot=f(6),
        platform_attestation_evidence_hex=evidence_hex(),
        cell_commitment_statement_hex=commitment_statement_hex(),
        cell_commitment_statement_signature_hex=(
            commitment_statement_signature_hex()
        ),
        commitment_epoch=1,
        chain_context=f(14),
        registry_address=f(15),
        coordinator_tls_host="127.0.0.1",
        coordinator_tls_port=9443,
        coordinator_tls_cert_pem=certificate_pem,
        generated_at=generated_at,
    )
    authorization = make_opening_authorization(
        package,
        comms_private_key_hex=COMMS_CLIENT_KEY,
        client_authorization_private_key_hex=AUTH_CLIENT_KEY,
        deal_terms_commitment=f(8),
        registry_merkle_path=[f(index + 20) for index in range(8)],
        registry_merkle_index_bits=[False] * 8,
        generated_at=generated_at,
    )
    notice = make_init_deposit_notice(
        run_id=package["run_id"],
        deal_id=package["deal_id"],
        comms_private_key_hex=COMMS_CLIENT_KEY,
        channel_address=f(10),
        tx_hash=f(11),
        deal_terms_commitment=authorization["deal_terms_commitment"],
        generated_at=generated_at,
    )
    context = build_authorization_context(
        package,
        authorization,
        notice,
        expected_run_id=package["run_id"],
        expected_deal_id=package["deal_id"],
        expected_cell_comms_pubkey=private_key_to_public_key_hex(COMMS_CELL_KEY),
        expected_client_comms_pubkey=private_key_to_public_key_hex(COMMS_CLIENT_KEY),
        coordinator_certificate_pem=certificate_pem,
    )
    artifact_paths = {}
    for name, payload in (
        ("package", package),
        ("authorization", authorization),
        ("notice", notice),
    ):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        artifact_paths[name] = path
    auth_key_path = tmp_path / "client-auth-key.json"
    auth_key_path.write_text(
        json.dumps({"private_key": AUTH_CLIENT_KEY}), encoding="utf-8"
    )
    return {
        "cert": cert_path,
        "key": key_path,
        "context": context,
        "package": package,
        "authorization": authorization,
        "notice": notice,
        "artifact_paths": artifact_paths,
        "auth_key_path": auth_key_path,
    }


class IdleControlTee:
    """The control's view of the TA on a cell with no lease."""

    def __init__(self):
        self.calls = []

    def get_state(self):
        self.calls.append("get_state")
        raise TeeHelperError("getstate", 1, "getstate failed: 0xffff0007")


def activated_control(tmp_path: Path, store, lease, auth_material) -> CoordinatorControl:
    """The release launcher's context provider (--control-socket/--activation-dir),
    with the lease activated as the provider manager activates it."""
    certificate_hash = certificate_file_der_sha256_hex(auth_material["cert"])
    control = CoordinatorControl(tmp_path / "activations", lease, store, IdleControlTee(), None,
                                 certificate_hash, CoordinatorProtocolError)
    context = auth_material["context"]
    body = {"op": "activate", "lease_id": context.job_id, "generation": 1,
            "authorization_context": context.to_dict(), "allowed_scopes": list(ALL_AUTH_SCOPES),
            "terms_commitment": context.deal_terms_commitment, "commitment_inputs": {},
            "policy_bounds": {}}
    request = {**body, "action_id": "01" * 16,
               "input_digest": hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()}
    assert control.request(request)["ok"]
    return control


@contextmanager
def running_server(
    tmp_path: Path,
    auth_material,
    *,
    fault: str | None = None,
    launcher: bool = False,
) -> Iterator[tuple[int, TrackingTlsServer]]:
    store = ReceiptStore(tmp_path / "receipts")
    lease = CoordinatorRuntimeLease()
    control = activated_control(tmp_path, store, lease, auth_material) if launcher else None
    server = TrackingTlsServer(
        ("127.0.0.1", 0),
        build_server_tls_context(auth_material["cert"], auth_material["key"]),
        tee_helper_path="/dev/null",
        tee_helper_command_prefix=(),
        receipt_store=store,
        pxe_queue=None,
        runtime_lease=lease,
        coordinator_certificate_der_sha256=certificate_file_der_sha256_hex(
            auth_material["cert"]
        ),
        context=auth_material["context"],
        fault=fault,
        provider=control,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1]), server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _run(port: int, auth_material):
    return run_auth_checkpoint(
        "127.0.0.1",
        port,
        cafile=str(auth_material["cert"]),
        context=auth_material["context"],
        client_authorization_private_key=AUTH_CLIENT_KEY,
        connect_timeout_seconds=2,
        request_timeout_seconds=2,
    )


@pytest.mark.parametrize("launcher", [False, True], ids=["static-context", "launcher-activation"])
def test_real_tls_checkpoint_covers_all_negatives_without_mutation_or_lease(
    tmp_path: Path,
    auth_material,
    launcher: bool,
) -> None:
    with running_server(tmp_path, auth_material, launcher=launcher) as (port, server):
        output = _run(port, auth_material).public_output()

        assert len(server.sessions) == DISPOSABLE_CONNECTION_COUNT
        assert all(session.phase is SessionPhase.IDLE for session in server.sessions)
        assert all(not tee.calls for tee in server.tee_helpers)
        assert server.runtime_lease._owner is None
        assert server.runtime_lease._job_id_hex is None

    assert output == {
        "schema_version": OUTPUT_SCHEMA,
        "ok": True,
        "tls_version": "TLSv1.3",
        "hostname_verified": True,
        "certificate_hash_verified": True,
        "wrong_key_rejected": True,
        "failed_response_challenge_consumed": True,
        "same_connection_replay_rejected": True,
        "fresh_connection_replay_rejected": True,
        "wrong_local_context_rejected": True,
        "wrong_local_certificate_rejected": True,
        "out_of_scope_rejected": True,
        "wrong_counter_rejected": True,
        "disposable_connection_count": DISPOSABLE_CONNECTION_COUNT,
        "authenticated_connection_count": AUTHENTICATED_CONNECTION_COUNT,
        "classified_request_count": 2,
        "classified_dispatch_count": 0,
        "mutating_command_count": 0,
        "state": "IDLE",
        "result_code": "AUTH_CHECKPOINT_PASSED",
    }
    rendered = json.dumps(output, sort_keys=True).lower()
    for forbidden in ('"challenge":', '"signature":', "private_key", "bearer"):
        assert forbidden not in rendered


def test_normal_client_uses_a_separate_fresh_connection_that_alone_begins_job(
    tmp_path: Path,
    auth_material,
) -> None:
    with running_server(tmp_path, auth_material) as (port, server):
        _run(port, auth_material)
        assert len(server.sessions) == DISPOSABLE_CONNECTION_COUNT

        client_context = build_tls_context(cafile=str(auth_material["cert"]))
        with CoordinatorConnection("127.0.0.1", port, client_context) as connection:
            connection.authenticate(
                auth_material["context"],
                AUTH_CLIENT_KEY,
                requested_scopes=(SCOPE_JOB_BEGIN,),
            )
            response = connection.request(
                {
                    "command": "begin_job",
                    "job_id": auth_material["context"].job_id,
                    "client_pubkey": auth_material[
                        "context"
                    ].client_authorization_pubkey,
                    "channel_address": auth_material["context"].channel_address,
                }
            )
            assert response["ok"] is True

        assert len(server.sessions) == DISPOSABLE_CONNECTION_COUNT + 1
        assert all(not tee.calls for tee in server.tee_helpers[:-1])
        assert [call[0] for call in server.tee_helpers[-1].calls] == ["get_state", "begin_job"]


def test_authenticated_begin_reads_state_before_the_helper_without_tls(
    tmp_path: Path,
    auth_material,
) -> None:
    from runtime.cell.coordinator.test_auth_session import _authenticate

    context = auth_material["context"]
    tee = FakeTeeHelper()
    session = CoordinatorSession(
        tee,
        ReceiptStore(tmp_path / "receipts"),
        authorization_context_provider=StaticContextProvider(context),
        coordinator_certificate_der_sha256=certificate_file_der_sha256_hex(auth_material["cert"]),
    )
    _, _, auth = _authenticate(
        session,
        context,
        requested_scopes=(SCOPE_JOB_BEGIN,),
        private_key=AUTH_CLIENT_KEY,
    )
    response = session.handle_request({
        "command": "begin_job",
        "request_counter": auth["next_request_counter"],
        "job_id": context.job_id,
        "client_pubkey": context.client_authorization_pubkey,
        "channel_address": context.channel_address,
    })
    assert response["ok"] is True
    assert [call[0] for call in tee.calls] == ["get_state", "begin_job"]


def test_failure_output_redacts_peer_controlled_response_and_logs(
    tmp_path: Path,
    auth_material,
    caplog: pytest.LogCaptureFixture,
) -> None:
    with running_server(
        tmp_path,
        auth_material,
        fault="leaking-wrong-key",
    ) as (port, _), caplog.at_level(logging.DEBUG), pytest.raises(
        AuthCheckpointError
    ) as error:
        _run(port, auth_material)

    output = failure_output(error.value.code)
    assert output == {
        "schema_version": OUTPUT_SCHEMA,
        "ok": False,
        "error_code": "RESPONSE_LEAKAGE",
    }
    assert SENTINEL not in str(error.value)
    assert SENTINEL not in json.dumps(output)
    assert SENTINEL not in caplog.text


def test_wrong_input_key_is_rejected_before_any_connection(
    tmp_path: Path,
    auth_material,
) -> None:
    with running_server(tmp_path, auth_material) as (port, server), pytest.raises(
        AuthCheckpointError
    ) as error:
        run_auth_checkpoint(
            "127.0.0.1",
            port,
            cafile=str(auth_material["cert"]),
            context=auth_material["context"],
            client_authorization_private_key="22" * 32,
        )
    assert error.value.code == "INPUT_VALIDATION_FAILED"
    assert server.sessions == []


def test_same_client_auth_key_resolves_through_the_comms_key_path(
    auth_material,
) -> None:
    assert _client_auth_private_key_hex(
        "same", str(auth_material["auth_key_path"])
    ) == AUTH_CLIENT_KEY


def test_client_auth_key_resolves_from_atomic_private_state(
    tmp_path: Path,
) -> None:
    private_state = tmp_path / "client_private_state.json"
    private_state.write_text(
        json.dumps({
            "schema_version": "client_private_state_v1",
            "client_authorization_private_key": AUTH_CLIENT_KEY,
        }),
        encoding="utf-8",
    )
    assert _client_auth_private_key_hex(str(private_state), None) == AUTH_CLIENT_KEY


def test_cli_builds_context_from_signed_artifacts_and_writes_only_public_result(
    tmp_path: Path,
    auth_material,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output_path = tmp_path / "checkpoint-result.json"
    with running_server(tmp_path, auth_material) as (port, server):
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "coordinator-auth-checkpoint",
                "--opening-package",
                str(auth_material["artifact_paths"]["package"]),
                "--opening-authorization",
                str(auth_material["artifact_paths"]["authorization"]),
                "--init-deposit-notice",
                str(auth_material["artifact_paths"]["notice"]),
                "--run-id",
                auth_material["context"].run_id,
                "--deal-id",
                auth_material["context"].deal_id,
                "--expected-cell-comms-pubkey",
                auth_material["context"].expected_cell_comms_pubkey,
                "--expected-client-comms-pubkey",
                auth_material["context"].expected_client_comms_pubkey,
                "--client-auth-private-key",
                str(auth_material["auth_key_path"]),
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--cafile",
                str(auth_material["cert"]),
                "--expected-certfile",
                str(auth_material["cert"]),
                "--out",
                str(output_path),
                "--connect-timeout-seconds",
                "2",
                "--request-timeout-seconds",
                "2",
            ],
        )
        assert main() == 0
        assert len(server.sessions) == DISPOSABLE_CONNECTION_COUNT

    stdout = capsys.readouterr().out.strip()
    output = json.loads(output_path.read_text(encoding="utf-8"))
    assert json.loads(stdout) == output
    assert output["result_code"] == "AUTH_CHECKPOINT_PASSED"
    assert AUTH_CLIENT_KEY not in stdout
    assert AUTH_CLIENT_KEY not in output_path.read_text(encoding="utf-8")

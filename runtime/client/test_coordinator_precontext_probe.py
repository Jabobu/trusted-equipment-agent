from __future__ import annotations

import logging
import ssl
import subprocess
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator

import pytest

from protocol.opening.coordinator_auth import (
    AUTHENTICATED_COMMAND_SCOPES,
    AUTH_CONTEXT_UNAVAILABLE_ERROR,
    CoordinatorAuthError,
    certificate_file_der_sha256_hex,
)
from runtime.cell.coordinator.control_socket import CoordinatorControl
from runtime.cell.coordinator.receipt_store import ReceiptStore
from runtime.cell.coordinator.server import (
    CoordinatorProtocolError,
    CoordinatorRequestHandler,
    CoordinatorRuntimeLease,
    CoordinatorSession,
    CoordinatorTlsServer,
    SessionPhase,
    build_tls_context as build_server_tls_context,
)
from runtime.cell.coordinator.test_session import FakeTeeHelper
from runtime.client.coordinator_precontext_probe import (
    OUTPUT_SCHEMA,
    PrecontextProbeError,
    failure_output,
    run_precontext_probe,
)


SENTINEL = "sentinel-run-identifier-and-path"
CERTIFICATE_HASH = "56" * 32


class FailingProvider:
    def __init__(self, error: Exception):
        self.error = error
        self.calls = 0

    def load(self):
        self.calls += 1
        raise self.error


class MissingContextProvider:
    """No activation: loading fails with an error naming a private path."""

    def __init__(self, path: Path):
        self.path = path

    def load(self):
        raise FileNotFoundError(2, "No such file or directory", str(self.path))


class InvalidProvider:
    def load(self):
        return {"sentinel": SENTINEL}


def _direct_session(tmp_path: Path, provider) -> CoordinatorSession:
    return CoordinatorSession(
        FakeTeeHelper(),
        ReceiptStore(tmp_path / "direct-receipts"),
        authorization_context_provider=provider,
        coordinator_certificate_der_sha256=CERTIFICATE_HASH,
    )


@pytest.mark.parametrize(
    "provider_error",
    [CoordinatorAuthError(SENTINEL), RuntimeError(SENTINEL)],
    ids=["validation-error", "unexpected-provider-error"],
)
def test_provider_failures_are_exactly_generic_and_not_logged(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    provider_error: Exception,
) -> None:
    session = _direct_session(tmp_path, FailingProvider(provider_error))
    with caplog.at_level(logging.DEBUG), pytest.raises(
        CoordinatorProtocolError
    ) as error:
        session.handle_request(
            {"command": "auth_challenge", "requested_scopes": ["job.begin"]}
        )
    assert str(error.value) == AUTH_CONTEXT_UNAVAILABLE_ERROR
    assert SENTINEL not in str(error.value)
    assert SENTINEL not in caplog.text


def test_missing_context_path_is_exactly_generic_and_redacted(tmp_path: Path) -> None:
    missing = tmp_path / SENTINEL / "coordinator_authorization_context.json"
    session = _direct_session(
        tmp_path,
        MissingContextProvider(missing),
    )
    with pytest.raises(CoordinatorProtocolError) as error:
        session.handle_request(
            {"command": "auth_challenge", "requested_scopes": ["job.begin"]}
        )
    assert str(error.value) == AUTH_CONTEXT_UNAVAILABLE_ERROR
    assert SENTINEL not in str(error.value)


def test_invalid_provider_value_is_exactly_generic(tmp_path: Path) -> None:
    session = _direct_session(tmp_path, InvalidProvider())
    with pytest.raises(CoordinatorProtocolError) as error:
        session.handle_request(
            {"command": "auth_challenge", "requested_scopes": ["job.begin"]}
        )
    assert str(error.value) == AUTH_CONTEXT_UNAVAILABLE_ERROR


def test_scope_validation_precedes_provider_loading(tmp_path: Path) -> None:
    provider = FailingProvider(RuntimeError(SENTINEL))
    session = _direct_session(tmp_path, provider)
    with pytest.raises(
        CoordinatorProtocolError,
        match=r"unknown authentication scope\(s\): unknown.scope",
    ):
        session.handle_request(
            {"command": "auth_challenge", "requested_scopes": ["unknown.scope"]}
        )
    assert provider.calls == 0


@pytest.fixture(scope="module")
def tls_material(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    root = tmp_path_factory.mktemp("coordinator-precontext-tls")

    def generate(name: str) -> tuple[Path, Path]:
        cert = root / f"{name}.crt"
        key = root / f"{name}.key"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-sha256",
                "-days",
                "1",
                "-nodes",
                "-subj",
                f"/CN={name}",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-keyout",
                str(key),
                "-out",
                str(cert),
            ],
            check=True,
            capture_output=True,
        )
        return cert, key

    server_cert, server_key = generate("coordinator-server")
    other_cert, other_key = generate("other-server")
    trust_bundle = root / "both-certificates.pem"
    trust_bundle.write_bytes(server_cert.read_bytes() + other_cert.read_bytes())
    return {
        "server_cert": server_cert,
        "server_key": server_key,
        "other_cert": other_cert,
        "other_key": other_key,
        "trust_bundle": trust_bundle,
    }


class LoopbackTlsServer(CoordinatorTlsServer):
    def __init__(self, *args, session_factory: Callable[[], object], **kwargs):
        self._session_factory = session_factory
        kwargs.setdefault("channel_initializer", None)
        super().__init__(*args, **kwargs)

    def create_session(self):
        return self._session_factory()


class SessionProxy:
    def __init__(self, base: CoordinatorSession, fault: str):
        self.base = base
        self.fault = fault

    @property
    def phase(self) -> SessionPhase:
        return self.base.phase

    def handle_request(self, request):
        command = request.get("command") if isinstance(request, dict) else None
        if self.fault == "challenge" and command == "auth_challenge":
            raise CoordinatorProtocolError(f"non-generic {SENTINEL}")
        if self.fault == "classified" and command in AUTHENTICATED_COMMAND_SCOPES:
            return {
                "ok": False,
                "error": f"{command} requires MFG_COORD_AUTH_V1 authentication",
                "state": "IDLE",
                "detail": SENTINEL,
            }
        return self.base.handle_request(request)


class MalformedGetPubkeyHandler(CoordinatorRequestHandler):
    def _write_response(
        self,
        response,
        *,
        command: str,
        handler_elapsed_ms: int,
    ) -> None:
        if command == "get_pubkey":
            self.wfile.write(b'{"peer_detail":"' + SENTINEL.encode() + b'"\n')
            self.wfile.flush()
            return
        super()._write_response(
            response,
            command=command,
            handler_elapsed_ms=handler_elapsed_ms,
        )


@contextmanager
def running_server(
    tmp_path: Path,
    tls_material: dict[str, Path],
    *,
    provider_mode: str = "absent",
    fault: str | None = None,
    handler_class: type[CoordinatorRequestHandler] | None = None,
) -> Iterator[int]:
    cert = tls_material["server_cert"]
    certificate_hash = certificate_file_der_sha256_hex(cert)
    store = ReceiptStore(tmp_path / "loopback-receipts")

    control = None
    if provider_mode == "launcher-idle":
        # As the release launcher starts the coordinator (--control-socket and
        # --activation-dir): the control is the only context provider, and no
        # lease has been activated yet.
        control = CoordinatorControl(
            tmp_path / "activations", CoordinatorRuntimeLease(), store, FakeTeeHelper(),
            None, certificate_hash, CoordinatorProtocolError)

    def session_factory():
        if provider_mode == "absent":
            provider = None
        elif provider_mode == "launcher-idle":
            provider = control
        else:
            provider = MissingContextProvider(tmp_path / SENTINEL / "missing-context.json")
        base = CoordinatorSession(
            FakeTeeHelper(),
            store,
            authorization_context_provider=provider,
            coordinator_certificate_der_sha256=certificate_hash,
        )
        return SessionProxy(base, fault) if fault else base

    server = LoopbackTlsServer(
        ("127.0.0.1", 0),
        build_server_tls_context(cert, tls_material["server_key"]),
        tee_helper_path="/dev/null",
        tee_helper_command_prefix=(),
        receipt_store=store,
        pxe_queue=None,
        session_factory=session_factory,
    )
    if handler_class is not None:
        server.RequestHandlerClass = handler_class
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _probe(
    port: int,
    tls_material: dict[str, Path],
    *,
    host: str = "127.0.0.1",
    cafile: Path | None = None,
    expected_certfile: Path | None = None,
):
    trust = cafile or tls_material["server_cert"]
    expected = expected_certfile or tls_material["server_cert"]
    return run_precontext_probe(
        host,
        port,
        cafile=str(trust),
        expected_certificate_der_sha256=certificate_file_der_sha256_hex(expected),
        connect_timeout_seconds=2,
        request_timeout_seconds=2,
    )


@pytest.mark.parametrize("provider_mode", ["absent", "missing-file", "launcher-idle"])
def test_real_tls_precontext_probe_passes_and_output_is_minimal(
    tmp_path: Path,
    tls_material: dict[str, Path],
    provider_mode: str,
) -> None:
    with running_server(tmp_path, tls_material, provider_mode=provider_mode) as port:
        result = _probe(port, tls_material)
    output = result.public_output()
    assert output["schema_version"] == OUTPUT_SCHEMA
    assert output["ok"] is True
    assert output["tls_version"] == "TLSv1.3"
    assert output["tls_1_2_rejected"] is True
    assert output["hostname_verified"] is True
    assert output["certificate_hash_verified"] is True
    assert output["state"] == "IDLE"
    assert output["classified_command_count"] == len(AUTHENTICATED_COMMAND_SCOPES)
    assert output["classified_rejection_count"] == len(AUTHENTICATED_COMMAND_SCOPES)
    assert output["challenge_error_code"] == "AUTH_CONTEXT_UNAVAILABLE"
    assert "challenge_error_code" in output
    assert "challenge" not in output
    assert "pubkey" not in output
    rendered = str(output).lower()
    for forbidden in (SENTINEL, "private", "signature", "bearer"):
        assert forbidden not in rendered


@pytest.mark.parametrize(
    "host,cafile,error_code",
    [
        ("127.0.0.1", "other_cert", "TLS_CERTIFICATE_VERIFY_FAILED"),
        ("localhost", "server_cert", "TLS_CERTIFICATE_VERIFY_FAILED"),
    ],
    ids=["wrong-ca", "wrong-hostname"],
)
def test_real_tls_probe_rejects_wrong_ca_and_hostname(
    tmp_path: Path,
    tls_material: dict[str, Path],
    host: str,
    cafile: str,
    error_code: str,
) -> None:
    with running_server(tmp_path, tls_material) as port, pytest.raises(
        PrecontextProbeError
    ) as error:
        _probe(port, tls_material, host=host, cafile=tls_material[cafile])
    assert error.value.code == error_code


def test_real_tls_probe_rejects_wrong_exact_certificate(
    tmp_path: Path,
    tls_material: dict[str, Path],
) -> None:
    with running_server(tmp_path, tls_material) as port, pytest.raises(
        PrecontextProbeError
    ) as error:
        _probe(
            port,
            tls_material,
            cafile=tls_material["trust_bundle"],
            expected_certfile=tls_material["other_cert"],
        )
    assert error.value.code == "CERTIFICATE_HASH_MISMATCH"


@pytest.mark.parametrize(
    "fault,error_code",
    [
        ("challenge", "AUTH_CONTEXT_ERROR_MISMATCH"),
        ("classified", "CLASSIFIED_RESPONSE_LEAKAGE"),
    ],
)
def test_real_tls_probe_rejects_response_leakage_without_repeating_it(
    tmp_path: Path,
    tls_material: dict[str, Path],
    fault: str,
    error_code: str,
) -> None:
    with running_server(tmp_path, tls_material, fault=fault) as port, pytest.raises(
        PrecontextProbeError
    ) as error:
        _probe(port, tls_material)
    output = failure_output(error.value.code)
    assert output["error_code"] == error_code
    assert SENTINEL not in str(error.value)
    assert SENTINEL not in str(output)


def test_real_tls_probe_rejects_malformed_response_without_repeating_it(
    tmp_path: Path,
    tls_material: dict[str, Path],
) -> None:
    with running_server(
        tmp_path,
        tls_material,
        handler_class=MalformedGetPubkeyHandler,
    ) as port, pytest.raises(PrecontextProbeError) as error:
        _probe(port, tls_material)
    assert error.value.code == "MALFORMED_RESPONSE"
    assert SENTINEL not in str(error.value)
    assert SENTINEL not in str(failure_output(error.value.code))


def test_failure_output_normalizes_unknown_peer_controlled_text() -> None:
    output = failure_output(SENTINEL)
    assert output == {
        "schema_version": OUTPUT_SCHEMA,
        "ok": False,
        "error_code": "INTERNAL_PROBE_ERROR",
    }
    assert SENTINEL not in str(output)

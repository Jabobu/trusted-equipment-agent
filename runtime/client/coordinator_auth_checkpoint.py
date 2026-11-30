"""Disposable genuine-context authentication checks for the coordinator."""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import ssl
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Iterator, Mapping

from protocol.setup.signing import (
    P256_PRIVATE_KEY_BYTES,
    load_private_key_hex,
    private_key_to_public_key_hex,
    sign_digest_hex,
)
from protocol.opening.coordinator_auth import (
    AUTH_INITIAL_COUNTER,
    CoordinatorAuthError,
    CoordinatorAuthorizationContext,
    SCOPE_JOB_BEGIN,
    SCOPE_STATE_READ,
    build_authorization_context,
    canonicalize_scopes,
    certificate_file_der_sha256_hex,
    sign_auth_transcript,
    transcript_from_challenge_response,
)
from runtime.client.coordinator_client import build_tls_context


OUTPUT_SCHEMA = "mfg_coord_auth_checkpoint_v1"
MAX_RESPONSE_BYTES = 1024 * 1024
DISPOSABLE_CONNECTION_COUNT = 6
AUTHENTICATED_CONNECTION_COUNT = 3
SAFE_ERROR_CODES = frozenset(
    {
        "AUTH_CHALLENGE_REJECTED",
        "AUTH_RESPONSE_REJECTED",
        "AUTH_RESPONSE_SHAPE_INVALID",
        "CERTIFICATE_HASH_MISMATCH",
        "CONNECT_FAILED",
        "FAILED_RESPONSE_CONSUMPTION_NOT_PROVEN",
        "FRESH_CONNECTION_REPLAY_NOT_REJECTED",
        "INPUT_VALIDATION_FAILED",
        "INTERNAL_CHECKPOINT_ERROR",
        "LOCAL_CERTIFICATE_REJECTION_NOT_PROVEN",
        "LOCAL_CONTEXT_REJECTION_NOT_PROVEN",
        "MALFORMED_RESPONSE",
        "OUT_OF_SCOPE_NOT_REJECTED",
        "PEER_CERTIFICATE_MISSING",
        "RESPONSE_IO_FAILED",
        "RESPONSE_LEAKAGE",
        "SAME_CONNECTION_REPLAY_NOT_REJECTED",
        "TLS13_NEGOTIATION_FAILED",
        "TLS13_REQUIRED",
        "TLS13_UNAVAILABLE",
        "TLS_CERTIFICATE_VERIFY_FAILED",
        "WRONG_COUNTER_NOT_REJECTED",
        "WRONG_KEY_NOT_REJECTED",
    }
)


class AuthCheckpointError(RuntimeError):
    """A normalized checkpoint failure with no peer-controlled detail."""

    def __init__(self, code: str):
        self.code = code if code in SAFE_ERROR_CODES else "INTERNAL_CHECKPOINT_ERROR"
        super().__init__(self.code)


@dataclass(frozen=True)
class AuthCheckpointResult:
    tls_version: str
    state: str

    def public_output(self) -> dict[str, Any]:
        return {
            "schema_version": OUTPUT_SCHEMA,
            "ok": True,
            "tls_version": self.tls_version,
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
            "state": self.state,
            "result_code": "AUTH_CHECKPOINT_PASSED",
        }


class _RawJsonTlsConnection:
    def __init__(self, sock: ssl.SSLSocket):
        self.sock = sock
        self.stream = sock.makefile("rwb")
        self.peer_certificate_der_sha256 = self._peer_hash(sock)

    @staticmethod
    def _peer_hash(sock: ssl.SSLSocket) -> str:
        peer_der = sock.getpeercert(binary_form=True)
        if not isinstance(peer_der, bytes) or not peer_der:
            raise AuthCheckpointError("PEER_CERTIFICATE_MISSING")
        return hashlib.sha256(peer_der).hexdigest()

    def request(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(
            dict(payload), sort_keys=True, separators=(",", ":")
        ).encode("utf-8") + b"\n"
        try:
            self.stream.write(encoded)
            self.stream.flush()
            response_line = self.stream.readline(MAX_RESPONSE_BYTES + 1)
        except (OSError, TimeoutError):
            raise AuthCheckpointError("RESPONSE_IO_FAILED") from None
        if not response_line or len(response_line) > MAX_RESPONSE_BYTES:
            raise AuthCheckpointError("MALFORMED_RESPONSE")
        try:
            response = json.loads(response_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise AuthCheckpointError("MALFORMED_RESPONSE") from None
        if not isinstance(response, dict):
            raise AuthCheckpointError("MALFORMED_RESPONSE")
        return response

    def close(self) -> None:
        try:
            self.stream.close()
        finally:
            self.sock.close()


def _open_tls13(
    host: str,
    port: int,
    *,
    cafile: str,
    expected_certificate_der_sha256: str,
    connect_timeout_seconds: float,
    request_timeout_seconds: float,
) -> tuple[_RawJsonTlsConnection, str]:
    if not hasattr(ssl.TLSVersion, "TLSv1_3"):
        raise AuthCheckpointError("TLS13_UNAVAILABLE")
    context = build_tls_context(cafile=cafile, verify=True)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    raw_socket: socket.socket | None = None
    tls_socket: ssl.SSLSocket | None = None
    try:
        raw_socket = socket.create_connection(
            (host, port), timeout=connect_timeout_seconds
        )
        tls_socket = context.wrap_socket(raw_socket, server_hostname=host)
        raw_socket = None
    except ssl.SSLCertVerificationError:
        raise AuthCheckpointError("TLS_CERTIFICATE_VERIFY_FAILED") from None
    except ssl.SSLError:
        raise AuthCheckpointError("TLS13_NEGOTIATION_FAILED") from None
    except (OSError, TimeoutError):
        raise AuthCheckpointError("CONNECT_FAILED") from None
    finally:
        if raw_socket is not None:
            raw_socket.close()

    tls_socket.settimeout(request_timeout_seconds)
    if tls_socket.version() != "TLSv1.3":
        tls_socket.close()
        raise AuthCheckpointError("TLS13_REQUIRED")
    try:
        connection = _RawJsonTlsConnection(tls_socket)
    except Exception:
        tls_socket.close()
        raise
    if connection.peer_certificate_der_sha256 != expected_certificate_der_sha256:
        connection.close()
        raise AuthCheckpointError("CERTIFICATE_HASH_MISMATCH")
    return connection, "TLSv1.3"


@contextmanager
def _connection(
    host: str,
    port: int,
    *,
    cafile: str,
    context: CoordinatorAuthorizationContext,
    connect_timeout_seconds: float,
    request_timeout_seconds: float,
) -> Iterator[tuple[_RawJsonTlsConnection, str]]:
    connection, tls_version = _open_tls13(
        host,
        port,
        cafile=cafile,
        expected_certificate_der_sha256=(
            context.coordinator_certificate_der_sha256
        ),
        connect_timeout_seconds=connect_timeout_seconds,
        request_timeout_seconds=request_timeout_seconds,
    )
    try:
        yield connection, tls_version
    finally:
        connection.close()


def _challenge_transcript(
    connection: _RawJsonTlsConnection,
    context: CoordinatorAuthorizationContext,
    requested_scopes: tuple[str, ...],
):
    response = connection.request(
        {"command": "auth_challenge", "requested_scopes": list(requested_scopes)}
    )
    if response.get("ok") is not True:
        raise AuthCheckpointError("AUTH_CHALLENGE_REJECTED")
    try:
        return transcript_from_challenge_response(
            response,
            context,
            peer_certificate_der_sha256=(
                connection.peer_certificate_der_sha256
            ),
            requested_scopes=requested_scopes,
        ), response
    except CoordinatorAuthError:
        raise AuthCheckpointError("AUTH_CHALLENGE_REJECTED") from None


def _authenticate(
    connection: _RawJsonTlsConnection,
    context: CoordinatorAuthorizationContext,
    private_key: str,
    requested_scopes: tuple[str, ...],
):
    scopes = canonicalize_scopes(requested_scopes)
    transcript, _ = _challenge_transcript(connection, context, scopes)
    try:
        signature = sign_auth_transcript(transcript, private_key)
    except CoordinatorAuthError:
        raise AuthCheckpointError("AUTH_RESPONSE_REJECTED") from None
    request = {
        "command": "auth_response",
        "challenge": transcript.challenge.hex(),
        "signature": signature,
    }
    response = connection.request(request)
    expected_fields = {
        "ok",
        "state",
        "authenticated",
        "context_hash",
        "granted_scopes",
        "session_expires_at",
        "next_request_counter",
    }
    if set(response) != expected_fields:
        raise AuthCheckpointError("AUTH_RESPONSE_SHAPE_INVALID")
    if (
        response.get("ok") is not True
        or response.get("state") != "IDLE"
        or response.get("authenticated") is not True
        or response.get("context_hash") != context.context_hash
        or response.get("granted_scopes") != list(transcript.granted_scopes)
        or response.get("next_request_counter") != transcript.initial_counter
    ):
        raise AuthCheckpointError("AUTH_RESPONSE_REJECTED")
    return transcript, request


def _require_exact_rejection(
    response: Mapping[str, Any],
    *,
    expected_error: str,
    failure_code: str,
) -> None:
    if set(response) != {"ok", "error", "state"}:
        raise AuthCheckpointError("RESPONSE_LEAKAGE")
    if (
        response.get("ok") is not False
        or response.get("state") != "IDLE"
        or response.get("error") != expected_error
    ):
        raise AuthCheckpointError(failure_code)


def _wrong_private_key(private_key: str) -> str:
    for candidate in ("01" * P256_PRIVATE_KEY_BYTES, "02" * P256_PRIVATE_KEY_BYTES):
        if private_key_to_public_key_hex(candidate) != private_key_to_public_key_hex(
            private_key
        ):
            return candidate
    raise AuthCheckpointError("INTERNAL_CHECKPOINT_ERROR")


def run_auth_checkpoint(
    host: str,
    port: int,
    *,
    cafile: str,
    context: CoordinatorAuthorizationContext,
    client_authorization_private_key: str,
    connect_timeout_seconds: float = 5.0,
    request_timeout_seconds: float = 5.0,
) -> AuthCheckpointResult:
    try:
        key_matches = (
            private_key_to_public_key_hex(client_authorization_private_key)
            == context.client_authorization_pubkey
        )
    except Exception:
        raise AuthCheckpointError("INPUT_VALIDATION_FAILED") from None
    if not key_matches:
        raise AuthCheckpointError("INPUT_VALIDATION_FAILED")

    tls_version = ""
    with _connection(
        host,
        port,
        cafile=cafile,
        context=context,
        connect_timeout_seconds=connect_timeout_seconds,
        request_timeout_seconds=request_timeout_seconds,
    ) as (connection, tls_version):
        transcript, _ = _challenge_transcript(
            connection, context, (SCOPE_JOB_BEGIN,)
        )
        wrong_signature = sign_digest_hex(
            _wrong_private_key(client_authorization_private_key),
            transcript.digest(),
        )
        wrong_response = connection.request(
            {
                "command": "auth_response",
                "challenge": transcript.challenge.hex(),
                "signature": wrong_signature,
            }
        )
        _require_exact_rejection(
            wrong_response,
            expected_error="coordinator authentication signature verification failed",
            failure_code="WRONG_KEY_NOT_REJECTED",
        )
        consumed_response = connection.request(
            {
                "command": "auth_response",
                "challenge": transcript.challenge.hex(),
                "signature": sign_auth_transcript(
                    transcript, client_authorization_private_key
                ),
            }
        )
        _require_exact_rejection(
            consumed_response,
            expected_error="no pending coordinator challenge",
            failure_code="FAILED_RESPONSE_CONSUMPTION_NOT_PROVEN",
        )

    with _connection(
        host,
        port,
        cafile=cafile,
        context=context,
        connect_timeout_seconds=connect_timeout_seconds,
        request_timeout_seconds=request_timeout_seconds,
    ) as (connection, _):
        _, replay_request = _authenticate(
            connection,
            context,
            client_authorization_private_key,
            (SCOPE_STATE_READ,),
        )
        same_connection_replay = connection.request(replay_request)
        _require_exact_rejection(
            same_connection_replay,
            expected_error="connection is already authenticated",
            failure_code="SAME_CONNECTION_REPLAY_NOT_REJECTED",
        )

    with _connection(
        host,
        port,
        cafile=cafile,
        context=context,
        connect_timeout_seconds=connect_timeout_seconds,
        request_timeout_seconds=request_timeout_seconds,
    ) as (connection, _):
        _challenge_transcript(connection, context, (SCOPE_STATE_READ,))
        fresh_connection_replay = connection.request(replay_request)
        _require_exact_rejection(
            fresh_connection_replay,
            expected_error="coordinator challenge mismatch",
            failure_code="FRESH_CONNECTION_REPLAY_NOT_REJECTED",
        )

    with _connection(
        host,
        port,
        cafile=cafile,
        context=context,
        connect_timeout_seconds=connect_timeout_seconds,
        request_timeout_seconds=request_timeout_seconds,
    ) as (connection, _):
        _, challenge_response = _challenge_transcript(
            connection, context, (SCOPE_STATE_READ,)
        )
        wrong_context_hash = (
            "00" * 32 if context.context_hash != "00" * 32 else "01" * 32
        )
        wrong_context = replace(context, context_hash=wrong_context_hash)
        try:
            transcript_from_challenge_response(
                challenge_response,
                wrong_context,
                peer_certificate_der_sha256=(
                    connection.peer_certificate_der_sha256
                ),
                requested_scopes=(SCOPE_STATE_READ,),
            )
        except CoordinatorAuthError:
            pass
        else:
            raise AuthCheckpointError("LOCAL_CONTEXT_REJECTION_NOT_PROVEN")
        wrong_certificate_hash = (
            "00" * 32
            if connection.peer_certificate_der_sha256 != "00" * 32
            else "01" * 32
        )
        try:
            transcript_from_challenge_response(
                challenge_response,
                context,
                peer_certificate_der_sha256=wrong_certificate_hash,
                requested_scopes=(SCOPE_STATE_READ,),
            )
        except CoordinatorAuthError:
            pass
        else:
            raise AuthCheckpointError("LOCAL_CERTIFICATE_REJECTION_NOT_PROVEN")

    with _connection(
        host,
        port,
        cafile=cafile,
        context=context,
        connect_timeout_seconds=connect_timeout_seconds,
        request_timeout_seconds=request_timeout_seconds,
    ) as (connection, _):
        _authenticate(
            connection,
            context,
            client_authorization_private_key,
            (SCOPE_JOB_BEGIN,),
        )
        out_of_scope = connection.request(
            {"command": "get_local_state", "request_counter": AUTH_INITIAL_COUNTER}
        )
        _require_exact_rejection(
            out_of_scope,
            expected_error="get_local_state requires ungranted scope state.read",
            failure_code="OUT_OF_SCOPE_NOT_REJECTED",
        )

    with _connection(
        host,
        port,
        cafile=cafile,
        context=context,
        connect_timeout_seconds=connect_timeout_seconds,
        request_timeout_seconds=request_timeout_seconds,
    ) as (connection, _):
        _authenticate(
            connection,
            context,
            client_authorization_private_key,
            (SCOPE_STATE_READ,),
        )
        wrong_counter = AUTH_INITIAL_COUNTER + 1
        counter_response = connection.request(
            {"command": "get_local_state", "request_counter": wrong_counter}
        )
        _require_exact_rejection(
            counter_response,
            expected_error=(
                "request counter mismatch: expected "
                f"{AUTH_INITIAL_COUNTER}, got {wrong_counter}"
            ),
            failure_code="WRONG_COUNTER_NOT_REJECTED",
        )

    return AuthCheckpointResult(tls_version=tls_version, state="IDLE")


def failure_output(code: str) -> dict[str, Any]:
    safe_code = code if code in SAFE_ERROR_CODES else "INTERNAL_CHECKPOINT_ERROR"
    return {"schema_version": OUTPUT_SCHEMA, "ok": False, "error_code": safe_code}


def _read_json(path: str) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    return data


def _private_key_hex(value_or_path: str) -> str:
    candidate = Path(value_or_path)
    value: Any = value_or_path
    if candidate.is_file():
        data = _read_json(value_or_path)
        value = data.get("private_key") or data.get("privateKey")
    if not isinstance(value, str):
        raise ValueError("private key input is invalid")
    normalized = value.removeprefix("0x").strip()
    load_private_key_hex(normalized)
    return normalized


def _client_auth_private_key_hex(
    value_or_path: str,
    comms_private_key_value_or_path: str | None,
) -> str:
    if value_or_path == "same":
        if not comms_private_key_value_or_path:
            raise ValueError("same requires a communications private key input")
        return _private_key_hex(comms_private_key_value_or_path)
    candidate = Path(value_or_path)
    if candidate.is_file():
        data = _read_json(value_or_path)
        value = (
            data.get("client_authorization_private_key")
            or data.get("private_key")
            or data.get("privateKey")
        )
        if not isinstance(value, str):
            raise ValueError(
                "client authorization private-state field is missing"
            )
        normalized = value.removeprefix("0x").strip()
        load_private_key_hex(normalized)
        return normalized
    return _private_key_hex(value_or_path)


def _positive_float(value: str, name: str) -> float:
    try:
        parsed = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{name} must be positive") from None
    if parsed <= 0:
        raise argparse.ArgumentTypeError(f"{name} must be positive")
    return parsed


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run disposable genuine-context coordinator authentication checks"
    )
    parser.add_argument("--opening-package", required=True)
    parser.add_argument("--opening-authorization", required=True)
    parser.add_argument("--init-deposit-notice", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--deal-id", required=True)
    parser.add_argument("--expected-cell-comms-pubkey", required=True)
    parser.add_argument("--expected-client-comms-pubkey", required=True)
    parser.add_argument("--comms-private-key")
    parser.add_argument("--client-auth-private-key", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--cafile", required=True)
    parser.add_argument("--expected-certfile", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--connect-timeout-seconds",
        default=5.0,
        type=lambda value: _positive_float(value, "connect timeout"),
    )
    parser.add_argument(
        "--request-timeout-seconds",
        default=5.0,
        type=lambda value: _positive_float(value, "request timeout"),
    )
    return parser.parse_args()


def _write_output(path: str, output: Mapping[str, Any]) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(dict(output), sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )


def main() -> int:
    args = parse_args()
    try:
        certificate_pem = Path(args.expected_certfile).read_text(encoding="ascii")
        certificate_file_der_sha256_hex(args.expected_certfile)
        context = build_authorization_context(
            _read_json(args.opening_package),
            _read_json(args.opening_authorization),
            _read_json(args.init_deposit_notice),
            expected_run_id=args.run_id,
            expected_deal_id=args.deal_id.removeprefix("0x"),
            expected_cell_comms_pubkey=args.expected_cell_comms_pubkey,
            expected_client_comms_pubkey=args.expected_client_comms_pubkey,
            coordinator_certificate_pem=certificate_pem,
        )
        private_key = _client_auth_private_key_hex(
            args.client_auth_private_key,
            args.comms_private_key,
        )
    except Exception:
        output = failure_output("INPUT_VALIDATION_FAILED")
        _write_output(args.out, output)
        print(json.dumps(output, sort_keys=True, separators=(",", ":")))
        return 1

    try:
        result = run_auth_checkpoint(
            args.host,
            args.port,
            cafile=args.cafile,
            context=context,
            client_authorization_private_key=private_key,
            connect_timeout_seconds=args.connect_timeout_seconds,
            request_timeout_seconds=args.request_timeout_seconds,
        )
        output = result.public_output()
        _write_output(args.out, output)
        print(json.dumps(output, sort_keys=True, separators=(",", ":")))
        return 0
    except AuthCheckpointError as exc:
        output = failure_output(exc.code)
    except Exception:
        output = failure_output("INTERNAL_CHECKPOINT_ERROR")
    _write_output(args.out, output)
    print(json.dumps(output, sort_keys=True, separators=(",", ":")))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

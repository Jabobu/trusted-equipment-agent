"""Read-only pre-context TLS probe for the manufacturing coordinator."""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from protocol.opening.coordinator_auth import (
    AUTHENTICATED_COMMAND_SCOPES,
    AUTH_CONTEXT_UNAVAILABLE_ERROR,
    certificate_file_der_sha256_hex,
)
from runtime.client.coordinator_client import build_tls_context


OUTPUT_SCHEMA = "mfg_coord_precontext_probe_v1"
MAX_RESPONSE_BYTES = 1024 * 1024
AUTH_REQUIRED_SUFFIX = "requires MFG_COORD_AUTH_V1 authentication"
SAFE_ERROR_CODES = frozenset(
    {
        "AUTH_CONTEXT_ERROR_MISMATCH",
        "AUTH_CONTEXT_RESPONSE_LEAKAGE",
        "CERTIFICATE_HASH_MISMATCH",
        "CLASSIFIED_AUTH_REJECTION_MISMATCH",
        "CLASSIFIED_RESPONSE_LEAKAGE",
        "CONNECT_FAILED",
        "COORDINATOR_NOT_IDLE",
        "EXPECTED_CERTIFICATE_INVALID",
        "GET_PUBKEY_REJECTED",
        "INTERNAL_PROBE_ERROR",
        "MALFORMED_RESPONSE",
        "PEER_CERTIFICATE_MISSING",
        "PUBKEY_MALFORMED",
        "RESPONSE_IO_FAILED",
        "TLS12_ACCEPTED",
        "TLS12_REJECTION_NOT_PROVEN",
        "TLS13_NEGOTIATION_FAILED",
        "TLS13_REQUIRED",
        "TLS13_UNAVAILABLE",
        "TLS_CERTIFICATE_VERIFY_FAILED",
    }
)


class PrecontextProbeError(RuntimeError):
    """A normalized probe failure that carries no peer-controlled detail."""

    def __init__(self, code: str):
        self.code = code if code in SAFE_ERROR_CODES else "INTERNAL_PROBE_ERROR"
        super().__init__(self.code)


@dataclass(frozen=True)
class PrecontextProbeResult:
    tls_version: str
    certificate_der_sha256: str
    state: str
    classified_command_count: int

    def public_output(self) -> dict[str, Any]:
        return {
            "schema_version": OUTPUT_SCHEMA,
            "ok": True,
            "tls_version": self.tls_version,
            "tls_1_2_rejected": True,
            "hostname_verified": True,
            "certificate_der_sha256": self.certificate_der_sha256,
            "certificate_hash_verified": True,
            "get_pubkey_ok": True,
            "state": self.state,
            "classified_command_count": self.classified_command_count,
            "classified_rejection_count": self.classified_command_count,
            "challenge_error_code": "AUTH_CONTEXT_UNAVAILABLE",
        }


class _RawJsonTlsConnection:
    def __init__(self, sock: ssl.SSLSocket):
        self.sock = sock
        self.stream = sock.makefile("rwb")

    def request(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(
            dict(payload), sort_keys=True, separators=(",", ":")
        ).encode("utf-8") + b"\n"
        try:
            self.stream.write(encoded)
            self.stream.flush()
            response_line = self.stream.readline(MAX_RESPONSE_BYTES + 1)
        except (OSError, TimeoutError):
            raise PrecontextProbeError("RESPONSE_IO_FAILED") from None
        if not response_line or len(response_line) > MAX_RESPONSE_BYTES:
            raise PrecontextProbeError("MALFORMED_RESPONSE")
        try:
            response = json.loads(response_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise PrecontextProbeError("MALFORMED_RESPONSE") from None
        if not isinstance(response, dict):
            raise PrecontextProbeError("MALFORMED_RESPONSE")
        return response

    def close(self) -> None:
        try:
            self.stream.close()
        finally:
            self.sock.close()


def _tls13_context(cafile: str) -> ssl.SSLContext:
    if not hasattr(ssl.TLSVersion, "TLSv1_3"):
        raise PrecontextProbeError("TLS13_UNAVAILABLE")
    context = build_tls_context(cafile=cafile, verify=True)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


def _open_tls13(
    host: str,
    port: int,
    *,
    cafile: str,
    expected_certificate_der_sha256: str,
    connect_timeout_seconds: float,
    request_timeout_seconds: float,
) -> tuple[_RawJsonTlsConnection, str, str]:
    context = _tls13_context(cafile)
    raw_socket: socket.socket | None = None
    try:
        raw_socket = socket.create_connection(
            (host, port), timeout=connect_timeout_seconds
        )
        tls_socket = context.wrap_socket(raw_socket, server_hostname=host)
        raw_socket = None
    except ssl.SSLCertVerificationError:
        if raw_socket is not None:
            raw_socket.close()
        raise PrecontextProbeError("TLS_CERTIFICATE_VERIFY_FAILED") from None
    except ssl.SSLError:
        if raw_socket is not None:
            raw_socket.close()
        raise PrecontextProbeError("TLS13_NEGOTIATION_FAILED") from None
    except (OSError, TimeoutError):
        if raw_socket is not None:
            raw_socket.close()
        raise PrecontextProbeError("CONNECT_FAILED") from None

    tls_socket.settimeout(request_timeout_seconds)
    tls_version = tls_socket.version()
    if tls_version != "TLSv1.3":
        tls_socket.close()
        raise PrecontextProbeError("TLS13_REQUIRED")
    peer_der = tls_socket.getpeercert(binary_form=True)
    if not isinstance(peer_der, bytes) or not peer_der:
        tls_socket.close()
        raise PrecontextProbeError("PEER_CERTIFICATE_MISSING")
    peer_hash = hashlib.sha256(peer_der).hexdigest()
    if peer_hash != expected_certificate_der_sha256:
        tls_socket.close()
        raise PrecontextProbeError("CERTIFICATE_HASH_MISMATCH")
    return _RawJsonTlsConnection(tls_socket), tls_version, peer_hash


def _require_tls12_rejected(
    host: str,
    port: int,
    *,
    cafile: str,
    connect_timeout_seconds: float,
) -> None:
    context = build_tls_context(cafile=cafile, verify=True)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    raw_socket: socket.socket | None = None
    tls_socket: ssl.SSLSocket | None = None
    try:
        raw_socket = socket.create_connection(
            (host, port), timeout=connect_timeout_seconds
        )
        tls_socket = context.wrap_socket(raw_socket, server_hostname=host)
        raw_socket = None
    except ssl.SSLCertVerificationError:
        raise PrecontextProbeError("TLS12_REJECTION_NOT_PROVEN") from None
    except ssl.SSLError:
        return
    except (OSError, TimeoutError):
        raise PrecontextProbeError("TLS12_REJECTION_NOT_PROVEN") from None
    finally:
        if tls_socket is not None:
            tls_socket.close()
        if raw_socket is not None:
            raw_socket.close()
    raise PrecontextProbeError("TLS12_ACCEPTED")


def _require_get_pubkey_idle(connection: _RawJsonTlsConnection) -> str:
    response = connection.request({"command": "get_pubkey"})
    if response.get("ok") is not True:
        raise PrecontextProbeError("GET_PUBKEY_REJECTED")
    if response.get("state") != "IDLE":
        raise PrecontextProbeError("COORDINATOR_NOT_IDLE")
    pubkey = response.get("pubkey")
    if (
        not isinstance(pubkey, str)
        or len(pubkey) != 128
        or pubkey != pubkey.lower()
    ):
        raise PrecontextProbeError("PUBKEY_MALFORMED")
    try:
        bytes.fromhex(pubkey)
    except ValueError:
        raise PrecontextProbeError("PUBKEY_MALFORMED") from None
    return "IDLE"


def _require_classified_commands_rejected(
    connection: _RawJsonTlsConnection,
) -> int:
    commands = tuple(sorted(AUTHENTICATED_COMMAND_SCOPES))
    for command in commands:
        response = connection.request({"command": command})
        if set(response) != {"ok", "error", "state"}:
            raise PrecontextProbeError("CLASSIFIED_RESPONSE_LEAKAGE")
        if response.get("state") != "IDLE":
            raise PrecontextProbeError("COORDINATOR_NOT_IDLE")
        expected_error = f"{command} {AUTH_REQUIRED_SUFFIX}"
        if response.get("ok") is not False or response.get("error") != expected_error:
            raise PrecontextProbeError("CLASSIFIED_AUTH_REJECTION_MISMATCH")
    return len(commands)


def _require_context_unavailable(connection: _RawJsonTlsConnection) -> None:
    response = connection.request(
        {"command": "auth_challenge", "requested_scopes": ["job.begin"]}
    )
    if set(response) != {"ok", "error", "state"}:
        raise PrecontextProbeError("AUTH_CONTEXT_RESPONSE_LEAKAGE")
    if response.get("state") != "IDLE":
        raise PrecontextProbeError("COORDINATOR_NOT_IDLE")
    if (
        response.get("ok") is not False
        or response.get("error") != AUTH_CONTEXT_UNAVAILABLE_ERROR
    ):
        raise PrecontextProbeError("AUTH_CONTEXT_ERROR_MISMATCH")


def run_precontext_probe(
    host: str,
    port: int,
    *,
    cafile: str,
    expected_certificate_der_sha256: str,
    connect_timeout_seconds: float = 5.0,
    request_timeout_seconds: float = 5.0,
) -> PrecontextProbeResult:
    if (
        len(expected_certificate_der_sha256) != 64
        or expected_certificate_der_sha256
        != expected_certificate_der_sha256.lower()
    ):
        raise PrecontextProbeError("EXPECTED_CERTIFICATE_INVALID")
    try:
        bytes.fromhex(expected_certificate_der_sha256)
    except ValueError:
        raise PrecontextProbeError("EXPECTED_CERTIFICATE_INVALID") from None

    connection, tls_version, peer_hash = _open_tls13(
        host,
        port,
        cafile=cafile,
        expected_certificate_der_sha256=expected_certificate_der_sha256,
        connect_timeout_seconds=connect_timeout_seconds,
        request_timeout_seconds=request_timeout_seconds,
    )
    try:
        state = _require_get_pubkey_idle(connection)
        classified_count = _require_classified_commands_rejected(connection)
        _require_context_unavailable(connection)
    finally:
        connection.close()

    _require_tls12_rejected(
        host,
        port,
        cafile=cafile,
        connect_timeout_seconds=connect_timeout_seconds,
    )
    return PrecontextProbeResult(
        tls_version=tls_version,
        certificate_der_sha256=peer_hash,
        state=state,
        classified_command_count=classified_count,
    )


def failure_output(code: str) -> dict[str, Any]:
    safe_code = code if code in SAFE_ERROR_CODES else "INTERNAL_PROBE_ERROR"
    return {"schema_version": OUTPUT_SCHEMA, "ok": False, "error_code": safe_code}


def _positive_float(value: str, name: str) -> float:
    try:
        parsed = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{name} must be a positive number") from None
    if parsed <= 0:
        raise argparse.ArgumentTypeError(f"{name} must be a positive number")
    return parsed


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Probe the coordinator's pre-context TLS/authentication boundary"
    )
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--cafile", required=True)
    parser.add_argument(
        "--expected-certfile",
        required=True,
        help="Exact signed coordinator certificate used for DER SHA-256 pinning",
    )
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
    parser.add_argument(
        "--ready-timeout-seconds",
        default=30.0,
        type=lambda value: _positive_float(value, "ready timeout"),
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        expected_hash = certificate_file_der_sha256_hex(
            Path(args.expected_certfile)
        )
    except Exception:
        print(json.dumps(failure_output("EXPECTED_CERTIFICATE_INVALID"), sort_keys=True))
        return 1

    deadline = time.monotonic() + args.ready_timeout_seconds
    while True:
        try:
            result = run_precontext_probe(
                args.host,
                args.port,
                cafile=args.cafile,
                expected_certificate_der_sha256=expected_hash,
                connect_timeout_seconds=args.connect_timeout_seconds,
                request_timeout_seconds=args.request_timeout_seconds,
            )
            print(json.dumps(result.public_output(), sort_keys=True))
            return 0
        except PrecontextProbeError as exc:
            if exc.code == "CONNECT_FAILED" and time.monotonic() < deadline:
                time.sleep(1.0)
                continue
            print(json.dumps(failure_output(exc.code), sort_keys=True))
            return 1
        except Exception:
            print(json.dumps(failure_output("INTERNAL_PROBE_ERROR"), sort_keys=True))
            return 1


if __name__ == "__main__":
    raise SystemExit(main())

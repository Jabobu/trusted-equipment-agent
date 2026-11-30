#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Authenticated coordinator client for receipt-v2 lease sessions."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import ssl
import time
from pathlib import Path
from typing import Any

from lab.measurement.event_log import EventLog

from ecdsa import SigningKey, NIST256p
from ecdsa.util import sigdecode_string, sigencode_string

from protocol.receipts.client_protocol import (
    HASH_SIZE,
    ReceiptV2 as Receipt,
    cosign_receipt_v2 as cosign_receipt,
    generate_keypair,
    normalize_low_s,
    pubkey_from_raw,
    pubkey_to_hex,
    pubkey_to_raw,
    receipt_v2_full_hash as receipt_full_hash,
    sha256,
    verify_chain_v2 as verify_chain,
    verify_client_cosig_v2 as verify_client_cosig,
    verify_jetson_sig_v2 as verify_jetson_sig,
    VERDICT_ACCEPT,
)
from protocol.abort.pending_abort import (
    Q9_ABORT_REASON_CLIENT_EVIDENCE_REJECTED,
    Q9_ABORT_REASON_EVIDENCE_UNAVAILABLE,
    Q9AbortPendingAckV1,
    Q9AbortPendingAuthorizationV1,
    sha256 as protocol_sha256,
)
from protocol.opening.coordinator_auth import (
    ALL_AUTH_SCOPES,
    AUTHENTICATED_COMMAND_SCOPES,
    CoordinatorAuthError,
    CoordinatorAuthorizationContext,
    canonicalize_scopes,
    sign_auth_transcript,
    transcript_from_challenge_response,
)

LOGGER = logging.getLogger("client")
ZERO_HASH = b"\x00" * HASH_SIZE
DEFAULT_COORDINATOR_TIMEOUT_SECONDS = 10.0
DEFAULT_COORDINATOR_BEGIN_JOB_TIMEOUT_SECONDS = 60.0
MAX_COORDINATOR_RESPONSE_BYTES = 1024 * 1024


class CoordinatorConnection:
    """JSON-over-TLS connection to the coordinator daemon."""

    def __init__(
        self,
        host: str,
        port: int,
        ssl_context: ssl.SSLContext,
        *,
        connect_timeout_seconds: float = DEFAULT_COORDINATOR_TIMEOUT_SECONDS,
        request_timeout_seconds: float = DEFAULT_COORDINATOR_TIMEOUT_SECONDS,
    ):
        self._host = host
        self._port = port
        self._ctx = ssl_context
        self._connect_timeout_seconds = _positive_timeout(
            connect_timeout_seconds,
            "connect_timeout_seconds",
        )
        self._request_timeout_seconds = _positive_timeout(
            request_timeout_seconds,
            "request_timeout_seconds",
        )
        self._sock: socket.socket | None = None
        self._rfile = None
        self._wfile = None
        self._peer_certificate_der_sha256: str | None = None
        self._auth_next_counter: int | None = None
        self._auth_granted_scopes: tuple[str, ...] = ()
        self._auth_context_hash: str | None = None

    def connect(self) -> None:
        raw = socket.create_connection(
            (self._host, self._port),
            timeout=self._connect_timeout_seconds,
        )
        _enable_tcp_keepalive(raw)
        self._sock = self._ctx.wrap_socket(raw, server_hostname=self._host)
        peer_certificate = self._sock.getpeercert(binary_form=True)
        if not isinstance(peer_certificate, bytes) or not peer_certificate:
            self._sock.close()
            self._sock = None
            raise ConnectionError("Coordinator TLS peer did not provide a certificate")
        self._peer_certificate_der_sha256 = hashlib.sha256(
            peer_certificate
        ).hexdigest()
        self._sock.settimeout(self._request_timeout_seconds)
        self._rfile = self._sock.makefile("rb")
        self._wfile = self._sock.makefile("wb")
        LOGGER.info("Connected to %s:%d", self._host, self._port)

    def close(self) -> None:
        if self._rfile:
            self._rfile.close()
        if self._wfile:
            self._wfile.close()
        if self._sock:
            self._sock.close()
        self._sock = None
        self._peer_certificate_der_sha256 = None
        self._auth_next_counter = None
        self._auth_granted_scopes = ()
        self._auth_context_hash = None

    def request(
        self,
        payload: dict[str, Any],
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """Send a JSON request and read the JSON response."""
        if self._sock is None or self._rfile is None or self._wfile is None:
            raise ConnectionError("Coordinator connection is not open")

        effective_timeout = (
            self._request_timeout_seconds
            if timeout_seconds is None
            else _positive_timeout(timeout_seconds, "timeout_seconds")
        )
        previous_timeout = self._sock.gettimeout()
        self._sock.settimeout(effective_timeout)
        request_payload = dict(payload)
        command = request_payload.get("command", "<unknown>")
        if command in AUTHENTICATED_COMMAND_SCOPES:
            if "request_counter" in request_payload:
                raise ValueError("authenticated request counters are managed by the connection")
            if self._auth_next_counter is None:
                raise ConnectionError(
                    f"{command} requires coordinator authentication"
                )
            required_scope = AUTHENTICATED_COMMAND_SCOPES[str(command)]
            if required_scope not in self._auth_granted_scopes:
                raise PermissionError(
                    f"{command} requires ungranted scope {required_scope}"
                )
            request_payload["request_counter"] = self._auth_next_counter
            self._auth_next_counter += 1
        line = json.dumps(request_payload, sort_keys=True).encode("utf-8") + b"\n"
        started = time.monotonic()
        try:
            self._wfile.write(line)
            self._wfile.flush()

            resp_line = self._rfile.readline(MAX_COORDINATOR_RESPONSE_BYTES)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            if not resp_line:
                raise ConnectionError("Server closed connection")
            LOGGER.info(
                "Coordinator request command=%s elapsed_ms=%d request_bytes=%d "
                "response_bytes=%d timeout_seconds=%g",
                command,
                elapsed_ms,
                len(line),
                len(resp_line),
                effective_timeout,
            )
            return json.loads(resp_line.decode("utf-8"))
        except TimeoutError:
            elapsed_ms = int((time.monotonic() - started) * 1000)
            LOGGER.error(
                "Coordinator request timed out command=%s elapsed_ms=%d "
                "request_bytes=%d timeout_seconds=%g",
                command,
                elapsed_ms,
                len(line),
                effective_timeout,
            )
            raise
        finally:
            self._sock.settimeout(previous_timeout)

    @property
    def peer_certificate_der_sha256(self) -> str:
        if self._peer_certificate_der_sha256 is None:
            raise ConnectionError("Coordinator connection is not open")
        return self._peer_certificate_der_sha256

    @property
    def authenticated_context_hash(self) -> str | None:
        return self._auth_context_hash

    @property
    def authenticated_scopes(self) -> tuple[str, ...]:
        return self._auth_granted_scopes

    def authenticate(
        self,
        context: CoordinatorAuthorizationContext,
        client_authorization_private_key: str,
        *,
        requested_scopes: tuple[str, ...] = ALL_AUTH_SCOPES,
    ) -> dict[str, Any]:
        """Authenticate this TLS connection without creating a bearer token."""
        if self._auth_next_counter is not None:
            raise RuntimeError("Coordinator connection is already authenticated")
        scopes = canonicalize_scopes(requested_scopes)
        challenge_response = self.request(
            {
                "command": "auth_challenge",
                "requested_scopes": list(scopes),
            }
        )
        if not challenge_response.get("ok"):
            raise RuntimeError(
                "auth_challenge failed: "
                f"{challenge_response.get('error')}"
            )
        try:
            transcript = transcript_from_challenge_response(
                challenge_response,
                context,
                peer_certificate_der_sha256=self.peer_certificate_der_sha256,
                requested_scopes=scopes,
            )
            signature = sign_auth_transcript(
                transcript,
                client_authorization_private_key,
            )
        except CoordinatorAuthError as exc:
            raise RuntimeError(f"coordinator authentication challenge rejected: {exc}") from exc
        response = self.request(
            {
                "command": "auth_response",
                "challenge": transcript.challenge.hex(),
                "signature": signature,
            }
        )
        if not response.get("ok") or response.get("authenticated") is not True:
            raise RuntimeError(f"auth_response failed: {response.get('error')}")
        if response.get("context_hash") != context.context_hash:
            raise RuntimeError("authenticated context hash mismatch")
        granted = response.get("granted_scopes")
        if not isinstance(granted, list):
            raise RuntimeError("authenticated response has malformed granted scopes")
        try:
            granted_scopes = canonicalize_scopes(granted)
        except CoordinatorAuthError as exc:
            raise RuntimeError(f"authenticated response scopes rejected: {exc}") from exc
        if granted_scopes != transcript.granted_scopes:
            raise RuntimeError("authenticated response granted scopes mismatch")
        next_counter = response.get("next_request_counter")
        if (
            isinstance(next_counter, bool)
            or not isinstance(next_counter, int)
            or next_counter != transcript.initial_counter
        ):
            raise RuntimeError("authenticated response next counter mismatch")
        self._auth_next_counter = next_counter
        self._auth_granted_scopes = granted_scopes
        self._auth_context_hash = context.context_hash
        return response

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.close()


def _positive_timeout(value: float, name: str) -> float:
    try:
        timeout = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a positive number") from exc
    if timeout <= 0:
        raise ValueError(f"{name} must be a positive number")
    return timeout


def _enable_tcp_keepalive(sock: socket.socket) -> None:
    """Enable TCP keepalive without shortening the app-level request timeout.

    Linux's default keepalive schedule is intentionally much longer than our
    coordinator request timeout.  Do not program short probe timers here: the
    previous 30s/10s/3-probe profile could fail a long, quiet request around
    60s even when the request explicitly allowed several minutes.
    """
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)


class ManufacturingClient:
    """
    Job-scoped client for the manufacturing state channel.

    One instance corresponds to one job (one receipt chain, one exclusive
    lease).  Create a fresh ManufacturingClient for each new job.  The
    underlying CoordinatorConnection may be reused across jobs.

    """

    def __init__(
        self,
        conn: CoordinatorConnection,
        client_sk: SigningKey | None = None,
        channel_address: str | None = None,
        measurement_log: EventLog | None = None,
    ):
        self._conn = conn
        self._channel_address = channel_address
        self._measurement_log = measurement_log
        if client_sk is None:
            self._sk, self._vk = generate_keypair()
        else:
            self._sk = client_sk
            self._vk = client_sk.get_verifying_key()

        self._jetson_pubkey: bytes | None = None
        self._job_id: bytes | None = None
        self._sequence: int = 0
        self._receipts: list[Receipt] = []
        self._job_done: bool = False

        self._signed_commands: list[bytes] = []
        self._pending_confirmation: tuple[bytes, bytes] | None = None
        self._pending_prc_abort: Q9AbortPendingAuthorizationV1 | None = None

    @property
    def client_pubkey_hex(self) -> str:
        return pubkey_to_hex(self._vk)

    @property
    def receipts(self) -> list[Receipt]:
        return list(self._receipts)

    def get_jetson_pubkey(self) -> bytes:
        """Fetch the Jetson's ECDSA public key from the coordinator."""
        resp = self._conn.request({"command": "get_pubkey"})
        if not resp.get("ok"):
            raise RuntimeError(f"get_pubkey failed: {resp.get('error')}")
        self._jetson_pubkey = bytes.fromhex(resp["pubkey"])
        LOGGER.info("Jetson pubkey: %s", resp["pubkey"][:16] + "...")
        return self._jetson_pubkey

    def begin_job(
        self,
        job_id: bytes | None = None,
        *,
        request_timeout_seconds: float | None = None,
    ) -> Receipt:
        """Open a new manufacturing job.

        Each ManufacturingClient instance handles exactly one job.
        Create a new instance for a new job (reuse the connection).
        """
        if self._job_done:
            raise RuntimeError(
                "This ManufacturingClient has already completed a job. "
                "Create a new instance for the next job."
            )
        if self._job_id is not None:
            raise RuntimeError("Job already in progress on this client")

        if self._jetson_pubkey is None:
            self.get_jetson_pubkey()

        if job_id is None:
            job_id = os.urandom(32)

        begin_request = {
            "command": "begin_job",
            "job_id": job_id.hex(),
            "client_pubkey": self.client_pubkey_hex,
        }
        if self._channel_address is not None:
            begin_request["channel_address"] = self._channel_address

        LOGGER.info(
            "Starting job timeout_seconds=%s",
            request_timeout_seconds if request_timeout_seconds is not None else "default",
        )
        request_kwargs = {}
        if request_timeout_seconds is not None:
            request_kwargs["timeout_seconds"] = request_timeout_seconds
        resp = self._conn.request(begin_request, **request_kwargs)
        if not resp.get("ok"):
            raise RuntimeError(f"begin_job failed: {resp.get('error')}")

        receipt = Receipt.from_hex(resp["receipt"])
        LOGGER.info(
            "Job started: %s, receipt_0 verdict=%s",
            job_id.hex()[:16] + "...",
            receipt.verdict_name,
        )

        # Validate receipt 0 metadata before committing any state.
        # On failure the instance stays clean for a retry.
        if not verify_jetson_sig(receipt, self._jetson_pubkey):
            raise RuntimeError("Receipt 0 has invalid Jetson signature!")
        if receipt.job_id != job_id:
            raise RuntimeError("Receipt 0 job_id does not match requested job")
        if receipt.sequence != 0:
            raise RuntimeError(
                f"Receipt 0 has sequence={receipt.sequence}, expected 0"
            )
        if receipt.prev_hash != ZERO_HASH:
            raise RuntimeError("Receipt 0 has non-zero prev_hash")
        if receipt.origin_hash != ZERO_HASH:
            raise RuntimeError("Receipt 0 has non-zero origin_hash")
        expected_digest = sha256(job_id + pubkey_to_raw(self._vk))
        if receipt.command_digest != expected_digest:
            raise RuntimeError(
                "Receipt 0 command_digest != SHA-256(job_id || client_pubkey)"
            )

        # All checks passed — commit state
        self._job_id = job_id
        self._receipts.append(receipt)
        self._sequence = 0

        # Co-sign receipt 0
        self._cosign_current()

        return receipt

    def resume_from_receipt0(
        self,
        receipt_0: Receipt,
        *,
        jetson_pubkey: bytes,
        job_id: bytes | None = None,
    ) -> None:
        """Attach this client object to an already-open receipt-0 session.

        This is for the distributed-open flow where `CMD_BEGIN_JOB` and
        `confirm_state` already happened on the same live coordinator
        connection before the Aztec open transaction landed. It does not send
        anything to the coordinator; it only hydrates local client state so the
        next operation uses sequence 1.
        """
        if self._job_done:
            raise RuntimeError("Cannot resume a completed ManufacturingClient")
        if self._job_id is not None or self._receipts:
            raise RuntimeError("ManufacturingClient already has active job state")
        if len(jetson_pubkey) != 64:
            raise ValueError("jetson_pubkey must be raw x||y P-256 bytes")

        expected_job_id = job_id or receipt_0.job_id
        if receipt_0.job_id != expected_job_id:
            raise RuntimeError("Receipt 0 job_id does not match expected job")
        if receipt_0.sequence != 0:
            raise RuntimeError(
                f"Receipt 0 has sequence={receipt_0.sequence}, expected 0"
            )
        if receipt_0.prev_hash != ZERO_HASH:
            raise RuntimeError("Receipt 0 has non-zero prev_hash")
        if receipt_0.origin_hash != ZERO_HASH:
            raise RuntimeError("Receipt 0 has non-zero origin_hash")
        if not verify_jetson_sig(receipt_0, jetson_pubkey):
            raise RuntimeError("Receipt 0 has invalid Jetson signature!")

        client_pubkey = pubkey_to_raw(self._vk)
        expected_digest = sha256(expected_job_id + client_pubkey)
        if receipt_0.command_digest != expected_digest:
            raise RuntimeError(
                "Receipt 0 command_digest != SHA-256(job_id || client_pubkey)"
            )
        if not verify_client_cosig(receipt_0, client_pubkey):
            raise RuntimeError("Receipt 0 has invalid or missing client co-signature")

        self._jetson_pubkey = jetson_pubkey
        self._job_id = expected_job_id
        self._receipts.append(receipt_0)
        self._sequence = receipt_0.sequence + 1

    def prc_begin_run(self, scenario: str) -> bytes:
        """Request the protected nonce after the existing OPEN confirmation."""
        if self._job_id is None:
            raise RuntimeError("No active job")
        if self._pending_confirmation is not None or self._pending_prc_abort is not None:
            raise RuntimeError("Resolve the pending protected transition before new work")
        response = self._conn.request({"command": "prc_begin_run", "scenario": scenario})
        if not response.get("ok"):
            raise RuntimeError(f"prc_begin_run failed: {response.get('error')}")
        nonce = bytes.fromhex(response["nonce"])
        if len(nonce) != 16:
            raise RuntimeError("Invalid protected run nonce")
        return nonce

    def prc_dispatch(self, signed_intent: bytes, binding: bytes, runtime: bytes, operation_index: int,
                     *, request_timeout_seconds: float | None = None) -> dict[str, Any]:
        """Return original signed evidence for independent checking, never co-sign it."""
        if self._job_id is None:
            raise RuntimeError("No active job")
        if self._pending_confirmation is not None or self._pending_prc_abort is not None:
            raise RuntimeError("Receipt confirmation remains pending; retry it before new work")
        if len(signed_intent) != 402 or not 0 < len(binding) <= 4096 or not 0 < len(runtime) <= 65536:
            raise ValueError("Invalid PRC intent or binding")
        response = self._conn.request({"command": "prc_dispatch", "signed_intent": signed_intent.hex(),
            "binding": binding.hex(), "runtime": runtime.hex(), "operation_index": operation_index},
            timeout_seconds=request_timeout_seconds)
        if not response.get("ok"):
            raise RuntimeError(f"prc_dispatch failed; protected operation may be pending: {response.get('error')}")
        if response.get("status") not in ("AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE",
                                           "AUTHENTICATED_NON_EARNING_PENDING"):
            raise RuntimeError("Unexpected PRC evidence status")
        return response

    def prc_verify_and_confirm(self, response: dict[str, Any], *, agreement: bytes,
                               signed_intent: bytes, expected_policy: bytes,
                               expected_binding: dict, runtime: bytes, authority_key: Any,
                               evidence_key: Any, checker: Any, protocol: Any, fixture: Any,
                               scene_checker: Any, program: dict, expected_static_sha256: bytes,
                               confirm_timeout_seconds: float | None = None) -> Receipt:
        """Independently verify exact PRC evidence before co-signing an earning receipt.

        The caller must obtain keys and expected_binding from the trusted opening
        and pinned scene, not from the coordinator response.
        """
        from protocol.prc.lease import verify_agreement
        from runtime.prc.verification import verify_leased_pair
        if self._job_id is None or len(agreement) != 216:
            raise RuntimeError("Active job and signed agreement required")
        customer = pubkey_to_raw(self._vk)
        verify_agreement(agreement[:152], agreement[152:], job_id=self._job_id,
                         customer_xy=customer, policy_fingerprint=expected_policy)
        if response.get('status') != 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE':
            raise RuntimeError("Incomplete PRC evidence cannot earn")
        command = bytes.fromhex(response['command'])
        report = bytes.fromhex(response['report'])
        result, _, evidence = verify_leased_pair(
            agreement_raw=agreement[:152], signed_intent=signed_intent,
            expected_job_id=self._job_id, expected_origin=self._receipt0_hash(),
            expected_customer_xy=customer, expected_policy=expected_policy,
            expected_receipt_sequence=self._sequence, expected_binding=expected_binding,
            runtime_json=runtime, hello_raw=bytes.fromhex(response['hello']),
            binding_raw=bytes.fromhex(response['binding']), command_raw=command,
            report_raw=report, authority_key=authority_key, evidence_key=evidence_key,
            checker=checker, protocol=protocol, fixture=fixture,
            scene_checker=scene_checker, program=program, expected_static_sha256=expected_static_sha256)
        if (result.get('evidence_validation') != 'VALID' or result.get('motion_verdict') != 'CONFORMANT'
                or evidence.get('terminal_state') != 'COMPLETE' or evidence.get('partial') is not False):
            raise RuntimeError("PRC motion is not complete and conformant; refusing co-signature")
        receipt = Receipt.from_hex(response['receipt'])
        self._validate_submitted_receipt(receipt, command)
        if not receipt.accepted or receipt.post_fk_ok or receipt.sensor_digest != sha256(report):
            raise RuntimeError("PRC receipt verdict, profile or report digest mismatch")
        self._receipts.append(receipt)
        self._signed_commands.append(command)
        self._cosign_current(timeout_seconds=confirm_timeout_seconds, context="prc_motion")
        return receipt

    def abort_pending_prc(self, *, evidence_rejected: bool, evidence_artifact_hash: bytes = ZERO_HASH,
                          verifier_diagnostic_hash: bytes = ZERO_HASH) -> Receipt:
        """Authorize non-earning closure using the protected pending statement.

        The caller decides whether evidence is rejected or unavailable. A
        confirmation with an uncertain reply must be resolved first.
        """
        from dataclasses import replace
        if self._job_id is None or self._jetson_pubkey is None or not self._receipts:
            raise RuntimeError("Active job and confirmed predecessor required")
        if self._pending_confirmation is not None:
            raise RuntimeError("Resolve uncertain receipt confirmation first")
        previous = receipt_full_hash(self._receipts[-1])
        reason = Q9_ABORT_REASON_CLIENT_EVIDENCE_REJECTED if evidence_rejected else Q9_ABORT_REASON_EVIDENCE_UNAVAILABLE
        auth = self._pending_prc_abort
        if auth is None:
            response = self._conn.request({'command': 'get_prc_pending'})
            if not response.get('ok'):
                raise RuntimeError(f"get_prc_pending failed: {response.get('error')}")
            pending = response['pending']
            raw = lambda name: bytes.fromhex(pending[name])
            if (raw('job_id') != self._job_id or raw('origin_hash') != self._receipt0_hash()
                    or raw('previous_confirmed_receipt_hash') != previous or pending['sequence'] != self._sequence):
                raise RuntimeError("Protected PRC pending state differs from the confirmed lease")
            auth = Q9AbortPendingAuthorizationV1(job_id=self._job_id, origin_hash=self._receipt0_hash(),
                pending_sequence=self._sequence, pending_verdict=VERDICT_ACCEPT,
                previous_confirmed_receipt_hash=previous, pending_command_digest=raw('command_digest'),
                pending_sensor_digest=raw('report_digest'), pending_receipt_hash=raw('pending_receipt_hash'),
                evidence_artifact_hash=evidence_artifact_hash, verifier_diagnostic_hash=verifier_diagnostic_hash,
                client_nonce=os.urandom(HASH_SIZE), not_after_ms_since_job_start=0, reason_code=reason,
                client_auth_pubkey_hash=protocol_sha256(pubkey_to_raw(self._vk)), client_signature=bytes(64))
            auth = replace(auth, client_signature=normalize_low_s(self._sk.sign_digest(auth.prehash(), sigencode=sigencode_string)))
            self._pending_prc_abort = auth
        elif (auth.reason_code != reason or auth.evidence_artifact_hash != evidence_artifact_hash
              or auth.verifier_diagnostic_hash != verifier_diagnostic_hash):
            raise RuntimeError("A different PRC abort authorization remains pending")
        response = self._conn.request({'command': 'abort_pending_prc_receipt', 'abort_authorization_v1': auth.to_bytes().hex()})
        if not response.get('ok'):
            raise RuntimeError(f"abort_pending_prc_receipt failed: {response.get('error')}")
        terminal = Receipt.from_hex(response['terminal_receipt'])
        ack = Q9AbortPendingAckV1.from_bytes(bytes.fromhex(response['q9_abort_ack_v1']))
        try:
            ack_valid = pubkey_from_raw(self._jetson_pubkey).verify_digest(ack.ta_signature, ack.prehash(), sigdecode=sigdecode_string)
        except Exception as exc:
            raise RuntimeError("PRC abort acknowledgement signature invalid") from exc
        if (not ack_valid or not verify_jetson_sig(terminal, self._jetson_pubkey)
                or terminal.job_id != auth.job_id or terminal.sequence != auth.pending_sequence
                or terminal.prev_hash != previous or terminal.origin_hash != auth.origin_hash
                or terminal.command_digest != ZERO_HASH or terminal.sensor_digest != ZERO_HASH
                or not terminal.accepted or terminal.post_fk_ok or terminal.client_cosig != bytes(64)
                or ack.job_id != auth.job_id or ack.origin_hash != auth.origin_hash
                or ack.abandoned_sequence != auth.pending_sequence or ack.reason_code != auth.reason_code
                or ack.pending_receipt_hash != auth.pending_receipt_hash or ack.terminal_receipt_hash != receipt_full_hash(terminal)
                or ack.previous_confirmed_receipt_hash != previous or ack.abort_authorization_hash != auth.hash()
                or ack.verifier_diagnostic_hash != verifier_diagnostic_hash):
            raise RuntimeError("PRC abort terminal or acknowledgement mismatch")
        self._receipts.append(terminal)
        self._pending_prc_abort = None
        self._job_id = None
        self._job_done = True
        return terminal

    def _validate_submitted_receipt(
        self,
        receipt: Receipt,
        signed_bytes: bytes,
        *,
        expected_command_digest: bytes | None = None,
    ) -> None:
        """Validate post-receipt0 ReceiptV2 metadata before co-signing."""
        if self._job_id is None:
            raise RuntimeError("No active job")
        if self._jetson_pubkey is None:
            raise RuntimeError("No Jetson public key available")
        if not self._receipts:
            raise RuntimeError("No prior receipt available")

        if not verify_jetson_sig(receipt, self._jetson_pubkey):
            raise RuntimeError(
                f"Receipt seq={receipt.sequence} has invalid Jetson signature!"
            )
        if receipt.job_id != self._job_id:
            raise RuntimeError(
                f"Receipt seq={receipt.sequence}: job_id mismatch"
            )
        if receipt.sequence != self._sequence:
            raise RuntimeError(
                f"Receipt sequence={receipt.sequence}, expected {self._sequence}"
            )
        expected_prev = receipt_full_hash(self._receipts[-1])
        if receipt.prev_hash != expected_prev:
            raise RuntimeError(
                f"Receipt seq={receipt.sequence}: prev_hash does not match "
                f"prior mutually signed receipt"
            )
        expected_origin = self._receipt0_hash()
        if receipt.origin_hash != expected_origin:
            raise RuntimeError(
                f"Receipt seq={receipt.sequence}: origin_hash does not match "
                f"receipt 0 hash"
            )
        expected_digest = expected_command_digest or sha256(signed_bytes)
        if receipt.command_digest != expected_digest:
            raise RuntimeError(
                f"Command digest mismatch at seq={receipt.sequence} — "
                f"refusing to co-sign receipt over different command bytes"
            )

    def close_job(self) -> Receipt:
        """Close the active job and get the final receipt."""
        if self._pending_confirmation is not None or self._pending_prc_abort is not None:
            raise RuntimeError("Resolve the pending protected transition before closing")
        resp = self._conn.request({"command": "close_job"})
        if not resp.get("ok"):
            raise RuntimeError(f"close_job failed: {resp.get('error')}")

        receipt = Receipt.from_hex(resp["receipt"])
        LOGGER.info("Job closed, final seq=%d", receipt.sequence)

        if not verify_jetson_sig(receipt, self._jetson_pubkey):
            raise RuntimeError("Final receipt has invalid Jetson signature!")
        if receipt.job_id != self._job_id:
            raise RuntimeError("Final receipt job_id mismatch")
        if receipt.sequence != self._sequence:
            raise RuntimeError(
                f"Final receipt sequence={receipt.sequence}, "
                f"expected {self._sequence}"
            )
        expected_prev = receipt_full_hash(self._receipts[-1])
        if receipt.prev_hash != expected_prev:
            raise RuntimeError(
                "Final receipt prev_hash does not match prior receipt"
            )
        expected_origin = self._receipt0_hash()
        if receipt.origin_hash != expected_origin:
            raise RuntimeError(
                "Final receipt origin_hash does not match receipt 0 hash"
            )

        self._receipts.append(receipt)
        self._job_id = None
        self._job_done = True

        return receipt

    def verify_receipt_chain(self) -> list[str]:
        """Verify the full receipt chain collected during this session."""
        if self._jetson_pubkey is None:
            return ["No Jetson public key available"]
        return verify_chain(self._receipts, self._jetson_pubkey)

    def save_capture(self, path: str) -> None:
        """Save receipt capture data for Noir circuit testing.

        Writes a JSON file with receipts, signed commands, and public keys.
        Atomic opening evidence remains in the separately joined OpeningPackage.
        """
        from datetime import datetime, timezone

        jpub = self._jetson_pubkey or b""
        cpub = pubkey_to_raw(self._vk)

        data = {
            "schema_version": "live_receipts_v2",
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "source": "Jetson Orin Nano Super (p3767-0005), "
                      "Lease Execution TA Build #7",
            "job_id": (self._receipts[0].job_id.hex()
                       if self._receipts else ""),
            "jetson_pubkey_hex": jpub.hex(),
            "jetson_pubkey_x": jpub[:32].hex(),
            "jetson_pubkey_y": jpub[32:].hex(),
            "client_pubkey_hex": cpub.hex(),
            "client_pubkey_x": cpub[:32].hex(),
            "client_pubkey_y": cpub[32:].hex(),
            "receipt_count": len(self._receipts),
            "receipts": [],
            "signed_commands": [sc.hex() for sc in self._signed_commands],
            "chain_valid": len(self.verify_receipt_chain()) == 0,
        }

        for r in self._receipts:
            data["receipts"].append({
                "sequence": r.sequence,
                "receipt_hex": r.to_hex(),
                "verdict": r.verdict_name,
                "jetson_sig_r": r.jetson_sig[:32].hex(),
                "jetson_sig_s": r.jetson_sig[32:].hex(),
                "client_cosig_r": r.client_cosig[:32].hex(),
                "client_cosig_s": r.client_cosig[32:].hex(),
                "prev_hash": r.prev_hash.hex(),
                "origin_hash": r.origin_hash.hex(),
                "command_digest": r.command_digest.hex(),
            })

        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(data, indent=2) + "\n")
        LOGGER.info("Saved capture (%d receipts) to %s",
                     len(self._receipts), path)

    def _cosign_current(
        self,
        *,
        timeout_seconds: float | None = None,
        context: str = "receipt",
        measurement_attempt_id: str | None = None,
    ) -> None:
        """Co-sign the latest receipt and send to the coordinator."""
        receipt = self._receipts[-1]
        proposal_hash = receipt_full_hash(receipt)
        pending = getattr(self, "_pending_confirmation", None)
        if pending is not None:
            if pending[0] != proposal_hash:
                raise RuntimeError("A different receipt confirmation remains pending")
            cosig = pending[1]
        else:
            cosig = cosign_receipt(receipt, self._sk)
            # Keep the exact signature when the reply is lost: protected state
            # may have advanced even though the client saw a timeout.
            self._pending_confirmation = (proposal_hash, cosig)
        event_context = {
            "attempt_id": measurement_attempt_id,
            "sequence": receipt.sequence,
        }
        if self._measurement_log:
            self._measurement_log.emit("client.cosignature_produced", **event_context)

        request_kwargs = {}
        if timeout_seconds is not None:
            request_kwargs["timeout_seconds"] = timeout_seconds
        timeout_label = timeout_seconds if timeout_seconds is not None else "default"
        LOGGER.info(
            "Sending confirm_state seq=%d context=%s timeout_seconds=%s",
            receipt.sequence,
            context,
            timeout_label,
        )
        started = time.monotonic()
        try:
            if self._measurement_log:
                self._measurement_log.emit("client.cosignature_submitted", **event_context)
            resp = self._conn.request(
                {
                    "command": "confirm_state",
                    "client_cosig": cosig.hex(),
                },
                **request_kwargs,
            )
        except TimeoutError:
            if self._measurement_log:
                self._measurement_log.emit(
                    "client.receipt_confirmation_failed",
                    outcome="timeout",
                    **event_context,
                )
            LOGGER.error(
                "confirm_state timed out seq=%d context=%s elapsed_ms=%d "
                "timeout_seconds=%s",
                receipt.sequence,
                context,
                int((time.monotonic() - started) * 1000),
                timeout_label,
            )
            raise
        except Exception as exc:
            if self._measurement_log:
                self._measurement_log.emit(
                    "client.receipt_confirmation_failed",
                    outcome="error",
                    error_type=type(exc).__name__,
                    **event_context,
                )
            raise
        elapsed_ms = int((time.monotonic() - started) * 1000)
        if not resp.get("ok"):
            if self._measurement_log:
                self._measurement_log.emit(
                    "client.receipt_confirmation_failed",
                    outcome="rejected",
                    **event_context,
                )
            LOGGER.error(
                "confirm_state failed seq=%d context=%s elapsed_ms=%d error=%s",
                receipt.sequence,
                context,
                elapsed_ms,
                resp.get("error"),
            )
            raise RuntimeError(f"confirm_state failed: {resp.get('error')}")

        # Update our copy with the co-signature
        receipt.client_cosig = cosig
        self._sequence = receipt.sequence + 1
        self._pending_confirmation = None
        if self._measurement_log:
            self._measurement_log.emit(
                "client.receipt_confirmation_received",
                outcome="accepted",
                **event_context,
            )

        LOGGER.info(
            "confirm_state completed seq=%d context=%s elapsed_ms=%d",
            receipt.sequence,
            context,
            elapsed_ms,
        )

    def retry_pending_confirmation(self, *, timeout_seconds: float | None = None) -> None:
        """Retry the exact retained signature after an uncertain confirmation."""
        if self._pending_confirmation is None:
            raise RuntimeError("No receipt confirmation is pending")
        self._cosign_current(timeout_seconds=timeout_seconds, context="confirmation_retry")

    def _receipt0_hash(self) -> bytes:
        if not self._receipts:
            raise RuntimeError("No receipt 0 available for origin_hash check")
        return receipt_full_hash(self._receipts[0])


def build_tls_context(
    cafile: str | None = None, verify: bool = True
) -> ssl.SSLContext:
    """Build a TLS client context.

    With verify=True (default): uses cafile if given, otherwise system CAs.
    With verify=False: disables all certificate checking (dev only).
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif cafile:
        ctx.load_verify_locations(cafile)
    else:
        ctx.load_default_certs()
    return ctx

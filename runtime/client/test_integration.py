#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""
Integration test: client ↔ coordinator session with a fake TEE helper.

Exercises the CoordinatorSession state machine and receipt chain logic
directly (no TLS, no ManufacturingClient) using a FakeTeeHelperWithCrypto
that produces valid receipts with real ECDSA signatures.
"""

from __future__ import annotations

import hashlib
import json
import os
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from ecdsa import NIST256p, SigningKey
from ecdsa.util import sigencode_string

# Ensure project root is on path, then import the canonical coordinator package.
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from protocol.receipts.client_protocol import (
    HASH_SIZE,
    OFF_V2_CLIENT_COSIG as RECEIPT_V2_CLIENT_COSIG,
    RECEIPT_V2_DOMAIN,
    OFF_V2_JETSON_SIG as RECEIPT_V2_JETSON_SIG,
    OFF_V2_ORIGIN_HASH as RECEIPT_V2_ORIGIN_HASH,
    RECEIPT_V2_SIGNABLE_SIZE,
    RECEIPT_V2_SIZE,
    SIG_SIZE,
    ReceiptV2 as Receipt,
    cosign_receipt_v2 as cosign_receipt,
    generate_keypair,
    normalize_low_s,
    pubkey_to_hex,
    receipt_v2_full_hash as receipt_full_hash,
    sha256,
    verify_chain_v2 as verify_chain,
    verify_client_cosig_v2 as verify_client_cosig,
    verify_jetson_sig_v2 as verify_jetson_sig,
)
from runtime.cell.coordinator.receipt_store import ReceiptStore
from runtime.cell.coordinator.tee_helper import TeeHelperError
from runtime.cell.coordinator.server import (
    CoordinatorProtocolError,
    CoordinatorSession,
    CoordinatorTlsServer,
    JobContext,
    OpenStatus,
    SessionPhase,
    build_tls_context,
)
from protocol.opening.coordinator_auth import (
    ALL_AUTH_SCOPES,
    CoordinatorAuthorizationContext,
    certificate_file_der_sha256_hex,
    validate_authorization_context,
)


TEST_CHANNEL_ADDRESS = "0x" + "42" * 32


class StaticAuthorizationContextProvider:
    def __init__(self, context: CoordinatorAuthorizationContext):
        self.context = context

    def load(self) -> CoordinatorAuthorizationContext:
        return self.context


def _authorization_context(
    *,
    client_pubkey: str,
    job_id: str,
    certificate_hash: str,
) -> CoordinatorAuthorizationContext:
    now = int(time.time())
    generated = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + 3600))
    payload = {
        "schema_version": "mfg_coord_auth_context_v1",
        "domain": "MFG_COORD_AUTH_CONTEXT_V1",
        "generated_at": generated,
        "expires_at": expires,
        "run_id": "tls-loopback-current-01",
        "deal_id": job_id,
        "job_id": job_id,
        "channel_address": TEST_CHANNEL_ADDRESS.removeprefix("0x"),
        "opening_transcript_hash": "10" * 32,
        "opening_package_sha256": "11" * 32,
        "opening_authorization_sha256": "12" * 32,
        "init_deposit_notice_sha256": "13" * 32,
        "deal_terms_commitment": "14" * 32,
        "client_authorization_pubkey": client_pubkey,
        "expected_cell_comms_pubkey": pubkey_to_hex(generate_keypair()[1]),
        "expected_client_comms_pubkey": pubkey_to_hex(generate_keypair()[1]),
        "coordinator_tls_host": "localhost",
        "coordinator_tls_port": "9443",
        "coordinator_certificate_der_sha256": certificate_hash,
    }
    payload["context_hash"] = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return validate_authorization_context(payload, now_epoch=now)


class AlwaysOpenProvider:
    def __init__(self):
        self.calls: list[JobContext] = []

    def get_open_status(self, context: JobContext) -> OpenStatus:
        self.calls.append(context)
        return OpenStatus(True, "test-open")


class FakeTeeHelperWithCrypto:
    """
    A fake TEE helper that uses real ECDSA crypto to produce valid
    receipts, mimicking what the real TA does.
    """

    def __init__(self):
        self.calls = []
        self._sk = SigningKey.generate(curve=NIST256p)
        self._vk = self._sk.get_verifying_key()
        self._job_id: bytes | None = None
        self._client_pubkey: bytes | None = None
        self._sequence = 0
        self._prev_hash = b"\x00" * HASH_SIZE
        self._receipt0_hash: bytes | None = None
        self._active = False
        self._last_receipt_bytes: bytes | None = None
        # Test hooks — set to True to make the next operation produce bad data
        self.corrupt_begin_digest = False
        self.corrupt_next_prev_hash = False
        self.corrupt_begin_origin_hash = False
        self.corrupt_next_origin_hash = False
        self.corrupt_begin_job_id = False

    @property
    def pubkey_hex(self) -> str:
        return self._vk.to_string().hex()

    @property
    def pubkey_raw(self) -> bytes:
        return self._vk.to_string()

    def _sign_receipt_bytes(self, receipt_bytes: bytes) -> bytes:
        """Sign the receipt-v2 signable portion (first 206 bytes)."""
        digest = hashlib.sha256(receipt_bytes[:RECEIPT_V2_SIGNABLE_SIZE]).digest()
        return normalize_low_s(self._sk.sign_digest(digest, sigencode=sigencode_string))

    def _make_receipt_hex(
        self,
        command_digest: bytes = b"\x00" * HASH_SIZE,
        verdict: int = 0,
        sensor_digest: bytes = b"\x00" * HASH_SIZE,
        post_fk_ok: int = 0,
        job_id_override: bytes | None = None,
        sequence_override: int | None = None,
        origin_hash_override: bytes | None = None,
    ) -> str:
        buf = bytearray(RECEIPT_V2_SIZE)
        job_id = job_id_override if job_id_override is not None else self._job_id
        if job_id:
            buf[0:32] = job_id
        sequence = self._sequence if sequence_override is None else sequence_override
        struct.pack_into("<I", buf, 32, sequence)
        prev = self._prev_hash
        if self.corrupt_next_prev_hash:
            prev = b"\xaa" * HASH_SIZE
            self.corrupt_next_prev_hash = False
        buf[36:68] = prev
        buf[68:100] = command_digest
        buf[100] = verdict
        buf[101:133] = sensor_digest
        buf[133] = post_fk_ok
        struct.pack_into("<Q", buf, 134, 0)
        buf[142:RECEIPT_V2_ORIGIN_HASH] = RECEIPT_V2_DOMAIN
        if origin_hash_override is not None:
            buf[RECEIPT_V2_ORIGIN_HASH:RECEIPT_V2_JETSON_SIG] = origin_hash_override
        elif sequence > 0:
            if self._receipt0_hash is None:
                raise RuntimeError("receipt0 hash missing for receipt-v2 origin")
            buf[RECEIPT_V2_ORIGIN_HASH:RECEIPT_V2_JETSON_SIG] = self._receipt0_hash
        if sequence == 0 and self.corrupt_begin_origin_hash:
            buf[RECEIPT_V2_ORIGIN_HASH:RECEIPT_V2_JETSON_SIG] = b"\x33" * HASH_SIZE
            self.corrupt_begin_origin_hash = False
        elif sequence > 0 and self.corrupt_next_origin_hash:
            buf[RECEIPT_V2_ORIGIN_HASH:RECEIPT_V2_JETSON_SIG] = b"\x44" * HASH_SIZE
            self.corrupt_next_origin_hash = False

        # Sign
        sig = self._sign_receipt_bytes(bytes(buf))
        buf[RECEIPT_V2_JETSON_SIG:RECEIPT_V2_CLIENT_COSIG] = sig
        # client_cosig remains zeros

        self._last_receipt_bytes = bytes(buf)
        return bytes(buf).hex()

    def get_pubkey(self) -> str:
        return self.pubkey_hex

    def begin_job(self, job_id_hex: str, client_pubkey_hex: str) -> str:
        self._job_id = bytes.fromhex(job_id_hex)
        self._client_pubkey = bytes.fromhex(client_pubkey_hex)
        self._sequence = 0
        self._prev_hash = b"\x00" * HASH_SIZE
        self._receipt0_hash = None
        self._active = True

        cmd_digest = hashlib.sha256(
            self._job_id + self._client_pubkey
        ).digest()

        if self.corrupt_begin_digest:
            cmd_digest = b"\xff" * HASH_SIZE
            self.corrupt_begin_digest = False

        if self.corrupt_begin_job_id:
            # Temporarily swap job_id so the receipt has a wrong one
            real_job_id = self._job_id
            self._job_id = os.urandom(32)
            receipt_hex = self._make_receipt_hex(command_digest=cmd_digest)
            self._job_id = real_job_id
            self.corrupt_begin_job_id = False
            return receipt_hex

        return self._make_receipt_hex(command_digest=cmd_digest)

    def get_state(self) -> str:
        self.calls.append(("get_state",))
        if not self._active or self._last_receipt_bytes is None:
            raise TeeHelperError("getstate", 1, "getstate failed: 0xffff0007")
        return self._last_receipt_bytes.hex()

    def confirm_state(self, client_cosig_hex: str) -> None:
        self.calls.append(("confirm_state", client_cosig_hex))
        # In the real TA, this records the co-sig on the last receipt
        # and then hashes the full receipt (with co-sig) to get prev_hash.
        if self._last_receipt_bytes is None:
            raise RuntimeError("No receipt to confirm")
        buf = bytearray(self._last_receipt_bytes)
        buf[RECEIPT_V2_CLIENT_COSIG:RECEIPT_V2_CLIENT_COSIG + SIG_SIZE] = bytes.fromhex(client_cosig_hex)
        if (
            self._client_pubkey is None
            or not verify_client_cosig(Receipt.from_bytes(bytes(buf)), self._client_pubkey)
        ):
            raise ValueError("invalid client co-signature")

        self._prev_hash = hashlib.sha256(bytes(buf)).digest()
        self._last_receipt_bytes = bytes(buf)
        if self._sequence == 0:
            self._receipt0_hash = self._prev_hash
        self._sequence += 1

    def close_job(self) -> str:
        receipt_hex = self._make_receipt_hex()
        self._active = False
        return receipt_hex

class TestClientCoordinatorIntegration(unittest.TestCase):
    """Full client → coordinator integration using FakeTeeHelperWithCrypto."""

    def setUp(self) -> None:
        self.authorization_patch = mock.patch.object(
            CoordinatorSession,
            "_authorize_request",
            autospec=True,
            return_value=None,
        )
        self.authorization_patch.start()

    def tearDown(self) -> None:
        self.authorization_patch.stop()

class FakeConnection:
    """Wraps a CoordinatorSession as a CoordinatorConnection (no TLS)."""

    def __init__(
        self,
        session: CoordinatorSession,
        channel_address: str = TEST_CHANNEL_ADDRESS,
    ):
        self._session = session
        self._channel_address = channel_address
        self.timeout_next_confirm_state = False
        self.requests: list[dict] = []
        self.request_kwargs: list[dict] = []

    def request(self, payload: dict, **kwargs) -> dict:
        request = dict(payload)
        self.requests.append(request)
        self.request_kwargs.append(dict(kwargs))
        if request.get("command") == "begin_job":
            request.setdefault("channel_address", self._channel_address)
        if self.timeout_next_confirm_state and request.get("command") == "confirm_state":
            self.timeout_next_confirm_state = False
            raise TimeoutError("simulated confirm_state timeout")
        try:
            response = self._session.handle_request(request)
        except (CoordinatorProtocolError, ValueError) as exc:
            response = {
                "ok": False,
                "error": str(exc),
                "state": self._session.phase.value,
            }
            if isinstance(exc, CoordinatorProtocolError):
                response.update(exc.response_fields)
            return response
        if (
            request.get("command") == "confirm_state"
            and response.get("ok")
            and self._session.phase == SessionPhase.WAITING_FOR_OPEN
        ):
            self._session.handle_request({"command": "confirm_open_onchain"})
        return response


class TestManufacturingClientPath(unittest.TestCase):
    """Exercises the ManufacturingClient wrapper end-to-end."""

    def setUp(self) -> None:
        # These receipt/client regressions sit below Task 21. The TLS test
        # explicitly disables this patch and performs the full handshake.
        self.authorization_patch = mock.patch.object(
            CoordinatorSession,
            "_authorize_request",
            autospec=True,
            return_value=None,
        )
        self.authorization_patch.start()
        self.authorization_patch_active = True

    def tearDown(self) -> None:
        if self.authorization_patch_active:
            self.authorization_patch.stop()

    def _make_env(self):
        tmpdir = tempfile.mkdtemp()
        tee = FakeTeeHelperWithCrypto()
        store = ReceiptStore(os.path.join(tmpdir, "receipts"))
        session = CoordinatorSession(
            tee,
            store,
            pxe_queue=None,
            open_status_provider=AlwaysOpenProvider(),
        )
        conn = FakeConnection(session)
        conn.receipt_store = store
        return tee, conn

    @staticmethod
    def _confirm_count(tee: FakeTeeHelperWithCrypto) -> int:
        return [call[0] for call in tee.calls].count("confirm_state")

    def test_state_reads_preserve_the_current_signed_receipt(self) -> None:
        tee = FakeTeeHelperWithCrypto()
        client_sk, client_vk = generate_keypair()
        receipt_hex = tee.begin_job("ab" * 32, pubkey_to_hex(client_vk))
        tee.corrupt_next_prev_hash = True
        self.assertEqual(tee.get_state(), receipt_hex)
        self.assertEqual(tee.get_state(), receipt_hex)
        self.assertTrue(tee.corrupt_next_prev_hash)

        receipt = Receipt.from_hex(receipt_hex)
        signature = cosign_receipt(receipt, client_sk)
        tee.confirm_state(signature.hex())
        confirmed = Receipt.from_hex(tee.get_state())
        self.assertEqual(confirmed.client_cosig, signature)
        self.assertEqual(tee._prev_hash, receipt_full_hash(confirmed))
        self.assertEqual(tee._receipt0_hash, tee._prev_hash)

    def test_begin_job_uses_request_timeout_override(self) -> None:
        from runtime.client.coordinator_client import ManufacturingClient

        _tee, conn = self._make_env()
        client = ManufacturingClient(conn)

        client.get_jetson_pubkey()
        client.begin_job(request_timeout_seconds=55.0)

        begin_index = next(
            index for index, request in enumerate(conn.requests)
            if request.get("command") == "begin_job"
        )
        self.assertEqual(conn.request_kwargs[begin_index], {"timeout_seconds": 55.0})

    def test_begin_job_rejects_bad_receipt0_digest(self) -> None:
        """Regression: client must validate receipt 0 command_digest ==
        SHA-256(job_id || client_pubkey) before co-signing."""
        from runtime.client.coordinator_client import ManufacturingClient

        tee, conn = self._make_env()
        client = ManufacturingClient(conn)
        client.get_jetson_pubkey()

        tee.corrupt_begin_digest = True
        with self.assertRaises(RuntimeError) as ctx:
            client.begin_job()
        self.assertIn("command_digest", str(ctx.exception))

    def test_failed_begin_job_does_not_wedge_client(self) -> None:
        """Regression: a failed begin_job must not set _job_id, so the
        instance is not stuck claiming a job is in progress."""
        from runtime.client.coordinator_client import ManufacturingClient

        tee, conn = self._make_env()
        client = ManufacturingClient(conn)
        client.get_jetson_pubkey()

        # First attempt fails (bad digest from TA)
        tee.corrupt_begin_digest = True
        with self.assertRaises(RuntimeError):
            client.begin_job()

        # Client internal state must be clean — no job_id set, no receipts
        self.assertIsNone(client._job_id)
        self.assertEqual(len(client._receipts), 0)
        self.assertFalse(client._job_done)

    def test_begin_job_rejects_bad_receipt0_origin_hash(self) -> None:
        """Client must refuse to co-sign receipt 0 unless origin_hash is zero."""
        from runtime.client.coordinator_client import ManufacturingClient

        tee, conn = self._make_env()
        client = ManufacturingClient(conn)
        client.get_jetson_pubkey()

        tee.corrupt_begin_origin_hash = True
        with self.assertRaises(RuntimeError) as ctx:
            client.begin_job()
        self.assertIn("origin_hash", str(ctx.exception))
        self.assertEqual(len(client._receipts), 0)

    def test_close_rejects_bad_origin_hash_before_append(self) -> None:
        """Client must not store a terminal receipt whose origin is not receipt 0."""
        from runtime.client.coordinator_client import ManufacturingClient

        tee, conn = self._make_env()
        client = ManufacturingClient(conn)
        client.get_jetson_pubkey()
        client.begin_job()

        tee.corrupt_next_origin_hash = True
        with self.assertRaises(RuntimeError) as ctx:
            client.close_job()
        self.assertIn("origin_hash", str(ctx.exception))
        self.assertEqual(len(client._receipts), 1)
        self.assertFalse(client._job_done)

    def test_begin_job_rejects_wrong_job_id(self) -> None:
        """Regression: client must reject receipt 0 if job_id doesn't match."""
        from runtime.client.coordinator_client import ManufacturingClient

        tee, conn = self._make_env()
        client = ManufacturingClient(conn)
        client.get_jetson_pubkey()

        tee.corrupt_begin_job_id = True
        with self.assertRaises(RuntimeError) as ctx:
            client.begin_job()
        self.assertIn("job_id", str(ctx.exception))

    def test_standalone_client_attestation_surface_is_removed(self) -> None:
        from runtime.client.coordinator_client import ManufacturingClient

        _, conn = self._make_env()
        client = ManufacturingClient(conn)
        self.assertFalse(hasattr(client, "attest"))
        with self.assertRaises(TypeError):
            ManufacturingClient(conn, pinned_pta_pubkey=(b"\x00" * 384, 65537))

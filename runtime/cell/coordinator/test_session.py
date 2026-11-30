from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

try:
    from .receipt_store import PxeQueue, ReceiptStore
    from .server import (
        CommandOpenStatusProvider,
        CoordinatorProtocolError,
        CoordinatorRuntimeLease,
        CoordinatorSession,
        DEFAULT_OPEN_STATUS_TIMEOUT_SECONDS,
        JobContext,
        OpenStatus,
        BN254_FIELD_MODULUS,
        RECEIPT_V2_DOMAIN,
        RECEIPT_V2_DOMAIN_OFF,
        RECEIPT_V2_CLIENT_COSIG_OFF,
        RECEIPT_V2_ORIGIN_HASH_OFF,
        RECEIPT_V2_SIZE,
        SessionPhase,
        build_open_status_provider,
    )
except ImportError:
    from receipt_store import PxeQueue, ReceiptStore
    from server import (
        CommandOpenStatusProvider,
        CoordinatorProtocolError,
        CoordinatorRuntimeLease,
        CoordinatorSession,
        DEFAULT_OPEN_STATUS_TIMEOUT_SECONDS,
        JobContext,
        OpenStatus,
        BN254_FIELD_MODULUS,
        RECEIPT_V2_DOMAIN,
        RECEIPT_V2_DOMAIN_OFF,
        RECEIPT_V2_CLIENT_COSIG_OFF,
        RECEIPT_V2_ORIGIN_HASH_OFF,
        RECEIPT_V2_SIZE,
        SessionPhase,
        build_open_status_provider,
    )


class FakeTeeHelper:
    def __init__(self):
        self.calls = []

    def get_pubkey(self) -> str:
        self.calls.append(("get_pubkey",))
        return "11" * 64

    def begin_job(self, job_id_hex: str, client_pubkey_hex: str) -> str:
        self.calls.append(("begin_job", job_id_hex, client_pubkey_hex))
        return fake_receipt_hex(0xaa)

    def get_state(self) -> str:
        self.calls.append(("get_state",))
        return fake_receipt_hex(0xcc)

    def confirm_state(self, client_cosig_hex: str) -> None:
        self.calls.append(("confirm_state", client_cosig_hex))

    def close_job(self) -> str:
        self.calls.append(("close_job",))
        return fake_receipt_hex(0xdd)

    def attest(self, purpose: str, challenge_hex: str) -> str:
        self.calls.append(("attest", purpose, challenge_hex))
        return "ee" * 442


def fake_receipt_hex(fill: int) -> str:
    receipt = bytearray([fill] * RECEIPT_V2_SIZE)
    receipt[RECEIPT_V2_DOMAIN_OFF:RECEIPT_V2_ORIGIN_HASH_OFF] = RECEIPT_V2_DOMAIN
    return bytes(receipt).hex()


def make_receipt_hex(
    *,
    job_id: bytes,
    sequence: int,
    command_digest: bytes,
    sensor_digest: bytes,
    origin_hash: bytes,
    verdict: int = 0,
    post_fk_ok: bool = False,
) -> str:
    receipt = bytearray(RECEIPT_V2_SIZE)
    receipt[0:32] = job_id
    receipt[32:36] = sequence.to_bytes(4, "little")
    receipt[36:68] = b"\x51" * 32
    receipt[68:100] = command_digest
    receipt[100] = verdict
    receipt[101:133] = sensor_digest
    receipt[133] = 1 if post_fk_ok else 0
    receipt[134:142] = (123456).to_bytes(8, "little")
    receipt[RECEIPT_V2_DOMAIN_OFF:RECEIPT_V2_ORIGIN_HASH_OFF] = RECEIPT_V2_DOMAIN
    receipt[RECEIPT_V2_ORIGIN_HASH_OFF:RECEIPT_V2_ORIGIN_HASH_OFF + 32] = origin_hash
    receipt[206:270] = b"\x52" * 64
    return bytes(receipt).hex()


class FakeOpenStatusProvider:
    def __init__(self, is_open: bool = True):
        self.is_open = is_open
        self.calls: list[JobContext] = []

    def get_open_status(self, context: JobContext) -> OpenStatus:
        self.calls.append(context)
        detail = "fake-open" if self.is_open else "fake-closed"
        return OpenStatus(self.is_open, detail)


class CoordinatorSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        # These are handler/state-machine regression tests below the Task 21
        # authentication boundary. Dedicated test_auth_session.py tests the
        # real gate, scopes, counters, expiry, and replay behavior.
        self.authorization_patch = mock.patch.object(
            CoordinatorSession,
            "_authorize_request",
            autospec=True,
            return_value=None,
        )
        self.authorization_patch.start()
        self.tempdir = tempfile.TemporaryDirectory()
        root = Path(self.tempdir.name)
        self.receipt_store = ReceiptStore(root / "receipts")
        self.pxe_queue = PxeQueue(root / "pxe_queue.jsonl")
        self.tee = FakeTeeHelper()
        self.open_status = FakeOpenStatusProvider()
        self.session = CoordinatorSession(
            self.tee,
            self.receipt_store,
            self.pxe_queue,
            open_status_provider=self.open_status,
        )

        self.job_id = "ab" * 32
        self.client_pubkey = "cd" * 64
        self.channel_address = "0x" + "34" * 32
        self.signed_command = "ef" * 24
        self.client_cosig = "12" * 64
        receipt0_preconfirm = bytes.fromhex(fake_receipt_hex(0xaa))
        self.receipt0_preconfirm_hash = hashlib.sha256(receipt0_preconfirm).hexdigest()
        receipt0_final = bytearray(receipt0_preconfirm)
        receipt0_final[
            RECEIPT_V2_CLIENT_COSIG_OFF:RECEIPT_V2_CLIENT_COSIG_OFF + 64
        ] = bytes.fromhex(self.client_cosig)
        self.receipt0_hex = bytes(receipt0_final).hex()
        self.receipt0_hash = hashlib.sha256(receipt0_final).hexdigest()

    def tearDown(self) -> None:
        self.tempdir.cleanup()
        self.authorization_patch.stop()

    def _confirm_open(self, session: CoordinatorSession | None = None) -> dict:
        active = session or self.session
        response = active.handle_request({"command": "confirm_open_onchain"})
        self.assertTrue(response["ok"])
        self.assertEqual(response["state"], SessionPhase.JOB_ACTIVE.value)
        self.assertTrue(response["open_confirmed"])
        return response

    def test_begin_job_rejects_bad_job_id(self) -> None:
        with self.assertRaises(ValueError):
            self.session.handle_request(
                {
                    "command": "begin_job",
                    "job_id": "1234",
                    "client_pubkey": self.client_pubkey,
                    "channel_address": self.channel_address,
                }
            )

    def test_begin_job_does_not_require_open_status(self) -> None:
        self.open_status.is_open = False
        resp = self.session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
        })
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["state"], SessionPhase.RECEIPT0_PENDING.value)
        self.assertEqual(self.open_status.calls, [])

    def test_receipt0_confirm_does_not_require_open_status(self) -> None:
        self.open_status.is_open = False
        self.session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
        })
        resp = self.session.handle_request({
            "command": "confirm_state",
            "client_cosig": self.client_cosig,
        })
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["state"], SessionPhase.WAITING_FOR_OPEN.value)
        self.assertEqual(self.open_status.calls, [])

    def test_receipt0_confirm_caches_final_cosigned_hash(self) -> None:
        self.session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
        })
        self.assertEqual(
            self.session.receipt0_hash_hex,
            self.receipt0_preconfirm_hash,
        )

        resp = self.session.handle_request({
            "command": "confirm_state",
            "client_cosig": self.client_cosig,
        })

        self.assertTrue(resp["ok"])
        self.assertTrue(self.session.receipt0_confirmed)
        self.assertEqual(self.session.phase, SessionPhase.WAITING_FOR_OPEN)
        self.assertEqual(self.session.receipt0_hex, self.receipt0_hex)
        self.assertEqual(self.session.receipt0_hash_hex, self.receipt0_hash)

        receipt_path = self.receipt_store.path_for(self.job_id)
        confirm_event = json.loads(receipt_path.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(confirm_event["event"], "confirm_state")
        self.assertEqual(confirm_event["receipt"], self.receipt0_hex)
        self.assertEqual(confirm_event["receipt0_hash"], self.receipt0_hash)

    def test_receipt0_cosig_patch_requires_v2_domain_for_334_bytes(self) -> None:
        receipt = bytearray(b"\xaa" * RECEIPT_V2_SIZE)
        receipt[RECEIPT_V2_DOMAIN_OFF:RECEIPT_V2_ORIGIN_HASH_OFF] = RECEIPT_V2_DOMAIN

        patched = CoordinatorSession._receipt_with_client_cosig(
            receipt.hex(),
            self.client_cosig,
        )
        patched_bytes = bytes.fromhex(patched)

        self.assertEqual(
            patched_bytes[
                RECEIPT_V2_CLIENT_COSIG_OFF:RECEIPT_V2_CLIENT_COSIG_OFF + 64
            ],
            bytes.fromhex(self.client_cosig),
        )

        bad_domain = bytearray(receipt)
        bad_domain[RECEIPT_V2_DOMAIN_OFF] ^= 0x01
        with self.assertRaisesRegex(CoordinatorProtocolError, "domain mismatch"):
            CoordinatorSession._receipt_with_client_cosig(
                bad_domain.hex(),
                self.client_cosig,
            )

        with self.assertRaisesRegex(CoordinatorProtocolError, "receipt-v2 required"):
            CoordinatorSession._receipt_with_client_cosig(
                ("aa" * 270),
                self.client_cosig,
            )

    def test_confirm_open_onchain_requires_configured_open_provider(self) -> None:
        session = CoordinatorSession(
            self.tee,
            self.receipt_store,
            self.pxe_queue,
        )
        session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
            "channel_instance_hex": "1234",
        })
        session.handle_request({
            "command": "confirm_state",
            "client_cosig": self.client_cosig,
        })
        with self.assertRaisesRegex(
            CoordinatorProtocolError,
            "requires a configured OPEN status provider",
        ):
            session.handle_request({
                "command": "confirm_open_onchain",
            })

    def test_get_local_state_does_not_call_open_provider(self) -> None:
        self.open_status.is_open = False
        self.session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
        })
        self.session.handle_request({
            "command": "confirm_state",
            "client_cosig": self.client_cosig,
        })

        state = self.session.handle_request({"command": "get_local_state"})

        self.assertTrue(state["ok"])
        self.assertEqual(state["state"], SessionPhase.WAITING_FOR_OPEN.value)
        self.assertFalse(state["open_confirmed"])
        self.assertEqual(state["job_id"], self.job_id)
        self.assertEqual(state["receipt"], fake_receipt_hex(0xcc))
        self.assertEqual(self.open_status.calls, [])
        self.assertEqual(
            [call[0] for call in self.tee.calls],
            ["get_state", "begin_job", "get_state", "confirm_state", "get_state"],
        )

    def test_confirm_open_onchain_requires_open_status(self) -> None:
        self.open_status.is_open = False
        self.session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
        })
        self.session.handle_request({
            "command": "confirm_state",
            "client_cosig": self.client_cosig,
        })
        with self.assertRaises(CoordinatorProtocolError):
            self.session.handle_request({
                "command": "confirm_open_onchain",
            })
        self.assertEqual(
            [call[0] for call in self.tee.calls],
            ["get_state", "begin_job", "get_state", "confirm_state"],
        )
        self.assertEqual(self.session.phase, SessionPhase.WAITING_FOR_OPEN)

    def test_open_status_provider_exception_fails_closed_without_ta_call(self) -> None:
        class BrokenOpenStatusProvider:
            def get_open_status(self, context: JobContext) -> OpenStatus:
                del context
                raise TimeoutError("simulated timeout")

        session = CoordinatorSession(
            self.tee,
            self.receipt_store,
            self.pxe_queue,
            open_status_provider=BrokenOpenStatusProvider(),
        )
        session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
            "channel_instance_hex": "1234",
        })
        session.handle_request({
            "command": "confirm_state",
            "client_cosig": self.client_cosig,
        })
        with self.assertRaisesRegex(CoordinatorProtocolError, "could not read OPEN status"):
            session.handle_request({
                "command": "confirm_open_onchain",
            })
        self.assertEqual(
            [call[0] for call in self.tee.calls],
            ["get_state", "begin_job", "get_state", "confirm_state"],
        )
        self.assertEqual(session.phase, SessionPhase.WAITING_FOR_OPEN)

    def test_begin_job_requires_channel_address_when_open_gated(self) -> None:
        with self.assertRaises(CoordinatorProtocolError):
            self.session.handle_request({
                "command": "begin_job",
                "job_id": self.job_id,
                "client_pubkey": self.client_pubkey,
            })

    def test_command_open_status_provider_accepts_matching_json(self) -> None:
        status_script = self._write_status_script({
            "is_open": True,
            "status_label": "OPEN",
            "channel_address": self.channel_address,
            "latest_receipt_hash": receipt_hash_field_hex(self.receipt0_hash),
        })
        session = CoordinatorSession(
            self.tee,
            self.receipt_store,
            self.pxe_queue,
            open_status_provider=CommandOpenStatusProvider(
                [sys.executable, str(status_script)],
                node_url="http://example.invalid:8080",
                wallet_alias="cell-alias",
                workdir=self.tempdir.name,
                timeout_seconds=2.0,
            ),
        )
        session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
            "channel_instance_hex": "0x1234",
        })
        session.handle_request({
            "command": "confirm_state",
            "client_cosig": self.client_cosig,
        })

        open_resp = self._confirm_open(session)
        self.assertEqual(open_resp["open_confirmation"]["source_command"], "confirm_open_onchain")
        self.assertEqual(session.phase, SessionPhase.JOB_ACTIVE)

    def test_command_open_status_provider_rejects_mismatched_latest_hash(self) -> None:
        status_script = self._write_status_script({
            "is_open": True,
            "status_label": "OPEN",
            "channel_address": self.channel_address,
            "latest_receipt_hash": "00" * 32,
        })
        session = CoordinatorSession(
            self.tee,
            self.receipt_store,
            self.pxe_queue,
            open_status_provider=CommandOpenStatusProvider(
                [sys.executable, str(status_script)],
                node_url="http://example.invalid:8080",
                wallet_alias="cell-alias",
                workdir=self.tempdir.name,
                timeout_seconds=2.0,
            ),
        )
        session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
            "channel_instance_hex": "1234",
        })
        session.handle_request({
            "command": "confirm_state",
            "client_cosig": self.client_cosig,
        })

        with self.assertRaisesRegex(CoordinatorProtocolError, "latest_receipt_hash mismatch"):
            session.handle_request({
                "command": "confirm_open_onchain",
            })
        self.assertEqual(
            [call[0] for call in self.tee.calls],
            ["get_state", "begin_job", "get_state", "confirm_state"],
        )

    def test_command_open_status_provider_timeout_fails_closed(self) -> None:
        session = CoordinatorSession(
            self.tee,
            self.receipt_store,
            self.pxe_queue,
            open_status_provider=CommandOpenStatusProvider(
                [sys.executable, "-c", "import time; time.sleep(1)"],
                node_url="http://example.invalid:8080",
                wallet_alias="cell-alias",
                workdir=self.tempdir.name,
                timeout_seconds=0.01,
            ),
        )
        session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
            "channel_instance_hex": "1234",
        })
        session.handle_request({
            "command": "confirm_state",
            "client_cosig": self.client_cosig,
        })

        with self.assertRaisesRegex(CoordinatorProtocolError, "could not read OPEN status"):
            session.handle_request({
                "command": "confirm_open_onchain",
            })
        self.assertEqual(
            [call[0] for call in self.tee.calls],
            ["get_state", "begin_job", "get_state", "confirm_state"],
        )

    def test_direct_open_status_provider_default_timeout_is_install_contract(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            provider = build_open_status_provider(
                Namespace(
                    lab_bypass_open_status=False,
                    aztec_open_status_command=f"{sys.executable} -c pass",
                    aztec_open_status_script=None,
                    open_status_file=None,
                    aztec_node_url="http://example.invalid:8080",
                    aztec_wallet_alias="cell-alias",
                    aztec_open_status_workdir="/tmp/cell-runtime-state",
                    open_status_timeout=None,
                )
            )

        self.assertIsInstance(provider, CommandOpenStatusProvider)
        self.assertEqual(
            provider.timeout_seconds,
            DEFAULT_OPEN_STATUS_TIMEOUT_SECONDS,
        )
        self.assertEqual(DEFAULT_OPEN_STATUS_TIMEOUT_SECONDS, 45.0)

    def test_direct_open_status_provider_requires_explicit_node_url(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "requires --aztec-node-url or AZTEC_NODE_URL"):
                build_open_status_provider(
                    Namespace(
                        lab_bypass_open_status=False,
                        aztec_open_status_command=f"{sys.executable} -c pass",
                        aztec_open_status_script=None,
                        open_status_file=None,
                        aztec_node_url=None,
                        aztec_wallet_alias="cell-alias",
                        aztec_open_status_workdir="/tmp/cell-runtime-state",
                        open_status_timeout=None,
                    )
                )

    def test_direct_open_status_provider_requires_explicit_workdir(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(
                ValueError,
                "requires --aztec-open-status-workdir or COORDINATOR_AZTEC_OPEN_STATUS_WORKDIR",
            ):
                build_open_status_provider(
                    Namespace(
                        lab_bypass_open_status=False,
                        aztec_open_status_command=f"{sys.executable} -c pass",
                        aztec_open_status_script=None,
                        open_status_file=None,
                        aztec_node_url="http://example.invalid:8080",
                        aztec_wallet_alias="cell-alias",
                        aztec_open_status_workdir=None,
                        open_status_timeout=None,
                    )
                )

    def test_command_open_status_provider_passes_runtime_workdir_env(self) -> None:
        status_script = Path(self.tempdir.name) / "status_provider_env.py"
        status_script.write_text(
            "import json, os\n"
            "assert os.environ['AZTEC_TSX_WORKDIR'] == os.environ['EXPECTED_WORKDIR']\n"
            "print(json.dumps({\n"
            "  'is_open': True,\n"
            "  'status_label': 'OPEN',\n"
            f"  'channel_address': {self.channel_address!r},\n"
            f"  'latest_receipt_hash': {receipt_hash_field_hex(self.receipt0_hash)!r},\n"
            "}))\n",
            encoding="utf-8",
        )
        workdir = str(Path(self.tempdir.name) / "run" / "aztec_runtime_state")
        session = CoordinatorSession(
            self.tee,
            self.receipt_store,
            self.pxe_queue,
            open_status_provider=CommandOpenStatusProvider(
                [sys.executable, str(status_script)],
                node_url="http://example.invalid:8080",
                wallet_alias="cell-alias",
                workdir=workdir,
                timeout_seconds=2.0,
            ),
        )
        session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
            "channel_instance_hex": "0x1234",
        })
        session.handle_request({
            "command": "confirm_state",
            "client_cosig": self.client_cosig,
        })

        with mock.patch.dict(os.environ, {"EXPECTED_WORKDIR": workdir}):
            open_resp = self._confirm_open(session)
        self.assertTrue(open_resp["ok"])

    def test_command_open_status_provider_requires_channel_instance_hex(self) -> None:
        status_script = self._write_status_script({
            "is_open": True,
            "status_label": "OPEN",
            "channel_address": self.channel_address,
            "latest_receipt_hash": receipt_hash_field_hex(self.receipt0_hash),
        })
        session = CoordinatorSession(
            self.tee,
            self.receipt_store,
            self.pxe_queue,
            open_status_provider=CommandOpenStatusProvider(
                [sys.executable, str(status_script)],
                node_url="http://example.invalid:8080",
                wallet_alias="cell-alias",
                workdir=self.tempdir.name,
                timeout_seconds=2.0,
            ),
        )
        session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
        })
        session.handle_request({
            "command": "confirm_state",
            "client_cosig": self.client_cosig,
        })

        with self.assertRaisesRegex(CoordinatorProtocolError, "requires channel_instance_hex"):
            session.handle_request({
                "command": "confirm_open_onchain",
            })
        self.assertEqual(
            [call[0] for call in self.tee.calls],
            ["get_state", "begin_job", "get_state", "confirm_state"],
        )

    def test_shared_runtime_lease_blocks_second_session_attestation(self) -> None:
        lease = CoordinatorRuntimeLease()
        tee_a = FakeTeeHelper()
        tee_b = FakeTeeHelper()
        session_a = CoordinatorSession(
            tee_a,
            self.receipt_store,
            self.pxe_queue,
            open_status_provider=self.open_status,
            runtime_lease=lease,
        )
        session_b = CoordinatorSession(
            tee_b,
            self.receipt_store,
            self.pxe_queue,
            open_status_provider=self.open_status,
            runtime_lease=lease,
        )

        session_a.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
        })

        with self.assertRaisesRegex(CoordinatorProtocolError, "another coordinator session"):
            session_b.handle_request({
                "command": "attest",
                "purpose": "opening",
                "challenge": "ff" * 32,
            })
        self.assertEqual(tee_b.calls, [])

    def test_shared_runtime_lease_releases_after_close(self) -> None:
        lease = CoordinatorRuntimeLease()
        session_a = CoordinatorSession(
            self.tee,
            self.receipt_store,
            self.pxe_queue,
            open_status_provider=self.open_status,
            runtime_lease=lease,
        )
        tee_b = FakeTeeHelper()
        session_b = CoordinatorSession(
            tee_b,
            self.receipt_store,
            self.pxe_queue,
            open_status_provider=self.open_status,
            runtime_lease=lease,
        )

        session_a.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
        })
        session_a.handle_request({"command": "confirm_state", "client_cosig": self.client_cosig})
        self._confirm_open(session_a)
        session_a.handle_request({"command": "close_job"})

        resp = session_b.handle_request({
            "command": "attest",
            "purpose": "opening",
            "challenge": "ff" * 32,
        })
        self.assertTrue(resp["ok"])

    def test_attest_in_idle_succeeds(self) -> None:
        challenge = "ff" * 32
        resp = self.session.handle_request({
            "command": "attest",
            "purpose": "registration",
            "challenge": challenge,
        })
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["state"], SessionPhase.IDLE.value)
        self.assertIn("evidence", resp)
        self.assertEqual(len(resp["evidence"]), 442 * 2)  # hex
        self.assertEqual(resp["purpose"], "registration")
        self.assertEqual(resp["challenge"], challenge)
        self.assertEqual(self.tee.calls[-1], ("attest", "registration", challenge))

    def test_attest_caches_evidence(self) -> None:
        challenge = "ff" * 32
        self.session.handle_request({
            "command": "attest",
            "purpose": "opening",
            "challenge": challenge,
        })
        self.assertEqual(self.session.attest_evidence_hex, "ee" * 442)
        self.assertEqual(self.session.attest_purpose, "opening")
        self.assertEqual(self.session.attest_challenge_hex, challenge)

    def test_attest_during_active_job_rejected(self) -> None:
        self.session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
        })
        with self.assertRaises(CoordinatorProtocolError):
            self.session.handle_request({
                "command": "attest",
                "purpose": "opening",
                "challenge": "ff" * 32,
            })

    def test_attest_then_begin_job_works(self) -> None:
        resp = self.session.handle_request({
            "command": "attest",
            "purpose": "opening",
            "challenge": "ff" * 32,
        })
        self.assertTrue(resp["ok"])

        resp = self.session.handle_request({
            "command": "begin_job",
            "job_id": self.job_id,
            "client_pubkey": self.client_pubkey,
            "channel_address": self.channel_address,
        })
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["state"], SessionPhase.RECEIPT0_PENDING.value)


    def _write_status_script(self, payload: dict[str, object]) -> Path:
        path = Path(self.tempdir.name) / f"status_provider_{len(payload)}.py"
        path.write_text(
            "import json\n"
            f"print(json.dumps({payload!r}))\n",
            encoding="utf-8",
        )
        return path


def receipt_hash_field_hex(receipt_hash_hex: str) -> str:
    return f"{int(receipt_hash_hex, 16) % BN254_FIELD_MODULUS:064x}"


if __name__ == "__main__":
    unittest.main()

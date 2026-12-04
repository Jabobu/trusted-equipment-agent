"""Exercise relay restart boundaries with an in-process TA and synthetic controller evidence."""
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta
from hashlib import sha256
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import stat
import sys
import tempfile
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "py"))
import lab_relay
import step1_proof_of_life as hw
import visual_ros2_server as visual
import window_preview as wp
from protocol.prc.lease import parse_agreement


# A 1x1 grayscale baseline JPEG with quantization and Huffman tables.
JPEG = bytes.fromhex(
    "ffd8ffe000104a46494600010100000100010000ffdb004300080606070605080707070909080a0c14"
    "0d0c0b0b0c1912130f141d1a1f1e1d1a1c1c20242e2720222c231c1c2837292c30313434341f2739"
    "3d38323c2e333432ffc0000b080001000101011100ffc400140001000000000000000000000000000000"
    "00ffc40014100100000000000000000000000000000000ffda0008010100003f003fffd9"
)


class FakeTA:
    def __init__(self, db):
        self.db = db
        self.sk, self.pub = hw.cp.generate_keypair()
        self.att_key, att_pub = hw.cp.generate_keypair()
        xy = att_pub.to_string()
        self.profile = dict(hw.HARDWARE_PROFILE, receipt_public_key=self.pub.to_string().hex(),
                            attestation_public_key=xy.hex(),
                            attestation_key_id=sha256(b"MFG_ATTESTATION_KEY_V1" + bytes.fromhex("00020040") + xy).hexdigest(),
                            commissioning_reference=dict(hw.HARDWARE_PROFILE["commissioning_reference"],
                                preserved_receipt_xy_sha256=sha256(self.pub.to_string()).hexdigest()))
        self.ta = {"state": "idle"}
        self.confirmed = []
        self.calls = []
        self.corrupt = None

    def close(self):
        pass

    def receipt(self, seq, command, report):
        latest = self.confirmed[-1] if seq else None
        digest = hw.cp.receipt_v2_full_hash
        receipt = hw.cp.ReceiptV2(self.job, seq, digest(latest) if latest else bytes(32), command, 0,
                                  report, False, seq, digest(self.confirmed[0]) if seq else bytes(32),
                                  bytes(64), bytes(64))
        receipt.jetson_sig = hw.cp.normalize_low_s(self.sk.sign_digest(hw.cp.receipt_v2_signable_hash(receipt)))
        self.current = receipt
        self.ta = dict(state="active", sequence=seq, pending=bool(seq), job_id=self.job.hex(), receipt=receipt.to_hex())
        return receipt.to_hex()

    def call(self, req):
        op = req["op"]
        self.calls.append(op)
        if op == "status":
            return {"ta": self.ta}
        if op == "attest":
            self.challenge = bytes.fromhex(req["challenge_hex"])
            p = self.profile
            body = (b"MFG_PLATFORM_ATTESTATION_V1" + bytes.fromhex("000100000134030000") + self.challenge +
                    b"".join(bytes.fromhex(p[k]) for k in ("device_id", "attestation_key_id", "receipt_public_key", "ta_uuid")) +
                    b"".join(bytes.fromhex(p["measurements"][k]) for k in
                             ("ta_shdr_measurement", "ta_runtime_measurement", "tee_runtime_measurement")))
            sig = hw.cp.normalize_low_s(self.att_key.sign_digest(sha256(body).digest()))
            return {"evidence_hex": (body + bytes.fromhex("00020040" + p["attestation_public_key"] + "0040") + sig).hex()}
        if op == "begin_job":
            saved = json.loads(self.db.execute("SELECT data FROM recovery").fetchone()[0])
            assert saved["customer_priv_hex"] and saved["pending_command"]["move"] == "A"
            assert saved["signed_agreement_hex"] == req["signed_agreement_hex"]
            agreement = bytes.fromhex(req["signed_agreement_hex"])[:-64]
            terms = parse_agreement(agreement)
            self.job, self.customer = terms["job_id"], terms["customer_xy"]
            return {"receipt0_hex": self.receipt(0, hw.cp.sha256(self.job + self.customer), hw.cp.sha256(agreement))}
        if op == "begin_run":
            return {"run_nonce_hex": "11" * 16}
        if op == "dispatch":
            seq = 1 + req["operation_index"]
            command, report = bytes([seq]), bytes([seq + 1])
            receipt = self.receipt(seq, hw.cp.sha256(command if self.corrupt != "command" else b"wrong"),
                                   hw.cp.sha256(report if self.corrupt != "report" else b"wrong"))
            return {"result": dict(status="AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE", receipt=receipt,
                                   command=command.hex(), report=report.hex(), hello="00", binding=req["binding_hex"])}
        if op == "confirm":
            self.current.client_cosig = bytes.fromhex(req["client_cosig_hex"])
            assert hw.cp.verify_client_cosig_v2(self.current, self.customer)
            self.confirmed.append(self.current)
            self.ta.update(receipt=self.current.to_hex(), pending=False)
            return {"ta": self.ta}
        if op == "close_job":
            terminal = self.receipt(len(self.confirmed), bytes(32), bytes(32))
            self.ta.update(state="idle", pending=False)
            return {"ta": self.ta, "terminal_receipt_hex": terminal}
        raise AssertionError(op)


class SponsorPaymentTest(unittest.TestCase):
    @patch.dict(os.environ, PAY_TO="seller", FEE_PAYER="sponsor", PRICE_MICRO_CCD="10000")
    def test_receipt_memo_binds_ticket_job_and_scope_on_both_proxy_paths(self):
        fields = dict(v=1, kind="robot_session", network=lab_relay.NETWORK, origin="https://lab.test",
                      robot_id="cell-1", session_id="bb" * 32, job_id="aa" * 32, scope_mask=3,
                      hold_expires_at=12345, amount="10000", asset="CCD", pay_to="seller", fee_payer="sponsor")
        cmd = dict(payment_mode="sponsor_first", prepare_ticket="test-ticket-123456789",
                   transaction="cc" * 32, payer="buyer", session_id=fields["session_id"],
                   job_id=fields["job_id"], scope_mask=3, fields=fields)
        # Fixed vector from the canonical JavaScript receipt.
        memo = "d81858487846" + b"x402r:22827a0f3a28c4afbc49bed9ce780f485d5d8e27a78eb196dcfffdc271867dce".hex()
        status = dict(status="finalized", outcome="success", transactionHash=cmd["transaction"],
                      sender="buyer", to="seller", amount="10000", sponsor={"sponsor": "sponsor"})
        for fallback in (False, True):
            def responses(value):
                if fallback:
                    row = dict(transactionHash=cmd["transaction"], details=dict(type="transferWithMemo", memo=value))
                    return [status, {"transactions": [row]}]
                return [dict(status, memo=value)]

            for wire in (memo, memo.upper()):
                with self.subTest(fallback=fallback, wire=wire), patch.object(lab_relay, "request_json", side_effect=responses(wire)):
                    lab_relay.verify_payment(cmd, fields["origin"], "cell-1", archived_v1=True)
            for change, wire in [({"prepare_ticket": "another-valid-ticket"}, memo), ({"prepare_ticket": "?"}, memo),
                                 ({"job_id": "dd" * 32}, memo), ({"scope_mask": 1}, memo), ({}, "004c" + memo)]:
                with self.subTest(change=change, fallback=fallback), self.assertRaises(ValueError):
                    altered = dict(cmd, **change)
                    altered["fields"] = {**fields, **{k: v for k, v in change.items() if k in fields}}
                    with patch.object(lab_relay, "request_json", side_effect=responses(wire)):
                        lab_relay.verify_payment(altered, fields["origin"], "cell-1", archived_v1=True)


class RelayTest(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        folder = self.folder = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (folder / "public").mkdir()
        (folder / "public/runtime-normal.json").write_text("{}")
        self.site = {"workstation": {"root": str(folder)}, "controller": {"scene_checkout": "", "policy_fingerprint": ""}}
        self.db = self.stack.enter_context(lab_relay.recovery_db(folder))
        self.ta = FakeTA(self.db)
        protocol = Mock()
        protocol.encode.return_value = b"binding"
        scene = Mock()
        scene.read_configuration.return_value = ({}, {})
        policy = dict(descriptor=dict(static_bindings=[[{}, {}]], static_commands=[b"A", b"B"],
                                      ta_command_public_der=b"", controller_evidence_public_der=b""))
        for name, value in dict(pinned_scene=None, trusted_identity_pins={},
                                modules=(protocol, None, None, scene, None, Mock()), load_der_public_key=None,
                                require_lease_policy=(policy, "ef" * 32),
                                verify_leased_pair=({"evidence_validation": "VALID", "motion_verdict": "CONFORMANT"},
                                                    None, {"terminal_state": "COMPLETE", "partial": False})).items():
            self.stack.enter_context(patch.object(hw, name, return_value=value))
        self.stack.enter_context(patch.object(hw, "HARDWARE_PROFILE", self.ta.profile))
        profile_hash = sha256(json.dumps(self.ta.profile, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.stack.enter_context(patch.object(hw, "PROFILE_HASH", profile_hash))
        self.stack.enter_context(patch.object(lab_relay.ControllerGroup, "identify", return_value=[123, "start", "boot"]))
        self.stack.enter_context(patch.object(hw, "_stop_controller"))
        self.lab = self.restart()
        self.attest_cmd = dict(command_id="pre", type="attest", session_id="s", job_id="aa" * 32,
                               opening_challenge="55" * 32, hardware_profile_sha256=profile_hash)
        self.lab.execute(self.attest_cmd)
        result = self.lab.state["unsent_results"][0]
        self.cmd = dict(command_id="a", type="open_and_move", move="A", job_id="aa" * 32, scope_mask=3, session_id="s",
                        opening_attestation_hex=result["opening_attestation_hex"],
                        fields=dict(v=2, hardware_profile_sha256=profile_hash, opening_challenge="55" * 32,
                                    opening_attestation_hash=result["opening_attestation_hash"]))
        with patch.object(lab_relay, "request_json", return_value={"ok": True}):
            self.lab.deliver("https://worker.test", "token")

    def restart(self):
        lab = lab_relay.Lab(self.site, self.folder, self.db)
        lab.relay = self.ta
        lab.state.update(controller=[123, "start", "boot"], relay_tag=os.urandom(8).hex())
        lab.controller = lab_relay.ControllerGroup(lab.state["controller"])
        lab.reconcile()
        return lab

    def test_consumed_challenge_and_unavailable_status_do_not_fault_or_hold_a_lease(self):
        lab = self.restart()
        with patch.object(lab, "inspect", side_effect=OSError("transport disconnected")) as status:
            lab.execute(dict(self.attest_cmd, session_id="another", command_id="reused"))
            status.assert_not_called()
            lab.execute(dict(self.attest_cmd, session_id="offline", command_id="offline", opening_challenge="ab" * 32))
            status.assert_called_once()
        for result in lab.state["unsent_results"]:
            self.assertIn("attestation_error", result)
            self.assertNotIn("opening_attestation_hex", result)
        self.assertFalse(lab.fault)
        self.assertIsNone(lab.lease)
        self.assertEqual(self.ta.calls.count("attest"), 1)
        lab.execute(self.cmd)
        self.assertEqual(self.ta.calls.count("begin_job"), 1)

    def test_poll_restarts_idle_controller_before_dispatching_paid_open(self):
        self.lab.controller = None
        def start():
            self.lab.relay = self.ta
            self.lab.controller = lab_relay.ControllerGroup([456, "replacement", "boot"])
            self.lab.state.update(controller=[456, "replacement", "boot"], relay_tag="new")
        def poll(url, body, token):
            self.assertEqual(body["controller_ready"], body["ta_state"] == "idle")
            return {"command": self.cmd if body["controller_ready"] else None, "next_poll_ms": 1}
        with (patch.object(self.lab, "start", side_effect=start) as restart,
              patch.object(lab_relay.ControllerGroup, "identify", return_value=[456, "replacement", "boot"]),
              patch.object(lab_relay, "verify_payment"), patch.object(lab_relay, "request_json", side_effect=poll),
              patch.object(lab_relay.time, "sleep", side_effect=KeyboardInterrupt)):
            with self.assertRaises(KeyboardInterrupt):
                lab_relay.serve(self.lab, "https://worker.test", "cell-1", "test")
        restart.assert_called_once()
        result = self.lab.state["unsent_results"][0]
        self.assertEqual(result["bundle"]["prepayment_attestation_hex"], self.cmd["opening_attestation_hex"])
        self.assertEqual(self.ta.calls.count("attest"), 2)
        self.assertEqual(self.ta.calls.count("begin_job"), 1)

    def test_opening_receipt_with_invalid_origin_or_verdict_never_reaches_confirmation(self):
        original = self.ta.receipt
        def incorrect(*args):
            original(*args)
            self.ta.current.origin_hash = bytes([1]) * 32
            self.ta.current.jetson_sig = hw.cp.normalize_low_s(self.ta.sk.sign_digest(hw.cp.receipt_v2_signable_hash(self.ta.current)))
            return self.ta.current.to_hex()
        with patch.object(self.ta, "receipt", side_effect=incorrect), self.assertRaises(RuntimeError):
            self.lab.execute(self.cmd)
        self.assertNotIn("confirm", self.ta.calls)

    def test_python_opening_verifier_rejects_invalid_encoding_signature_and_all_profile_mismatches(self):
        raw = self.cmd["opening_attestation_hex"]
        challenge = self.attest_cmd["opening_challenge"]
        sig_s = int(raw[-64:], 16)
        for evidence in (raw.upper(), raw[:-2], raw + "00", raw[:-64] + format(hw.pa.NIST256p.order - sig_s, "064x"),
                         raw[:66] + "02" + raw[68:], raw[:200] + "00" * 32 + raw[264:]):
            with self.assertRaises(ValueError):
                hw.verify_opening(evidence, challenge)
        for key in ("device_id", "attestation_key_id", "attestation_public_key", "receipt_public_key", "ta_uuid",
                    *self.ta.profile["measurements"]):
            profile = json.loads(json.dumps(self.ta.profile))
            target = profile if key in profile else profile["measurements"]
            target[key] = "0" * len(target[key])
            with patch.object(hw, "HARDWARE_PROFILE", profile), self.assertRaises(ValueError):
                hw.verify_opening(raw, challenge)

    def test_single_idle_attestation_reused_for_dispatch(self):
        self.lab.execute(self.attest_cmd)
        self.assertNotIn("job_id", self.lab.state)
        self.assertEqual(self.ta.calls.count("attest"), 1)
        self.lab.execute(self.cmd)
        self.assertEqual(self.ta.calls.count("attest"), 1)
        self.assertEqual(self.lab.lease.bundle()["platform_attestation_evidence_hex"], self.cmd["opening_attestation_hex"])

    @patch.dict(os.environ, RENTAL_HOLD_KEY="a5" * 32, PAY_TO="seller", FEE_PAYER="sponsor", SERVER_URL="https://lab.test")
    def test_private_hold_commitment_is_issued_once_for_the_attested_session(self):
        now = lab_relay.time.time_ns() // 1_000_000
        self.lab.hold_key = os.environ["RENTAL_HOLD_KEY"]
        cmd = dict(self.attest_cmd, command_id="private", session_id="aa" * 32, opening_challenge="77" * 32,
                   require_hold_proof=True, hold_expires_at=now + 110000, scope_mask=1)
        self.lab.execute(cmd)
        result = json.loads(self.db.execute("SELECT result FROM commands WHERE id='private'").fetchone()[0])
        self.assertEqual(result["hold_mac"], lab_relay.rental_hold_mac(cmd, result["opening_attestation_hash"], "cell-1", self.lab.hold_key))
        changed = dict(cmd, command_id="changed", scope_mask=3)
        self.lab.execute(changed)
        self.assertNotIn("hold_mac", self.lab.state["unsent_results"][-1])
        for update in [dict(scope_mask=2), dict(hold_expires_at=now), dict(hold_expires_at=now + 200000)]:
            with self.subTest(update=update), self.assertRaises(ValueError):
                lab_relay.rental_hold_mac(dict(cmd, **update), result["opening_attestation_hash"], "cell-1", self.lab.hold_key)

    def test_restart_reattests_before_begin_job_and_preserves_opening(self):
        lab = self.restart()
        lab.execute(self.cmd)
        bundle = lab.lease.bundle()
        self.assertEqual(bundle["prepayment_attestation_hex"], self.cmd["opening_attestation_hex"])
        self.assertEqual(bundle["prepayment_challenge_hex"], self.cmd["fields"]["opening_challenge"])
        self.assertNotEqual(bundle["platform_attestation_evidence_hex"], bundle["prepayment_attestation_hex"])
        self.assertEqual(self.ta.calls.count("attest"), 2)
        self.assertLess(max(i for i, op in enumerate(self.ta.calls) if op == "attest"), self.ta.calls.index("begin_job"))

    def test_second_command_id_or_active_lease_cannot_obtain_another_attestation(self):
        self.lab.execute(dict(self.attest_cmd, command_id="duplicate"))
        self.lab.execute(self.cmd)
        self.lab.execute(dict(self.attest_cmd, command_id="another", session_id="other"))
        self.assertEqual(self.ta.calls.count("attest"), 1)
        for command_id in ("duplicate", "another"):
            result = json.loads(self.db.execute("SELECT result FROM commands WHERE id=?", (command_id,)).fetchone()[0])
            self.assertNotIn("opening_attestation_hex", result)
            self.assertIn("attestation_error", result)

    def test_controller_replacement_triggers_new_challenge_with_stable_relay_tag(self):
        self.lab.state["controller"] = [124, "new", "boot"]
        self.lab.controller = lab_relay.ControllerGroup(self.lab.state["controller"])
        with patch.object(lab_relay.ControllerGroup, "identify", return_value=self.lab.state["controller"]):
            self.lab.execute(self.cmd)
        self.assertEqual(self.ta.calls.count("attest"), 2)
        self.assertNotEqual(self.ta.challenge.hex(), self.cmd["fields"]["opening_challenge"])

    def test_cache_loss_and_hardware_mismatch_prevent_begin_job(self):
        self.db.execute("DELETE FROM prepayment_attestations")
        self.ta.profile = dict(self.ta.profile, device_id="00" * 32)
        with self.assertRaisesRegex(ValueError, "profile mismatch"):
            self.lab.execute(self.cmd)
        self.assertNotIn("begin_job", self.ta.calls)

    def test_restart_move_b_and_close_with_durable_result_before_replacement(self):
        self.lab.execute(self.cmd)
        self.assertEqual(stat.S_IMODE((self.folder / "commands.sqlite").stat().st_mode), 0o600)
        key = self.lab.state["customer_priv_hex"]
        self.lab.stop()
        lab = self.restart()
        self.assertEqual(lab.lease.customer_priv.private_numbers().private_value, int(key, 16))
        with patch.object(lab_relay, "request_json", return_value={"ok": True}):
            lab.deliver("https://worker.test", "token")
        lab.execute(dict(self.cmd, command_id="b", type="move", move="B"))
        with patch.object(lab_relay, "request_json", return_value={"ok": True}):
            lab.deliver("https://worker.test", "token")
        lab.execute(dict(self.cmd, command_id="c", type="close", move=None))
        # Simulation of process death after persisting the terminal, before POST.
        lab = lab_relay.Lab(self.site, self.folder, self.db)
        with patch.object(lab_relay, "request_json", side_effect=OSError):
            with self.assertRaises(OSError):
                lab.deliver("https://worker.test", "token")
        self.assertTrue(lab.state["unsent_results"])
        with patch.object(lab_relay, "request_json", return_value={"ok": True}) as post:
            lab.deliver("https://worker.test", "token")
        url, result, _ = post.call_args.args
        self.assertTrue(url.endswith("/result"))
        self.assertEqual(result["ta_state"], "idle")
        self.assertEqual(result["bundle"]["terminal_receipt"], self.ta.ta["receipt"])
        self.assertEqual(len(result["bundle"]["receipts"]), 3)
        self.assertEqual(self.ta.calls.count("dispatch"), 2)

    def tampering(self, field):
        self.ta.corrupt = field
        with patch.object(hw, "_cosign_v2_with_cryptography", wraps=hw._cosign_v2_with_cryptography) as sign:
            with self.assertRaisesRegex(RuntimeError, "Receipt differs"):
                self.lab.execute(self.cmd)
            self.assertEqual(sign.call_count, 1)  # Receipt 0 only.
        self.assertEqual(self.ta.calls.count("confirm"), 1)
        with self.assertRaisesRegex(RuntimeError, "Uncertain TA"):
            self.restart()
        self.assertEqual(self.ta.calls.count("dispatch"), 1)

    def test_tampered_command_before_cosign(self):
        self.tampering("command")

    def test_tampered_report_before_cosign(self):
        self.tampering("report")

    def test_lost_confirmation_and_close_replies_use_ta_readback(self):
        # Lose the response after the TA has actually committed each transition.
        original = self.ta.call

        def lose_confirm(req):
            reply = original(req)
            if req["op"] == "confirm" and len(self.ta.confirmed) == 2:
                raise TimeoutError
            return reply

        with patch.object(self.ta, "call", side_effect=lose_confirm):
            with self.assertRaises(TimeoutError):
                self.lab.execute(self.cmd)
        lab = self.restart()
        self.assertEqual(len(lab.state["unsent_results"]), 1)
        self.assertIsNone(lab.state["pending_command"])
        self.assertEqual(self.ta.calls.count("dispatch"), 1)
        with patch.object(lab_relay, "request_json", return_value={"ok": True}):
            lab.deliver("https://worker.test", "token")

        def lose_close(req):
            reply = original(req)
            if req["op"] == "close_job":
                raise TimeoutError
            return reply

        with patch.object(self.ta, "call", side_effect=lose_close):
            with self.assertRaises(TimeoutError):
                lab.execute(dict(self.cmd, command_id="c", type="close", move=None))
        lab = self.restart()
        self.assertEqual(self.ta.calls.count("close_job"), 1)
        self.assertEqual(lab.state["unsent_results"][0]["bundle"]["terminal_receipt"], self.ta.ta["receipt"])

    def test_interrupt_before_controller_ready_cleans_owned_group(self):
        site = {**self.site, "controller": {**self.site["controller"], "isaac_python": "python",
                                           "prc_ros_prefix": "ros"}, "ros_link": {"ros_domain_id": 1}}
        with (patch.object(hw.subprocess, "run", return_value=SimpleNamespace(stdout="")),
              patch.object(hw.subprocess, "Popen") as start, patch.object(hw, "_stop_controller") as stop,
              patch.object(hw.Path, "read_text", side_effect=KeyboardInterrupt)):
            with self.assertRaises(KeyboardInterrupt):
                hw._start_controller(site, self.folder)
            stop.assert_called_once_with(start.return_value)

    def test_partial_ssh_frame_times_out(self):
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, write_fd)
        with os.fdopen(read_fd, "rb", buffering=0) as stream:
            client = hw.JetsonRelayClient.__new__(hw.JetsonRelayClient)
            client.proc = SimpleNamespace(stdout=stream)
            os.write(write_fd, b'{"ok":')
            with self.assertRaises(TimeoutError):
                client._read_reply(0.03)

    def test_snapshot_sync_and_restart(self):
        path = self.folder / "latest.jpg"
        endpoint = "https://worker.test/internal/robots/cell-1"
        self.lab.state["snapshot_file"] = str(path)
        self.lab.checkpoint()
        def saved():
            with self.lab.db_lock:
                return self.db.execute("SELECT digest FROM snapshot_upload WHERE endpoint=?", (endpoint,)).fetchone()

        with (patch.object(lab_relay.urllib.request, "build_opener") as build,
              patch.object(sys, "stderr", new_callable=StringIO) as log):
            uploader = self.lab.start_uploader(endpoint, "token")
            self.addCleanup(uploader.close)
            self.lab.sync_snapshot()  # Setup capture pending.
            for invalid in (b"\xff\xd8\xff\xd9", JPEG[:-1], JPEG.replace(b"\xff\xc0\x00\x0b", b"\xff\xc0\xff\xff"),
                            JPEG.replace(b"\x08\x00\x01\x00\x01", b"\x08\x00\x00\x00\x01"),
                            JPEG.replace(b"\xff\xda", b"\xff\xfe"), JPEG + bytes(256 * 1024)):
                path.write_bytes(invalid)
                self.lab.sync_snapshot()
                self.assertIn("ValueError", log.getvalue())
                self.assertFalse(self.lab.fault)
            build.assert_not_called()
            path.write_bytes(JPEG)
            retrying, release = Event(), Event()
            def slow_put(*args, **kwargs):
                if build.return_value.open.call_count == 1:
                    raise TimeoutError("Bearer secret")
                retrying.set()
                self.assertTrue(release.wait(2))
                return build.return_value.open.return_value
            build.return_value.open.side_effect = slow_put
            self.lab.sync_snapshot()
            try:
                self.assertTrue(retrying.wait(5))
                self.assertIn("TimeoutError", log.getvalue())
                self.assertNotIn("secret", log.getvalue())
                self.assertIsNone(saved())
                self.assertFalse(self.lab.fault)
                self.lab.sync_snapshot()
            finally:
                release.set()
            uploader.close()
            self.assertEqual(saved(), (sha256(JPEG).hexdigest(),))
            self.assertEqual(build.return_value.open.call_count, 2)
            seq = int(build.return_value.open.call_args.args[0].get_header("X-snapshot-seq"))
            self.assertEqual(self.db.execute("SELECT seq FROM snapshot_sequence").fetchone(), (seq,))
            self.lab = self.restart()
            uploader = self.lab.start_uploader(endpoint, "token")
            self.addCleanup(uploader.close)
            self.lab.sync_snapshot()
            updated = JPEG[:2] + bytes.fromhex("fffe000361") + JPEG[2:]
            path.write_bytes(updated)
            with patch.object(lab_relay.time, "time", return_value=1):
                self.lab.sync_snapshot()
                uploader.close()
            self.assertEqual(int(build.return_value.open.call_args.args[0].get_header("X-snapshot-seq")), seq + 1)
            self.assertEqual(build.return_value.open.call_count, 3)
            self.assertEqual(build.return_value.open.call_args.args[0].data, updated)
            self.assertEqual(saved(), (sha256(updated).hexdigest(),))

    def test_preview_priority_and_single_flight(self):
        path = self.folder / "latest.jpg"
        started, release, newest = Event(), Event(), Event()
        uploaded, metadata = [], []
        def put(url, frame, token, *, seq, kind):
            uploaded.append(frame)
            metadata.append((seq, kind))
            if frame == b"first":
                started.set()
                self.assertTrue(release.wait(2))
            if frame == b"newest":
                newest.set()

        with patch.object(lab_relay, "put_snapshot", side_effect=put):
            uploader = self.lab.start_uploader("endpoint", "token")
            try:
                uploader.start_preview()
                uploader.submit_preview(b"first")
                self.assertTrue(started.wait(2))
                uploader.submit_preview(b"stale")
                uploader.submit_preview(b"newest")
                release.set()
                self.assertTrue(newest.wait(2))

                started.clear()
                release.clear()
                uploader.submit_preview(b"first")
                self.assertTrue(started.wait(2))
                uploader.submit_preview(b"queued")
                uploader.stop_preview()
                uploader.submit_preview(b"after stop")
                self.assertIsNone(uploader.preview)
                # Starting a new interval must not revive the previous slot.
                uploader.start_preview()
                path.write_bytes(JPEG)
                uploader.submit_preview(b"superseded")
                uploader.sync_checked(path)
                uploader.submit_preview(b"late")
                updated = JPEG[:2] + bytes.fromhex("fffe000361") + JPEG[2:]
                path.write_bytes(updated)
                uploader.sync_checked(path)
                self.assertEqual(uploader.pending_checked, (sha256(updated).hexdigest(), updated))
                self.assertEqual(uploaded, [b"first", b"newest", b"first"])
            finally:
                release.set()
                uploader.close()
        self.assertEqual(uploaded, [b"first", b"newest", b"first", updated])
        seqs, kinds = zip(*metadata)
        self.assertEqual(list(seqs), sorted(set(seqs)))
        self.assertEqual(kinds, ("preview", "preview", "preview", "checked"))
        self.assertEqual(uploader.last_checked_digest, sha256(updated).hexdigest())

    def test_stop_preview_clears_slot_and_restores_identical_checked_image(self):
        path = self.folder / "latest.jpg"
        path.write_bytes(JPEG)
        digest = sha256(JPEG).hexdigest()
        self.db.execute("INSERT INTO snapshot_upload VALUES (?, ?)", ("endpoint", digest))
        self.db.commit()
        started, release = Event(), Event()
        def put(url, frame, token, *, seq, kind):
            if frame == b"first":
                started.set()
                self.assertTrue(release.wait(2))
                raise TimeoutError("preview response lost")
        with patch.object(lab_relay, "put_snapshot", side_effect=put) as puts:
            uploader = self.lab.start_uploader("endpoint", "token")
            try:
                uploader.start_preview()
                uploader.submit_preview(b"first")
                self.assertTrue(started.wait(2))
                self.assertIsNone(self.db.execute("SELECT digest FROM snapshot_upload").fetchone())
                uploader.submit_preview(b"queued")
                uploader.stop_preview()
                uploader.submit_preview(b"late")
                uploader.start_preview()
                release.set()
                uploader.stop_preview()
                uploader.sync_checked(path)
            finally:
                release.set()
                uploader.close()
        preview, checked = puts.call_args_list
        self.assertEqual((preview.args[1], preview.kwargs["kind"]), (b"first", "preview"))
        self.assertEqual((checked.args[1], checked.kwargs["kind"]), (JPEG, "checked"))
        self.assertGreater(checked.kwargs["seq"], preview.kwargs["seq"])

    def test_visual_move_ignores_preview_failures(self):
        self.lab.controller_mode = "visual"
        self.lab.controller = Mock(pid=123)
        self.lab.controller.poll.return_value = None
        self.lab.uploader = Mock()
        with patch.object(lab_relay, "WindowPreview") as preview:
            preview.return_value.start.side_effect = OSError
            preview.return_value.stop.side_effect = RuntimeError
            self.lab.execute(self.cmd)
            self.lab.execute(dict(self.cmd, type="move", move="B", command_id="b"))
            self.lab.execute(dict(self.cmd, type="close", move=None, command_id="c"))
            self.assertEqual(preview.call_count, 2)
            self.assertEqual(self.lab.uploader.stop_preview.call_count, 2)
            self.assertEqual(self.ta.calls.count("dispatch"), 2)
            self.assertEqual(self.ta.calls.count("confirm"), 3)

    def test_snapshot_put_contract(self):
        url = "https://worker.test/internal/robots/cell-1/snapshot"
        with patch.object(lab_relay.urllib.request, "build_opener") as build:
            for invalid in ("", "a b", "a\r\nb", "a\tb", "a\x00b", "a\x7fb", "é"):
                with self.subTest(token=invalid), self.assertRaises(ValueError):
                    lab_relay.put_snapshot(url, JPEG, invalid, seq=42, kind="preview")
                with self.assertRaises(ValueError):
                    lab_relay.request_json(url, token=invalid)
            build.assert_not_called()
            lab_relay.put_snapshot(url, JPEG, "secret", seq=42, kind="preview")
            self.assertIsInstance(build.call_args.args[0], lab_relay.NoRedirect)
            req = build.return_value.open.call_args.args[0]
            self.assertEqual(build.return_value.open.call_args.kwargs, {"timeout": 10})
            self.assertEqual((req.get_method(), req.full_url, req.data), ("PUT", url, JPEG))
            self.assertEqual(dict(req.header_items()), {
                "Authorization": "Bearer secret", "Content-type": "image/jpeg",
                "X-snapshot-seq": "42", "X-snapshot-kind": "preview",
                "User-agent": "trusted-equipment-agent-relay/1.0"})

    def test_poll_error_redacts_headers_and_keeps_http_status(self):
        error = lab_relay.urllib.error.HTTPError("url", 401, "Bearer secret", {}, None)
        lab = Mock(relay=None)
        with (patch.object(lab_relay, "request_json", side_effect=error),
              patch.object(lab_relay.time, "sleep", side_effect=KeyboardInterrupt),
              patch.object(sys, "stderr", new_callable=StringIO) as log):
            with self.assertRaises(KeyboardInterrupt):
                lab_relay.serve(lab, "https://worker.test", "cell-1", "secret")
        self.assertEqual(log.getvalue().strip(), "Relay poll: HTTPError (HTTP 401)")
        lab.sync_snapshot.assert_not_called()

    def test_sync_on_start_and_during_pending_move(self):
        lab = Mock(relay=None, fault=False, db=self.db, state={"unsent_results": []})
        events = []
        def start():
            lab.relay = self.ta
            events.append("start")
        lab.start.side_effect = start
        lab.sync_snapshot.side_effect = lambda *_: events.append("sync")
        lab.inspect.return_value = {"state": "active"}
        lab.controller.poll.return_value = None
        def poll(url, body, token):
            events.append(body["ta_state"])
            return {"next_poll_ms": 1, "command": {"command_id": "b", "type": "move"}}
        with (patch.object(lab_relay, "request_json", side_effect=poll),
              patch.object(lab_relay, "ThreadPoolExecutor") as pool,
              patch.object(lab_relay.time, "sleep", side_effect=[None, KeyboardInterrupt])):
            future = pool.return_value.__enter__.return_value.submit.return_value
            future.done.return_value = False
            with self.assertRaises(KeyboardInterrupt):
                lab_relay.serve(lab, "https://worker.test", "cell-1", "token")
        self.assertEqual(events, ["unknown", "start", "sync", "active", "sync", "unknown"])
        lab.inspect.assert_called_once()

    def test_dead_or_starting_controller_skips_snapshot(self):
        for starting, exit_code in ((True, None), (False, 1)):
            lab = Mock(fault=False, state={"controller_starting": starting})
            lab.controller.poll.return_value = exit_code
            lab.inspect.return_value = {"state": "idle"}
            with (patch.object(lab_relay, "request_json", return_value={"command": None, "next_poll_ms": 1}) as poll,
                  patch.object(lab_relay.time, "sleep", side_effect=KeyboardInterrupt)):
                with self.assertRaises(KeyboardInterrupt):
                    lab_relay.serve(lab, "https://worker.test", "cell-1", "token")
            lab.sync_snapshot.assert_not_called()
            self.assertFalse(poll.call_args.args[1]["controller_ready"])

    def test_start_journals_snapshot_before_ready(self):
        def launch(site, run, on_spawn, *, controller_mode, snapshot_file):
            self.assertEqual(controller_mode, "headless-snapshots")
            self.assertEqual(snapshot_file, run / "latest.jpg")
            on_spawn(SimpleNamespace(pid=123))
            saved = json.loads(self.db.execute("SELECT data FROM recovery WHERE id=1").fetchone()[0])
            self.assertTrue(saved["controller_starting"])
            self.assertEqual(saved["snapshot_file"], str(snapshot_file))
            return Mock(), run / "normal.log"

        lab = lab_relay.Lab(self.site, self.folder, self.db, controller_mode="headless-snapshots")
        lab.controller = None
        with (patch.object(lab, "client"), patch.object(lab, "reconcile"),
              patch.object(lab_relay.ControllerGroup, "identify", return_value=[123, "start", "boot"]),
              patch.object(hw, "_start_controller", side_effect=launch) as start):
            lab.start()
            start.assert_called_once()
            self.assertFalse(lab.state["controller_starting"])
            with patch.object(hw, "_stop_controller"):
                lab.stop(restart=True, inspect=False)
            self.assertIsNone(lab.state["snapshot_file"])
            saved = json.loads(self.db.execute("SELECT data FROM recovery WHERE id=1").fetchone()[0])
            self.assertIsNone(saved["snapshot_file"])

    def test_controller_launch_modes(self):
        root = self.folder
        site = {"workstation": {"root": str(root)}, "ros_link": {"ros_domain_id": 42},
                "controller": {"scene_checkout": str(root / "scene"), "isaac_python": str(root / "isaac/python.sh"),
                               "prc_ros_prefix": str(root / "ros"), "python_path": "site-path"}}
        env = {"LD_LIBRARY_PATH": "old-lib", "PYTHONPATH": "old-python", "RELAY_TOKEN": "secret",
               "PRC_RUNTIME_IMAGE": "container"}
        with patch.dict(os.environ, env, clear=True):
            for mode in ("headless", "visual", "headless-snapshots"):
                with self.subTest(mode=mode):
                    cmd, child, cwd = hw._controller_launch(site, root / "output", mode, root / "latest.jpg")
                    self.assertNotIn("RELAY_TOKEN", child)
                    self.assertEqual(child["ROS_DOMAIN_ID"], "42")
                    self.assertEqual(child["FASTRTPS_DEFAULT_PROFILES_FILE"], str(root / "public/fastdds.workstation.xml"))
                    if mode == "headless":
                        self.assertIsNone(cwd)
                        self.assertEqual(cmd, ["bash", str(root / "scene/tools/run_ros2_native.sh"), "server",
                                               str(root / "keys/robot"), str(root / "output"), "normal", "normal"])
                        continue
                    self.assertEqual(cwd, root / "scene")
                    self.assertEqual(cmd, [str(root / "isaac/python.sh"), visual.__file__,
                        "--authority-public-der", str(root / "keys/robot/authority.der"),
                        "--evidence-private-pem", str(root / "keys/robot/evidence.pem"),
                        "--output", str(root / "output/normal"), "--scenario", "normal",
                        "--mode", mode, "--snapshot-file", str(root / "latest.jpg")])
                    jazzy = root / "isaac/exts/isaacsim.ros2.core/jazzy"
                    self.assertEqual(child["PYTHONPATH"].split(":"), [str(root / "ros/lib/python3.12/site-packages"),
                                     str(jazzy / "rclpy"), str(root / "scene"), "site-path"])
                    self.assertEqual(child["LD_LIBRARY_PATH"].split(":"), [str(root / "ros/lib"), str(jazzy / "lib"), "old-lib"])
                    for key, value in dict(ISAAC_PATH=str(root / "isaac"), PRC_RUNTIME_KIND="native",
                            ROS_DISTRO="jazzy", RMW_IMPLEMENTATION="rmw_fastrtps_cpp",
                            FASTDDS_BUILTIN_TRANSPORTS="UDPv4", OMNICLIENT_HUB_MODE="disabled").items():
                        self.assertEqual(child[key], value)
                    self.assertNotIn("PRC_RUNTIME_IMAGE", child)


class WindowPreviewTest(unittest.TestCase):
    @staticmethod
    def part(data):
        return (b"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: "
                + str(len(data)).encode() + b"\r\n\r\n" + data + b"\r\n")

    def test_multipart_bounds_recovery_and_eof(self):
        limit = len(JPEG)
        class BoundedStream(BytesIO):
            def read(stream, size):
                self.assertLessEqual(size, limit)
                self.assertGreater(size, 0)
                return super(BoundedStream, stream).read(min(size, 7))
            def readline(stream, size):
                self.assertLessEqual(size, limit)
                self.assertGreater(size, 0)
                return super(BoundedStream, stream).readline(size)

        oversized = JPEG + b"\r\n--frame-ish\r\n"
        forged = b"--frame\r\nContent-Length: 9999999999999999999\r\n\r\nshort\r\n"
        malformed = b"--frame\r\nContent-Length: oops\r\n\r\n" + b"x" * 9000 + b"\r\n"
        body = self.part(JPEG) + self.part(oversized) + forged + malformed + self.part(JPEG)
        for tail in (b"", b"--frame--\r\n", b"--frame\r\nContent-Length: 20\r\n\r\nshort"):
            self.assertEqual(list(wp.iter_multipart_jpegs(BoundedStream(body + tail), max_bytes=limit)), [JPEG, JPEG])

    def test_window_identity_requires_unique_server_pid_and_class(self):
        display = Mock()
        display.owner_pid.side_effect = {21: 110, 22: 220, 23: None}.get
        display.controller_class.return_value = True
        with patch.object(os, "getpgid", side_effect={110: 10, 220: 20}.get):
            self.assertEqual(wp._owned_window(10, display, [0, 21, 22, 23]), 21)
            self.assertIsNone(wp._owned_window(30, display, [21, 22, 23]))
            display.owner_pid.side_effect = lambda xid: 110
            self.assertIsNone(wp._owned_window(10, display, [21, 22]))
            display.controller_class.return_value = False
            self.assertIsNone(wp._owned_window(10, display, [21]))

    def test_no_encoder_on_missing_xres_or_bogus_xid(self):
        failed_lookup = subprocess.CalledProcessError(1, "window_preview.py --find")
        with patch.object(wp.subprocess, "run", side_effect=failed_lookup):
            self.assertIsNone(wp.find_controller_window(10, env={"DISPLAY": ":1"}))
        with (patch.dict(os.environ, {"DISPLAY": ":1"}),
              patch.object(wp, "_Display") as display, patch.object(wp.subprocess, "Popen") as encoder):
            display.return_value.owner_pid.return_value = None
            wp._capture(10, 0xdeadbeef, 1)
            display.return_value.owner_pid.assert_called_once_with(0xdeadbeef)
            display.return_value.name_pixmap.assert_not_called()
            display.return_value.get_image.assert_not_called()
            encoder.assert_not_called()

    def test_capture_validates_frames_and_reaps_on_eof(self):
        frames = []
        source = BytesIO(self.part(b"not a JPEG") + self.part(JPEG))
        env = dict(DISPLAY=":1", RELAY_TOKEN="secret", SSHPASS="secret", JETSON_SSH_PASSWORD="secret")
        preview = wp.WindowPreview(100, frames.append, validator=lab_relay.validate_jpeg, env=env)
        with (patch.object(wp, "find_controller_window", return_value="0xabc"),
              patch.object(wp.subprocess, "Popen") as launch, patch.object(os, "killpg") as kill):
            launch.return_value.stdout = source
            preview.start()
            preview.reader.join(2)
            self.assertFalse(preview.reader.is_alive())
            launch.return_value.wait.assert_called_once_with()
            self.assertEqual([c.args[1] for c in kill.call_args_list], [wp.signal.SIGTERM, wp.signal.SIGKILL])
            self.assertTrue(source.closed)
            preview.stop()
            self.assertEqual(frames, [JPEG])
            self.assertEqual(launch.call_args.kwargs["env"], {"DISPLAY": ":1"})
            self.assertTrue(launch.call_args.kwargs["start_new_session"])

    def test_stop_kills_descendant_holding_stdout_after_leader_exit(self):
        popen = subprocess.Popen
        script = ("import os, signal, time, sys\n"
                  "if os.fork(): os._exit(0)\n"
                  "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                  f"sys.stdout.buffer.write({self.part(JPEG)!r})\n"
                  "sys.stdout.buffer.flush()\n"
                  "time.sleep(30)")
        received = Event()
        def launch(cmd, **kwargs):
            return popen([sys.executable, "-c", script], **kwargs)
        with (patch.object(wp, "find_controller_window", return_value="0xabc"),
              patch.object(wp.subprocess, "Popen", side_effect=launch)):
            preview = wp.WindowPreview(100, lambda _: received.set(), validator=lab_relay.validate_jpeg)
            preview.start()
            try:
                self.assertTrue(received.wait(2))
                self.assertEqual(preview.proc.wait(timeout=2), 0)
                self.assertTrue(preview.reader.is_alive())
            finally:
                preview.stop()
            self.assertFalse(preview.reader.is_alive())
            self.assertTrue(preview.proc.stdout.closed)

    @unittest.skipUnless(shutil.which("xvfb-run"), "isolated X11 integration requires Xvfb")
    def test_real_xres_capture_and_vanished_window(self):
        result = subprocess.run(["xvfb-run", "-a", "-s", "-screen 0 800x600x24", sys.executable,
                                 "-B", __file__, "--x11-fixture"], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_step1_preview_wraps_only_move_a(self):
        events = []
        @contextmanager
        def preview():
            events.append("start")
            try:
                yield
            finally:
                events.append("stop")

        with patch.object(hw, "VerifiedLease") as factory:
            lease = factory.return_value
            lease.move.side_effect = lambda index: events.append(index)
            session = hw.verified_lease({}, None, bytes(32), 3, preview=preview())
            next(session)
            session.send("B")
            session.send("close")
        self.assertEqual(events, ["start", 0, "stop", 1])


class CaptureTest(unittest.TestCase):
    def test_visual_experience_closed_before_fast_shutdown(self):
        app, kit, scene_visual = Mock(), Mock(), Mock()
        kit.SimulationApp.return_value = app
        with tempfile.TemporaryDirectory() as folder:
            experience = Path(folder) / "experience"

            @contextmanager
            def visual_experience():
                experience.mkdir()
                try:
                    yield experience
                finally:
                    experience.rmdir()

            scene_visual.visual_experience = visual_experience
            app.close.side_effect = lambda **kw: self.assertFalse(experience.exists())
            argv = ["server", "--authority-public-der", "key.der", "--evidence-private-pem", "key.pem",
                    "--output", str(Path(folder) / "run"), "--mode", "visual"]
            with (patch.dict(sys.modules, {"isaacsim": kit, "tools.scene_visual": scene_visual}),
                  patch.dict(os.environ, DISPLAY=":0"), patch.object(sys, "argv", argv),
                  patch.object(visual, "_run", side_effect=lambda *_: self.assertTrue(experience.exists()))):
                self.assertEqual(visual.main(), 0)
            self.assertEqual(kit.SimulationApp.call_args.args[0]["extra_args"],
                             ["--/persistent/renderer/startupMessageDisplayed=true"])
            app.close.assert_called_once()

    def test_viewport_capture_failure_and_guard_failure(self):
        future, pump = Mock(), Mock()
        future.done.return_value = True
        future.cancelled.return_value = False
        future.result.return_value = []
        with (patch.dict(sys.modules, {"omni.kit.viewport.utility": Mock(), "tools.scene_recording": Mock()}),
              patch.object(visual.asyncio, "ensure_future", return_value=future)):
            with self.assertRaisesRegex(visual.SnapshotError, "Viewport capture returned empty result"):
                visual._capture_png(Mock(), Path("frame.png"), pump, 20)
            pump.assert_not_called()
            future.done.return_value = False
            pump.side_effect = OSError("window failure")
            with self.assertRaisesRegex(OSError, "window failure"):
                visual._capture_png(Mock(), Path("frame.png"), pump, 20)
            future.cancel.assert_called_once()

    def test_bounded_jpeg(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow is optional in the relay test environment")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "noise.png"
            size = (1600, 1200)
            noise = random.Random(42).randbytes(size[0] * size[1] * 3)
            Image.frombytes("RGB", size, noise).save(path)
            data = visual.encode_bounded_jpeg(path)
            self.assertTrue(data.startswith(b"\xff\xd8") and data.endswith(b"\xff\xd9"))
            self.assertLessEqual(len(data), 256 * 1024)
            with Image.open(BytesIO(data)) as decoded:
                decoded.load()
                self.assertEqual((decoded.format, decoded.mode), ("JPEG", "RGB"))
                self.assertLess(decoded.width, size[0])
            Image.new("RGBA", (32, 24)).save(path)
            data = visual.encode_bounded_jpeg(path)
            with Image.open(BytesIO(data)) as decoded:
                self.assertEqual((decoded.mode, decoded.size), ("RGB", (32, 24)))
            with self.assertRaises(ValueError):
                visual.encode_bounded_jpeg(path, max_bytes=4)

    def test_render_during_exchange_and_capture_after_move(self):
        backend = SimpleNamespace(_steps=0)
        guard, viewport, app, ros = Mock(), Mock(visible=True), Mock(), Mock()
        events = []
        outcomes = iter(["idle", "hello", "move", "move", "close"])
        guard.pump.side_effect = lambda n: events.append(("render", n))

        def pump_once(timeout):
            self.assertEqual(timeout, 0.05)
            cmd = next(outcomes)
            if cmd == "move":
                guard.pump(backend._steps + 1)  # Same hook as the pinned physics step.
                backend._steps += 1
            if cmd == "close":
                viewport.visible = False
            events.append(cmd)
            return cmd != "idle"

        def capture(label):
            events.append(label)
            if label == "move-1":
                raise visual.SnapshotError("disk full")

        with patch.object(sys, "stderr", new_callable=StringIO) as log:
            visual._serve_exchanges(ros, SimpleNamespace(pump_once=pump_once), app, viewport, backend, guard, capture)
        self.assertIn("disk full", log.getvalue())
        self.assertEqual(events, ["idle", ("render", 0), "hello", ("render", 1), "move", "move-1",
                                  ("render", 2), "move", "move-2", "close"])

    def test_paused_capture_restores_without_stepping(self):
        class Timeline:
            playing = True
            def is_stopped(self): return False
            def is_playing(self): return self.playing
            def pause(self): self.playing = False
            def play(self): self.playing = True
            def commit(self): pass

        timeline = Timeline()
        for states in ([1, 1], [2, 1], [1, 2]):
            with self.subTest(states=states):
                read_state = Mock(side_effect=states)
                with ExitStack() as stack:
                    if 2 in states:
                        stack.enter_context(self.assertRaises(RuntimeError))
                    with visual._paused_capture(timeline, read_state, 1):
                        self.assertFalse(timeline.is_playing())
                self.assertTrue(timeline.is_playing())

    def test_snapshot_checks_state_before_publishing(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            path = output / "latest.jpg"
            args = SimpleNamespace(output=output, snapshot_file=path, mode="visual")
            data = JPEG
            before = {"physics_step": 77, "sim_time": 0.5, "backend_steps": 9}
            guard, viewport = Mock(), Mock()
            backend = SimpleNamespace(_steps=9)
            def capture(api, png, pump, timeout):
                self.assertIs(api, viewport.viewport_api)
                pump()
                if timeout == 20:
                    raise visual.SnapshotError("capture failed during move")

            with (patch.object(visual, "_physical_state", side_effect=[before, before, before, dict(before, sim_time=0.6)]),
                  patch.object(visual, "_capture_png", side_effect=capture) as write_png,
                  patch.object(visual, "encode_bounded_jpeg", return_value=data)):
                visual._snapshot("setup", args, None, backend, None, viewport, guard)
                with self.assertRaisesRegex(RuntimeError, "changed scene state"):
                    visual._snapshot("move-1", args, None, backend, None, viewport, guard)
                self.assertEqual([call.args[-1] for call in write_png.call_args_list], [300, 20])
            self.assertEqual(path.read_bytes(), data)
            record = json.loads((output / "snapshots.jsonl").read_text())
            self.assertEqual(record["sha256"], sha256(data).hexdigest())
            self.assertEqual(record["label"], "setup")
            self.assertEqual(record["mode"], "visual")
            self.assertEqual(record["bytes"], len(data))
            self.assertEqual((record["physics_step_before"], record["physics_step_after"]), (77, 77))
            self.assertFalse(record["physics_advanced"])
            self.assertGreaterEqual(record["capture_seconds"], 0)
            self.assertEqual(datetime.fromisoformat(record["captured_at_utc"]).utcoffset(), timedelta())
            self.assertEqual(guard.pump.call_count, 2)


def x11_fixture():
    # This runs on a fresh, authenticated Xvfb with no desktop or window manager.
    import ctypes as C
    x = C.CDLL("libX11.so.6")
    ptr, xid = C.c_void_p, C.c_ulong
    d = wp._Display(os.environ["DISPLAY"])
    root = wp._bind(x, "XDefaultRootWindow", xid, ptr)(d.conn)
    create = wp._bind(x, "XCreateSimpleWindow", xid, ptr, xid, C.c_int, C.c_int, C.c_uint,
                      C.c_uint, C.c_uint, xid, xid)
    window = create(d.conn, root, 0, 0, 320, 240, 0, 0, 0xff0000)
    set_class = wp._bind(x, "XSetClassHint", C.c_int, ptr, xid, C.POINTER(wp._ClassHint))
    name = C.c_char_p(b"IsaacSim")
    hint = wp._ClassHint(C.cast(name, ptr), C.cast(name, ptr))
    set_class(d.conn, window, C.byref(hint))
    atom = wp._bind(x, "XInternAtom", xid, ptr, C.c_char_p, C.c_int)
    change = wp._bind(x, "XChangeProperty", C.c_int, ptr, xid, xid, xid, C.c_int, C.c_int, ptr, C.c_int)
    def advertise(candidate):
        change(d.conn, root, atom(d.conn, b"_NET_CLIENT_LIST", 0), 33, 32, 0, C.byref(xid(candidate)), 1)
        d.sync(d.conn, 0)
    # A forged _NET_WM_PID identifies another process group.
    os.setpgid(0, 0)
    claimed = os.getppid()
    change(d.conn, window, atom(d.conn, b"_NET_WM_PID", 0), 6, 32, 0, C.byref(xid(claimed)), 1)
    map_window = wp._bind(x, "XMapWindow", C.c_int, ptr, xid)
    map_window(d.conn, window)
    advertise(window)
    assert d.owner_pid(window) == os.getpid()
    assert wp.find_controller_window(os.getpgrp()) == hex(window)
    assert wp.find_controller_window(claimed) is None
    received = Event()
    frames = []
    def receive(frame):
        frames.append(frame)
        received.set()
    with wp.WindowPreview(os.getpgrp(), receive, validator=lab_relay.validate_jpeg):
        assert received.wait(4), "no encoded frame"
        # Cover the controller with a green sibling. Its private pixmap stays red.
        overlay = create(d.conn, root, 0, 0, 320, 240, 0, 0, 0x00ff00)
        map_window(d.conn, overlay)
        d.sync(d.conn, 0)
        received.clear()
        assert received.wait(3), "no second frame"
    assert b"\xff\xc0\x00\x11\x08\x01\xe0\x02\x80" in frames[0], "expected 640x480 JPEG"
    decoded = subprocess.run(["gst-launch-1.0", "-q", "fdsrc", "fd=0", "!", "jpegparse", "!", "jpegdec", "!",
                          "videoconvert", "!", "video/x-raw,format=RGB", "!", "fdsink", "fd=1"],
                         input=frames[-1], capture_output=True, timeout=3)
    assert decoded.returncode == 0, decoded.stderr
    center = (240 * 640 + 320) * 3
    rgb = decoded.stdout[center:center + 3]
    assert rgb[0] > 230 and max(rgb[1:3]) < 24, rgb
    wp._bind(x, "XDestroyWindow", C.c_int, ptr, xid)(d.conn, window)
    d.sync(d.conn, 0)
    for candidate in (window, 0xdeadbeef, root, 0):
        # Call the encoder handoff directly as if discovery had returned this XID.
        result = subprocess.run([sys.executable, "-B", wp.__file__, str(os.getpgrp()), hex(candidate), "1"],
                                capture_output=True, timeout=3)
        assert result.stdout == b"", "unexpected capture from invalid candidate"
    d.close(d.conn)


if __name__ == "__main__":
    if sys.argv[1:] == ["--x11-fixture"]:
        x11_fixture()
    else:
        unittest.main()

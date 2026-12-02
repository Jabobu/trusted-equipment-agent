"""Exercise relay restart boundaries with an in-process TA and synthetic controller evidence."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "py"))
import lab_relay
import step1_proof_of_life as hw
from protocol.prc.lease import parse_agreement


class FakeTA:
    def __init__(self, db):
        self.db = db
        self.sk, self.pub = hw.cp.generate_keypair()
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
            return {"evidence_hex": "ab"}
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
        self.stack.enter_context(patch.object(hw.pa.PlatformAttestationEvidence, "from_hex", side_effect=lambda _:
            SimpleNamespace(purpose=hw.pa.PURPOSE_OPENING, challenge=self.ta.challenge,
                            receipt_public_key=self.ta.pub.to_string(), device_id=b"d", ta_uuid=b"u")))
        self.cmd = dict(command_id="a", type="open_and_move", move="A", job_id="aa" * 32, scope_mask=3, session_id="s")
        self.lab = self.restart()

    def restart(self):
        lab = lab_relay.Lab(self.site, self.folder, self.db)
        lab.relay = self.ta
        lab.reconcile()
        return lab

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


if __name__ == "__main__":
    unittest.main()

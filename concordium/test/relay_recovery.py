"""Exercise relay restart boundaries with an in-process TA and synthetic controller evidence."""
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta
from hashlib import sha256
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import random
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

    def test_snapshot_sync_and_restart(self):
        path = self.folder / "latest.jpg"
        endpoint = "https://worker.test/internal/robots/cell-1"
        self.lab.state["snapshot_file"] = str(path)
        self.lab.checkpoint()
        pool = self.stack.enter_context(ThreadPoolExecutor(max_workers=1))

        def tick():
            self.lab.sync_snapshot(endpoint, "token", pool)
            if self.lab.snapshot_future is not None:
                self.assertTrue(wait([self.lab.snapshot_future], timeout=2).done)

        def saved():
            return self.db.execute("SELECT digest FROM snapshot_upload WHERE endpoint=?", (endpoint,)).fetchone()

        with (patch.object(lab_relay.urllib.request, "build_opener") as build,
              patch.object(sys, "stderr", new_callable=StringIO) as log):
            tick()  # Setup capture pending.
            for invalid in (b"\xff\xd8\xff\xd9", JPEG[:-1], JPEG.replace(b"\xff\xc0\x00\x0b", b"\xff\xc0\xff\xff"),
                            JPEG.replace(b"\x08\x00\x01\x00\x01", b"\x08\x00\x00\x00\x01"),
                            JPEG.replace(b"\xff\xda", b"\xff\xfe"), JPEG + bytes(256 * 1024)):
                path.write_bytes(invalid)
                tick()
                tick()  # Observe the failed future on the polling thread.
                self.assertIn("ValueError", log.getvalue())
                self.assertFalse(self.lab.fault)
            build.assert_not_called()
            path.write_bytes(JPEG)
            build.return_value.open.side_effect = TimeoutError("Bearer secret")
            tick()
            tick()
            self.assertIn("TimeoutError", log.getvalue())
            self.assertNotIn("secret", log.getvalue())
            self.assertIsNone(saved())
            self.assertFalse(self.lab.fault)

            started, release = Event(), Event()
            def slow_put(*args, **kwargs):
                started.set()
                self.assertTrue(release.wait(2))
                return build.return_value.open.return_value
            build.return_value.open.side_effect = slow_put
            self.lab.sync_snapshot(endpoint, "token", pool)
            try:
                self.assertTrue(started.wait(2))
                pending = self.lab.snapshot_future
                self.lab.sync_snapshot(endpoint, "token", pool)
                self.assertIs(self.lab.snapshot_future, pending)
            finally:
                release.set()
            pending.result(timeout=2)
            self.assertIsNone(saved())
            tick()
            self.assertEqual(saved(), (sha256(JPEG).hexdigest(),))
            self.lab = self.restart()
            tick()
            self.assertEqual(build.return_value.open.call_count, 2)
            updated = JPEG[:2] + bytes.fromhex("fffe000361") + JPEG[2:]
            path.write_bytes(updated)
            tick()
            self.assertEqual(build.return_value.open.call_args.args[0].data, updated)
            tick()
            self.assertEqual(saved(), (sha256(updated).hexdigest(),))

    def test_snapshot_put_contract(self):
        url = "https://worker.test/internal/robots/cell-1/snapshot"
        with patch.object(lab_relay.urllib.request, "build_opener") as build:
            for invalid in ("", "a b", "a\r\nb", "a\tb", "a\x00b", "a\x7fb", "é"):
                with self.subTest(token=invalid), self.assertRaises(ValueError):
                    lab_relay.put_snapshot(url, JPEG, invalid)
                with self.assertRaises(ValueError):
                    lab_relay.request_json(url, token=invalid)
            build.assert_not_called()
            lab_relay.put_snapshot(url, JPEG, "secret")
            self.assertIsInstance(build.call_args.args[0], lab_relay.NoRedirect)
            req = build.return_value.open.call_args.args[0]
            self.assertEqual(build.return_value.open.call_args.kwargs, {"timeout": 10})
            self.assertEqual((req.get_method(), req.full_url, req.data), ("PUT", url, JPEG))
            self.assertEqual(dict(req.header_items()), {
                "Authorization": "Bearer secret", "Content-type": "image/jpeg",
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


if __name__ == "__main__":
    unittest.main()

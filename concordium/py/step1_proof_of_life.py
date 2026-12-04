#!/usr/bin/env python3
"""Step 1 Proof-of-Life: Real Move A on Jetson OP-TEE TA + Isaac Sim with Aztec OFF.

Proves one job ID end-to-end without Aztec:
  fresh opening attestation -> co-signed Receipt 0 -> Move A in Isaac Sim ->
  independent controller evidence verification -> co-signed Receipt 1 ->
  terminal close receipt -> TA idle -> v1_bundle export + Python & Node
  buyer_anchored verification.

Leaves secure-leasing-v1-repo, the pinned scene checkout, and Jetson OP-TEE/TA
binaries untouched.
"""
from __future__ import annotations

import argparse
from contextlib import nullcontext
import hashlib
import json
import os
import re
import select
import shlex
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_der_public_key

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO_ROOT))

from protocol.prc.lease import (
    SCENARIOS,
    derive_operation_id,
    encode_agreement,
    encode_intent,
    sign as prc_sign,
    verify as verify_prc_signature,
)
from protocol.receipts import client_protocol as cp
from protocol.receipts import platform_attestation as pa
from runtime.cell.coordinator.prc_lease import require_lease_policy
from runtime.prc.common import modules, pinned_scene, trusted_identity_pins
from runtime.prc.verification import verify_leased_pair

READY_LINE = "PRC_ROS_READY /prc/controller/exchange"
WORK_EXPIRY_SECONDS = 600


def _log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[step1 {ts}] {msg}", flush=True)


def _pub_xy(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    nums = private_key.public_key().public_numbers()
    return nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")


def _cosign_v2_with_cryptography(receipt: cp.ReceiptV2, private_key: ec.EllipticCurvePrivateKey) -> bytes:
    unsigned = cp.ReceiptV2(
        job_id=receipt.job_id,
        sequence=receipt.sequence,
        prev_hash=receipt.prev_hash,
        command_digest=receipt.command_digest,
        policy_verdict=receipt.policy_verdict,
        sensor_digest=receipt.sensor_digest,
        post_fk_ok=receipt.post_fk_ok,
        timestamp_ms=receipt.timestamp_ms,
        origin_hash=receipt.origin_hash,
        jetson_sig=receipt.jetson_sig,
        client_cosig=bytes(64),
    )
    digest = cp.receipt_v2_full_hash(unsigned)
    # Use ecdsa SigningKey derived from the exact same scalar for byte-identical low-S signing
    d_bytes = private_key.private_numbers().private_value.to_bytes(32, "big")
    sk = cp.SigningKey.from_string(d_bytes, curve=cp.NIST256p)
    sig = cp.cosign_receipt_v2(unsigned, sk)
    assert len(sig) == 64 and cp.verify_client_cosig_v2(
        cp.ReceiptV2(
            **{**unsigned.__dict__, "client_cosig": sig}
        ),
        _pub_xy(private_key),
    ), "self-check failed for customer co-signature"
    return sig


def _controller_launch(site, out_parent, controller_mode, snapshot_file):
    ctrl = site["controller"]
    ws_root = Path(site["workstation"]["root"])
    scene = Path(ctrl["scene_checkout"])
    keys_dir = ws_root / "keys" / "robot"
    dds_profile = ws_root / "public" / "fastdds.workstation.xml"
    domain = str(site["ros_link"]["ros_domain_id"])

    env = {
        **{k: v for k, v in os.environ.items() if k not in ("SSHPASS", "JETSON_SSH_PASSWORD", "RELAY_TOKEN")},
        "ISAAC_PYTHON": str(ctrl["isaac_python"]),
        "PRC_ROS_PREFIX": str(ctrl["prc_ros_prefix"]),
        "FASTRTPS_DEFAULT_PROFILES_FILE": str(dds_profile),
        "ROS_DOMAIN_ID": domain,
        "ACCEPT_EULA": "Y",
        "OMNI_KIT_ACCEPT_EULA": "YES",
        "PRIVACY_CONSENT": "N",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if ctrl.get("python_path"):
        env["PYTHONPATH"] = str(ctrl["python_path"])

    if controller_mode == "headless":
        return (["bash", str(scene / "tools/run_ros2_native.sh"), "server", str(keys_dir),
                 str(out_parent), "normal", "normal"], env, None)
    if controller_mode not in ("visual", "headless-snapshots"):
        raise ValueError(f"Unknown controller mode: {controller_mode}")

    isaac_python = Path(ctrl["isaac_python"]).resolve()
    prefix = Path(ctrl["prc_ros_prefix"]).resolve()
    jazzy = isaac_python.parent / "exts/isaacsim.ros2.core/jazzy"
    env.pop("PRC_RUNTIME_IMAGE", None)
    env.update(ISAAC_PYTHON=str(isaac_python), ISAAC_PATH=str(isaac_python.parent),
               PRC_ROS_PREFIX=str(prefix), OMNICLIENT_HUB_MODE="disabled", PRC_RUNTIME_KIND="native",
               ROS_DISTRO="jazzy", RMW_IMPLEMENTATION="rmw_fastrtps_cpp", FASTDDS_BUILTIN_TRANSPORTS="UDPv4")
    for key, paths in (("PYTHONPATH", [prefix / "lib/python3.12/site-packages", jazzy / "rclpy", scene.resolve()]),
                       ("LD_LIBRARY_PATH", [prefix / "lib", jazzy / "lib"])):
        if env.get(key):
            paths.append(env[key])
        env[key] = os.pathsep.join(map(str, paths))
    cmd = [str(isaac_python), str(Path(__file__).resolve().with_name("visual_ros2_server.py")),
           "--authority-public-der", str(keys_dir.resolve() / "authority.der"),
           "--evidence-private-pem", str(keys_dir.resolve() / "evidence.pem"),
           "--output", str(out_parent.resolve() / "normal"), "--scenario", "normal", "--mode", controller_mode]
    if snapshot_file is not None:
        cmd.extend(["--snapshot-file", str(Path(snapshot_file).resolve())])
    return cmd, env, scene


def _start_controller(site: dict, run_dir: Path, on_spawn=None, *, controller_mode="headless",
                      snapshot_file=None) -> tuple[subprocess.Popen, Path]:
    check = subprocess.run(["pgrep", "-af", r"(^|[ /])(tools\.ros2_server|visual_ros2_server\.py)( |$)"],
                           capture_output=True, text=True)
    if check.stdout.strip():
        raise RuntimeError(f"controller already running: {check.stdout.splitlines()[0]}")

    ready_timeout = float(site["controller"].get("ready_timeout_seconds", 180))
    if controller_mode != "headless":
        ready_timeout = max(ready_timeout, 300.0)
    out_parent = run_dir / "controller"
    out_parent.mkdir(parents=True, mode=0o700)
    log_path = out_parent / "normal.log"
    cmd, env, cwd = _controller_launch(site, out_parent, controller_mode, snapshot_file)
    with open(log_path, "ab") as log_handle:
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            env=env,
            start_new_session=True,
        )
    try:
        if on_spawn:
            on_spawn(proc)
        _log(f"Started {controller_mode} Isaac Sim ROS 2 controller (pid={proc.pid}); waiting for {READY_LINE} ...")
        deadline = time.monotonic() + ready_timeout
        while True:
            text = log_path.read_text(errors="replace") if log_path.exists() else ""
            if READY_LINE in text:
                _log("Isaac Sim ROS 2 controller is READY.")
                return proc, log_path
            if proc.poll() is not None:
                tail = text[-1200:]
                raise RuntimeError(f"controller exited early ({proc.returncode}):\n{tail}")
            if time.monotonic() > deadline:
                raise RuntimeError(f"controller timed out after {ready_timeout}s; see {log_path}")
            time.sleep(1.0)
    except BaseException:
        _stop_controller(proc)
        raise


def _stop_controller(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    for sig, seconds in ((signal.SIGINT, 30), (signal.SIGTERM, 10), (signal.SIGKILL, 5)):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            proc.poll()  # Reap the child, but wait for its whole group to exit.
            try:
                os.killpg(proc.pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.2)


class JetsonRelayClient:
    """Runs jetson_relay_worker.py inside the Jetson's pinned PRC container over SSH."""

    def __init__(self, site: dict, worker_script: Path, run_tag: str):
        self.site = site
        self.worker_script = worker_script
        self.run_tag = run_tag
        self.control_timeout = float(site["jetson"].get("control_timeout_seconds", 30))
        self.dispatch_timeout = max(float(site["jetson"].get("dispatch_timeout_seconds", 90)), 120.0)
        self.usable = True
        j = site["jetson"]
        self.ssh_target = f"{j['ssh_user']}@{j['ssh_host']}"
        self.remote_tmp = f"/tmp/concordium-step1-{run_tag}"
        self.proc: subprocess.Popen | None = None

    def _ssh_check(self, remote_cmd: str, timeout: float = 30.0) -> str:
        res = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", self.ssh_target, remote_cmd],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"SSH command failed ({res.returncode}): {res.stderr.strip() or res.stdout.strip()}")
        return res.stdout

    def start(self) -> dict:
        j = self.site["jetson"]
        release = j["release_dir"]
        role = j["root"]
        docker_bin = f"{release}/toolchain/bin/docker"
        docker_sock = j["docker_socket"]
        image_id = j["coordinator"]["image_id"]
        libteec = j["coordinator"]["libteec"]
        policy_fp = self.site["controller"]["policy_fingerprint"]
        ros_domain = str(self.site["ros_link"]["ros_domain_id"])

        # Prepare private remote temp dir and copy worker script
        self._ssh_check(f"mkdir -p -m 0700 {shlex.quote(self.remote_tmp)} {shlex.quote(self.remote_tmp)}/archive {shlex.quote(self.remote_tmp)}/tmp")
        cp_proc = subprocess.run(
            [
                "ssh", "-o", "BatchMode=yes", self.ssh_target,
                f"cat > {shlex.quote(self.remote_tmp)}/jetson_relay_worker.py && chmod 0700 {shlex.quote(self.remote_tmp)}/jetson_relay_worker.py",
            ],
            input=self.worker_script.read_bytes(),
            capture_output=True,
            timeout=20,
            check=False,
        )
        if cp_proc.returncode != 0:
            raise RuntimeError(f"failed to stage worker script on Jetson: {cp_proc.stderr.decode(errors='replace')}")

        # Discover /dev/tee0 major:minor and uid/gid on Jetson
        info_out = self._ssh_check(
            "python3 -c 'import os,stat; s=os.stat(\"/dev/tee0\"); "
            "print(os.getuid(), os.getgid(), os.major(s.st_rdev), os.minor(s.st_rdev))'"
        ).strip()
        uid, gid, tee_major, tee_minor = info_out.split()

        scene = f"{role}/scene"
        policy = f"{role}/public/policy.json"
        manifest = f"{role}/public/deployment-final.json"
        dds = f"{role}/public/fastdds.jetson.xml"
        worker_in_container = f"{self.remote_tmp}/jetson_relay_worker.py"
        archive_in_container = f"{self.remote_tmp}/archive"
        tmp_in_container = f"{self.remote_tmp}/tmp"

        pythonpath = (
            f"{release}:/opt/prc_ros/prc_interfaces/lib/python3.12/site-packages:"
            "/opt/ros/jazzy/lib/python3.12/site-packages:/opt/ros/jazzy/local/lib/python3.12/dist-packages"
        )
        ld_library_path = "/usr/local/lib:/opt/prc_ros/prc_interfaces/lib:/opt/ros/jazzy/lib"

        docker_cmd = [
            docker_bin, "run", "--rm", "-i",
            "--name", f"concordium-step1-{self.run_tag}",
            "--network", "host",
            "--user", f"{uid}:{gid}",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--read-only",
            "--device-cgroup-rule", f"c {tee_major}:{tee_minor} rw",
            "--mount", "type=bind,src=/dev/tee0,dst=/dev/tee0",
            "--mount", f"type=bind,src={release},dst={release},readonly",
            "--mount", f"type=bind,src={scene},dst={scene},readonly",
            "--mount", f"type=bind,src={policy},dst={policy},readonly",
            "--mount", f"type=bind,src={manifest},dst={manifest},readonly",
            "--mount", f"type=bind,src={dds},dst={dds},readonly",
            "--mount", f"type=bind,src={libteec},dst=/usr/local/lib/libteec.so.2,readonly",
            "--mount", f"type=bind,src={self.remote_tmp},dst={self.remote_tmp}",
            "--env", f"PYTHONPATH={pythonpath}",
            "--env", f"LD_LIBRARY_PATH={ld_library_path}",
            "--env", f"ROS_DOMAIN_ID={ros_domain}",
            "--env", f"ROS_LOG_DIR={tmp_in_container}",
            "--env", f"FASTRTPS_DEFAULT_PROFILES_FILE={dds}",
            "--env", f"TMPDIR={tmp_in_container}",
            "--env", "RMW_IMPLEMENTATION=rmw_fastrtps_cpp",
            "--env", "FASTDDS_BUILTIN_TRANSPORTS=UDPv4",
            "--entrypoint", "/opt/prc/bin/python",
            image_id,
            worker_in_container,
            "--tee-helper", f"{release}/bin/tee_helper",
            "--prc-helper", f"{release}/bin/prc_lease_helper",
            "--prc-scene", scene,
            "--prc-policy", policy,
            "--prc-policy-fingerprint", policy_fp,
            "--prc-manifest", manifest,
            "--prc-archive", archive_in_container,
        ]
        remote_shell = f"DOCKER_HOST=unix://{shlex.quote(docker_sock)} exec " + " ".join(shlex.quote(c) for c in docker_cmd)
        self.proc = subprocess.Popen(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", self.ssh_target, remote_shell],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            bufsize=0,
        )
        ready = self._read_reply()
        if not ready.get("ok") or ready.get("event") != "ready":
            raise RuntimeError(f"Jetson relay failed to start: {ready}")
        return ready

    def _read_reply(self, timeout=None) -> dict:
        assert self.proc is not None and self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + (self.control_timeout if timeout is None else timeout)
        line = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise TimeoutError("Timed out waiting for Jetson relay")
            chunk = os.read(fd, 65536)
            if not chunk:
                raise RuntimeError("Jetson relay closed stdout")
            line.extend(chunk)
            if len(line) > 2 * 1024 * 1024:
                raise ValueError("Oversized Jetson reply")
            if b"\n" in chunk:
                return json.loads(line)

    def call(self, payload: dict) -> dict:
        if not self.usable:
            raise RuntimeError("Jetson transport requires reconnection")
        assert self.proc is not None and self.proc.stdin is not None
        timeout = self.dispatch_timeout if payload["op"] == "dispatch" else self.control_timeout
        deadline = time.monotonic() + timeout
        try:
            # Nonblocking writes also bound a dispatch to a stalled SSH child.
            fd = self.proc.stdin.fileno()
            os.set_blocking(fd, False)
            data = memoryview((json.dumps(payload, separators=(",", ":")) + "\n").encode())
            while data:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([], [fd], [], remaining)[1]:
                    raise TimeoutError("Timed out sending to Jetson relay")
                data = data[os.write(fd, data):]
            reply = self._read_reply(deadline - time.monotonic())
        except BaseException:
            self.usable = False  # A late reply must never answer a different command.
            raise
        if not reply.get("ok"):
            raise RuntimeError(f"Jetson relay op={payload.get('op')} failed: {reply.get('error')}")
        return reply

    def close(self) -> None:
        if self.proc is not None:
            try:
                if self.proc.poll() is None and self.proc.stdin is not None:
                    self.proc.stdin.write(b'{"op":"quit"}\n')
                    self.proc.stdin.flush()
                    self.proc.wait(timeout=15)
            except Exception:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=5)
                except Exception:
                    self.proc.kill()
                    self.proc.wait()
            self.proc = None
        j = self.site["jetson"]
        docker = shlex.join([j["release_dir"] + "/toolchain/bin/docker", "--host", "unix://" + j["docker_socket"]])
        try:
            self._ssh_check(f"{docker} rm -f {shlex.quote('concordium-step1-' + self.run_tag)}", timeout=15)
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            pass  # --rm may already have removed it.
        try:
            self._ssh_check(f"rm -rf {shlex.quote(self.remote_tmp)}", timeout=15)
        except Exception:
            pass


def check_motion_receipt(receipt, evidence, dispatch):
    if evidence.get("terminal_state") != "COMPLETE" or evidence.get("partial") is not False:
        raise RuntimeError("Incomplete controller motion evidence")
    if (receipt.command_digest != hashlib.sha256(bytes.fromhex(dispatch["command"])).digest() or
            receipt.sensor_digest != hashlib.sha256(bytes.fromhex(dispatch["report"])).digest() or
            receipt.policy_verdict != 0 or receipt.post_fk_ok):
        raise RuntimeError("Receipt differs from approved command, report or PRC profile")


PROFILE_FILE = Path(__file__).resolve().parents[1] / "data/hardware-profile.cell-1.json"
HARDWARE_PROFILE = json.loads(PROFILE_FILE.read_text())
PROFILE_HASH = hashlib.sha256(json.dumps(HARDWARE_PROFILE, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def verify_opening(evidence, challenge):
    if not isinstance(evidence, str) or not re.fullmatch("[0-9a-f]{884}", evidence):
        raise ValueError("Invalid platform attestation encoding")
    att = pa.PlatformAttestationEvidence.from_hex(evidence)
    if att.purpose != pa.PURPOSE_OPENING or att.challenge.hex() != challenge:
        raise ValueError("Opening attestation purpose or challenge mismatch")
    expected = {key: HARDWARE_PROFILE[key] for key in
                ("device_id", "attestation_key_id", "attestation_public_key", "receipt_public_key", "ta_uuid")}
    for key, value in (expected | HARDWARE_PROFILE["measurements"]).items():
        if getattr(att, key).hex() != value:
            raise ValueError(f"Opening hardware profile mismatch: {key}")
    return att


_PINNED_SCENE_CACHE: tuple | None = None


def _load_pinned_scene_modules(scene_path: str, manifest_path: str):
    global _PINNED_SCENE_CACHE
    key = (pinned_scene, modules, str(Path(scene_path).resolve()), str(Path(manifest_path).resolve()))
    if _PINNED_SCENE_CACHE is not None and _PINNED_SCENE_CACHE[0] == key:
        return _PINNED_SCENE_CACHE[1]
    pinned_scene(scene_path, manifest_path)
    loaded = modules()
    _PINNED_SCENE_CACHE = (key, loaded)
    return loaded


class VerifiedLease:
    """Run a hardware lease from confirmed receipts and a checkpointed buyer key."""
    def __init__(self, site, relay, state, checkpoint):
        self.relay, self.state, self.checkpoint = relay, state, checkpoint
        self.job_id_hex = state["job_id"]
        self.job_id = bytes.fromhex(self.job_id_hex)
        self.scope_mask = state["scope_mask"]
        self.events = []
        ws_root = Path(site["workstation"]["root"])
        ctrl = site["controller"]

        # Load pinned V1 scene & policy modules on the workstation for independent evidence verification
        scene_path = ctrl["scene_checkout"]
        manifest_path = str(ws_root / "public" / "deployment-final.json")
        policy_path = str(ws_root / "public" / "policy.json")
        runtime_path = str(ws_root / "public" / "runtime-normal.json")
        policy_fp = ctrl["policy_fingerprint"]

        self.protocol, _, self.fixture, scene_mod, _, self.checker_module = _load_pinned_scene_modules(
            scene_path, manifest_path
        )
        pins = trusted_identity_pins(manifest_path)
        policy, self.fingerprint = require_lease_policy(policy_path, self.protocol, self.fixture, scene_mod, policy_fp, pins)
        self.descriptor = policy["descriptor"]
        self.authority_key = load_der_public_key(self.descriptor["ta_command_public_der"])
        self.evidence_key = load_der_public_key(self.descriptor["controller_evidence_public_der"])
        self.checker = self.checker_module.SceneChecker(self.authority_key, self.evidence_key, self.checker_module.load_policy())
        _, self.program = scene_mod.read_configuration()
        self.runtime_bytes = Path(runtime_path).read_bytes()

        if state.get("signed_agreement_hex"):
            self.challenge = bytes.fromhex(state["opening_challenge_hex"])
            self.evidence_hex = state["opening_evidence_hex"]
            self.att = verify_opening(self.evidence_hex, self.challenge.hex())
            self.customer_priv = ec.derive_private_key(int(state["customer_priv_hex"], 16), ec.SECP256R1())
            self.customer_xy = _pub_xy(self.customer_priv)
            self.signed_agreement = bytes.fromhex(state["signed_agreement_hex"])
            self.agreement_body = self.signed_agreement[:-64]
            self.agreement_hash = hashlib.sha256(self.agreement_body).digest()
            verify_prc_signature(self.agreement_body, self.signed_agreement[-64:], self.customer_xy)
            receipts = [cp.ReceiptV2.from_hex(r) for r in state["receipts"]]
            if (cp.verify_chain_v2(receipts, self.att.receipt_public_key) or
                    any(r.job_id != self.job_id or not cp.verify_client_cosig_v2(r, self.customer_xy) for r in receipts)):
                raise RuntimeError("Invalid saved receipt chain")
            if (self.att.purpose != pa.PURPOSE_OPENING or self.att.challenge != self.challenge or self.customer_xy.hex() != state["customer_xy_hex"] or
                    self.agreement_body != encode_agreement(job_id=self.job_id, customer_xy=self.customer_xy,
                        policy_fingerprint=bytes.fromhex(self.fingerprint), scope_mask=self.scope_mask)):
                raise RuntimeError("Saved opening identity or lease agreement mismatch")

    def save(self, **changes):
        self.state.update(changes)
        self.checkpoint()

    def open(self, challenge=None, evidence=None):
        self.challenge = os.urandom(32) if challenge is None else bytes.fromhex(challenge)
        if evidence is None:
            evidence = self.relay.call({"op": "attest", "challenge_hex": self.challenge.hex()})["evidence_hex"]
        self.evidence_hex = evidence
        self.att = verify_opening(evidence, self.challenge.hex())
        _log(
            f"Verified OP-TEE opening attestation: device_id={self.att.device_id.hex()[:16]}... "
            f"ta_uuid={self.att.ta_uuid.hex()}"
        )

        # Sign the PRC agreement for the supplied job ID.
        self.customer_priv = ec.generate_private_key(ec.SECP256R1())
        self.customer_xy = _pub_xy(self.customer_priv)
        self.agreement_body = encode_agreement(
            job_id=self.job_id,
            customer_xy=self.customer_xy,
            policy_fingerprint=bytes.fromhex(self.fingerprint),
            scope_mask=self.scope_mask,
        )
        self.signed_agreement = self.agreement_body + prc_sign(self.agreement_body, self.customer_priv)
        self.agreement_hash = hashlib.sha256(self.agreement_body).digest()
        _log(f"Opening hardware lease on Jetson TA (job_id={self.job_id_hex[:16]}..., scope_mask={self.scope_mask}) ...")

        self.save(customer_priv_hex=self.customer_priv.private_numbers().private_value.to_bytes(32, "big").hex(),
                  customer_xy_hex=self.customer_xy.hex(), opening_evidence_hex=self.evidence_hex,
                  opening_challenge_hex=self.challenge.hex(), signed_agreement_hex=self.signed_agreement.hex(),
                  phase="begin_job")
        reply = self.relay.call({"op": "begin_job", "signed_agreement_hex": self.signed_agreement.hex()})
        self.accept_opening(reply["receipt0_hex"])

    def accept_opening(self, receipt_hex):
        r0 = cp.ReceiptV2.from_hex(receipt_hex)
        if not cp.verify_jetson_sig_v2(r0, self.att.receipt_public_key):
            raise RuntimeError("Receipt 0 TA signature invalid")
        if r0.job_id != self.job_id or r0.sequence != 0 or r0.command_digest != cp.sha256(self.job_id + self.customer_xy):
            raise RuntimeError("Receipt 0 opening fields mismatch")
        if (r0.sensor_digest != self.agreement_hash or r0.post_fk_ok or r0.policy_verdict != 0 or
                any(r0.prev_hash) or any(r0.origin_hash)):
            raise RuntimeError("Receipt 0 agreement hash or post_fk_ok mismatch")

        self.events.append({
            "job_id": self.job_id_hex,
            "event": "begin_job",
            "client_pubkey": self.customer_xy.hex(),
            "platform_attestation_evidence_hex": self.evidence_hex,
            "prc_signed_agreement": self.signed_agreement.hex(),
            "receipt": r0.to_hex(),
        })

        r0_confirmed = self.confirm(r0)
        self.events.append({"job_id": self.job_id_hex, "event": "confirm_state", "receipt": r0_confirmed.to_hex()})

    def begin_run(self):
        self.save(phase="begin_run")
        reply = self.relay.call({"op": "begin_run", "scenario": "normal"})
        self.save(run_nonce_hex=reply["run_nonce_hex"], phase="run_ready")

    def confirm(self, receipt):
        cosig = _cosign_v2_with_cryptography(receipt, self.customer_priv)
        confirmed = cp.ReceiptV2(**{**receipt.__dict__, "client_cosig": cosig})
        self.save(confirming_receipt=confirmed.to_hex(), phase="confirm")
        self.relay.call({"op": "confirm", "client_cosig_hex": cosig.hex()})
        self.record_confirmation()
        return confirmed

    def record_confirmation(self):
        self.save(receipts=[*self.state["receipts"], self.state["confirming_receipt"]],
                  confirming_receipt=None, phase="confirmed")

    def bundle(self):
        bundle = {"source": "jetson_optee_live", "lease_id": self.job_id_hex,
                  "platform_attestation_evidence_hex": self.evidence_hex, "client_pubkey": self.customer_xy.hex(),
                  "prc_agreement": self.signed_agreement.hex(), "receipts": list(self.state["receipts"])}
        if self.state.get("prepayment_attestation_hex"):
            bundle.update(prepayment_attestation_hex=self.state["prepayment_attestation_hex"],
                          prepayment_challenge_hex=self.state["prepayment_challenge_hex"])
        if self.state.get("terminal_receipt"):
            bundle["terminal_receipt"] = self.state["terminal_receipt"]
        return bundle

    def move(self, op_index):
        seq_num = op_index + 1
        if (op_index not in (0, 1) or not self.scope_mask & (1 << op_index)
                or len(self.state["receipts"]) != seq_num):
            raise ValueError("Operation outside lease scope or sequence")
        run_nonce = bytes.fromhex(self.state["run_nonce_hex"])
        r0_hash = cp.receipt_v2_full_hash(cp.ReceiptV2.from_hex(self.state["receipts"][0]))
        prev_receipt = cp.ReceiptV2.from_hex(self.state["receipts"][-1])
        max_expiry_ns = time.monotonic_ns() + WORK_EXPIRY_SECONDS * 10**9
        op_label = "A" if op_index == 0 else "B"
        binding = dict(
            self.descriptor["static_bindings"][SCENARIOS.index("normal")][op_index],
            run_id="normal-" + run_nonce.hex(),
            runtime_metadata_sha256=hashlib.sha256(self.runtime_bytes).hexdigest(),
        )
        binding_raw = self.protocol.encode(binding)
        intent_body = encode_intent(
            job_id=self.job_id,
            receipt0_hash=r0_hash,
            customer_xy=self.customer_xy,
            policy_fingerprint=bytes.fromhex(self.fingerprint),
            agreement_hash=self.agreement_hash,
            receipt_sequence=seq_num,
            operation_id=derive_operation_id(self.job_id, r0_hash, seq_num),
            run_nonce=run_nonce,
            scenario=SCENARIOS.index("normal"),
            operation_index=op_index,
            static_command_sha256=hashlib.sha256(self.descriptor["static_commands"][op_index]).digest(),
            binding_sha256=hashlib.sha256(binding_raw).digest(),
            controller_seq_min=seq_num,
            controller_seq_max=seq_num,
            max_expiry_ns=max_expiry_ns,
        )
        signed_intent = intent_body + prc_sign(intent_body, self.customer_priv)

        _log(f"Dispatching Move {op_label} (op={op_index}, seq={seq_num}) through Jetson TA -> ROS 2 -> Isaac Sim ...")
        t0 = time.monotonic()
        self.save(phase="dispatch")
        disp = self.relay.call({
            "op": "dispatch",
            "signed_intent_hex": signed_intent.hex(),
            "binding_hex": binding_raw.hex(),
            "runtime_hex": self.runtime_bytes.hex(),
            "operation_index": op_index,
        })["result"]
        dt = time.monotonic() - t0
        _log(f"Move {op_label} completed in {dt:.2f}s (status={disp['status']}).")
        if disp["status"] != "AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE":
            raise RuntimeError(f"unexpected dispatch status: {disp['status']}")

        # Independent customer-side verification of controller motion evidence
        verdict, _, ev = verify_leased_pair(
            agreement_raw=self.agreement_body,
            signed_intent=signed_intent,
            expected_job_id=self.job_id,
            expected_origin=r0_hash,
            expected_customer_xy=self.customer_xy,
            expected_policy=bytes.fromhex(self.fingerprint),
            expected_receipt_sequence=seq_num,
            expected_binding=binding,
            runtime_json=self.runtime_bytes,
            hello_raw=bytes.fromhex(disp["hello"]),
            binding_raw=bytes.fromhex(disp["binding"]),
            command_raw=bytes.fromhex(disp["command"]),
            report_raw=bytes.fromhex(disp["report"]),
            authority_key=self.authority_key,
            evidence_key=self.evidence_key,
            checker=self.checker,
            protocol=self.protocol,
            fixture=self.fixture,
            scene_checker=self.checker_module,
            program=self.program,
            expected_static_sha256=hashlib.sha256(self.descriptor["static_commands"][op_index]).digest(),
        )
        _log(
            f"Independent SceneChecker verdict for Move {op_label}: "
            f"evidence_validation={verdict.get('evidence_validation')} "
            f"motion_verdict={verdict.get('motion_verdict')} "
            f"terminal_state={ev.get('terminal_state')}"
        )
        if verdict.get("evidence_validation") != "VALID" or verdict.get("motion_verdict") != "CONFORMANT":
            raise RuntimeError(f"independent controller verification failed: {verdict}")

        rn = cp.ReceiptV2.from_hex(disp["receipt"])
        if not cp.verify_jetson_sig_v2(rn, self.att.receipt_public_key):
            raise RuntimeError(f"Receipt {seq_num} TA signature invalid")
        if (rn.job_id != self.job_id or rn.sequence != seq_num or
                rn.prev_hash != cp.receipt_v2_full_hash(prev_receipt) or rn.origin_hash != r0_hash):
            raise RuntimeError(f"Receipt {seq_num} chain link invalid")

        check_motion_receipt(rn, ev, disp)
        self.events.append({"job_id": self.job_id_hex, "event": "prc_execution", "receipt": rn.to_hex()})
        rn_confirmed = self.confirm(rn)
        self.events.append({"job_id": self.job_id_hex, "event": "prc_receipt_confirmed", "receipt": rn_confirmed.to_hex()})
        return self.bundle()

    def close(self):
        self.save(phase="close")
        reply = self.relay.call({"op": "close_job"})
        self.accept_terminal(reply)
        return reply

    def accept_terminal(self, close_reply):
        prev_receipt = cp.ReceiptV2.from_hex(self.state["receipts"][-1])
        r0_hash = cp.receipt_v2_full_hash(cp.ReceiptV2.from_hex(self.state["receipts"][0]))
        term_hex = close_reply["terminal_receipt_hex"]
        term = cp.ReceiptV2.from_hex(term_hex)
        if not cp.verify_jetson_sig_v2(term, self.att.receipt_public_key):
            raise RuntimeError("Terminal receipt TA signature invalid")
        if (term.job_id != self.job_id or term.sequence != prev_receipt.sequence + 1 or
                term.prev_hash != cp.receipt_v2_full_hash(prev_receipt) or term.origin_hash != r0_hash or
                any(term.command_digest) or any(term.sensor_digest) or term.post_fk_ok or
                term.policy_verdict != 0 or any(term.client_cosig)):
            raise RuntimeError("Terminal receipt chain or closing fields invalid")
        if close_reply["ta"]["state"] != "idle":
            raise RuntimeError(f"TA did not return to idle after close_job: {close_reply['ta']}")
        self.events.append({"job_id": self.job_id_hex, "event": "close_job", "receipt": term_hex})
        _log(
            f"Lease closed cleanly! Terminal receipt seq={term.sequence}, "
            f"hash={cp.receipt_v2_full_hash(term).hex()[:16]}..., TA state={close_reply['ta']['state']}."
        )

        self.save(terminal_receipt=term_hex, phase="closed")


def verified_lease(site, relay, job_id: bytes, scope_mask: int, *, preview=None):
    lease = VerifiedLease(site, relay, dict(job_id=job_id.hex(), scope_mask=scope_mask, receipts=[]), lambda: None)
    lease.open()
    lease.begin_run()
    with preview or nullcontext():
        move_a = lease.move(0)
    action = yield move_a
    if action == "B":
        action = yield lease.move(1)
    if action != "close":
        raise ValueError("Expected close")
    reply = lease.close()
    yield lease.bundle(), lease.events, lease.challenge, lease.att, lease.agreement_hash, reply


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--site",
        default=os.environ.get("LEASE_ACCEPTANCE_SITE", "/home/nuc/secure-leasing-workstation/config/site.json"),
    )
    parser.add_argument("--scope-mask", type=int, choices=(1, 3), default=3)
    parser.add_argument("--controller-mode", choices=("headless", "visual", "headless-snapshots"), default="headless")
    parser.add_argument("--operations", default="0", help="Comma-separated op indices, e.g. '0' for Move A or '0,1' for A+B")
    parser.add_argument("--preview-dir", type=Path, help="Save 1 fps window previews during visual Move A")
    args = parser.parse_args()
    if args.preview_dir is not None and args.controller_mode != "visual":
        parser.error("--preview-dir requires --controller-mode visual")

    operations = [int(x.strip()) for x in args.operations.split(",") if x.strip()]
    if operations not in ([0], [0, 1]):
        raise ValueError("operations must be '0' (Move A) or '0,1' (Move A + Move B)")

    site = json.loads(Path(args.site).read_text())

    run_tag = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    run_dir = REPO_ROOT / "concordium" / "data" / f"step1-{run_tag}"
    run_dir.mkdir(parents=True, mode=0o700)

    controller_proc = None
    relay = None
    try:
        controller_proc, ctrl_log = _start_controller(site, run_dir, controller_mode=args.controller_mode,
                                                     snapshot_file=run_dir / "latest.jpg")

        # 2. Launch Aztec-free Jetson TA + ROS 2 relay container
        worker_script = REPO_ROOT / "concordium" / "py" / "jetson_relay_worker.py"
        relay = JetsonRelayClient(site, worker_script, run_tag)
        ready = relay.start()
        _log(f"Jetson relay ready; TA state: {ready['ta']}")
        if ready["ta"]["state"] != "idle":
            raise RuntimeError(f"Jetson TA is not idle before Step 1: {ready['ta']}")

        preview_frame_count = 0
        preview = None
        if args.preview_dir is not None:
            from lab_relay import validate_jpeg
            from window_preview import WindowPreview

            def save_preview(frame):
                nonlocal preview_frame_count
                path = args.preview_dir / f"preview-{preview_frame_count + 1:03d}.jpg"
                path.write_bytes(frame)
                preview_frame_count += 1

            try:
                args.preview_dir.mkdir(parents=True, exist_ok=True)
                preview = WindowPreview(controller_proc.pid, save_preview, validator=validate_jpeg)
            except OSError as exc:
                print(f"Window preview directory unavailable: {exc}", file=sys.stderr)
        session = verified_lease(site, relay, os.urandom(32), args.scope_mask, preview=preview)
        next(session)
        if len(operations) == 2:
            session.send("B")
        bundle, events, challenge, att, agreement_hash, close_reply = session.send("close")
        job_id_hex = bundle["lease_id"]
        evidence_hex = bundle["platform_attestation_evidence_hex"]
        signed_agreement = bytes.fromhex(bundle["prc_agreement"])
        customer_xy = bytes.fromhex(bundle["client_pubkey"])
        confirmed_receipts = [cp.ReceiptV2.from_hex(r) for r in bundle["receipts"]]
        r0_hash = cp.receipt_v2_full_hash(confirmed_receipts[0])
        term = cp.ReceiptV2.from_hex(bundle["terminal_receipt"])

        # 9. Persist real V1 artifacts and run Python + Node buyer-anchored verifiers
        jsonl_path = run_dir / f"{job_id_hex}.jsonl"
        jsonl_path.write_text("\n".join(json.dumps(e, sort_keys=True) for e in events) + "\n")

        opening_path = run_dir / "opening-package.json"
        opening_path.write_text(json.dumps({
            "job_id": job_id_hex,
            "platform_attestation_evidence_hex": evidence_hex,
            "platform_evidence_hash": hashlib.sha256(bytes.fromhex(evidence_hex)).hexdigest(),
            "prc_signed_agreement": signed_agreement.hex(),
            "client_pubkey": customer_xy.hex(),
        }, indent=2) + "\n")

        anchors_path = run_dir / "buyer-anchors.json"
        anchors_path.write_text(json.dumps({
            "expectedDeviceId": att.device_id.hex(),
            "expectedAttestationKeyId": att.attestation_key_id.hex(),
            "expectedOpeningChallenge": challenge.hex(),
            "expectedClientPubkey": customer_xy.hex(),
            "expectedAgreementHash": agreement_hash.hex(),
            "expectedMeasurements": {
                "ta_shdr_measurement": att.ta_shdr_measurement.hex(),
                "ta_runtime_measurement": att.ta_runtime_measurement.hex(),
                "tee_runtime_measurement": att.tee_runtime_measurement.hex(),
            },
        }, indent=2) + "\n")

        report_path = run_dir / "report.json"
        bundle_cli = REPO_ROOT / "concordium" / "py" / "v1_bundle.py"
        subprocess.run(
            [sys.executable, str(bundle_cli), "export", str(jsonl_path), "--opening", str(opening_path), "--out", str(report_path)],
            check=True,
        )
        py_verify = subprocess.run(
            [sys.executable, str(bundle_cli), "verify", str(report_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        _log("Python v1_bundle verify: " + py_verify.stdout.strip())

        node_check = subprocess.run(
            [
                "node",
                "--input-type=module",
                "-e",
                (
                    "import { readFileSync } from 'node:fs';"
                    "import { verifyExecutionReportBundle } from './concordium/src/v1-receipts.mjs';"
                    "const report = JSON.parse(readFileSync(process.argv[1], 'utf8'));"
                    "const anchors = JSON.parse(readFileSync(process.argv[2], 'utf8'));"
                    "const out = verifyExecutionReportBundle(report, anchors);"
                    "console.log(JSON.stringify(out));"
                    "if (!out.valid || out.verification_level !== 'buyer_anchored') process.exit(1);"
                ),
                str(report_path),
                str(anchors_path),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
            text=True,
        )
        _log("Node buyer_anchored verify: " + node_check.stdout.strip())

        summary = {
            "status": "STEP1_PASSED",
            "aztec": "off",
            "job_id": job_id_hex,
            "operations": operations,
            "preview_frame_count": preview_frame_count,
            "scope_mask": args.scope_mask,
            "attestation_hash": att.evidence_hash.hex(),
            "receipt0_hash": r0_hash.hex(),
            "receipt1_hash": cp.receipt_v2_full_hash(confirmed_receipts[1]).hex(),
            "terminal_receipt_hash": cp.receipt_v2_full_hash(term).hex(),
            "ta_final_state": close_reply["ta"],
            "artifacts_dir": str(run_dir),
            "report_path": str(report_path),
            "anchors_path": str(anchors_path),
            "node_verification": json.loads(node_check.stdout),
        }
        print(json.dumps(summary, indent=2), flush=True)
        return 0
    finally:
        if relay is not None:
            _log("Cleaning up Jetson relay container ...")
            relay.close()
        if controller_proc is not None:
            _log("Stopping Isaac Sim controller ...")
            _stop_controller(controller_proc)


if __name__ == "__main__":
    raise SystemExit(main())

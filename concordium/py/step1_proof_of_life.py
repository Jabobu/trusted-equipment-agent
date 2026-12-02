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
import hashlib
import json
import os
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


def _start_controller(site: dict, run_dir: Path) -> tuple[subprocess.Popen, Path]:
    check = subprocess.run(["pgrep", "-af", "tools.ros2_server"], capture_output=True, text=True)
    existing = [ln for ln in check.stdout.splitlines() if "tools.ros2_server" in ln and "pgrep" not in ln]
    if existing:
        raise RuntimeError(f"controller already running: {existing[0]}")

    ctrl = site["controller"]
    ws_root = Path(site["workstation"]["root"])
    scene = Path(ctrl["scene_checkout"])
    keys_dir = ws_root / "keys" / "robot"
    dds_profile = ws_root / "public" / "fastdds.workstation.xml"
    domain = str(site["ros_link"]["ros_domain_id"])
    ready_timeout = float(ctrl.get("ready_timeout_seconds", 180))

    out_parent = run_dir / "controller"
    out_parent.mkdir(parents=True, mode=0o700)
    log_path = out_parent / "normal.log"

    env = {
        **{k: v for k, v in os.environ.items() if k not in ("SSHPASS", "JETSON_SSH_PASSWORD")},
        "ISAAC_PYTHON": str(ctrl["isaac_python"]),
        "PRC_ROS_PREFIX": str(ctrl["prc_ros_prefix"]),
        "FASTRTPS_DEFAULT_PROFILES_FILE": str(dds_profile),
        "ROS_DOMAIN_ID": domain,
        "ACCEPT_EULA": "Y",
        "OMNI_KIT_ACCEPT_EULA": "YES",
        "PRIVACY_CONSENT": "N",
    }
    if ctrl.get("python_path"):
        env["PYTHONPATH"] = str(ctrl["python_path"])

    log_handle = open(log_path, "ab")
    proc = subprocess.Popen(
        [
            "bash",
            str(scene / "tools/run_ros2_native.sh"),
            "server",
            str(keys_dir),
            str(out_parent),
            "normal",
            "normal",
        ],
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        env=env,
        start_new_session=True,
    )
    log_handle.close()

    _log(f"Started headless Isaac Sim ROS 2 controller (pid={proc.pid}); waiting for {READY_LINE} ...")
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
            _stop_controller(proc)
            raise RuntimeError(f"controller timed out after {ready_timeout}s; see {log_path}")
        time.sleep(1.0)


def _stop_controller(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    try:
        os.killpg(proc.pid, signal.SIGINT)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.5)
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


class JetsonRelayClient:
    """Runs jetson_relay_worker.py inside the Jetson's pinned PRC container over SSH."""

    def __init__(self, site: dict, worker_script: Path, run_tag: str):
        self.site = site
        self.worker_script = worker_script
        self.run_tag = run_tag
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
            text=True,
            bufsize=1,
        )
        ready = self._read_reply()
        if not ready.get("ok") or ready.get("event") != "ready":
            raise RuntimeError(f"Jetson relay failed to start: {ready}")
        return ready

    def _read_reply(self) -> dict:
        assert self.proc is not None and self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if not line:
            rc = self.proc.poll()
            raise RuntimeError(f"Jetson relay closed stdout unexpectedly (rc={rc})")
        return json.loads(line)

    def call(self, payload: dict) -> dict:
        assert self.proc is not None and self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
        self.proc.stdin.flush()
        reply = self._read_reply()
        if not reply.get("ok"):
            raise RuntimeError(f"Jetson relay op={payload.get('op')} failed: {reply.get('error')}")
        return reply

    def close(self) -> None:
        if self.proc is not None:
            try:
                if self.proc.poll() is None and self.proc.stdin is not None:
                    self.proc.stdin.write(json.dumps({"op": "quit"}) + "\n")
                    self.proc.stdin.flush()
                    self.proc.wait(timeout=15)
            except Exception:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=5)
                except Exception:
                    self.proc.kill()
            self.proc = None
        try:
            self._ssh_check(f"rm -rf {shlex.quote(self.remote_tmp)}", timeout=15)
        except Exception:
            pass


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--site",
        default=os.environ.get("LEASE_ACCEPTANCE_SITE", "/home/nuc/secure-leasing-workstation/config/site.json"),
    )
    parser.add_argument("--scope-mask", type=int, choices=(1, 3), default=3)
    parser.add_argument("--operations", default="0", help="Comma-separated op indices, e.g. '0' for Move A or '0,1' for A+B")
    args = parser.parse_args()

    operations = [int(x.strip()) for x in args.operations.split(",") if x.strip()]
    if operations not in ([0], [0, 1]):
        raise ValueError("operations must be '0' (Move A) or '0,1' (Move A + Move B)")

    site = json.loads(Path(args.site).read_text())
    ws_root = Path(site["workstation"]["root"])
    ctrl = site["controller"]

    run_tag = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    run_dir = REPO_ROOT / "concordium" / "data" / f"step1-{run_tag}"
    run_dir.mkdir(parents=True, mode=0o700)

    # Load pinned V1 scene & policy modules on the workstation for independent evidence verification
    scene_path = ctrl["scene_checkout"]
    manifest_path = str(ws_root / "public" / "deployment-final.json")
    policy_path = str(ws_root / "public" / "policy.json")
    runtime_path = str(ws_root / "public" / "runtime-normal.json")
    policy_fp = ctrl["policy_fingerprint"]

    pinned_scene(scene_path, manifest_path)
    protocol, _, fixture, scene_mod, _, checker_module = modules()
    pins = trusted_identity_pins(manifest_path)
    policy, fingerprint = require_lease_policy(policy_path, protocol, fixture, scene_mod, policy_fp, pins)
    descriptor = policy["descriptor"]
    authority_key = load_der_public_key(descriptor["ta_command_public_der"])
    evidence_key = load_der_public_key(descriptor["controller_evidence_public_der"])
    checker = checker_module.SceneChecker(authority_key, evidence_key, checker_module.load_policy())
    _, program = scene_mod.read_configuration()
    runtime_bytes = Path(runtime_path).read_bytes()

    controller_proc = None
    relay = None
    try:
        # 1. Start headless Isaac Sim ROS 2 controller
        controller_proc, ctrl_log = _start_controller(site, run_dir)

        # 2. Launch Aztec-free Jetson TA + ROS 2 relay container
        worker_script = REPO_ROOT / "concordium" / "py" / "jetson_relay_worker.py"
        relay = JetsonRelayClient(site, worker_script, run_tag)
        ready = relay.start()
        _log(f"Jetson relay ready; TA state: {ready['ta']}")
        if ready["ta"]["state"] != "idle":
            raise RuntimeError(f"Jetson TA is not idle before Step 1: {ready['ta']}")

        # 3. Fresh opening attestation
        challenge = os.urandom(32)
        _log(f"Requesting fresh OP-TEE opening attestation (challenge={challenge.hex()[:16]}...) ...")
        att_reply = relay.call({"op": "attest", "challenge_hex": challenge.hex()})
        evidence_hex = att_reply["evidence_hex"]
        att = pa.PlatformAttestationEvidence.from_hex(evidence_hex)
        if att.purpose != pa.PURPOSE_OPENING or att.challenge != challenge:
            raise RuntimeError("opening attestation purpose or challenge mismatch")
        _log(
            f"Verified OP-TEE opening attestation: device_id={att.device_id.hex()[:16]}... "
            f"ta_uuid={att.ta_uuid.hex()}"
        )

        # 4. Generate fresh job ID & ephemeral P-256 customer signing key, sign 216-byte PRC agreement
        job_id = os.urandom(32)
        job_id_hex = job_id.hex()
        customer_priv = ec.generate_private_key(ec.SECP256R1())
        customer_xy = _pub_xy(customer_priv)
        agreement_body = encode_agreement(
            job_id=job_id,
            customer_xy=customer_xy,
            policy_fingerprint=bytes.fromhex(fingerprint),
            scope_mask=args.scope_mask,
        )
        signed_agreement = agreement_body + prc_sign(agreement_body, customer_priv)
        agreement_hash = hashlib.sha256(agreement_body).digest()
        _log(f"Opening hardware lease on Jetson TA (job_id={job_id_hex[:16]}..., scope_mask={args.scope_mask}) ...")

        events: list[dict] = []

        # 5. begin_job -> Receipt 0 -> verify -> co-sign -> confirm
        r0_reply = relay.call({"op": "begin_job", "signed_agreement_hex": signed_agreement.hex()})
        r0 = cp.ReceiptV2.from_hex(r0_reply["receipt0_hex"])
        if not cp.verify_jetson_sig_v2(r0, att.receipt_public_key):
            raise RuntimeError("Receipt 0 TA signature invalid")
        if r0.job_id != job_id or r0.sequence != 0 or r0.command_digest != cp.sha256(job_id + customer_xy):
            raise RuntimeError("Receipt 0 opening fields mismatch")
        if r0.sensor_digest != agreement_hash or r0.post_fk_ok:
            raise RuntimeError("Receipt 0 agreement hash or post_fk_ok mismatch")

        events.append({
            "job_id": job_id_hex,
            "event": "begin_job",
            "client_pubkey": customer_xy.hex(),
            "platform_attestation_evidence_hex": evidence_hex,
            "prc_signed_agreement": signed_agreement.hex(),
            "receipt": r0.to_hex(),
        })

        r0_cosig = _cosign_v2_with_cryptography(r0, customer_priv)
        relay.call({"op": "confirm", "client_cosig_hex": r0_cosig.hex()})
        r0_confirmed = cp.ReceiptV2(**{**r0.__dict__, "client_cosig": r0_cosig})
        r0_hash = cp.receipt_v2_full_hash(r0_confirmed)
        events.append({"job_id": job_id_hex, "event": "confirm_state", "receipt": r0_confirmed.to_hex()})
        _log(f"Co-signed & confirmed Receipt 0 (hash={r0_hash.hex()[:16]}...).")

        # 6. begin_run("normal")
        run_reply = relay.call({"op": "begin_run", "scenario": "normal"})
        run_nonce = bytes.fromhex(run_reply["run_nonce_hex"])
        _log(f"TA began PRC run (run_nonce={run_nonce.hex()}).")

        # 7. Dispatch requested operations (Move A = 0, optionally Move B = 1)
        prev_receipt = r0_confirmed
        confirmed_receipts = [r0_confirmed]
        max_expiry_ns = time.monotonic_ns() + WORK_EXPIRY_SECONDS * 10**9

        for seq_num, op_index in enumerate(operations, start=1):
            op_label = "A" if op_index == 0 else "B"
            binding = dict(
                descriptor["static_bindings"][SCENARIOS.index("normal")][op_index],
                run_id="normal-" + run_nonce.hex(),
                runtime_metadata_sha256=hashlib.sha256(runtime_bytes).hexdigest(),
            )
            binding_raw = protocol.encode(binding)
            intent_body = encode_intent(
                job_id=job_id,
                receipt0_hash=r0_hash,
                customer_xy=customer_xy,
                policy_fingerprint=bytes.fromhex(fingerprint),
                agreement_hash=agreement_hash,
                receipt_sequence=seq_num,
                operation_id=derive_operation_id(job_id, r0_hash, seq_num),
                run_nonce=run_nonce,
                scenario=SCENARIOS.index("normal"),
                operation_index=op_index,
                static_command_sha256=hashlib.sha256(descriptor["static_commands"][op_index]).digest(),
                binding_sha256=hashlib.sha256(binding_raw).digest(),
                controller_seq_min=1,
                controller_seq_max=len(operations),
                max_expiry_ns=max_expiry_ns,
            )
            signed_intent = intent_body + prc_sign(intent_body, customer_priv)

            _log(f"Dispatching Move {op_label} (op={op_index}, seq={seq_num}) through Jetson TA -> ROS 2 -> Isaac Sim ...")
            t0 = time.monotonic()
            disp = relay.call({
                "op": "dispatch",
                "signed_intent_hex": signed_intent.hex(),
                "binding_hex": binding_raw.hex(),
                "runtime_hex": runtime_bytes.hex(),
                "operation_index": op_index,
            })["result"]
            dt = time.monotonic() - t0
            _log(f"Move {op_label} completed in {dt:.2f}s (status={disp['status']}).")
            if disp["status"] != "AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE":
                raise RuntimeError(f"unexpected dispatch status: {disp['status']}")

            # Independent customer-side verification of controller motion evidence
            verdict, _, ev = verify_leased_pair(
                agreement_raw=agreement_body,
                signed_intent=signed_intent,
                expected_job_id=job_id,
                expected_origin=r0_hash,
                expected_customer_xy=customer_xy,
                expected_policy=bytes.fromhex(fingerprint),
                expected_receipt_sequence=seq_num,
                expected_binding=binding,
                runtime_json=runtime_bytes,
                hello_raw=bytes.fromhex(disp["hello"]),
                binding_raw=bytes.fromhex(disp["binding"]),
                command_raw=bytes.fromhex(disp["command"]),
                report_raw=bytes.fromhex(disp["report"]),
                authority_key=authority_key,
                evidence_key=evidence_key,
                checker=checker,
                protocol=protocol,
                fixture=fixture,
                scene_checker=checker_module,
                program=program,
                expected_static_sha256=hashlib.sha256(descriptor["static_commands"][op_index]).digest(),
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
            if not cp.verify_jetson_sig_v2(rn, att.receipt_public_key):
                raise RuntimeError(f"Receipt {seq_num} TA signature invalid")
            if rn.prev_hash != cp.receipt_v2_full_hash(prev_receipt) or rn.origin_hash != r0_hash:
                raise RuntimeError(f"Receipt {seq_num} chain link invalid")

            events.append({"job_id": job_id_hex, "event": "prc_execution", "receipt": rn.to_hex()})
            rn_cosig = _cosign_v2_with_cryptography(rn, customer_priv)
            relay.call({"op": "confirm", "client_cosig_hex": rn_cosig.hex()})
            rn_confirmed = cp.ReceiptV2(**{**rn.__dict__, "client_cosig": rn_cosig})
            confirmed_receipts.append(rn_confirmed)
            prev_receipt = rn_confirmed
            events.append({"job_id": job_id_hex, "event": "prc_receipt_confirmed", "receipt": rn_confirmed.to_hex()})
            _log(f"Co-signed & confirmed Receipt {seq_num} (hash={cp.receipt_v2_full_hash(rn_confirmed).hex()[:16]}...).")

        # 8. Close lease on Jetson TA -> terminal receipt -> confirm TA IDLE
        _log("Closing lease on Jetson TA ...")
        close_reply = relay.call({"op": "close_job"})
        term_hex = close_reply["terminal_receipt_hex"]
        term = cp.ReceiptV2.from_hex(term_hex)
        if not cp.verify_jetson_sig_v2(term, att.receipt_public_key):
            raise RuntimeError("Terminal receipt TA signature invalid")
        if close_reply["ta"]["state"] != "idle":
            raise RuntimeError(f"TA did not return to idle after close_job: {close_reply['ta']}")
        events.append({"job_id": job_id_hex, "event": "close_job", "receipt": term_hex})
        _log(
            f"Lease closed cleanly! Terminal receipt seq={term.sequence}, "
            f"hash={cp.receipt_v2_full_hash(term).hex()[:16]}..., TA state={close_reply['ta']['state']}."
        )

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
            _log("Stopping headless Isaac Sim controller ...")
            _stop_controller(controller_proc)


if __name__ == "__main__":
    raise SystemExit(main())

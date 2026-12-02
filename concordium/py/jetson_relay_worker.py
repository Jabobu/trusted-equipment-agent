#!/usr/bin/env python3
"""Aztec-free Jetson TA + ROS 2 JSON-line worker for Concordium demo sessions.

Runs inside the Jetson's pinned PRC container (which already carries ROS 2 Jazzy,
prc_interfaces, /dev/tee0, libteec.so.2, tee_helper, prc_lease_helper, and the
immutable V1 release tree). Reads one JSON command per line on stdin and writes
one JSON response per line on stdout. Never prints logs to stdout.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path


def _ta_state(tee_helper_bin: str) -> dict:
    proc = subprocess.run(
        [tee_helper_bin, "getstate"],
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    if "0xffff0007" in combined.lower():
        return {"state": "idle", "detail": "no lease held (TEE_ERROR_BAD_STATE)"}
    if proc.returncode != 0 or not proc.stdout.strip():
        return {"state": "unknown", "detail": combined[-240:] or f"exit {proc.returncode}"}
    raw_hex = proc.stdout.strip().split()[-1].lower()
    raw = bytes.fromhex(raw_hex)
    if len(raw) != 334:
        return {"state": "unknown", "detail": f"unexpected receipt size {len(raw)}"}
    job_id = raw[0:32].hex()
    seq = int.from_bytes(raw[32:36], "little")
    is_terminal = seq > 0 and not any(raw[68:100]) and not any(raw[101:133])
    if is_terminal:
        return {
            "state": "idle",
            "job_id": job_id,
            "sequence": seq,
            "receipt": raw_hex,
            "detail": f"last lease closed at terminal seq {seq}",
        }
    return {
        "state": "active",
        "job_id": job_id,
        "sequence": seq,
        "receipt": raw_hex,
    }


def _status(tee_helper, prc_helper):
    ta = _ta_state(tee_helper)
    if ta["state"] == "active":
        # getstate can still show the previous confirmed receipt after authorize.
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "pending"
            result = subprocess.run([prc_helper, "pending", str(out)], capture_output=True, timeout=45)
            if result.returncode == 0 and out.stat().st_size == 200:
                ta["pending"] = True
            elif result.returncode and b"command 0xffff0007 origin " in result.stderr:
                ta["pending"] = False
            else:
                raise RuntimeError("Could not establish protected TA pending state")
    return ta


def _emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tee-helper", required=True)
    parser.add_argument("--prc-helper", required=True)
    parser.add_argument("--prc-scene", required=True)
    parser.add_argument("--prc-policy", required=True)
    parser.add_argument("--prc-policy-fingerprint", required=True)
    parser.add_argument("--prc-manifest", required=True)
    parser.add_argument("--prc-archive", required=True)
    args = parser.parse_args()

    from runtime.cell.coordinator.prc_lease import PrcLeaseHelper, build_ros_executor
    from runtime.cell.coordinator.tee_helper import TeeHelper

    tee = TeeHelper(binary_path=args.tee_helper)
    prc_helper = PrcLeaseHelper(args.prc_helper)
    executor = None

    def ensure_executor():
        nonlocal executor
        if executor is None:
            executor = build_ros_executor(
                helper=args.prc_helper,
                scene_path=args.prc_scene,
                policy_path=args.prc_policy,
                policy_fingerprint=args.prc_policy_fingerprint,
                manifest=args.prc_manifest,
                archive=args.prc_archive,
            )
        return executor

    _emit({"ok": True, "event": "ready", "ta": _ta_state(args.tee_helper)})

    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
                op = req.get("op")
                if op == "status":
                    _emit({"ok": True, "ta": _status(args.tee_helper, args.prc_helper)})
                elif op == "get_pubkey":
                    _emit({"ok": True, "pubkey_hex": tee.get_pubkey()})
                elif op == "attest":
                    evidence_hex = tee.attest("opening", req["challenge_hex"])
                    _emit({"ok": True, "evidence_hex": evidence_hex})
                elif op == "begin_job":
                    signed_agreement = bytes.fromhex(req["signed_agreement_hex"])
                    receipt0 = prc_helper.begin_job(signed_agreement)
                    _emit({"ok": True, "receipt0_hex": receipt0.hex()})
                elif op == "confirm":
                    tee.confirm_state(req["client_cosig_hex"])
                    _emit({"ok": True, "ta": _ta_state(args.tee_helper)})
                elif op == "begin_run":
                    scenario = req.get("scenario", "normal")
                    nonce = ensure_executor().begin_run(scenario)
                    _emit({"ok": True, "run_nonce_hex": nonce.hex()})
                elif op == "dispatch":
                    res = ensure_executor().dispatch(
                        bytes.fromhex(req["signed_intent_hex"]),
                        bytes.fromhex(req["binding_hex"]),
                        bytes.fromhex(req["runtime_hex"]),
                        int(req["operation_index"]),
                    )
                    _emit({"ok": True, "result": res})
                elif op == "close_job":
                    terminal_hex = tee.close_job()
                    _emit({"ok": True, "terminal_receipt_hex": terminal_hex, "ta": _ta_state(args.tee_helper)})
                elif op == "quit":
                    _emit({"ok": True, "event": "bye"})
                    break
                else:
                    _emit({"ok": False, "error": f"unknown op: {op}"})
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(traceback.format_exc() + "\n")
                sys.stderr.flush()
                _emit({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
    finally:
        if executor is not None:
            try:
                executor.ros_node.destroy_node()
            except Exception:
                pass
            try:
                executor.rclpy.shutdown()
            except Exception:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

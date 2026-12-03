#!/usr/bin/env python3
"""Outbound Step 2 relay. Use the same workstation environment as Step 1."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import signal
import tempfile
import time
from threading import Condition, Lock, Thread
import urllib.error
import urllib.parse
import urllib.request
from uuid import uuid4

from window_preview import WindowPreview

REPO_ROOT = Path(__file__).resolve().parents[2]

PROXY = "https://wallet-proxy.testnet.concordium.com"
NETWORK = "ccd:4221332d34e1694168c2a0c0b3fd0f27"
MAX_SNAPSHOT = 256 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_jpeg(data):
    invalid = ValueError("invalid or oversized JPEG snapshot")
    if len(data) > MAX_SNAPSHOT or not data.startswith(b"\xff\xd8") or not data.endswith(b"\xff\xd9"):
        raise invalid
    pos = 2
    frame = scan = in_scan = False
    while pos < len(data):
        if in_scan:
            pos = data.find(b"\xff", pos)
        if pos < 0 or data[pos] != 0xff:
            raise invalid
        while data[pos] == 0xff:  # EOI guarantees a final non-FF byte.
            pos += 1
        marker = data[pos]
        pos += 1
        if in_scan and (marker == 0 or 0xd0 <= marker <= 0xd7):
            continue  # Stuffed FF or restart marker inside entropy-coded data.
        in_scan = False
        if marker == 0xd9:
            if scan and pos == len(data):
                return
            raise invalid
        length = int.from_bytes(data[pos:pos + 2], "big")
        if length < 2 or pos + length > len(data) - 2:
            raise invalid
        if 0xc0 <= marker <= 0xc3:
            if (frame or length < 11 or length != 8 + 3 * data[pos + 7]
                    or data[pos + 3:pos + 5] == b"\0\0" or data[pos + 5:pos + 7] == b"\0\0"):
                raise invalid
            frame = True
        elif marker == 0xda:
            if not frame or length < 8 or length != 6 + 2 * data[pos + 2]:
                raise invalid
            scan = in_scan = True
        elif marker not in (0xc4, 0xcc, 0xdb, 0xdd, 0xfe) and not 0xe0 <= marker <= 0xef:
            raise invalid
        pos += length
    raise invalid


def validate_token(token):
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token):
        raise ValueError("RELAY_TOKEN must contain only printable non-whitespace ASCII")
    return token


def error_summary(exc):
    if isinstance(exc, urllib.error.HTTPError):
        return f"{type(exc).__name__} (HTTP {exc.code:d})"
    return type(exc).__name__


def put_snapshot(url, jpeg_bytes, token, *, seq, kind):
    validate_jpeg(jpeg_bytes)
    req = urllib.request.Request(url, data=jpeg_bytes, method="PUT", headers={
        "Content-Type": "image/jpeg", "Authorization": "Bearer " + validate_token(token),
        "X-Snapshot-Seq": str(seq), "X-Snapshot-Kind": kind,
        "User-Agent": "trusted-equipment-agent-relay/1.0",
    })
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=10):
        pass  # urllib raises for unsuccessful responses and redirects.


def request_json(url, body=None, token=None):
    headers = {"Content-Type": "application/json", "User-Agent": "trusted-equipment-agent-relay/1.0"}
    if token is not None:
        headers["Authorization"] = "Bearer " + validate_token(token)
    req = urllib.request.Request(url, headers=headers, data=json.dumps(body).encode() if body is not None else None)
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=20) as response:
        data = response.read(262145)
    if len(data) > 262144:
        raise ValueError("oversized response")
    return json.loads(data)


def history_memo(payer, tx):
    url = PROXY + "/v1/accTransactions/" + urllib.parse.quote(payer, safe="") + "?limit=100&order=d"
    cursor = None
    while True:
        page = request_json(url + ("" if cursor is None else f"&from={cursor}"))["transactions"]
        for row in page:
            if row["transactionHash"] == tx:
                details = row["details"]
                return details.get("memo") if details.get("type") == "transferWithMemo" else None
        if len(page) < 100:
            return None
        last = page[-1]["id"]
        if type(last) is not int or (cursor is not None and last >= cursor):
            raise ValueError("invalid history cursor")
        cursor = last


def verify_payment(cmd, origin, robot):
    f = cmd["fields"]
    expected = dict(v=1, kind="robot_session", network=NETWORK, origin=origin,
                    robot_id=robot, session_id=cmd["session_id"], job_id=cmd["job_id"],
                    scope_mask=cmd["scope_mask"], hold_expires_at=f["hold_expires_at"],
                    amount=os.getenv("PRICE_MICRO_CCD", "10000"), asset="CCD",
                    pay_to=os.environ["PAY_TO"], fee_payer=os.environ["FEE_PAYER"])
    tx = cmd["transaction"]
    if (f != expected or not re.fullmatch("[0-9a-f]{64}", tx) or
            cmd["scope_mask"] not in (1, 3) or not re.fullmatch("[0-9a-f]{64}", cmd["job_id"])):
        raise ValueError("payment command mismatch")
    digest = hashlib.sha256(json.dumps(expected, separators=(",", ":")).encode()).hexdigest()
    if cmd.get("payment_mode") == "sponsor_first":
        ticket = cmd.get("prepare_ticket")
        if not isinstance(ticket, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", ticket):
            raise ValueError("invalid prepare ticket")
        resource = f"{origin}/v1/robots/{robot}/sessions/{cmd['session_id']}/quote/{digest}"
        receipt = dict(kind="x402-concordium-receipt", v=1, network=NETWORK, asset=expected["asset"],
                       amount=expected["amount"], payTo=expected["pay_to"], resource=resource, ticket=ticket)
        receipt_hash = hashlib.sha256(json.dumps(receipt, separators=(",", ":")).encode()).hexdigest()
        memo = "d81858487846" + ("x402r:" + receipt_hash).encode().hex()
    else:
        memo = "d81858477845" + ("x402:" + digest).encode().hex()
    status = request_json(PROXY + "/v0/submissionStatus/" + tx)
    if (status.get("status") != "finalized" or status.get("outcome") != "success" or
            status.get("transactionHash") != tx or status.get("sender") != cmd["payer"] or
            status.get("to") != f["pay_to"] or str(status.get("amount")) != f["amount"] or
            status.get("sponsor", {}).get("sponsor") != f["fee_payer"]):
        raise ValueError("wallet proxy transfer mismatch")
    actual = status.get("memo")
    if "memo" not in status:
        actual = history_memo(cmd["payer"], tx)
    if not (isinstance(actual, str) and actual.lower() == memo):
        raise ValueError("wallet proxy session memo missing or incorrect")


class ControllerGroup:
    """A controller can outlive the relay while its confirmed scene is leased."""
    def __init__(self, identity):
        self.pid, self.start, self.boot = identity

    @staticmethod
    def identify(pid):
        stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        if stat[0] == "Z" or int(stat[2]) != pid:
            raise ProcessLookupError("Controller process group is gone")
        return [pid, stat[19], Path("/proc/sys/kernel/random/boot_id").read_text().strip()]

    def poll(self):
        try:
            if self.identify(self.pid) == [self.pid, self.start, self.boot]:
                return None
        except (FileNotFoundError, ProcessLookupError):
            pass
        return 1


@contextmanager
def snapshot_warnings():
    try:
        yield
    except Exception as exc:
        print(f"Snapshot warning: {error_summary(exc)}", file=sys.stderr, flush=True)


class SnapshotUploader:
    """Serialize PUTs with one pending slot per kind and priority for checked frames."""
    def __init__(self, endpoint, token, last_checked_digest, save_digest, next_seq):
        self.url, self.token = endpoint + "/snapshot", token
        self.last_checked_digest, self.save_digest = last_checked_digest, save_digest
        self.condition = Condition()
        self.next_seq = next_seq
        self.pending_checked = None
        self.preview = None
        self.preview_enabled = self.restore_checked = self.closing = False
        self.worker = Thread(target=self._run, name="snapshot-uploader", daemon=True)
        self.worker.start()

    def start_preview(self):
        with self.condition:
            self.preview_enabled = True

    def submit_preview(self, frame):
        with self.condition:
            if self.preview_enabled and not self.closing:
                self.preview = frame
                self.condition.notify()

    def stop_preview(self):
        with self.condition:
            self.preview_enabled = False
            self.preview = None

    def sync_checked(self, path):
        # Serialize file sampling on the polling and move threads. latest.jpg is
        # atomically replaced, so each open sees a complete controller capture.
        with self.condition:
            try:
                with open(path, "rb") as stream:
                    data = stream.read(MAX_SNAPSHOT + 1)
            except FileNotFoundError:
                return
            digest = hashlib.sha256(data).hexdigest()
            previous = self.pending_checked[0] if self.pending_checked else self.last_checked_digest
            restore = self.restore_checked and not self.preview_enabled and self.pending_checked is None
            if previous == digest and not restore:
                return
            validate_jpeg(data)
            self.stop_preview()
            self.pending_checked = (digest, data)
            self.condition.notify()

    def _run(self):
        digest_invalidated = False
        while True:
            with self.condition:
                self.condition.wait_for(lambda: self.closing or self.pending_checked or self.preview is not None)
                if self.pending_checked:
                    digest, data = self.pending_checked
                elif self.closing:
                    return
                else:
                    digest, data = None, self.preview
                    self.preview = None
                    self.restore_checked = True
            try:
                # A crash or timeout during a preview PUT leaves the public image
                # uncertain. A restarted relay must re-send even an identical JPEG.
                if digest is None and not digest_invalidated:
                    self.save_digest(None)
                    digest_invalidated = True
                put_snapshot(self.url, data, self.token, seq=self.next_seq(),
                             kind="preview" if digest is None else "checked")
                if digest is not None:
                    self.save_digest(digest)
                    digest_invalidated = False
                    with self.condition:
                        self.last_checked_digest = digest
                        self.restore_checked = False
                        if self.pending_checked[0] == digest:
                            self.pending_checked = None
            except Exception as exc:
                print(f"Snapshot upload warning: {error_summary(exc)}", file=sys.stderr, flush=True)
                if digest is not None:
                    with self.condition:
                        self.condition.wait_for(lambda: self.closing or self.pending_checked[0] != digest, timeout=2)
                        if self.closing and self.pending_checked[0] == digest:
                            return

    def close(self):
        with self.condition:
            self.stop_preview()
            self.closing = True
            self.condition.notify()
        self.worker.join()


class Lab:
    def __init__(self, site, folder, db, controller_mode="headless"):
        import step1_proof_of_life as hardware
        self.hardware = hardware
        self.site, self.folder, self.db = site, folder, db
        self.controller_mode = controller_mode
        self.db_lock = Lock()
        db.execute("CREATE TABLE IF NOT EXISTS snapshot_upload (endpoint TEXT PRIMARY KEY, digest TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS snapshot_sequence (endpoint TEXT PRIMARY KEY, seq INTEGER NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS recovery (id INTEGER PRIMARY KEY, data TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS commands(id TEXT PRIMARY KEY, result TEXT)")
        row = db.execute("SELECT data FROM recovery WHERE id=1").fetchone()
        self.state = json.loads(row[0]) if row else {"pending_command": None, "unsent_results": []}
        self.controller = self.relay = self.lease = None
        self.uploader = None
        self.fault = False
        if self.state.get("controller"):
            owned = ControllerGroup(self.state["controller"])
            if owned.poll() is None:
                self.controller = owned

    def checkpoint(self, result=None):
        with self.db_lock, self.db:
            if result is not None:
                self.db.execute("INSERT OR REPLACE INTO commands VALUES (?, ?)", (result["command_id"], json.dumps(result)))
            self.db.execute("INSERT OR REPLACE INTO recovery VALUES (1, ?)", (json.dumps(self.state),))

    def client(self, tag):
        return self.hardware.JetsonRelayClient(self.site, Path(__file__).with_name("jetson_relay_worker.py"), tag)

    def start(self):
        if self.state.get("relay_tag"):
            self.client(self.state["relay_tag"]).close()
        self.state["relay_tag"] = uuid4().hex
        self.checkpoint()
        self.relay = self.client(self.state["relay_tag"])
        self.relay.start()
        self.reconcile()
        self.fault = False
        if self.controller is None or self.controller.poll() is not None or self.state.get("controller_starting"):
            self.stop_controller()
        if self.state["unsent_results"]:
            return
        if self.controller is None:
            if self.state.get("run_nonce_hex") and not self.state.get("terminal_receipt"):
                # A new simulator cannot stand in for the scene that performed Move A.
                return
            run = Path(tempfile.mkdtemp(dir=self.folder))
            snapshot_file = run / "latest.jpg"
            def record_process(proc):
                self.state.update(controller=ControllerGroup.identify(proc.pid), controller_starting=True,
                                  snapshot_file=str(snapshot_file))
                self.checkpoint()

            try:
                self.controller, _ = self.hardware._start_controller(self.site, run, record_process,
                    controller_mode=self.controller_mode, snapshot_file=snapshot_file)
            except BaseException:
                # _start_controller tears down its process on an unsuccessful launch.
                self.stop_controller()
                raise
            self.state["controller_starting"] = False
            self.checkpoint()

    def start_uploader(self, endpoint, token):
        with self.db_lock:
            row = self.db.execute("SELECT digest FROM snapshot_upload WHERE endpoint=?", (endpoint,)).fetchone()

        def save_digest(digest):
            with self.db_lock, self.db:
                if digest is None:
                    self.db.execute("DELETE FROM snapshot_upload WHERE endpoint=?", (endpoint,))
                else:
                    self.db.execute("INSERT OR REPLACE INTO snapshot_upload VALUES (?, ?)", (endpoint, digest))

        def next_seq():
            # Commit before sending: even a lost response or a backwards clock
            # after restart must never allow a previously issued number to recur.
            with self.db_lock, self.db:
                row = self.db.execute("""INSERT INTO snapshot_sequence VALUES (?, ?)
                    ON CONFLICT(endpoint) DO UPDATE SET seq=max(seq+1, excluded.seq)
                    RETURNING seq""", (endpoint, int(time.time() * 1000) + 1)).fetchone()
            return row[0]

        self.uploader = SnapshotUploader(endpoint, token, row[0] if row else None, save_digest, next_seq)
        return self.uploader

    def sync_snapshot(self):
        path = self.state.get("snapshot_file")
        if path and self.uploader:
            with snapshot_warnings():
                self.uploader.sync_checked(path)

    def inspect(self):
        return self.relay.call({"op": "status"})["ta"]

    def reconcile(self):
        ta = self.inspect()
        s = self.state
        cmd = s["pending_command"]
        if not s.get("job_id"):
            if ta["state"] != "idle":
                raise RuntimeError("TA held without local recovery state")
            return
        if not self.lease:
            self.lease = self.hardware.VerifiedLease(self.site, self.relay, s, self.checkpoint)
        if ta["state"] == "idle":
            if cmd and cmd["type"] == "close" and ta.get("job_id") == s["job_id"]:
                self.lease.accept_terminal({"ta": ta, "terminal_receipt_hex": ta["receipt"]})
                self.finish_command()
            elif s.get("terminal_receipt"):
                if s["terminal_receipt"] != ta.get("receipt"):
                    raise RuntimeError("Closed TA receipt differs from journal")
            elif s["phase"] not in ("claimed", "begin_job"):
                raise RuntimeError("Expected an active TA lease")
            return
        if ta["state"] != "active" or ta.get("job_id") != s["job_id"]:
            raise RuntimeError("TA job differs from saved lease")
        if ta.get("pending") is not False:
            raise RuntimeError("Uncertain TA operation requires inspection")
        if s["phase"] == "begin_job" and ta["sequence"] == 0:
            self.lease.accept_opening(ta["receipt"])
        elif s["phase"] == "confirm" and ta["receipt"] == s["confirming_receipt"]:
            self.lease.record_confirmation()
        elif s["phase"] in ("dispatch", "confirm", "begin_run"):
            raise RuntimeError("Uncertain TA operation requires inspection")
        elif not s["receipts"] or ta["receipt"] != s["receipts"][-1]:
            raise RuntimeError("TA receipt differs from confirmed lease")
        if cmd and cmd["type"] != "close" and len(s["receipts"]) == (2 if cmd["move"] == "A" else 3):
            self.finish_command()

    def stop_controller(self):
        if self.controller and self.controller.poll() is None:
            self.hardware._stop_controller(self.controller)
        self.controller = None
        self.state.update(controller=None, controller_starting=False, snapshot_file=None)
        self.checkpoint()

    def stop(self, *, restart=False, inspect=True):
        if self.relay:
            try:
                if inspect:
                    self.reconcile()
            except (OSError, ValueError, RuntimeError) as exc:
                print(f"Relay recovery: {exc}", file=sys.stderr, flush=True)
                self.fault = True
            finally:
                self.relay.close()
                self.relay = self.lease = None
        if (restart or not self.state.get("job_id") or self.state.get("terminal_receipt")
                or self.controller is None or self.controller.poll() is not None):
            self.stop_controller()
        else:
            self.checkpoint()

    def finish_command(self):
        s = self.state
        cmd = s["pending_command"]
        result = dict(command_id=cmd["command_id"], session_id=s["session_id"], bundle=self.lease.bundle(),
                      verdict="CONFORMANT", ta_state="idle" if s.get("terminal_receipt") else "active")
        s["unsent_results"].append(result)
        s["pending_command"] = None
        # Save the result and deduplication record in the same SQLite commit.
        self.checkpoint(result)

    def move(self, index):
        if self.controller_mode != "visual" or self.controller is None or self.uploader is None:
            return self.lease.move(index)
        preview = None
        try:
            with snapshot_warnings():
                self.uploader.start_preview()
                preview = WindowPreview(self.controller.pid, self.uploader.submit_preview, validator=validate_jpeg)
                preview.start()
            return self.lease.move(index)
        finally:
            # Submit a newly published checked frame before waiting for gst-launch.
            self.sync_snapshot()
            with snapshot_warnings():
                if preview:
                    preview.stop()
            with snapshot_warnings():
                self.uploader.stop_preview()
            self.sync_snapshot()  # Also restore identical pixels after a preview.

    def execute(self, cmd):
        s = self.state
        ta = self.inspect()
        if s["pending_command"] and s["pending_command"] != cmd:
            raise ValueError("Another command is pending")
        if cmd["type"] == "open_and_move" and not s.get("job_id"):
            if ta["state"] != "idle":
                raise ValueError("TA already held")
            s.update(session_id=cmd["session_id"], job_id=cmd["job_id"], scope_mask=cmd["scope_mask"],
                     customer_priv_hex=None, customer_xy_hex=None, opening_evidence_hex=None,
                     opening_challenge_hex=None, signed_agreement_hex=None, run_nonce_hex=None,
                     receipts=[], terminal_receipt=None, phase="claimed")
            self.lease = self.hardware.VerifiedLease(self.site, self.relay, s, self.checkpoint)
        if (s.get("session_id"), s.get("job_id"), s.get("scope_mask")) != (cmd["session_id"], cmd["job_id"], cmd["scope_mask"]):
            raise ValueError("Relay session mismatch")
        s["pending_command"] = cmd
        self.checkpoint()
        self.reconcile()
        if not s["pending_command"]:
            return
        if cmd["type"] == "open_and_move" and cmd["move"] == "A":
            if s["phase"] == "claimed":
                self.lease.open()
            elif s["phase"] == "begin_job" and ta["state"] == "idle":
                reply = self.relay.call({"op": "begin_job", "signed_agreement_hex": s["signed_agreement_hex"]})
                self.lease.accept_opening(reply["receipt0_hex"])
            if not s["run_nonce_hex"]:
                self.lease.begin_run()
            self.move(0)
        elif cmd["type"] == "move" and cmd["move"] == "B":
            self.move(1)
        elif cmd["type"] == "close":
            self.lease.close()
        else:
            raise ValueError("Unknown command")
        self.finish_command()

    def deliver(self, endpoint, token):
        s = self.state
        while s["unsent_results"]:
            result = s["unsent_results"][0]
            ack = request_json(endpoint + "/result", result, token)
            if ack.get("ok") is not True:
                raise ValueError("Worker did not acknowledge saved command result")
            s["unsent_results"].pop(0)
            if result["ta_state"] == "idle":
                s["restart_required"] = True
            self.checkpoint()
        if s.get("restart_required"):
            # Close acceptance atomically disables readiness on the Worker.
            self.stop(restart=True)
            self.state = {"pending_command": None, "unsent_results": [], "relay_tag": s.get("relay_tag")}
            self.checkpoint()
            self.fault = False


def serve(lab, origin, robot, token):
    endpoint = origin + "/internal/robots/" + robot
    future = None
    with closing(lab.start_uploader(endpoint, token)), ThreadPoolExecutor(max_workers=1) as executor:
        while True:
            delay = 2
            try:
                if future and future.done():
                    done, future = future, None
                    try:
                        done.result()
                    except Exception as exc:
                        lab.fault = True
                        print(f"Hardware command requires inspection: {exc}", file=sys.stderr, flush=True)
                if not future:
                    # Drain durable results even if SSH or Isaac cannot start.
                    lab.deliver(endpoint, token)
                    if not lab.relay:
                        request_json(endpoint + "/poll", dict(ta_state="unknown", controller_ready=False), token)
                        try:
                            lab.start()
                        except BaseException:
                            lab.stop(inspect=False)
                            raise
                        if lab.state["unsent_results"]:
                            continue
                try:
                    state = "unknown" if future else lab.inspect()["state"]
                except (OSError, RuntimeError, ValueError):
                    lab.stop(inspect=False)
                    raise
                live = bool(lab.controller and not lab.state.get("controller_starting") and lab.controller.poll() is None)
                if live:
                    lab.sync_snapshot()
                ready = live and not lab.fault
                reply = request_json(endpoint + "/poll", dict(ta_state=state, controller_ready=ready), token)
                delay = reply["next_poll_ms"] / 1000
                cmd = reply["command"]
                if cmd and not future:
                    row = lab.db.execute("SELECT result FROM commands WHERE id=?", (cmd["command_id"],)).fetchone()
                    if row and row[0]:
                        request_json(endpoint + "/result", json.loads(row[0]), token)
                    elif row:
                        lab.fault = True  # Pre-journal interrupted command.
                    elif not lab.fault and (ready or cmd["type"] == "close"):
                        if cmd["type"] == "open_and_move":
                            verify_payment(cmd, origin, robot)
                        future = executor.submit(lab.execute, cmd)
            except (OSError, ValueError, RuntimeError, http.client.HTTPException) as exc:
                print(f"Relay poll: {error_summary(exc)}", file=sys.stderr, flush=True)
            time.sleep(delay)


@contextmanager
def recovery_db(folder):
    path = folder / "commands.sqlite"
    with os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "rb+") as lock:
        os.fchmod(lock.fileno(), 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with closing(sqlite3.connect(path, check_same_thread=False)) as db:
            yield db


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", default=os.getenv("LEASE_ACCEPTANCE_SITE", "/home/nuc/secure-leasing-workstation/config/site.json"))
    parser.add_argument("--robot", default="cell-1")
    modes = ("visual", "headless-snapshots", "headless")
    parser.add_argument("--controller-mode", choices=modes, default=os.getenv("CONTROLLER_MODE",
                        "visual" if os.getenv("DISPLAY") else "headless-snapshots"))
    args = parser.parse_args()
    if args.controller_mode not in modes:
        parser.error("invalid CONTROLLER_MODE")
    origin = os.environ["SERVER_URL"].rstrip("/")
    parsed = urllib.parse.urlsplit(origin)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path or
            parsed.query or parsed.fragment or not re.fullmatch(r"[\w-]{1,64}", args.robot)):
        parser.error("expected an HTTPS Worker origin and robot ID")
    try:
        token = validate_token(os.getenv("RELAY_TOKEN"))
    except ValueError as exc:
        parser.error(str(exc))
    folder = REPO_ROOT / "concordium/data/relay" / args.robot
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.umask(0o077)
    with recovery_db(folder) as db:
        lab = Lab(json.loads(Path(args.site).read_text()), folder, db, controller_mode=args.controller_mode)

        def terminate(*_):
            raise KeyboardInterrupt

        signal.signal(signal.SIGTERM, terminate)
        try:
            serve(lab, origin, args.robot, token)
        finally:
            lab.stop()


if __name__ == "__main__":
    main()

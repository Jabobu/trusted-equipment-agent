import json
import os
import subprocess
import sys
import stat
from pathlib import Path

from lab.measurement.event_log import EventLog


def test_event_log_appends_monotonic_correlated_records(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    log = EventLog(path, "client", run_id="run-1")
    log.emit("client.work_request_submitted", sequence=1)
    log.emit("client.proposal_evidence_received", sequence=1)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    assert [row["event"] for row in rows] == [
        "client.work_request_submitted",
        "client.proposal_evidence_received",
    ]
    assert rows[0]["boot_id"] == rows[1]["boot_id"]
    assert rows[0]["monotonic_ns"] <= rows[1]["monotonic_ns"]
    assert all(row["run_id"] == "run-1" for row in rows)


def test_comms_keygen_creates_private_file(tmp_path: Path) -> None:
    out = tmp_path / "comms_key.json"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "protocol.setup.keygen",
            "--out",
            str(out),
        ],
        check=False,
    )
    assert result.returncode == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600



def test_unwritable_directory_disables_the_log_without_raising(tmp_path: Path, capsys) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    log = EventLog(blocker / "sub" / "events.jsonl", "coordinator")
    assert log.disabled
    log.emit("coordinator.prc_hello_start", operation_index=0)
    err = capsys.readouterr().err
    assert err.count("EVENT_LOG_ERROR") == 1 and "events disabled" in err


def test_short_write_is_reported_once_and_never_raises(tmp_path: Path, monkeypatch, capsys) -> None:
    import lab.measurement.event_log as module

    log = EventLog(tmp_path / "events.jsonl", "client")
    real_write = os.write
    monkeypatch.setattr(module.os, "write", lambda fd, data: real_write(fd, data[:5]))
    log.emit("client.prc_dispatch_start", operation_index=0)
    log.emit("client.prc_dispatch_done", operation_index=0)
    assert capsys.readouterr().err.count("short append") == 1  # deduplicated


def test_unserializable_field_and_unopenable_path_never_raise(tmp_path: Path, capsys) -> None:
    log = EventLog(tmp_path / "events.jsonl", "client")
    log.emit("client.prc_dispatch_start", operation_index=object())
    directory_as_log = EventLog(tmp_path, "client")  # opening a directory for append fails
    directory_as_log.emit("client.prc_dispatch_start")
    assert not (tmp_path / "events.jsonl").exists() or (tmp_path / "events.jsonl").read_text() == ""
    assert capsys.readouterr().err.count("EVENT_LOG_ERROR") == 2


def test_close_failure_is_reported_and_the_event_kept(tmp_path: Path, monkeypatch, capsys) -> None:
    import lab.measurement.event_log as module

    path = tmp_path / "events.jsonl"
    log = EventLog(path, "client")
    real_close = os.close

    def failing_close(fd):
        real_close(fd)
        raise OSError("close failed")

    monkeypatch.setattr(module.os, "close", failing_close)
    log.emit("client.prc_dispatch_start", operation_index=0)
    monkeypatch.undo()
    assert json.loads(path.read_text())["event"] == "client.prc_dispatch_start"
    assert "cannot close" in capsys.readouterr().err

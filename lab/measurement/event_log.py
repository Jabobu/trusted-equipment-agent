"""Small append-only event log for opt-in monotonic timing measurements.

Telemetry only: constructing the log or emitting an event never raises. A
problem (unwritable directory, serialization, short write) is reported once per
kind on stderr and the event is dropped, so protocol work and evidence
persistence never depend on the log.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any


def _boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return "unavailable"


class EventLog:
    """Write one compact CLOCK_MONOTONIC record with one atomic append."""

    def __init__(self, path: str | Path, process_role: str, **context: Any) -> None:
        self.path = Path(path)
        self.process_role = process_role
        self.context = {key: value for key, value in context.items() if value is not None}
        self.boot_id = _boot_id()
        self.disabled = False
        self._reported_errors: set[str] = set()
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            self.disabled = True
            self._report(exc, "cannot create the event log directory; events disabled")

    def _report(self, exc: BaseException, what: str = "event dropped") -> None:
        try:
            key = f"{what}:{type(exc).__name__}"
            if key in self._reported_errors:
                return
            self._reported_errors.add(key)
            print(f"EVENT_LOG_ERROR {self.process_role}: {what}: {type(exc).__name__}: {exc}",
                  file=sys.stderr, flush=True)
        except Exception:  # noqa: BLE001 - reporting is best effort too
            pass

    def emit(self, event: str, **fields: Any) -> None:
        if self.disabled:
            return
        try:
            record = {
                "schema_version": "lease_event/v1",
                "clock": "CLOCK_MONOTONIC",
                "monotonic_ns": time.monotonic_ns(),
                "boot_id": self.boot_id,
                "pid": os.getpid(),
                "process_role": self.process_role,
                "event": event,
                **self.context,
                **{key: value for key, value in fields.items() if value is not None},
            }
            payload = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                written = os.write(fd, payload)
                if written != len(payload):
                    raise OSError("short append to measurement event log")
            finally:
                try:
                    os.close(fd)
                except OSError as exc:
                    self._report(exc, "cannot close the event log")
        except Exception as exc:  # noqa: BLE001 - telemetry must never interrupt the caller
            self._report(exc)

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _is_hex(text: str) -> bool:
    return bool(text) and all(ch in "0123456789abcdefABCDEF" for ch in text)


class AppendOnlyJsonl:
    """Append-only JSON-lines writer with flush+fsync semantics."""

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, record: Mapping[str, Any]) -> Path:
        payload = dict(record)
        payload.setdefault("logged_at", _utc_now_iso())

        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, sort_keys=True))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())

        return self.path


class ReceiptStore:
    """Per-job append-only receipt/event logs."""

    JOB_ID_HEX_LEN = 64

    def __init__(self, root_dir: Path | str):
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)

    @classmethod
    def normalize_job_id(cls, job_id_hex: str) -> str:
        if not isinstance(job_id_hex, str):
            raise ValueError("job_id must be a hex string")

        normalized = job_id_hex.strip().lower()
        if len(normalized) != cls.JOB_ID_HEX_LEN or not _is_hex(normalized):
            raise ValueError("job_id must be exactly 64 hex characters")

        return normalized

    def path_for(self, job_id_hex: str) -> Path:
        normalized = self.normalize_job_id(job_id_hex)
        return self.root_dir / f"{normalized}.jsonl"

    def append(self, job_id_hex: str, record: Mapping[str, Any]) -> Path:
        normalized = self.normalize_job_id(job_id_hex)
        payload = dict(record)
        payload["job_id"] = normalized
        return AppendOnlyJsonl(self.path_for(normalized)).append(payload)

    def read_events(self, job_id_hex: str) -> list[dict[str, Any]]:
        path = self.path_for(job_id_hex)
        if not path.exists():
            return []
        events: list[dict[str, Any]] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                events.append(json.loads(line))
        return events

    def ensure_log(self, job_id_hex: str) -> None:
        """Materialize an empty log for an activation with no events yet."""
        path = self.path_for(job_id_hex).absolute()
        try:
            with path.open('xb') as stream:
                stream.flush()
                os.fsync(stream.fileno())
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except FileExistsError:
            pass

    def evidence(self, job_id_hex: str) -> tuple[list[dict[str, Any]], str, str]:
        """Read one byte snapshot for both the event list and its digest.

        The caller holds the job operation lock.
        """
        path = self.path_for(job_id_hex).absolute()
        raw = path.read_bytes()
        events = [json.loads(line) for line in raw.decode('utf-8').splitlines() if line.strip()]
        if any(not isinstance(event, dict) for event in events):
            raise ValueError('receipt event must be an object')
        return events, str(path), hashlib.sha256(raw).hexdigest()


class PxeQueue:
    """Stub append-only queue for future proving jobs."""

    def __init__(self, queue_path: Path | str):
        self._log = AppendOnlyJsonl(queue_path)

    def enqueue(
        self,
        job_id_hex: str,
        event: str,
        receipt_hex: str,
        extra: Mapping[str, Any] | None = None,
    ) -> Path:
        payload = {
            "job_id": ReceiptStore.normalize_job_id(job_id_hex),
            "event": event,
            "receipt": receipt_hex.lower(),
        }
        if extra:
            payload.update(extra)
        return self._log.append(payload)

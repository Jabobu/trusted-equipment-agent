from __future__ import annotations

import json
import hashlib
import logging
import os
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping, Sequence


LOGGER = logging.getLogger("coordinator.tee_helper")
MFG_JOB_ID_HEX_LEN = 64
MFG_PUBKEY_HEX_LEN = 128
MFG_SIG_HEX_LEN = 128
MFG_RECEIPT_HEX_LEN = 668
MFG_ATTEST_CHALLENGE_HEX_LEN = 64  # 32 bytes
MFG_ATTEST_EVIDENCE_HEX_LEN = 884  # atomic P-256 evidence: 442 bytes
MFG_ATTEST_PURPOSES = frozenset({"enrollment", "registration", "opening"})
# Pending-abort control packages (runtime/cell/tee/ta/include/lease_execution_ta.h).
MFG_Q9_ABORT_AUTH_HEX_LEN = 840  # 420 bytes
MFG_Q9_ABORT_ACK_HEX_LEN = 640   # 320 bytes


def _find_repo_root(start: Path) -> Path | None:
    for candidate in (start.parent, *start.parents):
        if (
            candidate / "runtime" / "cell" / "tee" / "host" / "tee_helper.c"
        ).is_file():
            return candidate
    return None


def default_tee_helper_path() -> Path:
    configured = os.environ.get("COORDINATOR_TEE_HELPER")
    if configured:
        return Path(configured)

    repo_root = _find_repo_root(Path(__file__).resolve())
    candidates: list[Path] = []
    if repo_root is not None:
        candidates.append(
            repo_root
            / "runtime"
            / "cell"
            / "tee"
            / "host"
            / "tee_helper"
        )
    candidates.append(Path("/opt/manufacturing-cell/bin/tee_helper"))

    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


def default_tee_helper_command_prefix() -> tuple[str, ...]:
    configured = os.environ.get("COORDINATOR_TEE_HELPER_PREFIX")
    if not configured:
        return ()
    return tuple(shlex.split(configured))


def _normalize_hex(label: str, value: str, expected_len: int | None = None) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a hex string")

    normalized = value.strip().lower()
    if not normalized:
        raise ValueError(f"{label} must not be empty")
    if len(normalized) % 2 != 0:
        raise ValueError(f"{label} must contain an even number of hex characters")
    if expected_len is not None and len(normalized) != expected_len:
        raise ValueError(f"{label} must be exactly {expected_len} hex characters")
    if any(ch not in "0123456789abcdef" for ch in normalized):
        raise ValueError(f"{label} must contain only hex characters")

    return normalized


class TeeHelperError(RuntimeError):
    def __init__(self, command: str, returncode: int, details: str):
        self.command = command
        self.returncode = returncode
        self.details = details
        super().__init__(f"tee_helper {command} failed ({returncode}): {details}")


class TeeHelper:
    """Python wrapper around the existing Lease Execution TA host helper CLI."""

    def __init__(
        self,
        binary_path: Path | str | None = None,
        command_prefix: Sequence[str] | str | None = None,
        timeout_seconds: float | None = 900.0,
        max_output_chars: int = 4 * 1024 * 1024,
    ):
        if binary_path is None:
            binary_path = default_tee_helper_path()
        if command_prefix is None:
            command_prefix = default_tee_helper_command_prefix()
        elif isinstance(command_prefix, str):
            command_prefix = shlex.split(command_prefix)

        self.binary_path = Path(binary_path)
        if not self.binary_path.exists():
            raise FileNotFoundError(f"tee_helper not found at {self.binary_path}")
        self.command_prefix = tuple(str(part) for part in command_prefix)
        if any(not part for part in self.command_prefix):
            raise ValueError("tee_helper command prefix entries must not be empty")
        if timeout_seconds is not None and timeout_seconds <= 0:
            raise ValueError("tee_helper timeout_seconds must be positive or None")
        if max_output_chars <= 0:
            raise ValueError("tee_helper max_output_chars must be positive")
        self.timeout_seconds = timeout_seconds
        self.max_output_chars = max_output_chars

    def _run(self, *args: str) -> str:
        command = [*self.command_prefix, str(self.binary_path), *args]
        command_name = args[0] if args else "<none>"
        started = time.monotonic()
        LOGGER.info(
            "tee_helper start command=%s timeout_seconds=%s",
            command_name,
            self.timeout_seconds,
        )
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            LOGGER.error(
                "tee_helper timeout command=%s elapsed_ms=%d",
                command_name,
                int((time.monotonic() - started) * 1000),
            )
            raise TeeHelperError(
                command_name,
                -1,
                f"timeout after {self.timeout_seconds:g}s",
            ) from exc
        elapsed_ms = int((time.monotonic() - started) * 1000)
        if len(completed.stdout) > self.max_output_chars:
            raise TeeHelperError(command_name, completed.returncode, "stdout too large")
        if len(completed.stderr) > self.max_output_chars:
            raise TeeHelperError(command_name, completed.returncode, "stderr too large")
        stderr = completed.stderr.strip()
        if stderr:
            LOGGER.info(
                "tee_helper stderr command=%s elapsed_ms=%d %s",
                command_name,
                elapsed_ms,
                stderr[:4000],
            )
        if completed.returncode != 0:
            details = (completed.stderr or completed.stdout).strip()
            LOGGER.error(
                "tee_helper failed command=%s returncode=%d elapsed_ms=%d stdout_chars=%d stderr_chars=%d",
                command_name,
                completed.returncode,
                elapsed_ms,
                len(completed.stdout),
                len(completed.stderr),
            )
            raise TeeHelperError(command_name, completed.returncode, details or "unknown error")
        LOGGER.info(
            "tee_helper done command=%s elapsed_ms=%d stdout_chars=%d stderr_chars=%d",
            command_name,
            elapsed_ms,
            len(completed.stdout),
            len(completed.stderr),
        )
        return completed.stdout.strip()

    def get_pubkey(self) -> str:
        return _normalize_hex("pubkey", self._run("getpubkey"), MFG_PUBKEY_HEX_LEN)

    def begin_job(self, job_id_hex: str, client_pubkey_hex: str) -> str:
        job_id = _normalize_hex("job_id", job_id_hex, MFG_JOB_ID_HEX_LEN)
        client_pubkey = _normalize_hex(
            "client_pubkey", client_pubkey_hex, MFG_PUBKEY_HEX_LEN
        )
        raw_receipt = self._run("beginjob", job_id, client_pubkey)
        return _normalize_hex("receipt", raw_receipt, MFG_RECEIPT_HEX_LEN)

    def abort_pending_close(self, abort_authorization_v1_hex: str) -> dict[str, Any]:
        """Abort a pending receipt and return the TA terminal close receipt."""
        auth = _normalize_hex(
            "abort_authorization_v1",
            abort_authorization_v1_hex,
            MFG_Q9_ABORT_AUTH_HEX_LEN,
        )
        raw = self._run("abortpendingclose", auth)
        try:
            decoded = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(
                "abortpendingclose must return JSON with terminal_receipt and q9_abort_ack_v1"
            ) from exc
        if not isinstance(decoded, Mapping):
            raise ValueError("abortpendingclose output must be a JSON object")

        receipt_hex = decoded.get("terminal_receipt")
        if not isinstance(receipt_hex, str):
            raise ValueError("abortpendingclose output missing terminal_receipt")
        terminal_receipt = _normalize_hex(
            "terminal_receipt",
            receipt_hex,
            MFG_RECEIPT_HEX_LEN,
        )

        ack_hex = decoded.get("q9_abort_ack_v1")
        if not isinstance(ack_hex, str):
            raise ValueError("abortpendingclose output missing q9_abort_ack_v1")
        ack = _normalize_hex("q9_abort_ack_v1", ack_hex, MFG_Q9_ABORT_ACK_HEX_LEN)

        status = decoded.get("status")
        if status != "ABORTED_PENDING_AND_CLOSED":
            raise ValueError("abortpendingclose status must be ABORTED_PENDING_AND_CLOSED")

        return {
            "terminal_receipt": terminal_receipt,
            "q9_abort_ack_v1": ack,
            "q9_abort_ack_sha256": hashlib.sha256(bytes.fromhex(ack)).hexdigest(),
            "terminal_receipt_sha256": hashlib.sha256(
                bytes.fromhex(terminal_receipt)
            ).hexdigest(),
            "status": status,
        }

    def get_state(self) -> str:
        return _normalize_hex("receipt", self._run("getstate"), MFG_RECEIPT_HEX_LEN)

    def confirm_state(self, client_cosig_hex: str) -> None:
        client_cosig = _normalize_hex(
            "client_cosig", client_cosig_hex, MFG_SIG_HEX_LEN
        )
        result = self._run("confirm", client_cosig)
        if result != "ok":
            raise TeeHelperError("confirm", 0, f"unexpected stdout: {result}")

    def close_job(self) -> str:
        return _normalize_hex("receipt", self._run("closejob"), MFG_RECEIPT_HEX_LEN)

    def provider_end(self) -> str:
        return _normalize_hex("receipt", self._run("providerend"), MFG_RECEIPT_HEX_LEN)

    def attest(self, purpose: str, challenge_hex: str) -> str:
        if purpose not in MFG_ATTEST_PURPOSES:
            raise ValueError(
                "attestation purpose must be enrollment, registration, or opening"
            )
        challenge = _normalize_hex(
            "challenge", challenge_hex, MFG_ATTEST_CHALLENGE_HEX_LEN
        )
        return _normalize_hex(
            "evidence",
            self._run("attest", purpose, challenge),
            MFG_ATTEST_EVIDENCE_HEX_LEN,
        )

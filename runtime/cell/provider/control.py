"""Client for one-request-per-connection coordinator control sockets."""

from __future__ import annotations

import math
import os
import socket
import time

from protocol.coordinator_control import (
    ControlContractError,
    decode_line,
    encode_line,
    validate_reply,
    validate_request,
)


class CoordinatorControlError(RuntimeError):
    """A control request could not obtain a usable coordinator response."""


class CoordinatorControlClient:
    # The default exceeds the TA lock wait (10 s) plus a helper call (30 s) plus margin.
    def __init__(self, path, *, timeout=60.0, max_reply_bytes=1024 * 1024):
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be positive")
        if isinstance(max_reply_bytes, bool) or not isinstance(max_reply_bytes, int) or max_reply_bytes < 1:
            raise ValueError("max_reply_bytes must be positive")
        self.path = os.fspath(path)
        self.timeout = timeout
        self.max_reply_bytes = max_reply_bytes

    def request(self, request):
        validate_request(request)
        deadline = time.monotonic() + self.timeout

        def remaining():
            seconds = deadline - time.monotonic()
            if seconds <= 0:
                raise CoordinatorControlError("coordinator control timed out")
            return seconds

        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(remaining())
                connection.connect(self.path)
                connection.settimeout(remaining())
                connection.sendall(encode_line(request))
                chunks = bytearray()
                while b"\n" not in chunks:
                    connection.settimeout(remaining())
                    chunk = connection.recv(min(65536, self.max_reply_bytes + 1 - len(chunks)))
                    if not chunk:
                        raise CoordinatorControlError("coordinator reply ended before newline")
                    chunks.extend(chunk)
                    if len(chunks) > self.max_reply_bytes:
                        raise CoordinatorControlError("coordinator reply exceeds size limit")
                reply = decode_line(bytes(chunks))
                return validate_reply(reply, request["op"])
        except (OSError, ControlContractError) as exc:
            raise CoordinatorControlError(f"coordinator control failed: {exc}") from exc

    def observe(self, lease_id):
        reply = self.request({"op": "observe", "lease_id": lease_id})
        if not reply["ok"]:
            error = reply["error"]
            raise CoordinatorControlError(f"{error['code']}: {error['message']}")
        return reply["result"]

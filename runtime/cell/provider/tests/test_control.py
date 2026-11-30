import json
import socket

import pytest

from protocol.coordinator_control import ControlContractError
from runtime.cell.provider.control import CoordinatorControlClient, CoordinatorControlError


LEASE = "a" * 64
OBSERVATION = {"job_phase": "idle", "in_flight_operation": None,
               "begin_used": False, "ta_lease_state": "none", "executor_state": "ready",
               "generation": 0, "last_refusal_reason": None, "blocked_reason": None,
               "customer_idle_seconds": None, "ta_pending": None, "cleanup_block": None}


class FakeSocket:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.sent = None
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def settimeout(self, timeout):
        self.timeout = timeout

    def connect(self, path):
        self.path = path

    def sendall(self, data):
        self.sent = data

    def recv(self, size):
        if not self.chunks:
            return b""
        chunk = self.chunks.pop(0)
        if len(chunk) > size:
            self.chunks.insert(0, chunk[size:])
        return chunk[:size]


def line(value):
    return (json.dumps(value) + "\n").encode()


def test_observe_connects_sends_request_and_unwraps_reply(monkeypatch):
    response = line({"ok": True, "result": OBSERVATION})
    sockets = []

    def make_socket(family, kind):
        assert (family, kind) == (socket.AF_UNIX, socket.SOCK_STREAM)
        fake = FakeSocket([response[:10], response[10:]])
        sockets.append(fake)
        return fake

    monkeypatch.setattr(socket, "socket", make_socket)
    client = CoordinatorControlClient("/fake/control.sock", timeout=2)
    assert client.observe(LEASE) == OBSERVATION
    assert client.observe(LEASE) == OBSERVATION
    assert len(sockets) == 2
    assert all(s.closed and 0 < s.timeout <= 2 and s.path == "/fake/control.sock" for s in sockets)
    assert json.loads(sockets[0].sent) == {"op": "observe", "lease_id": LEASE}


def test_mutation_returns_envelope_and_observe_error_is_reported(monkeypatch):
    error = {"ok": False, "error": {"code": "begun", "message": "job began"}}
    monkeypatch.setattr(socket, "socket", lambda *args: FakeSocket([line(error)]))
    client = CoordinatorControlClient("/fake/control.sock")
    request = {"op": "retire", "lease_id": LEASE, "generation": 1,
               "action_id": "12", "input_digest": "b" * 64}
    assert client.request(request) == error
    with pytest.raises(CoordinatorControlError, match="begun: job began"):
        client.observe(LEASE)


@pytest.mark.parametrize("chunks,limit", [
    ([b'{}'], 100),
    ([b'{}\n{}\n'], 100),
    ([b'x' * 11], 10),
    ([b'{bad}\n'], 100),
])
def test_bad_or_oversized_reply_is_refused(monkeypatch, chunks, limit):
    fake = FakeSocket(chunks)
    monkeypatch.setattr(socket, "socket", lambda *args: fake)
    with pytest.raises(CoordinatorControlError):
        CoordinatorControlClient("/fake", max_reply_bytes=limit).observe(LEASE)
    assert fake.closed


def test_bad_request_is_rejected_before_connect(monkeypatch):
    def fail(*args):
        pytest.fail("socket opened for invalid request")
    monkeypatch.setattr(socket, "socket", fail)
    with pytest.raises(ControlContractError):
        CoordinatorControlClient("/fake").request({"op": "observe", "lease_id": "bad"})


def test_timeout_is_reported(monkeypatch):
    class TimeoutSocket(FakeSocket):
        def recv(self, size):
            raise socket.timeout("timed out")
    monkeypatch.setattr(socket, "socket", lambda *args: TimeoutSocket([]))
    with pytest.raises(CoordinatorControlError, match="timed out"):
        CoordinatorControlClient("/fake").observe(LEASE)


def test_deadline_covers_the_whole_reply(monkeypatch):
    from runtime.cell.provider import control

    clock = iter([0, 0.1, 0.2, 0.3, 5.1])
    monkeypatch.setattr(control.time, "monotonic", lambda: next(clock))
    fake = FakeSocket([b"{", b"}\n"])
    monkeypatch.setattr(socket, "socket", lambda *args: fake)
    with pytest.raises(CoordinatorControlError, match="timed out"):
        CoordinatorControlClient("/fake", timeout=5).observe(LEASE)
    assert fake.closed


@pytest.mark.parametrize("timeout", [0, -1, True, float("inf"), float("nan")])
def test_invalid_timeout(timeout):
    with pytest.raises(ValueError):
        CoordinatorControlClient("/fake", timeout=timeout)

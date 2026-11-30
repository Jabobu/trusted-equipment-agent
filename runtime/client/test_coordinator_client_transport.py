from __future__ import annotations

import json
import socket
import ssl

import pytest

from runtime.client.coordinator_client import CoordinatorConnection


class FakeSocket:
    def __init__(self, response: bytes = b'{"ok": true, "state": "IDLE"}\n'):
        self.response = response
        self.timeout: float | None = None
        self.timeout_history: list[float | None] = []
        self.read_timeouts: list[float | None] = []
        self.writes: list[bytes] = []
        self.options: list[tuple[int, int, int]] = []

    def setsockopt(self, level: int, option: int, value: int) -> None:
        self.options.append((level, option, value))

    def getpeercert(self, *, binary_form: bool = False):
        return b"test-peer-certificate-der" if binary_form else {}

    def settimeout(self, timeout: float | None) -> None:
        self.timeout = timeout
        self.timeout_history.append(timeout)

    def gettimeout(self) -> float | None:
        return self.timeout

    def makefile(self, mode: str):
        if "r" in mode:
            return FakeReader(self)
        return FakeWriter(self)

    def close(self) -> None:
        pass


class FakeReader:
    def __init__(self, sock: FakeSocket):
        self.sock = sock

    def readline(self, _limit: int) -> bytes:
        self.sock.read_timeouts.append(self.sock.timeout)
        return self.sock.response

    def close(self) -> None:
        pass


class FakeWriter:
    def __init__(self, sock: FakeSocket):
        self.sock = sock

    def write(self, data: bytes) -> None:
        self.sock.writes.append(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        pass


class FakeContext:
    def wrap_socket(self, sock: FakeSocket, *, server_hostname: str) -> FakeSocket:
        assert server_hostname == "cell.local"
        return sock


def test_coordinator_connection_uses_configured_connect_and_request_timeouts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_sock = FakeSocket()
    connect_calls: list[tuple[tuple[str, int], float | None]] = []

    def fake_create_connection(address: tuple[str, int], timeout: float | None):
        connect_calls.append((address, timeout))
        return fake_sock

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)

    conn = CoordinatorConnection(
        "cell.local",
        9443,
        FakeContext(),  # type: ignore[arg-type]
        connect_timeout_seconds=3.5,
        request_timeout_seconds=4.5,
    )
    conn.connect()
    response = conn.request({"command": "get_pubkey"}, timeout_seconds=42.0)

    assert response["ok"] is True
    assert connect_calls == [(("cell.local", 9443), 3.5)]
    assert fake_sock.read_timeouts == [42.0]
    assert fake_sock.timeout_history[-2:] == [42.0, 4.5]
    assert fake_sock.options == [(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)]


def test_coordinator_connection_long_request_timeout_is_not_shortened_by_keepalive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_sock = FakeSocket()

    def fake_create_connection(address: tuple[str, int], timeout: float | None):
        assert address == ("cell.local", 9443)
        assert timeout == 3.5
        return fake_sock

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)

    conn = CoordinatorConnection(
        "cell.local",
        9443,
        FakeContext(),  # type: ignore[arg-type]
        connect_timeout_seconds=3.5,
        request_timeout_seconds=4.5,
    )
    conn.connect()
    conn._auth_next_counter = 1
    conn._auth_granted_scopes = ("work.submit",)
    response = conn.request(
        {"command": "prc_dispatch"},
        timeout_seconds=600.0,
    )

    assert response["ok"] is True
    assert fake_sock.read_timeouts == [600.0]
    assert fake_sock.timeout_history[-2:] == [600.0, 4.5]
    assert fake_sock.options == [(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)]
    keepalive_timer_options = {
        getattr(socket, name)
        for name in ("TCP_KEEPIDLE", "TCP_KEEPINTVL", "TCP_KEEPCNT")
        if hasattr(socket, name)
    }
    assert not any(option in keepalive_timer_options for _, option, _ in fake_sock.options)
    request = json.loads(fake_sock.writes[0])
    assert request["request_counter"] == 1
    assert conn._auth_next_counter == 2


def test_coordinator_connection_rejects_ungranted_scope_before_send(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_sock = FakeSocket()
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda _address, timeout: fake_sock,
    )
    conn = CoordinatorConnection("cell.local", 9443, FakeContext())  # type: ignore[arg-type]
    conn.connect()
    conn._auth_next_counter = 1
    conn._auth_granted_scopes = ("job.begin",)

    with pytest.raises(PermissionError, match="work.submit"):
        conn.request({"command": "prc_dispatch"})

    assert fake_sock.writes == []
    assert conn._auth_next_counter == 1


def test_coordinator_connection_rejects_non_positive_timeouts() -> None:
    with pytest.raises(ValueError, match="request_timeout_seconds"):
        CoordinatorConnection(
            "cell.local",
            9443,
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
            request_timeout_seconds=0,
        )

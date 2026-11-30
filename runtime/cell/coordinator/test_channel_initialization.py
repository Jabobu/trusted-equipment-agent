from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from runtime.cell.coordinator.receipt_store import ReceiptStore
from runtime.cell.coordinator.server import (
    ChannelInitialization,
    CommandChannelInitializer,
    CoordinatorProtocolError,
    CoordinatorSession,
    INITIALIZATION_REQUEST_SCHEMA,
    SessionPhase,
)
from runtime.cell.coordinator.test_session import FakeTeeHelper


CHANNEL_ADDRESS = "34" * 32
CHANNEL_INSTANCE = "12" * 96
CHANNEL_KEY = "01" * 32
JOB_ID = "ab" * 32
CLIENT_KEY = "cd" * 64


class RecordingInitializer:
    def __init__(self, events: list[str], *, fail: bool = False):
        self.events = events
        self.fail = fail
        self.calls: list[dict[str, str]] = []

    def initialize_channel(self, **kwargs: str) -> ChannelInitialization:
        self.events.append("initialize_channel")
        self.calls.append(kwargs)
        if self.fail:
            raise RuntimeError("PXE import rejected")
        return ChannelInitialization(
            channel_address=kwargs["channel_address"],
            channel_instance_sha256=hashlib.sha256(
                bytes.fromhex(kwargs["channel_instance_hex"])
            ).hexdigest(),
            channel_public_keys_sha256="56" * 32,
        )


class OrderedTee(FakeTeeHelper):
    def __init__(self, events: list[str]):
        super().__init__()
        self.events = events

    def begin_job(self, job_id_hex: str, client_pubkey_hex: str) -> str:
        self.events.append("tee_begin_job")
        return super().begin_job(job_id_hex, client_pubkey_hex)


def initialization_request(**overrides: object) -> dict[str, object]:
    request: dict[str, object] = {
        "command": "begin_job",
        "message_type": "InitializationRequest",
        "schema_version": INITIALIZATION_REQUEST_SCHEMA,
        "job_id": JOB_ID,
        "client_pubkey": CLIENT_KEY,
        "channel_address": CHANNEL_ADDRESS,
        "channel_instance_hex": CHANNEL_INSTANCE,
        "channel_decryption_key": CHANNEL_KEY,
    }
    request.update(overrides)
    return request


def session(tmp_path: Path, initializer: RecordingInitializer, tee: FakeTeeHelper):
    active = CoordinatorSession(
        tee,
        ReceiptStore(tmp_path / "receipts"),
        channel_initializer=initializer,
    )
    active._authorize_request = mock.Mock()  # type: ignore[method-assign]
    return active


def test_initialization_import_precedes_ta_and_response_contains_no_secret(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    initializer = RecordingInitializer(events)
    tee = OrderedTee(events)
    active = session(tmp_path, initializer, tee)

    response = active.handle_request(initialization_request())

    assert response["ok"] is True
    assert response["state"] == SessionPhase.RECEIPT0_PENDING.value
    assert events == ["initialize_channel", "tee_begin_job"]
    assert initializer.calls == [{
        "channel_address": CHANNEL_ADDRESS,
        "channel_instance_hex": CHANNEL_INSTANCE,
        "channel_decryption_key": CHANNEL_KEY,
    }]
    assert response["initialization"]["status"] == "CHANNEL_KEY_IMPORTED"
    assert CHANNEL_KEY not in json.dumps(response)


def test_initialization_failure_leaves_ta_and_session_idle(tmp_path: Path) -> None:
    events: list[str] = []
    initializer = RecordingInitializer(events, fail=True)
    tee = OrderedTee(events)
    active = session(tmp_path, initializer, tee)

    with pytest.raises(RuntimeError, match="PXE import rejected"):
        active.handle_request(initialization_request())

    assert events == ["initialize_channel"]
    assert tee.calls == []
    assert active.phase == SessionPhase.IDLE
    assert active.job_id_hex is None


@pytest.mark.parametrize(
    "field,value,error",
    [
        ("message_type", "BeginJob", "message_type=InitializationRequest"),
        ("schema_version", "old", "requires schema_version"),
        ("channel_instance_hex", None, "requires channel_instance_hex"),
        ("channel_decryption_key", "00" * 32, "nonzero BN254"),
        ("channel_decryption_key", "01", "must be 32-byte hex"),
    ],
)
def test_malformed_initialization_request_fails_before_import_or_ta(
    tmp_path: Path,
    field: str,
    value: object,
    error: str,
) -> None:
    events: list[str] = []
    initializer = RecordingInitializer(events)
    tee = OrderedTee(events)
    active = session(tmp_path, initializer, tee)
    with pytest.raises(CoordinatorProtocolError, match=error):
        active.handle_request(initialization_request(**{field: value}))
    assert events == []
    assert tee.calls == []


def test_command_initializer_sends_secret_only_on_stdin() -> None:
    instance_sha = hashlib.sha256(bytes.fromhex(CHANNEL_INSTANCE)).hexdigest()
    completed = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout=json.dumps({
            "schema_version": "manufacturing_initialization_result/v1",
            "status": "CHANNEL_KEY_IMPORTED",
            "channel_secret_imported": True,
            "public_keys_match": True,
            "channel_address": f"0x{CHANNEL_ADDRESS}",
            "channel_instance_sha256": instance_sha,
            "channel_public_keys_sha256": "78" * 32,
            "deal_terms_commitment": "0x" + "12" * 32,
            "token_contract_class_id": "0x" + "ab" * 32,
        }),
        stderr="",
    )
    provider = CommandChannelInitializer(
        ["runner", "initializer.ts"],
        node_url="http://example.invalid:8080",
        wallet_alias="cell-wallet",
        workdir="/private/pxe",
        timeout_seconds=2,
    )
    with mock.patch("runtime.cell.coordinator.server.subprocess.run", return_value=completed) as run:
        result = provider.initialize_channel(
            channel_address=CHANNEL_ADDRESS,
            channel_instance_hex=CHANNEL_INSTANCE,
            channel_decryption_key=CHANNEL_KEY,
            token_address="0x" + "02" * 32,
        )

    kwargs = run.call_args.kwargs
    argv = run.call_args.args[0]
    assert CHANNEL_KEY not in argv
    assert CHANNEL_KEY not in json.dumps(kwargs["env"])
    assert json.loads(kwargs["input"])["channel_decryption_key"] == CHANNEL_KEY
    assert result.channel_instance_sha256 == instance_sha
    assert result.deal_terms_commitment == "12" * 32
    assert result.token_contract_class_id == "ab" * 32
    assert json.loads(kwargs["input"])["token_address"] == "0x" + "02" * 32


def test_command_initializer_redacts_secret_from_failure() -> None:
    provider = CommandChannelInitializer(
        ["runner", "initializer.ts"],
        node_url="http://example.invalid:8080",
        wallet_alias="cell-wallet",
        workdir="/private/pxe",
        timeout_seconds=2,
    )
    completed = subprocess.CompletedProcess(
        args=[], returncode=1, stdout="", stderr=f"bad key {CHANNEL_KEY}"
    )
    with mock.patch("runtime.cell.coordinator.server.subprocess.run", return_value=completed):
        with pytest.raises(RuntimeError) as exc:
            provider.initialize_channel(
                channel_address=CHANNEL_ADDRESS,
                channel_instance_hex=CHANNEL_INSTANCE,
                channel_decryption_key=CHANNEL_KEY,
            )
    assert CHANNEL_KEY not in str(exc.value)
    assert "[redacted-channel-key]" in str(exc.value)

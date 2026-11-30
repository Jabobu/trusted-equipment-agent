from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from runtime.client.customer.live_session import (
    _channel_decryption_key,
)


REPO_ROOT = Path(__file__).resolve().parents[2]


def test_client_private_channel_key_is_bound_and_mode_restricted(tmp_path: Path) -> None:
    instance = "12" * 96
    state = tmp_path / "client_private_state.json"
    state.write_text(json.dumps({
        "schema_version": "client_private_state_v1",
        "run_id": "run-1",
        "deal_id": "ab" * 32,
        "channel_address": "34" * 32,
        "channel_instance_sha256": hashlib.sha256(bytes.fromhex(instance)).hexdigest(),
        "channel_decryption_key": "01" * 32,
        "channel_key_status": "READY_FOR_INITIALIZATION_REQUEST",
    }))
    state.chmod(0o600)
    assert _channel_decryption_key(
        str(state),
        run_id="run-1",
        deal_id="ab" * 32,
        channel_address="34" * 32,
        channel_instance_hex=instance,
    ) == "01" * 32

    state.chmod(0o644)
    with pytest.raises(ValueError, match="group or others"):
        _channel_decryption_key(
            str(state),
            run_id="run-1",
            deal_id="ab" * 32,
            channel_address="34" * 32,
            channel_instance_hex=instance,
        )


def test_initialization_request_secret_never_enters_public_artifacts() -> None:
    init_source = (
        REPO_ROOT / "aztec/apps/client/distributed_client_init_deposit.ts"
    ).read_text(encoding="utf-8")
    session_source = (
        REPO_ROOT / "runtime/client/customer/live_session.py"
    ).read_text(encoding="utf-8")
    server_source = (
        REPO_ROOT / "runtime/cell/coordinator/server.py"
    ).read_text(encoding="utf-8")
    assert "privateState.channel_decryption_key" in init_source
    assert "manifest.deployed.channel_decryption_key" not in init_source
    assert '"channel_decryption_key": channel_decryption_key' in session_source
    assert 'input=stdin_payload' in server_source
    assert '"--channel-decryption-key"' not in server_source
    assert 'env["CHANNEL_DECRYPTION_KEY"]' not in server_source

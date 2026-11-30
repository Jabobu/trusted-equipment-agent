from __future__ import annotations

import hashlib
import importlib
import json
from argparse import Namespace
from pathlib import Path

import pytest

from protocol.receipts.client_protocol import (
    ReceiptV2 as Receipt,
    bytes32_to_field,
    field32,
    sha256,
)

live = importlib.import_module("runtime.client.customer.live_session")
from protocol.opening.open_flow import receipt0_hash_hex
from protocol.opening.test_open_flow import (
    evidence_hex as atomic_evidence_hex,
    opening_request_hex as atomic_opening_request_hex,
)
from protocol.setup.signing import private_key_to_public_key_hex


RUN_ID = "distributed-live-test"
DEAL_ID = "01" * 32
CHANNEL_ADDRESS = "02" * 32
RECEIPT0_HASH = "03" * 32
JETSON_PUBKEY = bytes.fromhex(private_key_to_public_key_hex("04" * 32))
CLIENT_AUTH_PRIVATE_KEY = "01" * 32
CLIENT_AUTH_PUBKEY = bytes.fromhex(
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)


def test_client_auth_key_loader_accepts_atomic_private_state(tmp_path: Path) -> None:
    private_state = tmp_path / "client_private_state.json"
    private_state.write_text(
        json.dumps({
            "schema_version": "client_private_state_v1",
            "client_authorization_private_key": CLIENT_AUTH_PRIVATE_KEY,
        }),
        encoding="utf-8",
    )
    assert live._private_key_hex(str(private_state)) == CLIENT_AUTH_PRIVATE_KEY


def receipt0() -> Receipt:
    return Receipt(
        job_id=bytes.fromhex(DEAL_ID),
        sequence=0,
        prev_hash=b"\x00" * 32,
        command_digest=b"\x11" * 32,
        policy_verdict=0,
        sensor_digest=b"\x22" * 32,
        post_fk_ok=False,
        timestamp_ms=0,
        origin_hash=b"\x00" * 32,
        jetson_sig=b"\x33" * 64,
        client_cosig=b"\x44" * 64,
    )


class FakeConn:
    def __init__(self, response: dict | list[dict]):
        self.responses = list(response) if isinstance(response, list) else [response]
        self.requests: list[dict] = []
        self.request_kwargs: list[dict] = []

    def request(self, payload: dict, **kwargs: object) -> dict:
        self.requests.append(payload)
        self.request_kwargs.append(kwargs)
        if len(self.responses) > 1:
            return self.responses.pop(0)
        return self.responses[0]


def open_confirm_response() -> dict:
    return {
        "ok": True,
        "state": "JOB_ACTIVE",
        "job_id": DEAL_ID,
        "open_confirmed": True,
        "open_confirmation": {
            "job_id": DEAL_ID,
            "channel_address": CHANNEL_ADDRESS,
            "latest_receipt_hash": RECEIPT0_HASH,
        },
    }


def test_heartbeat_verifies_same_active_receipt0(monkeypatch: pytest.MonkeyPatch) -> None:
    r0 = receipt0()
    conn = FakeConn(
        {
            "ok": True,
            "state": "JOB_ACTIVE",
            "job_id": DEAL_ID,
            "receipt": r0.to_hex(),
            "open_confirmed": True,
        }
    )
    monkeypatch.setattr(live, "verify_jetson_sig", lambda receipt, pubkey: True)

    live._heartbeat_live_session(
        conn,
        deal_id=DEAL_ID,
        receipt0=r0,
        jetson_pubkey=JETSON_PUBKEY,
    )

    assert conn.requests == [{"command": "get_local_state"}]


def test_heartbeat_rejects_wrong_session_state(monkeypatch: pytest.MonkeyPatch) -> None:
    r0 = receipt0()
    conn = FakeConn(
        {
            "ok": True,
            "state": "IDLE",
            "job_id": DEAL_ID,
            "receipt": r0.to_hex(),
            "open_confirmed": True,
        }
    )
    monkeypatch.setattr(live, "verify_jetson_sig", lambda receipt, pubkey: True)

    with pytest.raises(ConnectionError, match="expected JOB_ACTIVE"):
        live._heartbeat_live_session(
            conn,
            deal_id=DEAL_ID,
            receipt0=r0,
            jetson_pubkey=JETSON_PUBKEY,
        )


def test_wait_for_open_accepted_does_not_heartbeat_before_notice(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeProvider:
        def __init__(self) -> None:
            self.calls = 0

        def get_lease(self, deal_id: str) -> dict:
            self.calls += 1
            if self.calls == 1:
                return {"messages": []}
            return {"messages": [{"message_type": "OpenAcceptedNotice"}]}

    monkeypatch.setattr(live, "verify_open_accepted_notice", lambda *args, **kwargs: None)

    def fail_heartbeat(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("heartbeat should wait until local OPEN confirmation")

    monkeypatch.setattr(live, "_heartbeat_live_session", fail_heartbeat)

    notice = live._wait_for_open_accepted(
        provider_client=FakeProvider(),
        run_id=RUN_ID,
        deal_id=DEAL_ID,
        receipt0_ready={},
        conn=FakeConn({}),
        receipt0=receipt0(),
        jetson_pubkey=JETSON_PUBKEY,
        expected_cell_comms_pubkey="aa" * 64,
        poll_seconds=0,
        max_polls=2,
        heartbeat_seconds=0.001,
    )

    assert notice["message_type"] == "OpenAcceptedNotice"


def test_receipt0_begin_commands_include_channel_address() -> None:
    live_source = Path(
        "runtime/client/customer/live_session.py"
    ).read_text(encoding="utf-8")

    assert '"channel_address": channel_address' in live_source
    assert '"channel_instance_hex": channel_instance_hex' in live_source


def test_live_session_requires_channel_instance_hex() -> None:
    assert live._required_channel_instance_hex({
        "deployed": {"channel_instance_hex": "0x1234"},
    }) == "1234"
    with pytest.raises(SystemExit, match="channel_instance_hex"):
        live._required_channel_instance_hex({"deployed": {}})
    with pytest.raises(SystemExit, match="channel_instance_hex"):
        live._required_channel_instance_hex({"deployed": {"channel_instance_hex": "  "}})


def test_live_session_wires_begin_job_timeout_override() -> None:
    live_source = Path(
        "runtime/client/customer/live_session.py"
    ).read_text(encoding="utf-8")
    client_source = Path("runtime/client/coordinator_client.py").read_text(
        encoding="utf-8"
    )

    assert live.DEFAULT_COORDINATOR_BEGIN_JOB_TIMEOUT_SECONDS == 60.0
    assert "--coordinator-begin-job-timeout-seconds" in live_source
    assert "COORDINATOR_BEGIN_JOB_TIMEOUT_SECONDS" in live_source
    assert "timeout_seconds=args.coordinator_begin_job_timeout_seconds" in live_source
    assert "DEFAULT_COORDINATOR_BEGIN_JOB_TIMEOUT_SECONDS = 60.0" in client_source
    assert "request_timeout_seconds: float | None = None" in client_source
    assert "resp = self._conn.request(begin_request, **request_kwargs)" in client_source


def test_open_confirmation_timeout_defaults_keep_request_inside_local_wait() -> None:
    assert live.DEFAULT_COORDINATOR_OPEN_CONFIRM_REQUEST_TIMEOUT_SECONDS == 60.0
    assert live.DEFAULT_OPEN_CONFIRM_TIMEOUT_SECONDS == 300.0
    assert (
        live.DEFAULT_COORDINATOR_OPEN_CONFIRM_REQUEST_TIMEOUT_SECONDS
        < live.DEFAULT_OPEN_CONFIRM_TIMEOUT_SECONDS
    )


def test_live_session_timeout_env_parser(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("Q7_TIMEOUT_TEST", "42.5")
    assert live._env_positive_float("Q7_TIMEOUT_TEST", 10.0) == 42.5

    monkeypatch.setenv("Q7_TIMEOUT_TEST", "0")
    with pytest.raises(SystemExit, match="positive number"):
        live._env_positive_float("Q7_TIMEOUT_TEST", 10.0)


def test_live_session_enables_coordinator_request_timing_logs() -> None:
    live_source = Path(
        "runtime/client/customer/live_session.py"
    ).read_text(encoding="utf-8")

    assert "logging.basicConfig" in live_source
    assert "CLIENT_LIVE_JOB_SESSION_LOG_LEVEL" in live_source


def test_open_confirmation_gate_validates_run_deal_channel_and_receipt_hash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    r0 = receipt0()
    confirmation = {
        "status": "OPEN_CONFIRMED",
        "run_id": RUN_ID,
        "deal_id": DEAL_ID,
        "channel_address": f"0x{CHANNEL_ADDRESS}",
        "latest_receipt_hash": f"0x{RECEIPT0_HASH}",
    }
    path = tmp_path / "OpenConfirmed.json"
    path.write_text(json.dumps(confirmation), encoding="utf-8")
    conn = FakeConn(open_confirm_response())
    heartbeats: list[str] = []
    monkeypatch.setattr(
        live,
        "_heartbeat_live_session",
        lambda *args, **kwargs: heartbeats.append("ok"),
    )

    live._wait_for_open_confirmation(
        str(path),
        timeout_seconds=0.1,
        poll_seconds=0.01,
        run_id=RUN_ID,
        deal_id=DEAL_ID,
        receipt0_ready={
            "channel_address": CHANNEL_ADDRESS,
            "receipt_0_hash": RECEIPT0_HASH,
        },
        conn=conn,
        receipt0=r0,
        jetson_pubkey=JETSON_PUBKEY,
        heartbeat_seconds=0,
        coordinator_confirm_timeout_seconds=77.5,
    )

    assert conn.requests == [{"command": "confirm_open_onchain"}]
    assert conn.request_kwargs == [{"timeout_seconds": 77.5}]
    assert heartbeats == ["ok"]


def test_open_confirmation_gate_does_not_heartbeat_before_local_confirmation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_heartbeat(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("heartbeat should wait for local OpenConfirmed")

    monkeypatch.setattr(live, "_heartbeat_live_session", fail_heartbeat)

    with pytest.raises(TimeoutError, match="timed out waiting for local open confirmation"):
        live._wait_for_open_confirmation(
            str(tmp_path / "OpenConfirmed.json"),
            timeout_seconds=0.01,
            poll_seconds=0.001,
            run_id=RUN_ID,
            deal_id=DEAL_ID,
            receipt0_ready={
                "channel_address": CHANNEL_ADDRESS,
                "receipt_0_hash": RECEIPT0_HASH,
            },
            conn=FakeConn({}),
            receipt0=receipt0(),
            jetson_pubkey=JETSON_PUBKEY,
            heartbeat_seconds=0.001,
            coordinator_confirm_timeout_seconds=77.5,
        )


def test_open_confirmation_gate_rejects_stale_hash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    confirmation = {
        "status": "OPEN_CONFIRMED",
        "run_id": RUN_ID,
        "deal_id": DEAL_ID,
        "channel_address": CHANNEL_ADDRESS,
        "latest_receipt_hash": "ff" * 32,
    }
    path = tmp_path / "OpenConfirmed.json"
    path.write_text(json.dumps(confirmation), encoding="utf-8")
    monkeypatch.setattr(live, "_heartbeat_live_session", lambda *args, **kwargs: None)

    with pytest.raises(RuntimeError, match="latest_receipt_hash"):
        live._wait_for_open_confirmation(
            str(path),
            timeout_seconds=0.1,
            poll_seconds=0.01,
            run_id=RUN_ID,
            deal_id=DEAL_ID,
            receipt0_ready={
                "channel_address": CHANNEL_ADDRESS,
                "receipt_0_hash": RECEIPT0_HASH,
            },
            conn=FakeConn({}),
            receipt0=receipt0(),
            jetson_pubkey=JETSON_PUBKEY,
            heartbeat_seconds=0,
            coordinator_confirm_timeout_seconds=77.5,
        )


def test_customer_open_confirmation_script_consumes_open_accepted_tx_hash_field() -> None:
    source = Path("aztec/apps/client/distributed_client_confirm_open.ts").read_text(
        encoding="utf-8"
    )

    assert "openAcceptedNotice.tx_hash" in source
    assert "openAcceptedNotice.open_tx_hash" not in source


def test_customer_open_confirmation_script_verifies_open_accepted_signature() -> None:
    source = Path("aztec/apps/client/distributed_client_confirm_open.ts").read_text(
        encoding="utf-8"
    )

    assert "verifyCommsSignature(" in source
    assert "'OpenAcceptedNotice'" in source
    assert "--expected-cell-comms-pubkey" in source


def test_wait_for_open_accepted_pins_expected_cell_sender(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeProvider:
        def get_lease(self, deal_id: str) -> dict:
            return {"messages": [{"message_type": "OpenAcceptedNotice"}]}

    seen: list[str | None] = []

    def fake_verify(*_args: object, **kwargs: object) -> None:
        seen.append(kwargs.get("expected_sender_pubkey"))

    monkeypatch.setattr(live, "verify_open_accepted_notice", fake_verify)

    live._wait_for_open_accepted(
        provider_client=FakeProvider(),
        run_id=RUN_ID,
        deal_id=DEAL_ID,
        receipt0_ready={},
        conn=FakeConn({}),
        receipt0=receipt0(),
        jetson_pubkey=JETSON_PUBKEY,
        expected_cell_comms_pubkey="ab" * 64,
        poll_seconds=0,
        max_polls=1,
        heartbeat_seconds=0,
    )

    assert seen == ["ab" * 64]


def test_live_receipt_capture_records_opening_provenance(
    tmp_path: Path,
) -> None:
    r0 = receipt0()
    jetson_pubkey = JETSON_PUBKEY
    client_pubkey = private_key_to_public_key_hex("03" * 32)
    evidence = bytes.fromhex(atomic_evidence_hex())
    session_hash = field32(bytes32_to_field(sha256(jetson_pubkey))).hex()
    receipt0_hash = receipt0_hash_hex(r0.to_hex())

    capture_path = tmp_path / "live_receipts.json"
    opening_package_path = tmp_path / "OpeningPackage.json"
    opening_authorization_path = tmp_path / "OpeningAuthorization.json"
    init_notice_path = tmp_path / "InitDepositNotice.json"
    receipt0_ready_path = tmp_path / "Receipt0Ready.json"
    open_accepted_path = tmp_path / "OpenAcceptedNotice.json"
    open_confirmed_path = tmp_path / "OpenConfirmed.json"
    manifest_path = tmp_path / "deployment_manifest.json"

    _write_json(
        capture_path,
        {
            "job_id": DEAL_ID,
            "jetson_pubkey_hex": jetson_pubkey.hex(),
            "client_pubkey_hex": client_pubkey,
            "receipts": [{"sequence": 0, "receipt_hex": r0.to_hex()}],
        },
    )
    _write_json(
        opening_package_path,
        {
            "schema_version": "distributed_comms_v2",
            "message_type": "OpeningPackage",
            "run_id": RUN_ID,
            "deal_id": DEAL_ID,
            "sender_pubkey": "06" * 64,
            "signature": "07" * 64,
            "session_receipt_key_hash": session_hash,
            "opening_request_hex": atomic_opening_request_hex(),
            "platform_attestation_evidence_hex": evidence.hex(),
            "platform_evidence_hash": hashlib.sha256(evidence).hexdigest(),
            "registered_cell_leaf": "08" * 32,
            "cell_commitment": "09" * 32,
            "device_binding_commitment": "0a" * 32,
        },
    )
    _write_json(
        opening_authorization_path,
        {
            "schema_version": "distributed_comms_v2",
            "message_type": "OpeningAuthorization",
            "run_id": RUN_ID,
            "deal_id": DEAL_ID,
            "sender_pubkey": client_pubkey,
            "signature": "0b" * 64,
            "opening_transcript_hash": "0c" * 32,
            "deal_terms_commitment": "0d" * 32,
        },
    )
    _write_json(
        init_notice_path,
        {
            "schema_version": "distributed_comms_v2",
            "message_type": "InitDepositNotice",
            "run_id": RUN_ID,
            "deal_id": DEAL_ID,
            "sender_pubkey": client_pubkey,
            "signature": "0e" * 64,
            "channel_address": CHANNEL_ADDRESS,
            "deal_terms_commitment": "0d" * 32,
            "tx_hash": "0f" * 32,
        },
    )
    _write_json(
        receipt0_ready_path,
        {
            "schema_version": "distributed_comms_v2",
            "message_type": "Receipt0Ready",
            "run_id": RUN_ID,
            "deal_id": DEAL_ID,
            "sender_pubkey": client_pubkey,
            "signature": "10" * 64,
            "channel_address": CHANNEL_ADDRESS,
            "job_id": DEAL_ID,
            "receipt_0_hash": receipt0_hash,
        },
    )
    _write_json(
        open_accepted_path,
        {
            "schema_version": "distributed_comms_v2",
            "message_type": "OpenAcceptedNotice",
            "run_id": RUN_ID,
            "deal_id": DEAL_ID,
            "sender_pubkey": "06" * 64,
            "signature": "11" * 64,
            "channel_address": CHANNEL_ADDRESS,
            "tx_hash": "12" * 32,
        },
    )
    _write_json(
        open_confirmed_path,
        {
            "status": "OPEN_CONFIRMED",
            "run_id": RUN_ID,
            "deal_id": DEAL_ID,
            "channel_address": CHANNEL_ADDRESS,
            "latest_receipt_hash": receipt0_hash,
            "tx_hash": "12" * 32,
        },
    )
    _write_json(manifest_path, {"run": {"run_id": RUN_ID, "deal_id_hex": DEAL_ID}})

    live._augment_live_receipt_capture(
        args=Namespace(
            save_receipts=str(capture_path),
            opening_package=str(opening_package_path),
            opening_authorization=str(opening_authorization_path),
            init_deposit_notice=str(init_notice_path),
            out=str(receipt0_ready_path),
            open_accepted_out=str(open_accepted_path),
            open_confirmed_file=str(open_confirmed_path),
            manifest=str(manifest_path),
        ),
        run={"run_id": RUN_ID},
        deal_id=DEAL_ID,
        receipt0_ready=json.loads(receipt0_ready_path.read_text(encoding="utf-8")),
        accepted_notice=json.loads(open_accepted_path.read_text(encoding="utf-8")),
    )

    capture = json.loads(capture_path.read_text(encoding="utf-8"))
    provenance = capture["artifact_provenance"]
    assert provenance["schema_version"] == "live_receipt_artifact_provenance_v0"
    assert provenance["joins"]["opening_package"]["sha256"] == live._file_sha256(
        opening_package_path
    )
    assert provenance["attested_session_key"]["computed_session_receipt_key_hash"] == session_hash
    assert provenance["checks"]
    assert all(provenance["checks"].values())


def _write_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def test_prc_rejects_substituted_coordinator_or_receipt_issuer() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from protocol.prc.lease import encode_agreement, sign
    from protocol.receipts.platform_attestation import PlatformAttestationEvidence

    package = {'platform_attestation_evidence_hex': atomic_evidence_hex()}
    issuer = PlatformAttestationEvidence.from_hex(package['platform_attestation_evidence_hex']).receipt_public_key
    assert live._require_opening_receipt_key(package, issuer) == issuer
    attacker = ec.derive_private_key(37, ec.SECP256R1())
    attacker_xy = attacker.public_key().public_bytes(serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint)[1:]
    with pytest.raises(ValueError, match='differs from verified opening evidence'):
        live._require_opening_receipt_key(package, attacker_xy)

    customer = ec.derive_private_key(1, ec.SECP256R1())
    job, policy = bytes.fromhex(DEAL_ID), b'p' * 32
    agreement = encode_agreement(job_id=job, customer_xy=CLIENT_AUTH_PUBKEY,
                                 policy_fingerprint=policy, scope_mask=1)
    signed_agreement = agreement + sign(agreement, customer)
    forged = receipt0()
    forged.command_digest = hashlib.sha256(job + CLIENT_AUTH_PUBKEY).digest()
    forged.sensor_digest = hashlib.sha256(agreement).digest()
    forged.client_cosig = bytes(64)
    forged.jetson_sig = sign(forged.to_bytes()[:206], attacker)
    with pytest.raises(ValueError, match='signature'):
        live._verify_prc_opening_receipt(forged, signed_agreement, job_id=job,
            customer_xy=CLIENT_AUTH_PUBKEY, policy_fingerprint=policy,
            expected_scope_mask=1, receipt_issuer_xy=issuer)


def test_live_actor_rejects_substituted_key_before_begin(monkeypatch: pytest.MonkeyPatch) -> None:
    """Drive the actual actor boundary: a foreign get_pubkey cannot start a PRC job."""
    import sys
    from types import SimpleNamespace
    from protocol.receipts.platform_attestation import PlatformAttestationEvidence

    evidence_hex = atomic_evidence_hex()
    issuer = PlatformAttestationEvidence.from_hex(evidence_hex).receipt_public_key
    foreign_key = CLIENT_AUTH_PUBKEY
    assert foreign_key != issuer
    documents = {
        'manifest': {'run': {'deal_id_hex': DEAL_ID, 'run_id': RUN_ID}, 'execution_profile': 'prc_lease_v1'},
        'opening': {'opening_request_hex': '00', 'platform_attestation_evidence_hex': evidence_hex,
                    'coordinator_tls_cert_pem': 'unused'},
        'authorization': {'execution_profile': 'prc_lease_v1'},
        'notice': {'channel_address': CHANNEL_ADDRESS},
        'private-state': {'prc_lease': {}},
    }
    monkeypatch.setattr(live, '_read_json', lambda path: documents[path])
    monkeypatch.setattr(live, '_required_channel_instance_hex', lambda *_: '01')
    monkeypatch.setattr(live, '_channel_decryption_key', lambda *a, **k: '02' * 32)
    monkeypatch.setattr(live, '_private_key_hex', lambda *_: '01'.zfill(64))
    monkeypatch.setattr(live, 'parse_opening_request_v1', lambda *_: SimpleNamespace(
        client_authorization_public_key=CLIENT_AUTH_PUBKEY))
    monkeypatch.setattr(live, 'build_authorization_context', lambda *a, **k: object())
    monkeypatch.setattr(live, '_load_prc_agreement', lambda *a: b'a' * 216)
    monkeypatch.setattr(live, '_check_prc_opening_terms', lambda *a: None)
    monkeypatch.setattr(live, 'build_tls_context', lambda **k: None)
    calls = []
    class Connection:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def authenticate(self, *args, **kwargs): return {}
        def request(self, request, **kwargs):
            calls.append(request['command'])
            if request['command'] == 'get_pubkey':
                return {'ok': True, 'pubkey': foreign_key.hex()}
            pytest.fail('unexpected request after substituted get_pubkey')
    monkeypatch.setattr(live, 'CoordinatorConnection', Connection)
    monkeypatch.setattr(sys, 'argv', ['client-live-job-session', '--manifest', 'manifest',
        '--client-private-state', 'private-state', '--opening-package', 'opening',
        '--opening-authorization', 'authorization', '--init-deposit-notice', 'notice',
        '--expected-client-comms-pubkey', CLIENT_AUTH_PUBKEY.hex(), '--expected-cell-comms-pubkey', '01' * 64,
        '--comms-private-key', 'unused', '--client-auth-private-key', 'same', '--out', 'unused'])
    with pytest.raises(ValueError, match='differs from verified opening evidence'):
        live.main()
    assert calls == ['get_pubkey']


def test_live_begin_carries_terms_from_customer_records(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    from types import SimpleNamespace

    record = {'schema_version': 'prc_lease_terms_v1', 'signed_agreement_hex': 'aa' * 216,
        'policy_fingerprint_hex': 'bb' * 32, 'scope_mask': 1, 'original_rules_cid': '03', 'rules_cid': '04'}
    documents = {
        'manifest': {'run': {'deal_id_hex': DEAL_ID, 'run_id': RUN_ID},
            'deal_terms': {'rules_cid': '04', 'escrow_amount': '05', 'max_transitions': '06'},
            'parties': {'client_address': '07'}, 'deployed': {'token_address': '08'}},
        'opening': {'opening_request_hex': '00', 'coordinator_tls_cert_pem': 'unused'},
        'authorization': {}, 'notice': {'channel_address': CHANNEL_ADDRESS}, 'private-state': {'prc_lease': record},
    }
    monkeypatch.setattr(live, '_read_json', lambda path: documents[path])
    monkeypatch.setattr(live, '_required_channel_instance_hex', lambda *_: '01')
    monkeypatch.setattr(live, '_channel_decryption_key', lambda *a, **k: '02' * 32)
    monkeypatch.setattr(live, '_private_key_hex', lambda *_: '01'.zfill(64))
    monkeypatch.setattr(live, 'parse_opening_request_v1', lambda *_: SimpleNamespace(client_authorization_public_key=CLIENT_AUTH_PUBKEY))
    monkeypatch.setattr(live, 'build_authorization_context', lambda *a, **k: object())
    monkeypatch.setattr(live, '_load_prc_agreement', lambda *a: bytes.fromhex(record['signed_agreement_hex']))
    monkeypatch.setattr(live, '_check_prc_opening_terms', lambda *a: None)
    monkeypatch.setattr(live, '_require_opening_receipt_key', lambda *a: None)
    monkeypatch.setattr(live, 'build_tls_context', lambda **k: None)
    requests = []
    class Connection:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def authenticate(self, *args, **kwargs): return {}
        def request(self, request, **kwargs):
            requests.append(request)
            return {'ok': True, 'pubkey': JETSON_PUBKEY.hex()} if request['command'] == 'get_pubkey' else {'ok': False, 'error': 'stop'}
    monkeypatch.setattr(live, 'CoordinatorConnection', Connection)
    monkeypatch.setattr(sys, 'argv', ['client-live-job-session', '--manifest', 'manifest',
        '--client-private-state', 'private-state', '--opening-package', 'opening', '--opening-authorization', 'authorization',
        '--init-deposit-notice', 'notice', '--expected-client-comms-pubkey', CLIENT_AUTH_PUBKEY.hex(),
        '--expected-cell-comms-pubkey', '01' * 64, '--comms-private-key', 'unused', '--client-auth-private-key', 'same', '--out', 'unused'])
    with pytest.raises(RuntimeError, match='begin_job failed'):
        live.main()
    assert requests[-1]['command'] == 'begin_job'
    assert requests[-1]['lease_terms'] == {'schema_version': 'manufacturing_lease_terms/v1', 'rules_cid': '04',
        'escrow_amount': '05', 'max_transitions': '06', 'client_address': '07', 'token_address': '08', 'prc': record}


def test_generic_begin_job_does_not_offer_unpinned_prc_path() -> None:
    from runtime.client.coordinator_client import ManufacturingClient
    client = object.__new__(ManufacturingClient)
    with pytest.raises(TypeError, match='prc_signed_agreement'):
        client.begin_job(prc_signed_agreement=b'a' * 216)

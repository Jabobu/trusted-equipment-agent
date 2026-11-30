from dataclasses import replace
import json

import pytest

from protocol.setup.signing import private_key_to_public_key_hex
from protocol.opening.test_coordinator_auth import _materials
from protocol.opening.test_open_flow import COMMS_CELL_KEY, COMMS_CLIENT_KEY

from runtime.cell.provider.admission import AdmissionError, IssuedPackage, prepare_admission
from runtime.cell.provider.policy import Policy


def policy_data():
    return {
        "version": 1,
        "allowed_scopes": ["state.read", "job.begin"],
        "allowed_prc_scope_mask": 3,
        "min_escrow": 1,
        "max_escrow": 1000,
        "min_transitions": 1,
        "max_transitions": 10,
        "accepted_token_classes": ["0x" + "ab" * 32],
        "deadline_margin_blocks": 5,
        "setup_timeout_blocks": 47,
        "idle_time_seconds": 300,
        "min_challenge_window_blocks": 20,
        "customer_grace_blocks": 5,
    }


def test_policy_file_and_bounds(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy_data()))
    policy = Policy.from_file(path)
    assert policy.bounds() == policy_data()
    assert policy.setup_expired(current_block=53, acceptance_deadline=100)
    assert not policy.setup_expired(current_block=52, acceptance_deadline=100)


@pytest.mark.parametrize("field,value", [
    ("version", 2), ("min_escrow", -1), ("max_transitions", 0),
    ("accepted_token_classes", []), ("accepted_token_classes", ["token"]),
    ("accepted_token_classes", ["ab" * 32, "0x" + "AB" * 32]),
    ("accepted_token_classes", ["ab" * 31]), ("allowed_scopes", ["unknown"]),
    ("deadline_margin_blocks", True), ("allowed_prc_scope_mask", 0),
    ("allowed_prc_scope_mask", 4), ("allowed_prc_scope_mask", True),
    ("idle_time_seconds", -1), ("min_challenge_window_blocks", True),
    ("customer_grace_blocks", -1), ("customer_grace_blocks", True),
    ("customer_grace_blocks", 1.5), ("customer_grace_blocks", "1"),
])
def test_invalid_policy_rejected(field, value):
    data = policy_data()
    data[field] = value
    with pytest.raises(ValueError):
        Policy.from_dict(data)


def test_token_class_encodings_normalize_before_use():
    data = policy_data()
    data["accepted_token_classes"] = ["AB" * 32]
    assert Policy.from_dict(data).bounds()["accepted_token_classes"] == ["0x" + "ab" * 32]


def test_customer_grace_is_required_and_zero_is_valid():
    data = policy_data()
    del data["customer_grace_blocks"]
    with pytest.raises(ValueError, match="policy fields are not exact"):
        Policy.from_dict(data)
    data["customer_grace_blocks"] = 0
    assert Policy.from_dict(data).customer_grace_blocks == 0


def test_admission_verifies_inputs_and_uses_provider_commitments():
    certificate, package, authorization, notice, _ = _materials()
    issued = IssuedPackage(
        package=package,
        expected_run_id=package["run_id"],
        expected_deal_id=package["deal_id"],
        expected_cell_comms_pubkey=private_key_to_public_key_hex(COMMS_CELL_KEY),
        expected_client_comms_pubkey=private_key_to_public_key_hex(COMMS_CLIENT_KEY),
        coordinator_certificate_pem=certificate,
        cell_address="cell-address",
    )
    policy = Policy.from_dict(policy_data())
    activation = prepare_admission(issued, authorization, notice, policy)
    assert activation["terms_commitment"] == authorization["deal_terms_commitment"]
    assert activation["commitment_inputs"]["registry_root"] == package["registry_root"]
    assert activation["commitment_inputs"]["opening_authorization_commitment"] == authorization["opening_authorization_commitment"]
    assert activation["authorization_context"]["deal_id"] == package["deal_id"]
    with pytest.raises(ValueError):
        prepare_admission(replace(issued, expected_deal_id="aa" * 32), authorization, notice, policy)
    invalid_notice = dict(notice, deal_terms_commitment="ff" * 32)
    with pytest.raises(ValueError):
        prepare_admission(issued, authorization, invalid_notice, policy)
    with pytest.raises(AdmissionError, match="too large"):
        prepare_admission(issued, dict(authorization, extra="x" * (1024 * 1024)), notice, policy)


@pytest.mark.parametrize("delay_seconds", [13, 90])
def test_admission_context_equals_the_customers_when_admission_is_later_than_the_notice(delay_seconds):
    """Live B0, 13 Nov (normal_paid_lifecycle-20261113T120042Z): the provider dated the
    context with its own clock at admission, 13 s after the InitDepositNotice, so the
    coordinator's context_hash never matched the customer's. The fixture builds all
    messages within one second, which hid it; this notice is deliberately older."""
    from datetime import datetime, timedelta, timezone
    from protocol.opening.coordinator_auth import build_authorization_context
    from protocol.opening.open_flow import make_init_deposit_notice

    certificate, package, authorization, notice, _ = _materials()
    older = (datetime.now(timezone.utc) - timedelta(seconds=delay_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
    notice = make_init_deposit_notice(
        run_id=notice["run_id"], deal_id=notice["deal_id"], comms_private_key_hex=COMMS_CLIENT_KEY,
        channel_address=notice["channel_address"], tx_hash=notice["tx_hash"],
        deal_terms_commitment=notice["deal_terms_commitment"], generated_at=older)
    cell_pub = private_key_to_public_key_hex(COMMS_CELL_KEY)
    client_pub = private_key_to_public_key_hex(COMMS_CLIENT_KEY)
    issued = IssuedPackage(package=package, expected_run_id=package["run_id"], expected_deal_id=package["deal_id"],
                           expected_cell_comms_pubkey=cell_pub, expected_client_comms_pubkey=client_pub,
                           coordinator_certificate_pem=certificate, cell_address="cell-address")
    provider = prepare_admission(issued, authorization, notice, Policy.from_dict(policy_data()))["authorization_context"]
    # Exactly the call the customer's live session makes (customer/live_session.py).
    customer = build_authorization_context(
        package, authorization, notice, expected_run_id=package["run_id"], expected_deal_id=package["deal_id"],
        expected_cell_comms_pubkey=cell_pub, expected_client_comms_pubkey=client_pub,
        coordinator_certificate_pem=str(package["coordinator_tls_cert_pem"])).to_dict()
    assert provider["generated_at"] == older
    assert provider == customer

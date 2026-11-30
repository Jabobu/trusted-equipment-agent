from __future__ import annotations

import json
import hashlib

import pytest

from .messages import (
    MessageValidationError,
    SignatureVerificationError,
    canonical_json_text,
    make_unsigned_message,
    message_hash_hex,
    sign_message,
    validate_message_shape,
    verify_signed_message,
)
from .signing import private_key_to_public_key_hex
from protocol.opening.atomic_protocol import build_opening_request_v1

PRIVATE_KEY = "01" * 32
PUBLIC_KEY = private_key_to_public_key_hex(PRIVATE_KEY)
RUN_ID = "run-2026-05-11T12:34:56Z"
DEAL_ID = "22" * 32
GENERATED_AT = "2026-05-11T12:34:56Z"


def sample_unsigned_message() -> dict[str, str]:
    return make_unsigned_message(
        "OpeningAuthorization",
        run_id=RUN_ID,
        deal_id=DEAL_ID,
        sender_pubkey=PUBLIC_KEY,
        generated_at=GENERATED_AT,
        opening_authorization_digest="33" * 32,
        opening_authorization_commitment="44" * 32,
        opening_authorization_hex="55" * 356,
        client_authorization_signature="44" * 64,
        deal_terms_commitment="66" * 32,
        registry_merkle_path_json=json.dumps(["11" * 32] * 8, separators=(",", ":")),
        registry_merkle_index_bits_json=json.dumps([False] * 8, separators=(",", ":")),
    )


def test_canonical_hash_is_independent_of_field_order() -> None:
    message = sample_unsigned_message()
    reordered = dict(reversed(list(message.items())))

    assert canonical_json_text(message, include_signature=False) == canonical_json_text(
        reordered, include_signature=False
    )
    assert message_hash_hex(message) == message_hash_hex(reordered)
    assert (
        message_hash_hex(message)
        == "3f82fe6f79ac8b1ca3ad95a18c69798d2f39b183e67479ee3532a3b1f6d21ff8"
    )
    assert " " not in canonical_json_text(message, include_signature=False)


def test_signed_message_verifies_and_tamper_is_rejected() -> None:
    signed = sign_message(sample_unsigned_message(), PRIVATE_KEY)

    assert verify_signed_message(signed) == message_hash_hex(signed)
    assert (
        verify_signed_message(signed, expected_sender_pubkey=PUBLIC_KEY)
        == message_hash_hex(signed)
    )

    tampered = dict(signed)
    tampered["deal_terms_commitment"] = "77" * 32
    with pytest.raises(SignatureVerificationError):
        verify_signed_message(tampered)


def test_signed_message_rejects_unexpected_sender_pubkey() -> None:
    signed = sign_message(sample_unsigned_message(), PRIVATE_KEY)
    other_pubkey = private_key_to_public_key_hex("02" * 32)

    with pytest.raises(SignatureVerificationError, match="sender_pubkey mismatch"):
        verify_signed_message(signed, expected_sender_pubkey=other_pubkey)


def test_validation_rejects_schema_role_timestamp_and_hex_failures() -> None:
    bad_schema = sample_unsigned_message()
    bad_schema["schema_version"] = "distributed_comms_v0"
    with pytest.raises(MessageValidationError):
        validate_message_shape(bad_schema, require_signature=False)

    bad_role = sample_unsigned_message()
    bad_role["from_role"] = "cell"
    with pytest.raises(MessageValidationError):
        validate_message_shape(bad_role, require_signature=False)

    bad_timestamp = sample_unsigned_message()
    bad_timestamp["generated_at"] = "2026-05-11T12:34:56+00:00"
    with pytest.raises(MessageValidationError):
        validate_message_shape(bad_timestamp, require_signature=False)

    bad_hex = sample_unsigned_message()
    bad_hex["deal_terms_commitment"] = "AA" * 32
    with pytest.raises(MessageValidationError):
        validate_message_shape(bad_hex, require_signature=False)


def test_signing_rejects_sender_pubkey_mismatch() -> None:
    message = sample_unsigned_message()
    message["sender_pubkey"] = private_key_to_public_key_hex("02" * 32)
    with pytest.raises(MessageValidationError):
        sign_message(message, PRIVATE_KEY)


def test_opening_request_validates_hash_request_deal_and_role() -> None:
    deal_id = (1).to_bytes(32, "big")
    request = build_opening_request_v1(
        deal_id=deal_id,
        chain_context=(2).to_bytes(32, "big"),
        registry_address=(3).to_bytes(32, "big"),
        registry_root=(4).to_bytes(32, "big"),
        registered_cell_leaf=(5).to_bytes(32, "big"),
        client_authorization_public_key=bytes.fromhex(PUBLIC_KEY),
    )
    message = make_unsigned_message(
        "OpeningRequest", run_id=RUN_ID, deal_id=deal_id.hex(),
        sender_pubkey=PUBLIC_KEY, generated_at=GENERATED_AT,
        opening_request_hex=request.hex(),
        opening_request_hash=hashlib.sha256(request).hexdigest(),
    )
    signed = sign_message(message, PRIVATE_KEY)
    assert verify_signed_message(signed) == message_hash_hex(signed)

    bad_hash = {**message, "opening_request_hash": "00" * 32}
    with pytest.raises(MessageValidationError, match="opening_request_hash"):
        validate_message_shape(bad_hash, require_signature=False)

    bad_deal = {**message, "deal_id": (2).to_bytes(32, "big").hex()}
    with pytest.raises(MessageValidationError, match="deal_id mismatch"):
        validate_message_shape(bad_deal, require_signature=False)

    bad_role = {**message, "from_role": "cell"}
    with pytest.raises(MessageValidationError, match="from_role=client"):
        validate_message_shape(bad_role, require_signature=False)

    malformed = b"\x00" * len(request)
    bad_request = {**message, "opening_request_hex": malformed.hex(),
                   "opening_request_hash": hashlib.sha256(malformed).hexdigest()}
    with pytest.raises(MessageValidationError, match="invalid opening request"):
        validate_message_shape(bad_request, require_signature=False)


@pytest.mark.parametrize('message_type', ['PackageWithdrawal', 'PackageWithdrawalResult'])
def test_withdrawal_messages_shape_signature_and_tamper(message_type):
    fields = {'opening_package_hash': '33' * 32, 'opening_request_hash': '44' * 32}
    if message_type == 'PackageWithdrawal':
        fields['cell_comms_pubkey'] = PUBLIC_KEY
    else:
        fields.update(client_comms_pubkey=PUBLIC_KEY, withdrawal_hash='55' * 32,
                      outcome='withdrawn', reason='')
    unsigned = make_unsigned_message(message_type, run_id=RUN_ID, deal_id=DEAL_ID,
                                     sender_pubkey=PUBLIC_KEY, generated_at=GENERATED_AT, **fields)
    signed = sign_message(unsigned, PRIVATE_KEY)
    assert verify_signed_message(signed) == message_hash_hex(signed)
    with pytest.raises(SignatureVerificationError):
        verify_signed_message({**signed, 'opening_package_hash': '99' * 32})
    for field in fields:
        missing = dict(signed)
        missing.pop(field)
        with pytest.raises(MessageValidationError, match='missing required'):
            validate_message_shape(missing)
    with pytest.raises(MessageValidationError):
        validate_message_shape({**signed, 'from_role': 'other'})
    with pytest.raises(MessageValidationError):
        validate_message_shape({**signed, 'opening_package_hash': 'ab'})
    key_field = 'cell_comms_pubkey' if message_type == 'PackageWithdrawal' else 'client_comms_pubkey'
    with pytest.raises(MessageValidationError):
        validate_message_shape({**signed, key_field: 'ab'})


@pytest.mark.parametrize('outcome,reason,valid', [
    ('withdrawn', '', True), ('refused', 'admitted', True),
    ('other', '', False), ('refused', '', False), ('withdrawn', 'admitted', False),
    ('refused', 'other', False),
])
def test_withdrawal_result_enumerations(outcome, reason, valid):
    args = dict(run_id=RUN_ID, deal_id=DEAL_ID, sender_pubkey=PUBLIC_KEY,
                opening_package_hash='33' * 32, opening_request_hash='44' * 32,
                client_comms_pubkey=PUBLIC_KEY, withdrawal_hash='55' * 32,
                outcome=outcome, reason=reason)
    if valid:
        verify_signed_message(sign_message(make_unsigned_message('PackageWithdrawalResult', **args), PRIVATE_KEY))
    else:
        with pytest.raises(MessageValidationError, match='outcome or reason'):
            make_unsigned_message('PackageWithdrawalResult', **args)

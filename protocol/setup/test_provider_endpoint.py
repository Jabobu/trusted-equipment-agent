from datetime import datetime, timezone

import pytest

from .messages import (
    MessageValidationError,
    SignatureVerificationError,
    make_unsigned_message,
    sign_message,
    verify_provider_endpoint,
)
from .signing import private_key_to_public_key_hex

PRIVATE_KEY = "01" * 32
PUBLIC_KEY = private_key_to_public_key_hex(PRIVATE_KEY)
OTHER_KEY = private_key_to_public_key_hex("02" * 32)
NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)
# Endpoint shape validation handles PEM encoding. TLS validates the X.509
# certificate and its SPKI against the peer during the connection.
PEM = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"


def endpoint(**overrides):
    fields = dict(
        api_url="https://192.0.2.2:9444",
        tls_certificate_pem=PEM,
        tls_spki_sha256="ab" * 32,
        valid_from="2026-01-01T00:00:00Z",
        valid_until="2027-01-01T00:00:00Z",
        cell_address="12" * 32,
        registry_address="34" * 32,
    )
    fields.update(overrides)
    return make_unsigned_message(
        "ProviderEndpoint", run_id="registration", deal_id="00" * 32,
        sender_pubkey=PUBLIC_KEY, generated_at="2026-01-01T00:00:00Z", **fields,
    )


def test_endpoint_requires_trusted_key_signature_and_current_validity():
    signed = sign_message(endpoint(), PRIVATE_KEY)
    assert len(verify_provider_endpoint(signed, expected_cell_comms_pubkey=PUBLIC_KEY, now=NOW)) == 64
    with pytest.raises(SignatureVerificationError):
        verify_provider_endpoint(signed, expected_cell_comms_pubkey=OTHER_KEY, now=NOW)
    with pytest.raises(MessageValidationError):
        verify_provider_endpoint(signed, expected_cell_comms_pubkey=None, now=NOW)
    with pytest.raises(SignatureVerificationError):
        verify_provider_endpoint({**signed, "tls_spki_sha256": "cd" * 32}, expected_cell_comms_pubkey=PUBLIC_KEY, now=NOW)
    for when in (datetime(2025, 12, 31, tzinfo=timezone.utc), datetime(2027, 1, 1, tzinfo=timezone.utc)):
        with pytest.raises(MessageValidationError, match="not currently valid"):
            verify_provider_endpoint(signed, expected_cell_comms_pubkey=PUBLIC_KEY, now=when)
    with pytest.raises(MessageValidationError, match="timezone-aware"):
        verify_provider_endpoint(signed, expected_cell_comms_pubkey=PUBLIC_KEY, now=datetime(2026, 6, 1))


@pytest.mark.parametrize("fields", [
    {"api_url": "http://example.com"},
    {"api_url": "https://user@example.com"},
    {"api_url": "https://example.com/path"},
    {"api_url": "https://example.com/?q=1"},
    {"api_url": "https://example.com/#fragment"},
    {"api_url": "https://bad host"},
    {"api_url": "https://example.com:65536"},
    {"tls_certificate_pem": "not PEM"},
    {"tls_certificate_pem": PEM + PEM},
    {"tls_spki_sha256": "ab" * 31},
    {"cell_address": "12" * 31},
    {"registry_address": "34" * 31},
    {"valid_from": "2026-01-01T00:00:00+00:00"},
    {"valid_until": "2027-01-01T00:00:01Z"},
    {"valid_until": "2026-01-01T00:00:00Z"},
])
def test_endpoint_rejects_bad_fields(fields):
    with pytest.raises(MessageValidationError):
        endpoint(**fields)


def test_endpoint_leap_year_validity():
    endpoint(valid_from="2028-02-29T00:00:00Z", valid_until="2029-02-28T00:00:00Z")
    with pytest.raises(MessageValidationError):
        endpoint(valid_from="2028-02-29T00:00:00Z", valid_until="2029-03-01T00:00:00Z")

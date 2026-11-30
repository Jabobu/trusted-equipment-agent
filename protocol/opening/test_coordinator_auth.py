from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from protocol.setup.messages import MessageValidationError, SignatureVerificationError
from protocol.setup.signing import private_key_to_public_key_hex
from protocol.opening.coordinator_auth import (
    ALL_AUTH_SCOPES,
    AUTH_CHALLENGE_FIELDS,
    AUTH_INITIAL_COUNTER,
    AUTH_TRANSCRIPT_DOMAIN,
    AUTH_TRANSCRIPT_VERSION,
    CoordinatorAuthError,
    build_authorization_context,
    certificate_der_sha256_hex,
    make_auth_transcript,
    sign_auth_transcript,
    transcript_from_challenge_response,
    validate_authorization_context,
    verify_auth_transcript_signature,
    write_authorization_context,
)
from protocol.opening.open_flow import (
    make_init_deposit_notice,
    make_opening_authorization,
    make_opening_package,
)
from protocol.opening.test_open_flow import (
    AUTH_CLIENT_KEY,
    COMMS_CELL_KEY,
    COMMS_CLIENT_KEY,
    commitment_statement_hex,
    commitment_statement_signature_hex,
    evidence_hex,
    f,
    opening_request_hex,
)


def _certificate_pem(common_name: str = "jetson-manufacturing-cell") -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    )
    now = datetime.now(timezone.utc).replace(microsecond=0)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=2))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _materials(cert_pem: str | None = None):
    certificate = cert_pem or _certificate_pem()
    generated = datetime.now(timezone.utc).replace(microsecond=0)
    generated_z = generated.strftime("%Y-%m-%dT%H:%M:%SZ")
    package = make_opening_package(
        run_id="coord-auth-current-01",
        comms_private_key_hex=COMMS_CELL_KEY,
        opening_request_hex=opening_request_hex(),
        registry_root=f(2),
        admission_profile_commitment=f(5),
        registered_cell_leaf=f(3),
        cell_commitment=f(4),
        device_binding_commitment=f(7),
        availability_epoch_snapshot=f(6),
        platform_attestation_evidence_hex=evidence_hex(),
        cell_commitment_statement_hex=commitment_statement_hex(),
        cell_commitment_statement_signature_hex=(
            commitment_statement_signature_hex()
        ),
        commitment_epoch=1,
        chain_context=f(14),
        registry_address=f(15),
        coordinator_tls_host="jetson-manufacturing-cell",
        coordinator_tls_port=9443,
        coordinator_tls_cert_pem=certificate,
        generated_at=generated_z,
    )
    authorization = make_opening_authorization(
        package,
        comms_private_key_hex=COMMS_CLIENT_KEY,
        client_authorization_private_key_hex=AUTH_CLIENT_KEY,
        deal_terms_commitment=f(8),
        registry_merkle_path=[f(index + 20) for index in range(8)],
        registry_merkle_index_bits=[False] * 8,
        generated_at=generated_z,
    )
    notice = make_init_deposit_notice(
        run_id=package["run_id"],
        deal_id=package["deal_id"],
        comms_private_key_hex=COMMS_CLIENT_KEY,
        channel_address=f(10),
        tx_hash=f(11),
        deal_terms_commitment=authorization["deal_terms_commitment"],
        generated_at=generated_z,
    )
    context = build_authorization_context(
        package,
        authorization,
        notice,
        expected_run_id=package["run_id"],
        expected_deal_id=package["deal_id"],
        expected_cell_comms_pubkey=private_key_to_public_key_hex(COMMS_CELL_KEY),
        expected_client_comms_pubkey=private_key_to_public_key_hex(COMMS_CLIENT_KEY),
        coordinator_certificate_pem=certificate,
    )
    return certificate, package, authorization, notice, context


def test_context_verifies_exact_artifacts_keys_and_certificate() -> None:
    certificate, package, authorization, notice, context = _materials()

    assert context.run_id == package["run_id"]
    assert context.deal_id == package["deal_id"]
    assert context.job_id == package["deal_id"]
    assert context.channel_address == notice["channel_address"]
    assert context.client_authorization_pubkey == private_key_to_public_key_hex(
        AUTH_CLIENT_KEY
    )
    assert context.coordinator_certificate_der_sha256 == certificate_der_sha256_hex(
        certificate
    )
    assert validate_authorization_context(context.to_dict()) == context
    assert "signature" not in context.to_dict()
    assert "private" not in " ".join(context.to_dict()).lower()


def test_written_context_is_public_atomic_and_has_no_reusable_auth_material(
    tmp_path,
) -> None:
    _, _, _, _, context = _materials()
    path = tmp_path / "coordinator_authorization_context.json"
    write_authorization_context(path, context)

    data = path.read_text(encoding="utf-8")
    assert json.loads(data) == context.to_dict()
    assert path.stat().st_mode & 0o777 == 0o600
    for forbidden in (
        "private_key",
        "auth_response",
        "challenge",
        "bearer",
        "signature",
    ):
        assert forbidden not in data.lower()


@pytest.mark.parametrize("wrong_binding", ["cell", "client", "certificate"])
def test_context_rejects_wrong_independent_binding(wrong_binding: str) -> None:
    certificate, package, authorization, notice, _ = _materials()
    expected_cell = private_key_to_public_key_hex(COMMS_CELL_KEY)
    expected_client = private_key_to_public_key_hex(COMMS_CLIENT_KEY)
    configured_certificate = certificate
    if wrong_binding == "cell":
        expected_cell = private_key_to_public_key_hex("21" * 32)
    elif wrong_binding == "client":
        expected_client = private_key_to_public_key_hex("22" * 32)
    else:
        configured_certificate = _certificate_pem("other-cell")

    with pytest.raises(
        (CoordinatorAuthError, MessageValidationError, SignatureVerificationError)
    ):
        build_authorization_context(
            package,
            authorization,
            notice,
            expected_run_id=package["run_id"],
            expected_deal_id=package["deal_id"],
            expected_cell_comms_pubkey=expected_cell,
            expected_client_comms_pubkey=expected_client,
            coordinator_certificate_pem=configured_certificate,
        )


def test_self_chosen_client_artifacts_do_not_create_authority() -> None:
    certificate, package, _, _, _ = _materials()
    attacker_comms_key = "22" * 32
    generated_z = datetime.now(timezone.utc).replace(microsecond=0).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    attacker_authorization = make_opening_authorization(
        package,
        comms_private_key_hex=attacker_comms_key,
        client_authorization_private_key_hex=AUTH_CLIENT_KEY,
        deal_terms_commitment=f(8),
        registry_merkle_path=[f(index + 20) for index in range(8)],
        registry_merkle_index_bits=[False] * 8,
        generated_at=generated_z,
    )
    attacker_notice = make_init_deposit_notice(
        run_id=package["run_id"],
        deal_id=package["deal_id"],
        comms_private_key_hex=attacker_comms_key,
        channel_address=f(10),
        tx_hash=f(11),
        deal_terms_commitment=f(8),
        generated_at=generated_z,
    )

    with pytest.raises(SignatureVerificationError, match="sender_pubkey mismatch"):
        build_authorization_context(
            package,
            attacker_authorization,
            attacker_notice,
            expected_run_id=package["run_id"],
            expected_deal_id=package["deal_id"],
            expected_cell_comms_pubkey=private_key_to_public_key_hex(COMMS_CELL_KEY),
            expected_client_comms_pubkey=private_key_to_public_key_hex(COMMS_CLIENT_KEY),
            coordinator_certificate_pem=certificate,
        )


@pytest.mark.parametrize(
    "artifact,field,value",
    [
        ("package", "run_id", "other-run"),
        ("package", "deal_id", f(31)),
        ("authorization", "opening_transcript_hash", "00" * 32),
        ("authorization", "client_authorization_pubkey", "11" * 64),
        ("notice", "channel_address", f(30)),
        ("notice", "deal_terms_commitment", f(29)),
    ],
)
def test_context_rejects_tampered_opening_artifacts(
    artifact: str,
    field: str,
    value: str,
) -> None:
    certificate, package, authorization, notice, _ = _materials()
    selected = {
        "package": package,
        "authorization": authorization,
        "notice": notice,
    }[artifact]
    selected[field] = value
    with pytest.raises(
        (CoordinatorAuthError, MessageValidationError, SignatureVerificationError)
    ):
        build_authorization_context(
            package,
            authorization,
            notice,
            expected_run_id="coord-auth-current-01",
            expected_deal_id=f(1),
            expected_cell_comms_pubkey=private_key_to_public_key_hex(COMMS_CELL_KEY),
            expected_client_comms_pubkey=private_key_to_public_key_hex(COMMS_CLIENT_KEY),
            coordinator_certificate_pem=certificate,
        )


def test_context_is_strict_versioned_hashed_and_expiring() -> None:
    _, _, _, _, context = _materials()
    unknown = context.to_dict()
    unknown["unexpected"] = "value"
    with pytest.raises(CoordinatorAuthError, match="fields are not exact"):
        validate_authorization_context(unknown)

    wrong_version = context.to_dict()
    wrong_version["schema_version"] = "mfg_coord_auth_context_v0"
    with pytest.raises(CoordinatorAuthError, match="schema mismatch"):
        validate_authorization_context(wrong_version)

    bad_hash = context.to_dict()
    bad_hash["channel_address"] = f(12)
    with pytest.raises(CoordinatorAuthError, match="context hash mismatch"):
        validate_authorization_context(bad_hash)

    with pytest.raises(CoordinatorAuthError, match="expired"):
        validate_authorization_context(
            context.to_dict(),
            now_epoch=context.expires_at_epoch,
        )


def test_binary_auth_transcript_is_fixed_and_signed_by_authorized_key() -> None:
    _, _, _, _, context = _materials()
    transcript = make_auth_transcript(
        context,
        challenge_hex="42" * 32,
        requested_scopes=ALL_AUTH_SCOPES,
        granted_scopes=("state.read", "job.begin", "job.open"),
        issued_at=1_700_000_000,
        challenge_expires_at=1_700_000_030,
        session_expires_at=1_700_000_900,
        initial_counter=AUTH_INITIAL_COUNTER,
    )
    encoded = transcript.encode()
    assert encoded.startswith(
        AUTH_TRANSCRIPT_DOMAIN + AUTH_TRANSCRIPT_VERSION.to_bytes(2, "big")
    )
    assert len(encoded) == 378
    signature = sign_auth_transcript(transcript, AUTH_CLIENT_KEY)
    assert verify_auth_transcript_signature(transcript, signature)
    with pytest.raises(CoordinatorAuthError, match="does not match"):
        sign_auth_transcript(transcript, "31" * 32)


def test_binary_auth_transcript_known_answer() -> None:
    context = SimpleNamespace(
        coordinator_certificate_der_sha256="21" * 32,
        opening_transcript_hash="22" * 32,
        context_hash="23" * 32,
        run_id="run-01",
        deal_id="01" * 32,
        job_id="01" * 32,
        channel_address="02" * 32,
        client_authorization_pubkey="03" * 64,
    )
    transcript = make_auth_transcript(
        context,  # type: ignore[arg-type]
        challenge_hex="42" * 32,
        requested_scopes=ALL_AUTH_SCOPES,
        granted_scopes=("state.read", "job.begin", "job.open"),
        issued_at=1_700_000_000,
        challenge_expires_at=1_700_000_030,
        session_expires_at=1_700_000_900,
        initial_counter=1,
    )

    assert len(transcript.encode()) == 363
    assert transcript.digest().hex() == (
        "19b3bdaacc8e9b556d7024dd240b56a7"
        "4a4ea4f3dfabf31102e8f4a6673e82c5"
    )


def test_client_reconstructs_and_rejects_mutated_challenge_metadata() -> None:
    _, _, _, _, context = _materials()
    transcript = make_auth_transcript(
        context,
        challenge_hex="43" * 32,
        requested_scopes=("job.begin", "job.open"),
        granted_scopes=("job.begin",),
        issued_at=1_700_000_000,
        challenge_expires_at=1_700_000_030,
        session_expires_at=1_700_000_900,
    )
    response = {"ok": True, **transcript.challenge_fields()}
    assert set(response) == AUTH_CHALLENGE_FIELDS | {"ok"}
    rebuilt = transcript_from_challenge_response(
        response,
        context,
        peer_certificate_der_sha256=context.coordinator_certificate_der_sha256,
        requested_scopes=("job.begin", "job.open"),
        now_epoch=1_700_000_001,
    )
    assert rebuilt.encode() == transcript.encode()

    for field, value in (
        ("auth_schema_version", "mfg_coord_auth_v0"),
        ("challenge", "AA" * 32),
        ("context_hash", "00" * 32),
        ("challenge_expires_at", 1_700_000_000),
        ("granted_scopes", ["job.begin", "work.submit"]),
        ("transcript_hash", "00" * 32),
    ):
        mutated = dict(response)
        mutated[field] = value
        with pytest.raises(CoordinatorAuthError):
            transcript_from_challenge_response(
                mutated,
                context,
                peer_certificate_der_sha256=(
                    context.coordinator_certificate_der_sha256
                ),
                requested_scopes=("job.begin", "job.open"),
                now_epoch=1_700_000_001,
            )

    with pytest.raises(CoordinatorAuthError, match="fields are not exact"):
        transcript_from_challenge_response(
            {**response, "run_id": context.run_id},
            context,
            peer_certificate_der_sha256=context.coordinator_certificate_der_sha256,
            requested_scopes=("job.begin", "job.open"),
            now_epoch=1_700_000_001,
        )

    different_context = replace(
        context,
        run_id="different-run",
        context_hash="44" * 32,
    )
    with pytest.raises(CoordinatorAuthError, match="context_hash mismatch"):
        transcript_from_challenge_response(
            response,
            different_context,
            peer_certificate_der_sha256=context.coordinator_certificate_der_sha256,
            requested_scopes=("job.begin", "job.open"),
            now_epoch=1_700_000_001,
        )

    for substituted_scopes in (
        ("job.begin", "work.submit"),
        ("job.begin", "job.open", "work.submit"),
    ):
        with pytest.raises(CoordinatorAuthError, match="transcript hash mismatch"):
            transcript_from_challenge_response(
                response,
                context,
                peer_certificate_der_sha256=(
                    context.coordinator_certificate_der_sha256
                ),
                requested_scopes=substituted_scopes,
                now_epoch=1_700_000_001,
            )

    with pytest.raises(CoordinatorAuthError, match="TLS peer certificate"):
        transcript_from_challenge_response(
            response,
            context,
            peer_certificate_der_sha256="55" * 32,
            requested_scopes=("job.begin", "job.open"),
            now_epoch=1_700_000_001,
        )

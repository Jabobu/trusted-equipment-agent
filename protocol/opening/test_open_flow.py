from __future__ import annotations

import hashlib
from functools import lru_cache

import pytest
from ecdsa import NIST256p, SigningKey
from ecdsa.util import sigencode_string

from protocol.setup.messages import SignatureVerificationError
from protocol.setup.signing import private_key_to_public_key_hex, sign_digest_hex
from protocol.opening.atomic_protocol import build_opening_request_v1
from protocol.opening.cell_commitment_statement import (
    PURPOSE_OPENING,
    build_statement,
    opening_challenge,
    opening_platform_challenge,
)
from protocol.receipts.platform_attestation import (
    ALGORITHM_P256_SHA256,
    LEASE_EXECUTION_TA_UUID,
    PURPOSE_OPENING as PLATFORM_PURPOSE_OPENING,
    compute_attestation_key_id,
)

from .open_flow import (
    make_opening_authorization,
    make_opening_package,
    opening_authorization_hash_hex,
    session_receipt_key_hash_from_attestation_evidence_hex,
    verify_opening_authorization,
    verify_opening_package,
)

RUN_ID = "server-sandbox-20260511T131228Z"
COMMS_CELL_KEY = "01" * 32
COMMS_CLIENT_KEY = "02" * 32
AUTH_CLIENT_KEY = "03" * 32
RECEIPT_KEY = "04" * 32
ATTESTATION_KEY = "05" * 32
COORDINATOR_TLS_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIBTESTATOMICFIXTURE
-----END CERTIFICATE-----
"""


def f(value: int) -> str:
    return value.to_bytes(32, "big").hex()


def _low_s_sign(private_key_hex: str, digest: bytes) -> bytes:
    key = SigningKey.from_string(bytes.fromhex(private_key_hex), curve=NIST256p)
    signature = key.sign_digest_deterministic(
        digest,
        hashfunc=hashlib.sha256,
        sigencode=sigencode_string,
    )
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if s > NIST256p.order // 2:
        s = NIST256p.order - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


@lru_cache(maxsize=1)
def opening_material() -> tuple[str, str, str, str]:
    client_key = bytes.fromhex(private_key_to_public_key_hex(AUTH_CLIENT_KEY))
    request = build_opening_request_v1(
        deal_id=bytes.fromhex(f(1)),
        chain_context=bytes.fromhex(f(14)),
        registry_address=bytes.fromhex(f(15)),
        registry_root=bytes.fromhex(f(2)),
        registered_cell_leaf=bytes.fromhex(f(3)),
        client_authorization_public_key=client_key,
    )
    request_hash = hashlib.sha256(request).digest()
    receipt_pubkey = bytes.fromhex(private_key_to_public_key_hex(RECEIPT_KEY))
    receipt_pubkey_hash = hashlib.sha256(receipt_pubkey).digest()
    statement = build_statement(
        purpose=PURPOSE_OPENING,
        chain_context=bytes.fromhex(f(14)),
        registry_address=bytes.fromhex(f(15)),
        registered_cell_leaf=bytes.fromhex(f(3)),
        cell_commitment=bytes.fromhex(f(4)),
        commitment_epoch=1,
        challenge=opening_challenge(request_hash, bytes.fromhex(f(6))),
        receipt_public_key_hash=receipt_pubkey_hash,
        policy_context=bytes.fromhex(f(5)),
    )
    statement_signature = sign_digest_hex(
        RECEIPT_KEY, hashlib.sha256(statement).digest()
    )

    attestation_pubkey = bytes.fromhex(
        private_key_to_public_key_hex(ATTESTATION_KEY)
    )
    transcript = bytearray(308)
    transcript[:27] = b"MFG_PLATFORM_ATTESTATION_V1"
    transcript[27:29] = (1).to_bytes(2, "big")
    transcript[29:33] = (308).to_bytes(4, "big")
    transcript[33] = PLATFORM_PURPOSE_OPENING
    transcript[36:68] = opening_platform_challenge(request_hash, statement)
    transcript[68:100] = hashlib.sha256(b"atomic-test-device").digest()
    transcript[100:132] = compute_attestation_key_id(attestation_pubkey)
    transcript[132:196] = receipt_pubkey
    transcript[196:212] = LEASE_EXECUTION_TA_UUID
    transcript[212:244] = hashlib.sha256(b"test-ta-shdr").digest()
    transcript[244:276] = hashlib.sha256(b"test-ta-runtime").digest()
    transcript[276:308] = hashlib.sha256(b"test-tee-runtime").digest()
    evidence = bytearray(442)
    evidence[:308] = transcript
    evidence[308:310] = ALGORITHM_P256_SHA256.to_bytes(2, "big")
    evidence[310:312] = (64).to_bytes(2, "big")
    evidence[312:376] = attestation_pubkey
    evidence[376:378] = (64).to_bytes(2, "big")
    evidence[378:442] = _low_s_sign(
        ATTESTATION_KEY, hashlib.sha256(transcript).digest()
    )
    return request.hex(), bytes(evidence).hex(), statement.hex(), statement_signature


def opening_request_hex() -> str:
    return opening_material()[0]


def evidence_hex() -> str:
    return opening_material()[1]


def commitment_statement_hex() -> str:
    return opening_material()[2]


def commitment_statement_signature_hex() -> str:
    return opening_material()[3]


def package() -> dict[str, str]:
    return make_opening_package(
        run_id=RUN_ID,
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
        cell_commitment_statement_signature_hex=commitment_statement_signature_hex(),
        commitment_epoch=1,
        chain_context=f(14),
        registry_address=f(15),
        coordinator_tls_host="jetson-manufacturing-cell",
        coordinator_tls_port=9443,
        coordinator_tls_cert_pem=COORDINATOR_TLS_CERT_PEM,
        generated_at="2026-05-11T12:34:56Z",
    )


def authorization(pkg: dict[str, str]) -> dict[str, str]:
    return make_opening_authorization(
        pkg,
        comms_private_key_hex=COMMS_CLIENT_KEY,
        client_authorization_private_key_hex=AUTH_CLIENT_KEY,
        deal_terms_commitment=f(8),
        registry_merkle_path=[f(index + 20) for index in range(8)],
        registry_merkle_index_bits=[False] * 8,
        generated_at="2026-05-11T12:35:00Z",
    )


def test_atomic_opening_package_and_authorization_verify() -> None:
    pkg = package()
    auth = authorization(pkg)
    assert verify_opening_package(pkg).ok
    assert verify_opening_authorization(pkg, auth).ok
    assert len(bytes.fromhex(pkg["platform_attestation_evidence_hex"])) == 442
    assert len(bytes.fromhex(auth["opening_authorization_hex"])) == 356
    assert auth["opening_authorization_commitment"] == opening_authorization_hash_hex(
        auth["client_authorization_signature"]
    )
    assert pkg["session_receipt_key_hash"] == (
        session_receipt_key_hash_from_attestation_evidence_hex(evidence_hex())
    )


def test_atomic_package_rejects_legacy_evidence_length() -> None:
    with pytest.raises(ValueError, match="442"):
        session_receipt_key_hash_from_attestation_evidence_hex(
            "00" * 1700
        )


def test_outer_signature_tamper_is_rejected() -> None:
    pkg = package()
    tampered = dict(pkg)
    tampered["platform_evidence_hash"] = "00" * 32
    with pytest.raises(SignatureVerificationError):
        verify_opening_package(tampered)


def test_authorization_rejects_non_depth_eight_path() -> None:
    with pytest.raises(ValueError, match="depth 8"):
        make_opening_authorization(
            package(),
            comms_private_key_hex=COMMS_CLIENT_KEY,
            client_authorization_private_key_hex=AUTH_CLIENT_KEY,
            deal_terms_commitment=f(8),
            registry_merkle_path=[f(20)],
            registry_merkle_index_bits=[False],
        )

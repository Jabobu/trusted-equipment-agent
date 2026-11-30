from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from protocol.receipts.platform_attestation import (
    PlatformAttestationError,
    PlatformAttestationEvidence,
    PURPOSE_OPENING,
    verify_platform_attestation,
)


def read(path: str) -> str:
    return (REPO_ROOT / path).read_text(encoding="utf-8")


def test_capture_consumes_offline_authority_challenge_unchanged() -> None:
    creator = read("scripts/admission/create_enrollment_challenge.sh")
    capture = read("scripts/admission/capture_enrollment.sh")

    assert "openssl rand -hex 32" in creator
    assert "PRIVATE_VALUES_LOGGED=false" in creator
    assert "--challenge-request" in capture
    assert "lab_oem_enrollment_challenge/v1" in capture
    assert 'run_tee_helper_hex attest enrollment "$CHALLENGE"' in capture
    assert 'stat -c \'%u\'' in capture
    assert "openssl rand" not in capture
    assert 'challenge == "00" * 32' in capture
    assert '"session_id": os.environ["SESSION_ID"]' in capture
    assert "printf '%s\\n' \"$EVIDENCE\"" not in capture


def test_offline_ceremony_binds_receipt_identity_and_publishes_transactionally() -> None:
    source = read("aztec/scripts/lib/admission_authority.ts")
    cli = read("aztec/apps/admission_authority/offline_provision.ts")

    assert "receipt_public_key_sha256" in source
    assert "sha256Bytes(parsed.receiptPublicKey)" in source
    assert "does not match the accepted receipt identity" in source
    assert "atomic enrollment capture does not match the authority challenge" in source
    assert "enrollment challenge must be nonzero" in source
    assert "CEREMONY_ID_DOMAIN" in source
    assert "renameSync(transactionDirectory, context.finalDirectory)" in source
    assert "validateCeremonyDirectory(context, transactionDirectory)" in source
    assert source.index("validateCeremonyDirectory(context, transactionDirectory)") < source.index(
        "renameSync(transactionDirectory, context.finalDirectory)"
    )
    assert "final ceremony directory already exists; refusing replacement or merge" in source
    # The v6 offline path uses checked native hashing without a default sync singleton.
    assert "@aztec-labs/foundation/crypto/sync" not in source
    assert "poseidon2HashSync" not in source
    assert "BarretenbergSync" not in source
    assert "loadAndValidateDeviceAdmissionArtifactsOffline" in source
    assert "./vk_whitelist_tree.js" in source
    assert source.index(
        "const firmwareProfileId = await computeOfflineFirmwareProfileId(context.enrollment)"
    ) < source.index("mkdirSync(transactionDirectory")
    assert "ceremony output root contains unexpected entries" in source
    assert "recovery publication requires the named transaction to be the sole" in source
    assert source.count("durablyPublishCeremony(context, transactionDirectory)") == 2
    durable = source[source.index("function durablyPublishCeremony"):]
    for directory in (
        "layout.authorityDirectory",
        "layout.publicDirectory",
        "layout.privateDirectory",
        "transactionDirectory",
    ):
        assert f"syncDirectory({directory})" in durable
        assert durable.index(f"syncDirectory({directory})") < durable.index(
            "renameSync(transactionDirectory, context.finalDirectory)"
        )
    assert "outputEntries.length !== 1" in durable
    assert "outputEntries[0] !== transactionName" in durable
    assert durable.index("outputEntries.length !== 1") < durable.index(
        "renameSync(transactionDirectory, context.finalDirectory)"
    )
    for obsolete in ("consumeEnrollmentAttempt", "consumed-before-authority-material", "session-${"):
        assert obsolete not in source
    assert "--challenge-request" in cli
    assert "--output-root" in cli
    assert "--policy-provenance" in cli


def test_read_only_validator_prints_hashes_and_creates_no_material() -> None:
    validator = read("aztec/apps/admission_authority/validate_enrollment.ts")
    assert "loadAndValidateLabOemEnrollment" in validator
    assert "CAPTURE_SHA256=" in validator
    assert "EVIDENCE_SHA256=" in validator
    assert "RECEIPT_PUBLIC_KEY_SHA256=" in validator
    for forbidden in (
        "provisionLabOem",
        "generateKeyPairSync",
        "certificateOut",
        "witnessOut",
        "consumeEnrollmentAttempt",
    ):
        assert forbidden not in validator


def test_d3_preflight_is_read_only_and_freezes_recoverable_boundary() -> None:
    preflight = read("scripts/admission/preflight_admission.sh")
    provisioning = read("aztec/scripts/lib/admission_authority.ts")
    cli = read("aztec/apps/admission_authority/offline_provision.ts")

    assert "LAB_OEM_D3_PREFLIGHT_INPUTS_VALID" in preflight
    assert "READ_ONLY_INSPECTOR_REQUIRED=true" in preflight
    assert "--output-root" in preflight
    assert "ceremony output root must be exactly empty before initial D3" in preflight
    assert '[ "$entry_count" -eq 0 ]' in preflight
    assert "AUTHORITY_MATERIAL_CREATED=false" in preflight
    assert "TRANSACTION_CREATED=false" in preflight
    for forbidden in (
        "tee_helper",
        "offline_provision",
        "openssl",
        "mkdir ",
        "install ",
        "touch ",
        "cp ",
        "mv ",
        "rm ",
    ):
        assert forbidden not in preflight

    assert "consumeEnrollmentAttempt" not in provisioning
    assert "LAB_OEM_TEST_FAULT_BOUNDARIES" in provisioning
    assert "complete-unpublished" in provisioning
    assert "--mode production is required" in cli
    assert "test material is not accepted by this entrypoint" in cli










def test_full_ecid_derivation_kat_freezes_all_words_and_framing() -> None:
    source = read(
        "runtime/cell/tee/pta/atomic_attestation_optee/overlay/core/pta/attestation.c"
    )
    words = [0x00112233, 0x44556677, 0x8899AABB, 0xCCDDEEFF]
    canonical = b"".join(word.to_bytes(4, "big") for word in reversed(words))
    device_id = hashlib.sha256(
        b"MFG_DEVICE_ID_V1" + bytes((2, 0, 16)) + canonical
    ).hexdigest()
    assert device_id == "7feabe6f78145a6e14ecf5606e0e5eb73fb8438c5f8f399b2975cd8b62a6ef2a"
    assert source.index("ecid->ecid[3]") < source.index("ecid->ecid[2]")
    assert source.index("ecid->ecid[2]") < source.index("ecid->ecid[1]")
    assert source.index("ecid->ecid[1]") < source.index("ecid->ecid[0]")
    assert "uint8_t framing[3] = { 2, 0, 16 };" in source


def test_python_parser_accepts_frozen_kat_and_rejects_context_splices() -> None:
    kat = json.loads(
        (REPO_ROOT / "aztec/tests/fixtures/platform_attestation_v1_kat.json")
        .read_text(encoding="utf-8")
    )
    evidence = (
        bytes.fromhex(kat["transcript_hex"])
        + bytes.fromhex("00020040")
        + bytes.fromhex(kat["public_key_xy_hex"])
        + bytes.fromhex("0040")
        + bytes.fromhex(kat["signature_rs_hex"])
    )
    parsed = PlatformAttestationEvidence.from_bytes(evidence)
    verify_platform_attestation(
        parsed,
        expected_purpose=PURPOSE_OPENING,
        expected_challenge=parsed.challenge,
        expected_device_id=bytes.fromhex(kat["device_id_hex"]),
        expected_attestation_key_id=bytes.fromhex(kat["attestation_key_id_hex"]),
    )
    with pytest.raises(PlatformAttestationError, match="challenge mismatch"):
        verify_platform_attestation(
            parsed,
            expected_purpose=PURPOSE_OPENING,
            expected_challenge=b"\xff" * 32,
        )
    high_s = bytearray(evidence)
    high_s[410:442] = b"\xff" * 32
    with pytest.raises(PlatformAttestationError, match="low-s"):
        PlatformAttestationEvidence.from_bytes(bytes(high_s))


def test_offline_docker_path_is_explicitly_mounted_and_network_disabled() -> None:
    wrapper = read("aztec/scripts/run_tsx_aztec_runtime.sh")
    assert "AZTEC_TSX_EXTERNAL_ROOT" in wrapper
    assert "AZTEC_TSX_DOCKER_NETWORK" in wrapper
    assert 'DOCKER_NETWORK" != "none"' in wrapper
    assert "run_native_standalone_container.sh" in wrapper
    container = read("aztec/scripts/run_native_standalone_container.sh")
    assert "--network none" in container
    assert 'src=$external_root,dst=$external_root' in container
    assert 'External proof root must be scoped and role-owned' in container
    assert '/tmp:/tmp' not in container
    assert '--network host' not in container

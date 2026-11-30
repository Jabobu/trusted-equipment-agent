from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
CAPTURE = REPO_ROOT / "scripts/admission/capture_enrollment.sh"
CLI = REPO_ROOT / "aztec/apps/admission_authority/offline_provision.ts"
INSPECTOR = REPO_ROOT / "aztec/apps/admission_authority/inspect_admission.ts"
PUBLISHER = REPO_ROOT / "aztec/apps/admission_authority/publish_admission_transaction.ts"
HELPER = REPO_ROOT / "aztec/scripts/lib/admission_authority.ts"


def release_sources() -> set[str]:
    """Files the V1 release packager (``jetson_package_source.py``) selects."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "jetson_package_source", REPO_ROOT / "runtime/cell/installer/jetson_package_source.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return set(module.selected_sources(REPO_ROOT))


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _fake_tee_helper(path: Path, *, evidence_bytes: int = 442) -> None:
    evidence = "00" * evidence_bytes
    path.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        "test \"$1\" = attest\n"
        "test \"$2\" = enrollment\n"
        "test \"${#3}\" -eq 64\n"
        f"test \"$3\" = '{'22' * 32}'\n"
        f"printf '%s\\n' '{evidence}'\n",
        encoding="utf-8",
    )
    path.chmod(0o700)


def _challenge_request(path: Path) -> None:
    path.write_text(
        json.dumps({
            "schema_version": "lab_oem_enrollment_challenge/v1",
            "session_id": "11" * 16,
            "challenge_hex": "22" * 32,
        }) + "\n",
        encoding="utf-8",
    )
    path.chmod(0o600)


def test_capture_exports_one_atomic_enrollment_object_without_ecid(tmp_path: Path) -> None:
    tee_helper = tmp_path / "tee_helper"
    challenge_request = tmp_path / "enrollment_challenge_request.json"
    output = tmp_path / "enrollment"
    _fake_tee_helper(tee_helper)
    _challenge_request(challenge_request)

    completed = subprocess.run(
        [
            str(CAPTURE),
            "--out-dir",
            str(output),
            "--tee-helper",
            str(tee_helper),
            "--challenge-request",
            str(challenge_request),
            "--no-sudo",
        ],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        check=True,
    )

    capture = output / "atomic_enrollment_capture.json"
    assert _mode(output) == 0o700
    assert _mode(capture) == 0o600
    assert not (output / "live_jetson_ecid.hex").exists()
    parsed = json.loads(capture.read_text(encoding="utf-8"))
    assert set(parsed) == {
        "schema_version",
        "source",
        "session_id",
        "challenge_hex",
        "evidence_hex",
    }
    assert parsed["schema_version"] == "lab_oem_atomic_enrollment_capture/v1"
    assert parsed["source"] == "jetson-local-atomic-enrollment-v1"
    assert parsed["session_id"] == "11" * 16
    assert parsed["challenge_hex"] == "22" * 32
    assert len(parsed["challenge_hex"]) == 64
    assert len(parsed["evidence_hex"]) == 884
    assert parsed["evidence_hex"] not in completed.stdout
    assert "PRIVATE_VALUES_LOGGED=false" in completed.stdout
    assert completed.stderr == ""


def test_capture_rejects_non_atomic_evidence_before_output(tmp_path: Path) -> None:
    tee_helper = tmp_path / "tee_helper"
    challenge_request = tmp_path / "enrollment_challenge_request.json"
    output = tmp_path / "enrollment"
    _fake_tee_helper(tee_helper, evidence_bytes=1700)
    _challenge_request(challenge_request)
    completed = subprocess.run(
        [
            str(CAPTURE),
            "--out-dir",
            str(output),
            "--tee-helper",
            str(tee_helper),
            "--challenge-request",
            str(challenge_request),
            "--no-sudo",
        ],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
    )
    assert completed.returncode != 0
    assert not output.exists()
    assert "malformed 442-byte atomic evidence" in completed.stderr


def test_offline_authority_is_not_a_cell_or_release_actor() -> None:
    sources = release_sources()
    excluded = {
        "scripts/admission/create_enrollment_challenge.sh",
        "scripts/admission/capture_enrollment.sh",
        "aztec/scripts/generate_test_device_bundle.ts",
        "aztec/scripts/lib/admission_authority.ts",
        "scripts/admission/derive_enrollment_policy.py",
    }
    assert not (sources & excluded)
    assert not any(source.startswith("aztec/apps/admission_authority/") for source in sources)
    assert not (REPO_ROOT / "aztec/apps/cell/offline_lab_oem_provision.ts").exists()
    assert "lab-oem" not in (REPO_ROOT / "aztec/package.json").read_text(encoding="utf-8")


def test_public_cli_has_no_test_or_secret_bearing_arguments() -> None:
    cli = CLI.read_text(encoding="utf-8")
    assert "--mode production" in cli
    assert "mode: 'production'" in cli
    for forbidden in (
        "--test",
        "--private-key",
        "--master",
        "--blind",
        "--oem-registration-master",
        "--ecid-file",
        "--replay-ledger-dir",
        "--secret-dir",
        "--certificate-out",
        "--witness-out",
    ):
        assert forbidden not in cli


def test_production_crypto_and_path_guards_are_explicit() -> None:
    helper = HELPER.read_text(encoding="utf-8")
    assert "generateKeyPairSync('ec', { namedCurve: 'P-256' })" in helper
    assert "randomBytes(32)" in helper
    assert "production lab OEM provisioning rejects injected test material" in helper
    assert "lab OEM ${label} path must be outside the repository" in helper
    assert "outside the public Jetson package tree" in helper
    assert "renameSync(transactionDirectory, context.finalDirectory)" in helper
    assert helper.count("durablyPublishCeremony(context, transactionDirectory)") == 2
    assert "final ceremony directory already exists; refusing replacement or merge" in helper
    assert "ceremony state is ${prior.state}; preserve it" in helper
    assert "ceremony output root contains unexpected entries" in helper
    assert "sole complete-unpublished state" in helper
    assert "LAB_OEM_CEREMONY_MANIFEST_SCHEMA" in helper
    assert "validated-for-publication" in helper
    assert "writeExclusive(layout.registrationMasterPath" in helper
    assert "writeExclusive(layout.certificatePath" in helper
    assert "writeExclusive(layout.witnessPath" in helper
    # Since the Aztec v6 migration the helper takes Poseidon2 from the shared vk_whitelist_tree module.
    assert "import { poseidon2Hash } from './vk_whitelist_tree.js';" in helper
    assert "loadAndValidateDeviceAdmissionArtifactsOffline" in helper
    for obsolete in (
        "consumeEnrollmentAttempt",
        "consumed-before-authority-material",
        "session-${",
        "evidence-${",
        "capture-${",
    ):
        assert obsolete not in helper


def test_recovery_interfaces_are_explicit_and_inspector_is_read_only() -> None:
    inspector = INSPECTOR.read_text(encoding="utf-8")
    publisher = PUBLISHER.read_text(encoding="utf-8")
    helper = HELPER.read_text(encoding="utf-8")
    assert "inspectLabOemCeremony" in inspector
    assert "Read-only D3 inspector" in inspector
    assert "publishValidatedLabOemCeremony" not in inspector
    assert "publishValidatedLabOemCeremony" in publisher
    assert "--transaction-name" in publisher
    assert "incomplete-review" in helper
    assert "complete-unpublished" in helper
    assert "invalid-review" in helper
    assert "completed" in helper
    assert "remove" not in inspector.lower()
    assert "unlink" not in inspector.lower()


def test_capture_command_surface_is_atomic_and_secret_free() -> None:
    source = CAPTURE.read_text(encoding="utf-8")
    assert 'run_tee_helper_hex attest enrollment "$CHALLENGE"' in source
    assert "getecid" not in source
    assert "442-byte enrollment-purpose PlatformAttestationV1" in source
    for forbidden in (
        "beginjob",
        "submit",
        "confirm",
        "settle",
        "finalize",
        "release",
        "oem_registration_blind",
        "registration_master",
        "private_key",
    ):
        assert forbidden not in source.lower()
    assert "printf '%s\\n' \"$EVIDENCE\"" not in source
    assert os.access(CAPTURE, os.X_OK)

from __future__ import annotations

from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
CELL_APPS = REPO_ROOT / "aztec/apps/cell"
def release_sources() -> set[str]:
    """Files the V1 release packager (``jetson_package_source.py``) selects."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "jetson_package_source", REPO_ROOT / "runtime/cell/installer/jetson_package_source.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return set(module.selected_sources(REPO_ROOT))


def read(path: str) -> str:
    return (REPO_ROOT / path).read_text(encoding="utf-8")


def test_live_cell_path_requires_split_external_artifacts_before_deploy() -> None:
    actor = read("aztec/apps/cell/cell_live_registration.sh")
    bootstrap = read("aztec/apps/cell/distributed_bootstrap_deploy.ts")
    proof = read("aztec/apps/cell/generate_reg_proof.ts")
    bundle = read("aztec/apps/cell/assemble_registration_bundle.ts")

    assert not (CELL_APPS / "generate_device_cert.ts").exists()
    assert "--device-cert" in actor
    assert "--registration-witness" in actor
    assert "validate_device_admission_artifacts.ts" in actor
    assert actor.index("0a. Validating externally provisioned admission artifacts") < actor.index(
        "capture_registration_commitment.ts"
    )
    assert actor.index("distributed_bootstrap_deploy.ts") < actor.index(
        "capture_registration_commitment.ts"
    )
    assert "generate_device_cert" not in actor

    for source in (bootstrap, proof):
        assert "--device-cert" in source
        assert "--registration-witness" in source
        assert "loadAndValidateDeviceAdmissionArtifacts" in source
        assert "data/device_cert.json" not in source
        assert "--root-owned-witness-directory" in source
        assert "witnessDirectoryPolicy:" in source
        assert "'root-traversable'" in source
        assert "'actor-private'" in source
        assert "duplicate argument:" in source
    assert "ADMISSION_DIRECTORY_POLICY_ARGS" in actor
    assert actor.count('"${ADMISSION_DIRECTORY_POLICY_ARGS[@]}"') == 3
    assert "--device-cert" in bundle
    assert "loadAndValidateDeviceAdmissionCertificate" in bundle
    assert "oem_registration_blind" not in bundle


def test_release_excludes_test_generator_and_private_witnesses() -> None:
    sources = release_sources()
    assert "aztec/scripts/validate_device_admission_artifacts.ts" in sources
    assert "aztec/scripts/lib/device_admission_artifacts.ts" in sources
    assert not any("generate_device_cert" in source for source in sources)
    assert not any("device_admission_witness" in source for source in sources)
    assert "aztec/scripts/generate_test_device_bundle.ts" not in sources


def test_test_master_and_secret_logging_are_confined() -> None:
    production_paths = [CELL_APPS]
    for root in production_paths:
        for path in root.rglob("*"):
            if path.is_file() and path.suffix in {".ts", ".sh"}:
                assert "TEST_OEM_REG_MASTER_KEY_V1" not in path.read_text(encoding="utf-8")

    test_generator = read("aztec/scripts/generate_test_device_bundle.ts")
    validator = read("aztec/scripts/validate_device_admission_artifacts.ts")
    assert "createAtomicRegistrationFixtureMaterial" in test_generator
    assert "platform-attestation-v1-test-fixture" in test_generator
    assert "oem_registration_blind: ${" not in test_generator
    assert "oemPrivkey" not in test_generator
    assert "oem_registration_blind" not in validator
    assert "WITNESS_MODE=0600" in validator


def test_canonical_provisioner_uses_offline_validation_and_durable_transactions() -> None:
    validator = read("aztec/scripts/validate_device_admission_artifacts.ts")
    helper = read("scripts/admission/provision_admission_artifacts.py")
    provisioner_tests = read("tests/lab/test_admission_artifact_provisioner.py")
    layout_installer = read("runtime/cell/installer/install_admission_private_layout.py")
    assert "loadAndValidateDeviceAdmissionArtifactsOffline" in validator
    assert "loadAndValidateDeviceAdmissionArtifacts(" not in validator
    assert "--authority-public-key-sha256" in validator
    assert "renameat2" in helper
    assert "rename_noreplace_at" in helper
    assert "open_directory" in helper
    assert "assert_same_directory" in helper
    assert "0o711" in helper
    assert "--root-owned-witness-directory" in validator
    assert "PRIVATE_VALUES_LOGGED=false" in helper
    assert "shutil" not in helper
    assert "--ceremony-manifest" in helper
    assert "--operation" in helper
    assert 'choices=("create", "replace")' in helper
    assert "admission-transactions" in helper
    assert "previous_certificate_sha256" in helper
    assert "PRIVATE_CREDENTIAL_CREATED=false" in layout_installer
    assert "device_admission_witness.json" not in layout_installer
    assert "os.O_NOFOLLOW" in layout_installer
    assert "os.fchmod" in layout_installer
    assert "test_parent_replacement_during_install_is_detected" in provisioner_tests
    assert "test_replace_preserves_previous_pair_root_only" in provisioner_tests


def test_retired_private_admission_path_is_absent_from_active_surface() -> None:
    active_roots = (
        REPO_ROOT / "lab",
        REPO_ROOT / "runtime",
        REPO_ROOT / "tests",
    )
    retired = "/opt/manufacturing-cell/private" + "/admission"
    for root in active_roots:
        for path in root.rglob("*"):
            if path.is_file() and path.suffix in {".py", ".sh", ".md", ".json"}:
                assert retired not in path.read_text(encoding="utf-8"), path

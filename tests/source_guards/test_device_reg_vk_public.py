from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
ARTIFACT = REPO_ROOT / "aztec/data/device_reg_vk_public.json"
CIRCUIT = REPO_ROOT / "aztec/circuit/target/device_reg.json"
GENERATOR = REPO_ROOT / "scripts/generate_device_reg_vk_public.py"


def release_sources() -> set[str]:
    """Files the V1 release packager (``jetson_package_source.py``) selects."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "jetson_package_source", REPO_ROOT / "runtime/cell/installer/jetson_package_source.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return set(module.selected_sources(REPO_ROOT))


def _native_bb() -> Path:
    arch = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[platform.machine()]
    return Path(os.environ.get("DEVICE_REG_VK_BB", REPO_ROOT / f"aztec/node_modules/@aztec-foundation/bb.js/build/{arch}-linux/bb"))


def test_public_device_reg_vk_artifact_regenerates_without_fixture(
    tmp_path: Path,
) -> None:
    native_bb = _native_bb()
    isolated_repo = tmp_path / "isolated-repo"
    isolated_generator = isolated_repo / "scripts/generate_device_reg_vk_public.py"
    isolated_generator.parent.mkdir(parents=True)
    shutil.copy2(GENERATOR, isolated_generator)
    (isolated_repo / "aztec").mkdir()
    shutil.copy2(REPO_ROOT / "aztec/native-toolchain.json", isolated_repo / "aztec/native-toolchain.json")
    circuit = isolated_repo / "aztec/circuit/target/device_reg.json"
    circuit.parent.mkdir(parents=True)
    circuit.write_bytes(CIRCUIT.read_bytes())
    assert not (isolated_repo / "aztec/data/test_device_bundle.json").exists()
    regenerated = isolated_repo / "aztec/data/device_reg_vk_public.json"
    command = [
        str(isolated_generator),
        "--bb",
        str(native_bb),
        "--circuit",
        str(circuit),
        "--work-root",
        str(tmp_path / "work"),
        "--out",
        str(regenerated),
    ]
    generate = subprocess.run(
        command,
        cwd=isolated_repo,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    assert generate.returncode == 0, generate.stderr
    assert "DEVICE_REG_VK_PUBLIC_READY" in generate.stdout
    assert "VERIFIER_TARGET=noir-recursive" in generate.stdout
    assert regenerated.read_bytes() == ARTIFACT.read_bytes()

    check = subprocess.run(
        [*command, "--check"],
        cwd=isolated_repo,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    assert check.returncode == 0, check.stderr
    assert "DEVICE_REG_VK_PUBLIC_CHECK_OK" in check.stdout

    generator_source = GENERATOR.read_text(encoding="utf-8")
    assert "test_device_bundle.json" not in generator_source
    assert "DEFAULT_VK_SOURCE" not in generator_source
    assert '"--vk-source"' not in generator_source

    artifact = json.loads(ARTIFACT.read_text(encoding="utf-8"))
    assert set(artifact) == {
        "schema_version",
        "circuit",
        "circuit_sha256",
        "verifier_target",
        "public_input_count",
        "vk_hash",
        "vk_as_fields",
    }
    assert artifact["schema_version"] == "device_reg_vk_public/v2"
    assert artifact["circuit"] == "device_reg"
    assert artifact["circuit_sha256"] == hashlib.sha256(CIRCUIT.read_bytes()).hexdigest()
    assert artifact["verifier_target"] == "noir-recursive"
    assert artifact["public_input_count"] == 8
    assert len(artifact["vk_as_fields"]) == 115


def test_public_artifact_matches_direct_pinned_bb_derivation() -> None:
    bb = str(_native_bb())
    runtime_root = REPO_ROOT / "results/runtime"
    runtime_root.mkdir(parents=True, exist_ok=True)
    work_root = Path(tempfile.mkdtemp(prefix="device-reg-vk-pytest-", dir=runtime_root))
    try:
        result = subprocess.run(
            [
                str(GENERATOR),
                "--bb",
                bb,
                "--work-root",
                str(work_root),
                "--check",
            ],
            cwd=REPO_ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    finally:
        shutil.rmtree(work_root, ignore_errors=True)
    assert result.returncode == 0, result.stderr
    assert "DEVICE_REG_VK_PUBLIC_CHECK_OK" in result.stdout
    assert "BB_VERSION=6.0.0" in result.stdout
    assert "BB_BINARY_SHA256=" in result.stdout
    assert "VERIFIER_TARGET=noir-recursive" in result.stdout


def test_public_artifact_matches_the_compiled_abi() -> None:
    artifact = json.loads(ARTIFACT.read_text(encoding="utf-8"))
    circuit = json.loads(CIRCUIT.read_text(encoding="utf-8"))
    public_fields = circuit["abi"]["return_type"]["abi_type"]["fields"]

    assert artifact["circuit_sha256"] == hashlib.sha256(CIRCUIT.read_bytes()).hexdigest()
    assert artifact["public_input_count"] == len(public_fields) == 8
    assert all(field == {"kind": "field"} for field in public_fields)


def test_live_registration_has_no_test_bundle_dependency() -> None:
    bootstrap = (
        REPO_ROOT / "aztec/apps/cell/distributed_bootstrap_deploy.ts"
    ).read_text(encoding="utf-8")
    actor = (REPO_ROOT / "aztec/apps/cell/cell_live_registration.sh").read_text(
        encoding="utf-8"
    )
    production = bootstrap + actor

    assert "test_device_bundle" not in production
    assert "--vk-bundle" not in production
    assert "--device-reg-vk" in bootstrap
    assert "--device-reg-vk" in actor
    assert actor.index("validate_device_reg_vk_public.ts") < actor.index(
        "capture_registration_commitment.ts"
    )
    assert bootstrap.index(
        "const deviceRegVk = await loadAndValidateDeviceRegVkPublic"
    ) < bootstrap.index("const {\n        wallet")


def test_release_includes_only_the_public_device_reg_descriptor() -> None:
    sources = release_sources()
    assert "aztec/data/device_reg_vk_public.json" in sources
    assert "aztec/scripts/validate_device_reg_vk_public.ts" in sources
    assert "aztec/scripts/lib/device_reg_vk_public.ts" in sources
    assert "aztec/data/test_device_bundle.json" not in sources

    serialized = json.dumps(json.loads(ARTIFACT.read_text(encoding="utf-8")))
    for forbidden in (
        "rsaPrivateKeyPem",
        "syntheticRegistrationWitness",
        "proofAsFields",
        "publicInputs",
        "cellSecretSalt",
        "cell_secret_salt",
        "witness",
    ):
        assert forbidden not in serialized


def test_vk_generator_rejects_non_native_wrapper(tmp_path: Path) -> None:
    wrapper = tmp_path / "bb-wrapper"
    wrapper.write_text("#!/bin/sh\necho 6.0.0\n", encoding="utf-8")
    wrapper.chmod(0o755)
    output = tmp_path / "forbidden.json"
    result = subprocess.run([str(GENERATOR), "--bb", str(wrapper), "--out", str(output)], capture_output=True, text=True)
    assert result.returncode != 0
    assert "actual native ELF binary" in result.stderr
    assert not output.exists()


def test_vk_generator_rejects_incompatible_native_binary(tmp_path: Path) -> None:
    output = tmp_path / "forbidden.json"
    result = subprocess.run([str(GENERATOR), "--bb", "/usr/bin/true", "--out", str(output)], capture_output=True, text=True)
    assert result.returncode != 0
    assert "native bb SHA-256 does not match the canonical toolchain" in result.stderr
    assert not output.exists()


def test_v5_vk_fixture_is_rejected_by_v6_generator(tmp_path: Path) -> None:
    previous_vk = REPO_ROOT / "aztec/tests/fixtures/device_reg_vk_public_v5.json"
    v5 = json.loads(previous_vk.read_text(encoding="utf-8"))
    comparison = tmp_path / "old-fixture.json"
    comparison.write_text(json.dumps({"deviceRegProof": {
        "vkHash": v5["vk_hash"], "vkAsFields": v5["vk_as_fields"], "publicInputs": ["0"] * 8,
    }}), encoding="utf-8")
    output = tmp_path / "forbidden.json"
    result = subprocess.run([str(GENERATOR), "--bb", str(_native_bb()), "--historical-vk-source", str(comparison), "--out", str(output)], capture_output=True, text=True)
    assert result.returncode != 0
    assert "historical VK hash differs" in result.stderr
    assert not output.exists()

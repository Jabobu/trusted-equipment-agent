from __future__ import annotations

from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]


def read_text(path: str) -> str:
    return (REPO_ROOT / path).read_text(encoding="utf-8")


def production_text(*roots: str) -> str:
    suffixes = {".c", ".h", ".py", ".ts", ".sh", ".json"}
    chunks: list[str] = []
    for root in roots:
        path = REPO_ROOT / root
        for candidate in path.rglob("*"):
            if (
                candidate.is_file()
                and candidate.suffix in suffixes
                and "node_modules" not in candidate.parts
                and "target" not in candidate.parts
                and "test" not in candidate.name.lower()
                and candidate.name != "atomic_registration_fixture.ts"
            ):
                chunks.append(candidate.read_text(encoding="utf-8"))
    return "\n".join(chunks)


def test_paper_runtime_has_no_raw_salt_or_retired_idle_command_surface() -> None:
    source = production_text(
        "runtime/cell/tee",
        "runtime/cell/coordinator",
        "aztec/apps",
        "aztec/scripts",
        "protocol",
        "lab/lease_acceptance",
    )
    for retired in (
        "CMD_GET_CELL_SALT",
        "getcellsalt",
        "get_cell_salt",
        "CMD_ATTEST_IDLE",
        "attestidle",
        "attest_idle",
        "cell_secret_salt",
        "cellSecretSalt",
    ):
        assert retired not in source

    assert not (REPO_ROOT / "runtime/cell/coordinator/availability_state.py").exists()
    assert not (REPO_ROOT / "aztec/scripts/compute_cell_commitment.ts").exists()
    assert not (REPO_ROOT / "aztec/scripts/register_device.ts").exists()


def test_registration_is_two_phase_and_register_receives_no_raw_commitment_secret() -> None:
    bootstrap = read_text("aztec/apps/cell/distributed_bootstrap_deploy.ts")
    capture = read_text("aztec/apps/cell/capture_registration_commitment.ts")
    complete = read_text("aztec/apps/cell/distributed_complete_registration.ts")
    bundle_parser = read_text("aztec/scripts/lib/atomic_registration_bundle.ts")
    registry = read_text("aztec/registry_contract/src/main.nr")

    assert ".register_device(" not in bootstrap
    assert "REGISTRY_DEPLOYED_AWAITING_TA_COMMITMENT" in bootstrap
    assert "captureCellCommitmentStatement" in capture
    assert "purpose: 'registration'" in capture
    assert "value.length !== length" in bundle_parser
    assert "bundle.deviceRegProof.publicInputs[index]" in bundle_parser
    assert "bundle.cell_commitment" in bundle_parser
    assert "assertAtomicRegistrationProofBindings" in complete
    assert "cell_secret_salt" not in complete

    register_body = registry[
        registry.index("fn register_device(") : registry.index(
            "fn _register_device_public", registry.index("fn register_device(")
        )
    ]
    assert "public_inputs: [Field; 8]" in register_body
    assert "let cell_commitment = public_inputs[4]" in register_body
    assert "public_inputs[7]" in register_body
    assert "cell_secret_salt" not in register_body


def without_key_commission_blocks(source: str) -> str:
    """Drop every `#ifdef PRC_KEY_COMMISSION_PROFILE` branch (keeping an
    `#else` branch), leaving the text the other images compile."""
    kept: list[str] = []
    skipping_depth = 0
    depth = 0
    for line in source.splitlines():
        directive = line.strip()
        if directive.startswith("#if"):
            depth += 1
            if not skipping_depth and directive.split("/*")[0].strip() == "#ifdef PRC_KEY_COMMISSION_PROFILE":
                skipping_depth = depth
                continue
        elif directive.startswith("#else") and skipping_depth == depth:
            skipping_depth = 0
            continue
        elif directive.startswith("#endif"):
            depth -= 1
            if skipping_depth == depth + 1:
                skipping_depth = 0
                continue
        if not skipping_depth:
            kept.append(line)
    assert depth == 0
    return "\n".join(kept)


def test_ta_owns_nonzero_canonical_salt_and_signs_only_public_statement() -> None:
    salt = read_text("runtime/cell/tee/ta/salt.c")
    ta = read_text("runtime/cell/tee/ta/lease_execution_ta.c")
    header = read_text("runtime/cell/tee/ta/include/lease_execution_ta.h")
    helper = read_text("runtime/cell/tee/host/tee_helper.c")

    assert "TEE_GenerateRandom" in salt
    assert "mfg_bn254_field_is_canonical" in salt
    assert "mfg_bn254_field_is_nonzero" in salt
    assert "SALT_GENERATION_MAX_ATTEMPTS" in salt
    assert "TEE_ERROR_CORRUPT_OBJECT" in salt
    assert "mfg_ta_cell_salt_v1" in salt

    assert "CMD_CELL_COMMITMENT_STATEMENT" in header
    assert "mfg_poseidon2_bn254_hash2" in ta
    assert "salt_load" in ta
    # Only the key-commission image creates the salt (with the receipt key
    # and the command key, in its CREATE). Every other image is load-only.
    assert "salt_commission(salt, &epoch)" in ta
    assert "TEE_Result salt_commission" in salt
    for source in (ta, salt):
        other_images = without_key_commission_blocks(source)
        assert "salt_commission" not in other_images
        assert "create_salt" not in other_images
        assert "crypto_commission_receipt_key" not in other_images
    assert "salt_load" in without_key_commission_blocks(salt)
    # The state-commission branch (#else) and the production dispatcher stay.
    assert "prc_state_create()" in without_key_commission_blocks(ta)
    assert "case CMD_GET_PUBKEY" in without_key_commission_blocks(ta)
    crypto = read_text("runtime/cell/tee/ta/crypto.c")
    assert "TEE_GenerateKey" in crypto
    assert "TEE_GenerateKey" not in without_key_commission_blocks(crypto)
    assert "TEE_CreatePersistentObject" not in without_key_commission_blocks(crypto)
    for source in (salt, crypto):
        assert "TEE_DATA_FLAG_OVERWRITE" not in source
    assert "CMD_COMMISSION_CELL_SALT" not in header
    assert "commissioncellsalt" not in helper
    assert "crypto_sign" in ta
    assert "memset(salt, 0" in ta
    assert '"cellcommitment"' in helper
    assert "CMD_GET_CELL_SALT" not in header
    assert "getcellsalt" not in helper
    assert "salt_get_or_create" not in salt

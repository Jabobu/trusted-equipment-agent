from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
ACTOR = REPO_ROOT / "aztec/apps/cell/cell_live_registration.sh"
NODE_LOADER = REPO_ROOT / "aztec/scripts/lib/disable_wasm.mjs"
COMPLETE_REGISTRATION = REPO_ROOT / "aztec/apps/cell/distributed_complete_registration.ts"
BUNDLE_PARSER = REPO_ROOT / "aztec/scripts/lib/atomic_registration_bundle.ts"
REGISTRY_CONTRACT = REPO_ROOT / "aztec/registry_contract/src/main.nr"
OPERATOR = "0x" + "0" * 62 + "7b"
WRONG_OPERATOR = "0x" + "0" * 62 + "7c"


def write_stub(path: Path, source: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


def make_actor_tree(tmp_path: Path) -> Path:
    aztec_dir = tmp_path / "aztec"
    aztec_dir.mkdir()
    node_modules = aztec_dir / "node_modules"
    node_modules.mkdir()
    for package in ("@aztec-labs", "@aztec-foundation", "typescript"):
        (node_modules / package).symlink_to(REPO_ROOT / "aztec/node_modules" / package)
    guard_dir = aztec_dir / "scripts/lib"
    guard_dir.mkdir(parents=True)
    for name in ("disable_wasm.mjs", "disabled_noir_wasm.mjs", "native_kernel_abi.mjs", "native_http_fetch.mjs"):
        (guard_dir / name).write_bytes((REPO_ROOT / "aztec/scripts/lib" / name).read_bytes())
    runner = aztec_dir / "scripts/run_tsx_aztec_runtime.sh"
    runner.write_text(f'#!/bin/sh\nexec node --import "{guard_dir}/disable_wasm.mjs" "$@"\n', encoding="utf-8")
    runner.chmod(0o755)
    (aztec_dir / "circuit/target").mkdir(parents=True)
    (aztec_dir / "circuit/target/device_reg.json").write_text("{}\n", encoding="utf-8")
    (aztec_dir / "data").mkdir()
    (aztec_dir / "data/device_reg_vk_public.json").write_text("{}\n", encoding="utf-8")

    operator_helper = aztec_dir / "apps/cell/derive_registration_context_operator.ts"
    operator_helper.parent.mkdir(parents=True)
    operator_helper.write_bytes((REPO_ROOT / "aztec/apps/cell/derive_registration_context_operator.ts").read_bytes())
    no_op = "process.exit(0);\n"
    write_stub(aztec_dir / "scripts/validate_device_reg_vk_public.ts", no_op)
    write_stub(aztec_dir / "scripts/validate_device_admission_artifacts.ts", no_op)
    write_stub(
        aztec_dir / "apps/cell/distributed_bootstrap_deploy.ts",
        f"""import {{ mkdirSync, writeFileSync }} from 'node:fs';
import {{ dirname }} from 'node:path';

const args = process.argv.slice(2);
const outIndex = args.indexOf('--context-out');
if (outIndex < 0 || !args[outIndex + 1]) throw new Error('missing context output');
const variant = process.env.STUB_CONTEXT_VARIANT ?? 'valid';
const context: Record<string, unknown> = {{
  schema_version: 'cell_registration_context_v1',
  status: 'REGISTRY_DEPLOYED_AWAITING_TA_COMMITMENT',
  cell_address: '{OPERATOR}',
  cell_operator_address_field: '{OPERATOR}',
}};
if (variant === 'missing') delete context.cell_operator_address_field;
if (variant === 'zero') context.cell_operator_address_field = '0x' + '0'.repeat(64);
if (variant === 'malformed') context.cell_operator_address_field = '0x1234';
if (variant === 'wrong_schema') context.schema_version = 'cell_registration_context_v0';
if (variant === 'wrong_status') context.status = 'CELL_REGISTERED_PRE_DEAL';
if (variant === 'mismatch') context.cell_operator_address_field = '{WRONG_OPERATOR}';
const out = args[outIndex + 1];
mkdirSync(dirname(out), {{ recursive: true }});
writeFileSync(out, JSON.stringify(context) + '\\n');
""",
    )
    write_stub(
        aztec_dir / "apps/cell/capture_registration_commitment.ts",
        """import { appendFileSync, writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
const outIndex = args.indexOf('--out');
writeFileSync(args[outIndex + 1], '{}\\n');
appendFileSync(process.env.STUB_CALL_LOG!, 'capture\\n');
""",
    )
    write_stub(
        aztec_dir / "apps/cell/generate_reg_proof.ts",
        """import { appendFileSync, writeFileSync } from 'node:fs';
writeFileSync(process.env.STUB_PROOF_ARGS_LOG!, JSON.stringify(process.argv.slice(2)) + '\\n');
appendFileSync(process.env.STUB_CALL_LOG!, 'proof\\n');
process.exit(73);
""",
    )
    for name in ("assemble_registration_bundle.ts", "distributed_complete_registration.ts"):
        write_stub(
            aztec_dir / f"apps/cell/{name}",
            "throw new Error('actor advanced beyond proof boundary');\n",
        )
    return aztec_dir


def run_actor(
    tmp_path: Path,
    *,
    variant: str = "valid",
    inherited_operator: str | None = None,
) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    aztec_dir = make_actor_tree(tmp_path)
    run_dir = tmp_path / "target-run"
    proof_args = tmp_path / "proof-args.json"
    call_log = tmp_path / "actor-calls.log"
    certificate = tmp_path / "certificate.json"
    witness = tmp_path / "admission-private/witness.json"
    certificate.write_text("{}\n", encoding="utf-8")
    witness.parent.mkdir()
    witness.write_text("{}\n", encoding="utf-8")
    env = os.environ.copy()
    env.update(
        {
            "STUB_CONTEXT_VARIANT": variant,
            "STUB_PROOF_ARGS_LOG": str(proof_args),
            "STUB_CALL_LOG": str(call_log),
        }
    )
    if inherited_operator is None:
        env.pop("CELL_OPERATOR", None)
    else:
        env["CELL_OPERATOR"] = inherited_operator
    result = subprocess.run(
        [
            str(ACTOR),
            "--run-id",
            "operator-handoff-test",
            "--node",
            "http://127.0.0.1:8080",
            "--aztec-dir",
            str(aztec_dir),
            "--out",
            str(run_dir / "deployment_manifest.json"),
            "--private-state-out",
            str(run_dir / "cell_private_state.json"),
            "--runtime-state-dir",
            str(run_dir / "aztec_runtime_state"),
            "--device-cert",
            str(certificate),
            "--registration-witness",
            str(witness),
            "--root-owned-witness-directory",
            "--no-sudo",
            "--deploy-manifest",
        ],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    return result, proof_args, call_log


def test_actor_passes_wallet_context_operator_once_without_override(tmp_path: Path) -> None:
    result, proof_args, call_log = run_actor(
        tmp_path,
        inherited_operator=WRONG_OPERATOR,
    )

    assert result.returncode == 73, result.stdout + result.stderr
    args = json.loads(proof_args.read_text(encoding="utf-8"))
    assert args.count("--cell-operator") == 1
    operator_index = args.index("--cell-operator")
    assert args[operator_index + 1] == OPERATOR
    assert WRONG_OPERATOR not in args
    assert call_log.read_text(encoding="utf-8").splitlines() == ["capture", "proof"]


@pytest.mark.parametrize(
    ("variant", "message"),
    [
        ("missing", "Cell operator field is not canonical"),
        ("zero", "Cell operator field is zero"),
        ("malformed", "Cell operator field is not canonical"),
        ("wrong_schema", "registration context schema mismatch"),
        ("wrong_status", "registration context status mismatch"),
        ("mismatch", "Cell address/operator field mismatch"),
    ],
)
def test_invalid_context_stops_before_capture_or_proof(
    tmp_path: Path,
    variant: str,
    message: str,
) -> None:
    result, proof_args, call_log = run_actor(tmp_path, variant=variant)

    assert result.returncode != 0
    assert message in result.stderr
    assert not proof_args.exists()
    assert not call_log.exists()


def test_actor_has_no_manual_cell_operator_option(tmp_path: Path) -> None:
    result = subprocess.run(
        [str(ACTOR), "--run-id", "manual-operator", "--cell-operator", OPERATOR],
        cwd=REPO_ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )

    assert result.returncode == 2
    assert "unknown argument: --cell-operator" in result.stderr


def test_complete_registration_and_registry_retain_three_way_operator_binding() -> None:
    completion = COMPLETE_REGISTRATION.read_text(encoding="utf-8")
    bundle_parser = BUNDLE_PARSER.read_text(encoding="utf-8")
    registry = REGISTRY_CONTRACT.read_text(encoding="utf-8")

    assert "context.cell_operator_address_field" in bundle_parser
    assert "assertAtomicRegistrationProofBindings" in completion
    assert "cellAddress.toString() !== context.cell_address" in completion
    assert "proof.publicInputs" in completion
    assert "cellAddress," in completion
    assert "let proof_operator_address = public_inputs[7];" in registry
    assert 'assert(operator == caller, "R3: operator must equal caller")' in registry
    assert "proof_operator_address == operator.to_field()" in registry

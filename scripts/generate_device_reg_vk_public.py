#!/usr/bin/env python3
"""Generate the public device_reg VK descriptor from compiled circuit bytecode."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CIRCUIT = REPO_ROOT / "aztec/circuit/target/device_reg.json"
DEFAULT_OUTPUT = REPO_ROOT / "aztec/data/device_reg_vk_public.json"
BB_ARCH = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine(), "unsupported")
DEFAULT_BB = Path(os.environ.get("BB", REPO_ROOT / f"aztec/node_modules/@aztec-foundation/bb.js/build/{BB_ARCH}-linux/bb"))
DEFAULT_WORK_ROOT = REPO_ROOT / "results/runtime/device_reg_vk_generation"
VERIFIER_TARGET = "noir-recursive"
VK_THREADS = 1
VK_FIELD_COUNT = 115
FIELD_SIZE = 32


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate the minimal public device_reg VK descriptor."
    )
    parser.add_argument("--circuit", type=Path, default=DEFAULT_CIRCUIT)
    parser.add_argument("--bb", type=Path, default=DEFAULT_BB)
    parser.add_argument("--work-root", type=Path, default=DEFAULT_WORK_ROOT)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--historical-vk-source",
        type=Path,
        help="Optional regression-only bundle comparison; never used to generate output.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Regenerate with bb and require --out to match byte-for-byte.",
    )
    return parser.parse_args()


def load_object(path: Path, label: str) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise SystemExit(f"{label} must be a JSON object: {path}")
    return value


def public_input_count(circuit: dict[str, Any]) -> int:
    return_type = (circuit.get("abi") or {}).get("return_type")
    if not isinstance(return_type, dict) or return_type.get("visibility") != "public":
        raise SystemExit("device_reg circuit must have a public return type")
    abi_type = return_type.get("abi_type")
    if not isinstance(abi_type, dict) or abi_type.get("kind") != "tuple":
        raise SystemExit("device_reg circuit public return type must be a tuple")
    fields = abi_type.get("fields")
    if not isinstance(fields, list) or not fields:
        raise SystemExit("device_reg circuit public return tuple is empty")
    if any(not isinstance(field, dict) or field.get("kind") != "field" for field in fields):
        raise SystemExit("device_reg circuit public return tuple must contain only fields")
    return len(fields)


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def bb_version(bb: Path) -> str:
    result = subprocess.run(
        [str(bb), "--version"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(f"bb --version failed: {result.stderr.strip()}")
    version = result.stdout.strip()
    if version != "6.0.0":
        raise SystemExit(f"native bb must be exactly 6.0.0, got: {version}")
    return version


def generate_vk(circuit_path: Path, bb: Path, work_root: Path) -> tuple[bytes, bytes, list[str]]:
    work_root.mkdir(parents=True, exist_ok=True)
    output_dir = Path(tempfile.mkdtemp(prefix="device-reg-vk-", dir=work_root))
    command = [
        str(bb),
        "write_vk",
        "-b",
        str(circuit_path),
        "-o",
        str(output_dir),
        "-t",
        VERIFIER_TARGET,
    ]
    try:
        result = subprocess.run(
            command,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
            env={**os.environ, "HARDWARE_CONCURRENCY": str(VK_THREADS)},
        )
        if result.returncode != 0:
            raise SystemExit(
                f"bb write_vk failed with exit {result.returncode}:\n{result.stdout}"
            )
        vk = (output_dir / "vk").read_bytes()
        vk_hash = (output_dir / "vk_hash").read_bytes()
        bb_output = [line for line in result.stdout.splitlines() if line.strip()]
    finally:
        shutil.rmtree(output_dir, ignore_errors=True)

    expected_vk_bytes = VK_FIELD_COUNT * FIELD_SIZE
    if len(vk) != expected_vk_bytes:
        raise SystemExit(f"bb VK must be {expected_vk_bytes} bytes, got {len(vk)}")
    if len(vk_hash) != FIELD_SIZE:
        raise SystemExit(f"bb VK hash must be {FIELD_SIZE} bytes, got {len(vk_hash)}")
    return vk, vk_hash, bb_output


def derive(circuit_path: Path, bb: Path, work_root: Path) -> tuple[dict[str, Any], str, list[str]]:
    circuit = load_object(circuit_path, "circuit")
    count = public_input_count(circuit)
    if count != 8:
        raise SystemExit(f"device_reg circuit must expose 8 public outputs, got {count}")
    if bb.read_bytes()[:4] != b"\x7fELF":
        raise SystemExit("--bb must name the actual native ELF binary, not a wrapper or WASM runtime")
    manifest_path = REPO_ROOT / "aztec/native-toolchain.json"
    manifest = load_object(manifest_path, "native toolchain manifest")
    arch = {"x86_64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine())
    if manifest.get("aztec") != "6.0.0" or platform.system() != "Linux" or arch is None:
        raise SystemExit("native toolchain manifest does not support this release/platform")
    expected_hash = manifest["linux"][arch]["bb"]
    if file_sha256(bb) != expected_hash:
        raise SystemExit("native bb SHA-256 does not match the canonical toolchain")
    version = bb_version(bb)
    vk, vk_hash, bb_output = generate_vk(circuit_path, bb, work_root)
    vk_fields = [
        "0x" + vk[offset : offset + FIELD_SIZE].hex()
        for offset in range(0, len(vk), FIELD_SIZE)
    ]
    return (
        {
            "schema_version": "device_reg_vk_public/v2",
            "circuit": "device_reg",
            "circuit_sha256": file_sha256(circuit_path),
            "verifier_target": VERIFIER_TARGET,
            "public_input_count": count,
            "vk_hash": "0x" + vk_hash.hex(),
            "vk_as_fields": vk_fields,
        },
        version,
        bb_output,
    )


def compare_historical(path: Path, artifact: dict[str, Any]) -> None:
    source = load_object(path, "historical VK source")
    proof = source.get("deviceRegProof")
    if not isinstance(proof, dict):
        raise SystemExit("historical VK source is missing deviceRegProof")
    if proof.get("vkHash") != artifact["vk_hash"]:
        raise SystemExit("historical VK hash differs from compiled-circuit derivation")
    if proof.get("vkAsFields") != artifact["vk_as_fields"]:
        raise SystemExit("historical VK fields differ from compiled-circuit derivation")
    public_inputs = proof.get("publicInputs")
    if not isinstance(public_inputs, list) or len(public_inputs) != artifact["public_input_count"]:
        raise SystemExit("historical public-input count differs from compiled circuit")


def encoded(value: dict[str, Any]) -> str:
    return json.dumps(value, indent=2, ensure_ascii=True) + "\n"


def main() -> None:
    args = parse_args()
    circuit = args.circuit.resolve()
    bb = args.bb.resolve()
    work_root = args.work_root.resolve()
    artifact, version, bb_output = derive(circuit, bb, work_root)
    if args.historical_vk_source is not None:
        compare_historical(args.historical_vk_source.resolve(), artifact)
    expected = encoded(artifact)
    output = args.out.resolve()
    if args.check:
        if not output.is_file():
            raise SystemExit(f"public device_reg VK artifact is missing: {output}")
        if output.read_text(encoding="utf-8") != expected:
            raise SystemExit(
                "public device_reg VK artifact differs from compiled-circuit derivation"
            )
        status = "DEVICE_REG_VK_PUBLIC_CHECK_OK"
    else:
        output.parent.mkdir(parents=True, exist_ok=True)
        temporary = output.with_name(f".{output.name}.tmp.{os.getpid()}")
        temporary.write_text(expected, encoding="utf-8")
        os.replace(temporary, output)
        status = "DEVICE_REG_VK_PUBLIC_READY"

    print(status)
    print(f"ARTIFACT={output}")
    print(f"ARTIFACT_SHA256={hashlib.sha256(expected.encode('utf-8')).hexdigest()}")
    print(f"CIRCUIT_SHA256={artifact['circuit_sha256']}")
    print(f"VERIFIER_TARGET={VERIFIER_TARGET}")
    print(f"PROOF_THREADS={VK_THREADS}")
    print(f"BB_VERSION={version}")
    print(f"BB_BINARY_SHA256={file_sha256(bb)}")
    print(f"PROVING_HOST={platform.node()} ARCH={platform.machine()}")
    print(f"BB_COMMAND={shlex.join([str(bb), 'write_vk', '-b', str(circuit), '-o', '<temporary>', '-t', VERIFIER_TARGET])}")
    print(f"PUBLIC_INPUT_COUNT={artifact['public_input_count']}")
    print(f"VK_FIELD_COUNT={len(artifact['vk_as_fields'])}")
    print(f"VK_HASH={artifact['vk_hash']}")
    for line in bb_output:
        print(f"BB_OUTPUT={line}")
    if args.historical_vk_source is not None:
        print("HISTORICAL_VK_COMPARISON=match")


if __name__ == "__main__":
    main()

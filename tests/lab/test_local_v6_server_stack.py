from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "lab/infra/server_stack/local_v6_stack.py"


@pytest.fixture
def stack(monkeypatch):
    monkeypatch.setenv("LOCAL_V6_STACK_HOST", "203.0.113.10")
    spec = importlib.util.spec_from_file_location("local_v6_stack", MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_addresses(tmp_path, monkeypatch, addresses=None):
    path = tmp_path / "addresses.json"
    path.write_text(json.dumps(addresses if addresses is not None else ["0x" + "1" * 64, "0x" + "2" * 64]))
    monkeypatch.setenv("LOCAL_V6_GENESIS_ADDRESSES_FILE", str(path))
    return path


def test_v6_uses_separate_state_ports_and_immutable_image(stack):
    assert stack.AZTEC_VERSION == "6.0.0"
    assert stack.CONTAINER_NAME == "lease-execution-aztec-v6"
    assert stack.DEFAULT_STATE_ROOT.name == "server_stack_v6"
    assert stack.AZTEC_IMAGE == "azteclabs/aztec:6.0.0@sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d"
    assert [stack.ANVIL_PORT, stack.AZTEC_PORT] == [18545, 18080]
    assert stack.PROFILE["ports"] == (18545, 18080)


def test_missing_prefund_addresses_fails_before_subprocess_or_state(stack, monkeypatch):
    monkeypatch.delenv("LOCAL_V6_GENESIS_ADDRESSES_FILE", raising=False)
    monkeypatch.setattr(stack, "_run", lambda *_args, **_kwargs: pytest.fail("subprocess must not run"))
    with pytest.raises(stack.StackError, match="--addresses first"):
        stack.start()


@pytest.mark.parametrize("addresses", [[], ["0x" + "1" * 64], ["0x" + "0" * 64, "0x" + "1" * 64], ["0x" + "1" * 64] * 2, ["0x" + "A" * 64, "0x" + "2" * 64], {"accounts": []}])
def test_bad_prefund_inputs_reject_before_start(stack, monkeypatch, tmp_path, addresses):
    write_addresses(tmp_path, monkeypatch, addresses)
    with pytest.raises(stack.StackError, match="distinct nonzero canonical"):
        stack.genesis_configuration()


def test_container_runs_direct_upstream_api_entrypoint(stack, monkeypatch, tmp_path):
    path = write_addresses(tmp_path, monkeypatch)
    command = stack.docker_start_command("docker", stack._paths(tmp_path), stack.genesis_configuration())
    assert command[-2:] == [stack.AZTEC_IMAGE, "/opt/local_network_v6.mjs"]
    assert "--local-network" not in command
    assert "--network=host" not in command
    assert "203.0.113.10:18080:8080/tcp" in command
    assert f"{path}:/opt/genesis-addresses.json:ro" in command
    assert f"{ROOT / 'lab/infra/server_stack/local_network_v6_serial_forge.sh'}:/opt/local-v6-serial-forge:ro" in command
    assert "FORGE_BIN=/opt/local-v6-serial-forge" in command
    assert f"FORGE_BROADCAST_TIMEOUT_MS={stack.FORGE_TIMEOUT_MS}" in command
    assert command[command.index("--entrypoint") + 1] == "node"


def test_generation_refuses_reusing_changed_genesis(stack, monkeypatch, tmp_path):
    address_file = write_addresses(tmp_path, monkeypatch)
    paths = stack._paths(tmp_path / "fresh")
    stack._prepare_paths(paths)
    generation = stack._ensure_generation(paths)
    assert generation["real_proofs"] is True
    assert generation["builtin_test_accounts"] is False
    address_file.write_text(json.dumps(["0x" + "3" * 64, "0x" + "4" * 64]))
    with pytest.raises(stack.StackError, match="fresh state root"):
        stack._ensure_generation(paths)


def test_readiness_rejects_healthy_node_with_mock_verification(stack, monkeypatch):
    def rpc(url, *, payload=None):
        if payload and payload["method"] == "node_getNodeInfo":
            return {"result": {"realProofs": False}}
        if url.endswith("/status"):
            return {"ok": True}
        if url.endswith("/health"):
            return {"ok": True}
        return {"result": "0x7a69"}
    monkeypatch.setattr(stack, "_http_json", rpc)
    health = stack._service_health()
    assert health["aztec"]["real_proofs"] is False
    assert health["aztec"]["ok"] is False


def test_dependency_verifier_rejects_duplicate_scope_and_versions(tmp_path):
    import shutil
    import subprocess
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required for dependency validation")
    expected = json.loads((ROOT / "lab/infra/server_stack/dependencies-v6.json").read_text())
    modules = tmp_path / "node_modules"
    for name in expected["direct_packages"]:
        package = modules / name / "package.json"
        package.parent.mkdir(parents=True)
        package.write_text(json.dumps({"name": name, "version": "6.0.0"}))
    legacy = modules / "@aztec/accounts/package.json"
    legacy.parent.mkdir(parents=True)
    legacy.write_text(json.dumps({"name": "@aztec/accounts", "version": "5.0.1"}))
    duplicate = modules / "other/node_modules/@aztec-labs/accounts/package.json"
    duplicate.parent.mkdir(parents=True)
    duplicate.write_text(json.dumps({"name": "@aztec-labs/accounts", "version": "5.0.1"}))
    result = subprocess.run([node, str(ROOT / "lab/infra/server_stack/verify_local_v6_dependencies.mjs"), "--modules", str(modules), "--compact"], text=True, capture_output=True)
    assert result.returncode == 1
    report = json.loads(result.stdout)
    assert report["exact"] is False
    assert report["checks"]["no_legacy_scope"] is False
    assert report["checks"]["single_aztec_version"] is False


def test_generation_refuses_changed_guarded_node_source(stack, monkeypatch, tmp_path):
    write_addresses(tmp_path, monkeypatch)
    paths = stack._paths(tmp_path / "fresh")
    stack._prepare_paths(paths)
    stack._ensure_generation(paths)
    original = stack._sha256
    monkeypatch.setattr(stack, "_sha256", lambda path: "0" * 64 if path.name == "local_network_v6.mjs" else original(path))
    with pytest.raises(stack.StackError, match="fresh state root"):
        stack._ensure_generation(paths)


def test_generation_refuses_changed_serial_forge_wrapper(stack, monkeypatch, tmp_path):
    write_addresses(tmp_path, monkeypatch)
    paths = stack._paths(tmp_path / "fresh-forge")
    stack._prepare_paths(paths)
    stack._ensure_generation(paths)
    original = stack._sha256
    monkeypatch.setattr(
        stack,
        "_sha256",
        lambda path: "0" * 64 if path.name == "local_network_v6_serial_forge.sh" else original(path),
    )
    with pytest.raises(stack.StackError, match="fresh state root"):
        stack._ensure_generation(paths)


def test_persistent_launcher_shares_the_stack_module_and_renamed_environment(monkeypatch, tmp_path):
    import sys
    here = str(ROOT / "lab/infra/server_stack")
    monkeypatch.setenv("LOCAL_V6_PERSISTENT_STACK_HOST", "203.0.113.11")
    monkeypatch.syspath_prepend(here)
    names = ("local_v6_persistent_stack", "local_v6_stack")
    saved = {name: sys.modules.pop(name) for name in names if name in sys.modules}
    try:
        import local_v6_persistent_stack as launcher
    finally:
        # The launcher patches the shared module on import; keep it out of later tests.
        for name in names:
            sys.modules.pop(name, None)
        sys.modules.update(saved)
    assert launcher.stack.ENV_PREFIX == "LOCAL_V6_PERSISTENT"
    assert launcher.stack.SHARED_HOST == "203.0.113.11"
    paths = launcher.stack._paths(tmp_path)
    launcher.prepare_paths(paths)
    paths["generation"].write_text(json.dumps({"generation_id": "g1"}))
    argv = launcher.docker_start("docker", paths, {"path": str(tmp_path / "addresses.json")})
    assert "LOCAL_V6_PERSIST_MODE=fresh" in argv and "LOCAL_V6_PERSIST_GENERATION=g1" in argv
    assert "LOCAL_V6_GENESIS_ADDRESSES_FILE=/opt/genesis-addresses.json" in argv
    envs = [argv[i + 1] for i, part in enumerate(argv[:-1]) if part == "-e"]
    stack_envs = [e for e in envs if e.split("=", 1)[0].endswith(("PERSIST_MODE", "PERSIST_GENERATION", "GENESIS_ADDRESSES_FILE"))]
    assert len(stack_envs) == 3 and all(e.startswith("LOCAL_V6_") for e in stack_envs)


@pytest.fixture
def launcher(monkeypatch):
    import sys
    here = str(ROOT / "lab/infra/server_stack")
    monkeypatch.setenv("LOCAL_V6_PERSISTENT_STACK_HOST", "203.0.113.11")
    monkeypatch.syspath_prepend(here)
    names = ("local_v6_persistent_stack", "local_v6_stack")
    saved = {name: sys.modules.pop(name) for name in names if name in sys.modules}
    try:
        import local_v6_persistent_stack as module
    finally:
        for name in names:
            sys.modules.pop(name, None)
        sys.modules.update(saved)
    return module


def _mounts(argv):
    return [argv[i + 1] for i, part in enumerate(argv[:-1]) if part == "-v"]


@pytest.mark.parametrize("layout", ["legacy", "neutral"])
def test_host_source_order_is_the_node_entry_points_own(launcher, layout):
    import re
    entry = ROOT / "lab/infra/server_stack" / launcher.LAYOUTS[layout]["entry"]
    block = re.search(r"const sourceFiles = \[(.*?)\];", entry.read_text(), re.S).group(1)
    in_node = re.findall(r"'([^']+)'", block)
    assert [container for _, container in launcher.source_files(layout)] == in_node
    assert all(path.is_file() for path, _ in launcher.source_files(layout))


def test_legacy_entry_point_and_forge_mount_are_unchanged(launcher):
    import hashlib
    legacy = (ROOT / "lab/infra/server_stack/local_network_v6_persistent.mjs").read_bytes()
    assert b"'/opt/stage-e-serial-forge'" in legacy and b"'/opt/local_network_v6_persistent.mjs'" in legacy
    # The hash-bound bytes of the entry point that existing generations recorded.
    assert hashlib.sha256(legacy).hexdigest() == "b943b32d933acd5df7b095cb9236cd7a3edf082450d774a0ccd9c695c2fd5b80"
    assert launcher.LAYOUTS["legacy"]["forge_mount"] == "/opt/stage-e-serial-forge"
    assert launcher.layout_of({"generation_id": "g"}) == "legacy"
    with pytest.raises(launcher.stack.StackError, match="unknown"):
        launcher.layout_of({"schema": "other/v9"})


@pytest.mark.parametrize("layout, forge, label", [
    ("legacy", "/opt/stage-e-serial-forge", "stage-e-generation"),
    ("neutral", "/opt/local-v6-serial-forge", "local-v6-generation")])
def test_docker_start_mounts_follow_the_generation_layout(launcher, tmp_path, layout, forge, label):
    paths = launcher.stack._paths(tmp_path)
    launcher.prepare_paths(paths)
    paths["generation"].write_text(json.dumps({"schema": launcher.LAYOUTS[layout]["schema"], "generation_id": "g1"}))
    argv = launcher.docker_start("docker", paths, {"path": str(tmp_path / "addresses.json")})
    entry = launcher.LAYOUTS[layout]["entry"]
    assert argv[-1] == "/opt/" + entry
    assert f"FORGE_BIN={forge}" in argv and f"{label}=g1" in argv
    mounts = _mounts(argv)
    assert f"{ROOT / 'lab/infra/server_stack/local_network_v6_serial_forge.sh'}:{forge}:ro" in mounts
    mounted = {m.split(":")[1] for m in mounts}
    assert mounted == {"/data", "/opt/genesis-addresses.json"} | {c for _, c in launcher.source_files(layout)}


def test_resume_tolerates_an_updated_launcher_but_not_a_changed_identity(launcher, tmp_path, monkeypatch):
    current = {"image_id": "i", "components": {"a": "1"}, "launcher_sha256": "new", "stack_implementation_sha256": "new",
               "profile_sha256": "new", "anvil_sha256": "x"}
    monkeypatch.setattr(launcher, "pins", lambda layout="neutral": dict(current))
    paths = launcher.stack._paths(tmp_path)
    launcher.prepare_paths(paths)
    created = launcher.ensure_generation(paths)
    assert created["schema"] == "local_v6_persistent_generation/v2" and created["layout"] == "neutral"
    old = {**created, "pins": {**current, "launcher_sha256": "old", "stack_implementation_sha256": "old"}}
    paths["generation"].write_text(json.dumps(old))
    assert launcher.ensure_generation(paths)["generation_id"] == created["generation_id"]
    paths["generation"].write_text(json.dumps({**old, "pins": {**old["pins"], "anvil_sha256": "y"}}))
    with pytest.raises(launcher.stack.StackError, match="pins differ"):
        launcher.ensure_generation(paths)


def test_external_state_root_needs_the_explicit_flag_and_a_private_tree(launcher, tmp_path, monkeypatch):
    stack = launcher.stack
    base = Path("/var/tmp") if Path("/var/tmp").is_dir() else None
    if base is None:
        pytest.skip("needs a directory outside /tmp")
    import tempfile
    outside = Path(tempfile.mkdtemp(dir=base, prefix="chain-root-test-"))
    try:
        outside.chmod(0o700)
        root = outside / "data/chain/stack"
        with pytest.raises(stack.StackError, match="EXTERNAL_ROOT=1"):
            stack.validate_state_root(root)
        monkeypatch.setenv("LOCAL_V6_PERSISTENT_STACK_EXTERNAL_ROOT", "1")
        assert stack.validate_state_root(root) == root
        with pytest.raises(stack.StackError, match="checkout"):
            stack.validate_state_root(ROOT / "lab/chain")
        with pytest.raises(stack.StackError, match="broad"):
            stack.validate_state_root(Path.home())
        (outside / "alias").symlink_to(outside / "data", target_is_directory=True)
        (outside / "data").mkdir()
        with pytest.raises(stack.StackError, match="without symlinks"):
            stack.validate_state_root(outside / "alias/chain/stack")
        (outside / "data").chmod(0o777)
        with pytest.raises(stack.StackError, match="writable only by this user"):
            stack.validate_state_root(root)
        (outside / "data").chmod(0o700)
        with pytest.raises(stack.StackError, match="EXTERNAL_ROOT=1"):
            stack.validate_state_root(root, allow_external=False)  # reset never removes an external root
    finally:
        import shutil
        shutil.rmtree(outside)

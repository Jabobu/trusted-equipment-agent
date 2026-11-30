#!/usr/bin/env python3
"""Manage a disposable local Aztec v6 network (Anvil and the Aztec node).

This is infrastructure only: Anvil and the Aztec sandbox.
It requires an operator-selected bind address and owns no protocol keys.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from typing import Any
from urllib import request
import uuid


REPO_ROOT = Path(__file__).resolve().parents[3]
try:
    from stack_profiles import PROFILES
except ImportError:
    from lab.infra.server_stack.stack_profiles import PROFILES
PROFILE = PROFILES["v6"]
ENV_PREFIX = PROFILE["env_prefix"]
ANVIL_PORT, AZTEC_PORT = PROFILE["ports"]
DEFAULT_STATE_ROOT = REPO_ROOT / "results/runtime" / PROFILE["state_name"]
DEFAULT_NODE_ROOT = Path(shutil.which("node") or "/usr/bin/node").resolve().parent.parent
AZTEC_IMAGE = PROFILE["image"]
AZTEC_IMAGE_INDEX = PROFILE["image_digest"]
AZTEC_AMD64_MANIFEST = PROFILE["amd64_manifest"]
AZTEC_VERSION = PROFILE["version"]
NODE_VERSION = "v24.15.0"
YARN_LOCK_SHA256 = PROFILE["lock_sha256"]
CONTAINER_NAME = PROFILE["container"]
SHARED_HOST = os.environ.get(f"{ENV_PREFIX}_STACK_HOST", "").strip()
SHARED_ENDPOINTS = {
    "anvil": f"http://{SHARED_HOST}:{ANVIL_PORT}",
    "aztec": f"http://{SHARED_HOST}:{AZTEC_PORT}",
}
DIRECT_AZTEC_PACKAGES = PROFILE["packages"]
FORGE_TIMEOUT_MS = 600000
STARTUP_TIMEOUT_S = 600


class StackError(RuntimeError):
    pass


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _state_root() -> Path:
    raw = os.environ.get(f"{ENV_PREFIX}_STACK_STATE_ROOT")
    root = Path(raw).expanduser() if raw else DEFAULT_STATE_ROOT
    return root.resolve(strict=False)


def external_root_requested() -> bool:
    """An operator-selected state root outside the checkout (for example the role
    layout's ``<workstation root>/data/chain/stack``) is accepted only when
    ``<PREFIX>_STACK_EXTERNAL_ROOT=1`` says so explicitly."""
    return os.environ.get(f"{ENV_PREFIX}_STACK_EXTERNAL_ROOT", "") == "1"


def validate_state_root(root: Path, *, allow_external: bool = True) -> Path:
    requested = Path(root).expanduser()
    root = requested.resolve(strict=False)
    allowed_repo = (REPO_ROOT / "results/runtime").resolve()
    allowed_tmp = Path("/tmp").resolve()
    repo = REPO_ROOT.resolve()
    if root in {Path("/"), repo, allowed_repo, allowed_tmp}:
        raise StackError(f"refusing broad state root: {root}")
    if root.is_relative_to(repo) and not root.is_relative_to(allowed_repo):
        raise StackError(f"state root inside the checkout must be a child of results/runtime: {root}")
    if root.is_relative_to(allowed_repo) or root.is_relative_to(allowed_tmp):
        return root
    if not (allow_external and external_root_requested()):
        raise StackError(
            "state root must be a child of repo results/runtime or /tmp, or an explicitly "
            f"configured external root ({ENV_PREFIX}_STACK_EXTERNAL_ROOT=1): {root}"
        )
    # Explicit external root: canonical, never a broad or shared directory, and in
    # a tree only this user can change.
    if not requested.is_absolute() or Path(os.path.normpath(requested)) != root:
        raise StackError(f"external state root must be an absolute path without symlinks: {requested}")
    home = Path.home().resolve()
    if len(root.parts) < 4 or root == home or home.is_relative_to(root) or repo.is_relative_to(root):
        raise StackError(f"refusing broad external state root: {root}")
    probe = root
    while not probe.exists():
        probe = probe.parent
    info = probe.lstat()
    if probe.is_symlink() or not probe.is_dir() or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise StackError(f"external state root must lie in a directory owned and writable only by this user: {probe}")
    if probe == root and info.st_mode & 0o077:
        raise StackError(f"external state root must be owner-only (0700): {root}")
    return root


def _paths(root: Path) -> dict[str, Path]:
    return {
        "root": root,
        "generation": root / "generation.json",
        "anvil_dir": root / "anvil",
        "anvil_state": root / "anvil/state.json",
        "anvil_config": root / "anvil/config.json",
        "anvil_log": root / "anvil/anvil.log",
        "anvil_pid": root / "anvil/anvil.pid",
        "aztec_dir": root / "aztec",
    }


def _run(
    command: list[str],
    *,
    check: bool = True,
    timeout: float | None = 60,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            check=check,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise StackError(f"command failed: {command[0]}: {exc}") from exc


def _docker() -> str:
    binary = os.environ.get(f"{ENV_PREFIX}_STACK_DOCKER", "docker")
    resolved = shutil.which(binary)
    if not resolved:
        raise StackError(f"docker command not found: {binary}")
    return resolved


def _anvil() -> str:
    configured = os.environ.get(f"{ENV_PREFIX}_STACK_ANVIL")
    candidates: list[Path] = []
    if configured:
        candidates.append(Path(configured).expanduser())
    else:
        candidates.append(Path.home() / ".aztec/current/bin/anvil")
        discovered = shutil.which("anvil")
        if discovered:
            candidates.append(Path(discovered))
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    rendered = ", ".join(str(path) for path in candidates) or "none"
    raise StackError(f"anvil binary was not discovered; checked: {rendered}")


def _require_configured_host() -> None:
    try:
        address = ipaddress.IPv4Address(SHARED_HOST)
    except ipaddress.AddressValueError as error:
        raise StackError(f"Set {ENV_PREFIX}_STACK_HOST to the explicit service IPv4 address") from error
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        raise StackError(f"{ENV_PREFIX}_STACK_HOST must be a specific non-loopback service address")


def _require_bind_address() -> None:
    _require_configured_host()
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((SHARED_HOST, 0))
    except OSError as exc:
        raise StackError(
            f"operator-selected service address is not configured: {SHARED_HOST}: {exc}"
        ) from exc
    finally:
        probe.close()


def runtime_status() -> dict[str, Any]:
    node_root = Path(os.environ.get(f"{ENV_PREFIX}_NODE_ROOT", str(DEFAULT_NODE_ROOT)))
    node = node_root / "bin/node"
    observed_node = None
    if node.is_file() and os.access(node, os.X_OK):
        probe = _run([str(node), "--version"], check=False)
        if probe.returncode == 0:
            observed_node = probe.stdout.strip()

    lock_path = REPO_ROOT / "aztec/yarn.lock"
    lock_hash = _sha256(lock_path) if lock_path.is_file() else None
    packages: dict[str, str | None] = {}
    for name in DIRECT_AZTEC_PACKAGES:
        package_json = REPO_ROOT / "aztec/node_modules" / name / "package.json"
        version = None
        try:
            version = json.loads(package_json.read_text(encoding="utf-8")).get("version")
        except (OSError, json.JSONDecodeError):
            pass
        packages[name] = version
    dependency_validation = None
    verifier = Path(__file__).with_name("verify_local_v6_dependencies.mjs")
    if observed_node == NODE_VERSION and verifier.is_file():
        probe = _run([str(node), str(verifier), "--compact"], check=False, timeout=60)
        try:
            dependency_validation = json.loads(probe.stdout)
        except json.JSONDecodeError:
            dependency_validation = {"exact": False, "error": "invalid verifier output"}
    exact = (
        observed_node == NODE_VERSION
        and lock_hash == YARN_LOCK_SHA256
        and all(version == AZTEC_VERSION for version in packages.values())
        and isinstance(dependency_validation, dict)
        and dependency_validation.get("exact") is True
    )
    return {
        "exact": exact,
        "node_binary": str(node),
        "node_version": observed_node,
        "yarn_lock_sha256": lock_hash,
        "packages": packages,
        "dependency_validation": dependency_validation,
    }


def _require_runtime() -> dict[str, Any]:
    status = runtime_status()
    if not status["exact"]:
        raise StackError(
            "exact v6 runtime is not active; source "
            "lab/infra/server_stack/activate_local_v6.sh after the reviewed "
            "Node/dependency transaction"
        )
    return status


def _image_status() -> dict[str, Any]:
    docker = _docker()
    inspect = _run(
        [docker, "image", "inspect", AZTEC_IMAGE, "--format", "{{.Id}}"],
        check=False,
    )
    image_id = inspect.stdout.strip() if inspect.returncode == 0 else None
    version = None
    if image_id:
        probe = _run([docker, "run", "--rm", AZTEC_IMAGE, "--version"], check=False)
        if probe.returncode == 0:
            version = probe.stdout.strip()
    digest_matches = image_id == AZTEC_IMAGE_INDEX
    if image_id:
        digests = _run([docker, "image", "inspect", AZTEC_IMAGE, "--format", "{{json .RepoDigests}}"])
        digest_matches = digest_matches or any(value.endswith("@" + AZTEC_IMAGE_INDEX) for value in json.loads(digests.stdout))
    return {
        "exact": digest_matches and version == AZTEC_VERSION,
        "reference": AZTEC_IMAGE,
        "image_id": image_id,
        "version": version,
        "amd64_manifest": AZTEC_AMD64_MANIFEST,
        "arm64_manifest": PROFILE.get("arm64_manifest"),
    }


def _read_pid(path: Path) -> int | None:
    try:
        value = int(path.read_text(encoding="utf-8").strip())
        return value if value > 1 else None
    except (OSError, ValueError):
        return None


def _process_state(pid: int) -> str | None:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("State:"):
                return line.split()[1]
    except OSError:
        pass
    return None


def _process_matches(pid: int | None, required: tuple[str, ...]) -> bool:
    if pid is None or _process_state(pid) in {None, "Z"}:
        return False
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode()
    except OSError:
        return False
    return all(token in cmdline for token in required)


def _terminate_owned(pid_path: Path, required: tuple[str, ...], label: str) -> None:
    pid = _read_pid(pid_path)
    if pid is None:
        pid_path.unlink(missing_ok=True)
        return
    if _process_state(pid) in {None, "Z"}:
        pid_path.unlink(missing_ok=True)
        return
    if not _process_matches(pid, required):
        raise StackError(f"refusing to stop unrecognized {label} pid {pid}")
    os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if _process_state(pid) in {None, "Z"}:
            pid_path.unlink(missing_ok=True)
            return
        time.sleep(0.2)
    raise StackError(f"{label} pid {pid} did not stop after SIGTERM")


def _http_json(url: str, *, payload: dict[str, Any] | None = None) -> Any:
    body = None
    headers: dict[str, str] = {}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = request.Request(url, data=body, headers=headers)
    with request.urlopen(req, timeout=3) as response:
        raw = response.read()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw.decode("utf-8", errors="replace")


def _service_health() -> dict[str, Any]:
    health: dict[str, Any] = {}
    try:
        result = _http_json(
            SHARED_ENDPOINTS["anvil"],
            payload={"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []},
        )
        block0 = _http_json(
            SHARED_ENDPOINTS["anvil"],
            payload={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "eth_getBlockByNumber",
                "params": ["0x0", False],
            },
        )
        health["anvil"] = {
            "ok": result.get("result") == "0x7a69",
            "chain_id": result.get("result"),
            "genesis_hash": (block0.get("result") or {}).get("hash"),
        }
    except Exception as exc:  # health boundary: retain concise failure only
        health["anvil"] = {"ok": False, "error": type(exc).__name__}
    try:
        result = _http_json(f"{SHARED_ENDPOINTS['aztec']}/status")
        info = _http_json(SHARED_ENDPOINTS["aztec"], payload={"jsonrpc": "2.0", "id": 1, "method": "node_getNodeInfo", "params": []})
        proof_verification = (info.get("result") or {}).get("realProofs") is True
        healthy = result == "OK" or result == {"status": "OK"} or (isinstance(result, dict) and result.get("ok") is True)
        health["aztec"] = {"ok": healthy and proof_verification, "status": result, "real_proofs": proof_verification}
    except Exception as exc:
        health["aztec"] = {"ok": False, "error": type(exc).__name__}
    return health


def _container_status() -> dict[str, Any]:
    docker = _docker()
    inspect = _run(
        [
            docker,
            "container",
            "inspect",
            CONTAINER_NAME,
            "--format",
            "{{json .State}}|{{.Image}}|{{.Config.Image}}",
        ],
        check=False,
    )
    if inspect.returncode != 0:
        return {"running": False, "name": CONTAINER_NAME}
    state_raw, image_id, image_ref = inspect.stdout.strip().split("|", 2)
    state = json.loads(state_raw)
    host_config_probe = _run(
        [
            docker,
            "container",
            "inspect",
            CONTAINER_NAME,
            "--format",
            "{{json .HostConfig}}",
        ]
    )
    host_config = json.loads(host_config_probe.stdout)
    port_bindings = host_config.get("PortBindings") or {}
    expected_binding = [{"HostIp": SHARED_HOST, "HostPort": str(AZTEC_PORT)}]
    return {
        "running": state.get("Running") is True,
        "name": CONTAINER_NAME,
        "container_id": _run(
            [docker, "container", "inspect", CONTAINER_NAME, "--format", "{{.Id}}"]
        ).stdout.strip(),
        "image_id": image_id,
        "image_reference": image_ref,
        "network_mode": host_config.get("NetworkMode"),
        "port_bindings": port_bindings,
        "configured_port_binding": port_bindings.get("8080/tcp") == expected_binding,
    }


def _ensure_generation(paths: dict[str, Path]) -> dict[str, Any]:
    path = paths["generation"]
    if path.exists():
        generation = json.loads(path.read_text(encoding="utf-8"))
        if (generation.get("aztec_image") != AZTEC_IMAGE
                or generation.get("genesis_sha256") != genesis_configuration()["sha256"]
                or generation.get("entrypoint_sha256") != _sha256(Path(__file__).with_name("local_network_v6.mjs"))
                or generation.get("http_fetch_sha256") != _sha256(REPO_ROOT / "aztec/scripts/lib/native_http_fetch.mjs")
                or generation.get("serial_forge_sha256") != _sha256(Path(__file__).with_name("local_network_v6_serial_forge.sh"))):
            raise StackError("existing generation differs from v6 image/genesis configuration; use a fresh state root")
        return generation
    generation = {
        "schema": "local_v6_stack_generation/v1",
        "generation_id": str(uuid.uuid4()),
        "created_at_utc": _utc_now(),
        "state_root": str(paths["root"]),
        "aztec_image": AZTEC_IMAGE,
        "genesis_sha256": genesis_configuration()["sha256"],
        "entrypoint_sha256": _sha256(Path(__file__).with_name("local_network_v6.mjs")),
        "http_fetch_sha256": _sha256(REPO_ROOT / "aztec/scripts/lib/native_http_fetch.mjs"),
        "serial_forge_sha256": _sha256(Path(__file__).with_name("local_network_v6_serial_forge.sh")),
        "real_proofs": True,
        "builtin_test_accounts": False,
    }
    path.write_text(json.dumps(generation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    path.chmod(0o600)
    return generation


def _prepare_paths(paths: dict[str, Path]) -> None:
    paths["root"].mkdir(parents=True, exist_ok=True, mode=0o700)
    paths["root"].chmod(0o700)
    for name in ("anvil_dir", "aztec_dir"):
        paths[name].mkdir(parents=True, exist_ok=True, mode=0o700)
        paths[name].chmod(0o700)
    (paths["aztec_dir"] / "home").mkdir(mode=0o700, exist_ok=True)
    (paths["aztec_dir"] / "node").mkdir(mode=0o700, exist_ok=True)


def protect_anvil_config(path: Path) -> None:
    """Fail closed unless Anvil emitted the expected disposable key schema."""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise StackError(f"cannot read Anvil config: {path}: {exc}") from exc
    keys = value.get("private_keys") if isinstance(value, dict) else None
    accounts = value.get("available_accounts") if isinstance(value, dict) else None
    if (
        not isinstance(keys, list)
        or not keys
        or not all(isinstance(key, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", key) for key in keys)
        or not isinstance(accounts, list)
        or len(accounts) != len(keys)
        or not all(isinstance(account, str) and re.fullmatch(r"0x[0-9a-fA-F]{40}", account) for account in accounts)
    ):
        raise StackError("Anvil config does not contain matched private_keys and available_accounts")
    path.chmod(0o600)


def _wait_ready(timeout: float = STARTUP_TIMEOUT_S) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last = _service_health()
    while time.monotonic() < deadline:
        last = _service_health()
        if all(item.get("ok") is True for item in last.values()):
            return last
        time.sleep(2)
    raise StackError(f"services did not become healthy: {json.dumps(last, sort_keys=True)}")


def docker_start_command(docker: str, paths: dict[str, Path], genesis: dict[str, Any]) -> list[str]:
    command = [
            docker,
            "run",
            "--rm",
            "-d",
            "--name",
            CONTAINER_NAME,
            "--publish",
            f"{SHARED_HOST}:{AZTEC_PORT}:8080/tcp",
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "-e",
            f"ETHEREUM_HOSTS={SHARED_ENDPOINTS['anvil']}",
            "-e",
            "HOME=/data/home",
            "-v",
            f"{paths['aztec_dir']}:/data",
            AZTEC_IMAGE,
            "start",
            "--local-network",
            "--port",
            "8080",
            "--data-directory",
            "/data/node",
    ]
    # Explicit upstream API config is necessary: v6 CLI discards realProofs.
    image_index = command.index(AZTEC_IMAGE)
    return command[:image_index] + [
        "--entrypoint", "node",
        "-v", f"{Path(__file__).with_name('local_network_v6.mjs')}:/opt/local_network_v6.mjs:ro",
        "-v", f"{genesis['path']}:/opt/genesis-addresses.json:ro",
        "-v", f"{REPO_ROOT / 'aztec/scripts/lib/native_http_fetch.mjs'}:/opt/native_http_fetch.mjs:ro",
        "-v", f"{Path(__file__).with_name('local_network_v6_serial_forge.sh')}:/opt/local-v6-serial-forge:ro",
        "-e", "LOCAL_V6_GENESIS_ADDRESSES_FILE=/opt/genesis-addresses.json",
        "-e", "FORGE_BIN=/opt/local-v6-serial-forge",
        "-e", f"FORGE_BROADCAST_TIMEOUT_MS={FORGE_TIMEOUT_MS}",
        AZTEC_IMAGE, "/opt/local_network_v6.mjs",
    ]


def genesis_configuration() -> dict[str, Any]:
    raw = os.environ.get("LOCAL_V6_GENESIS_ADDRESSES_FILE")
    if not raw:
        raise StackError("LOCAL_V6_GENESIS_ADDRESSES_FILE is required; generate public native-bootstrap --addresses first")
    try:
        path = Path(raw).resolve(strict=True)
        addresses = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise StackError("genesis addresses are unreadable JSON") from error
    if (not isinstance(addresses, list) or len(addresses) < 2
            or any(not isinstance(a, str) or not re.fullmatch(r"0x[0-9a-f]{64}", a) or int(a, 16) == 0 for a in addresses)
            or len(set(addresses)) != len(addresses)):
        raise StackError("genesis addresses must be distinct nonzero canonical account and FPC addresses")
    return {"path": str(path), "addresses": addresses, "sha256": _sha256(path)}


def start() -> dict[str, Any]:
    _require_configured_host()
    genesis = genesis_configuration()
    root = validate_state_root(_state_root())
    paths = _paths(root)
    runtime = _require_runtime()
    image = _image_status()
    if not image["exact"]:
        raise StackError(f"accepted Aztec v6 image is unavailable or mismatched: {image}")
    _require_bind_address()
    existing = status(include_image=False)
    if existing["ready"]:
        _ensure_generation(paths)
        return existing
    if existing["any_running"]:
        raise StackError("partial stack is running; inspect and stop it before start")

    _prepare_paths(paths)
    generation = _ensure_generation(paths)

    anvil_log = paths["anvil_log"].open("ab", buffering=0)
    anvil_command = [
        _anvil(),
        "--host",
        SHARED_HOST,
        "--port",
        str(ANVIL_PORT),
        "--state",
        str(paths["anvil_state"]),
        "--state-interval",
        "1",
        "--config-out",
        str(paths["anvil_config"]),
    ]
    anvil_process = subprocess.Popen(
        anvil_command,
        stdin=subprocess.DEVNULL,
        stdout=anvil_log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    paths["anvil_pid"].write_text(f"{anvil_process.pid}\n", encoding="utf-8")
    paths["anvil_pid"].chmod(0o600)

    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if _service_health()["anvil"].get("ok"):
            protect_anvil_config(paths["anvil_config"])
            break
        if anvil_process.poll() is not None:
            raise StackError(f"Anvil exited during start; see {paths['anvil_log']}")
        time.sleep(0.5)
    else:
        raise StackError(f"Anvil did not become ready; see {paths['anvil_log']}")

    docker = _docker()
    container = _run(docker_start_command(docker, paths, genesis)).stdout.strip()
    # Retain startup failures even when Docker removes an exited container.
    log_path = paths["aztec_dir"] / "container.log"
    with log_path.open("ab", buffering=0) as log:
        log_path.chmod(0o600)
        subprocess.Popen([docker, "logs", "--follow", container], stdin=subprocess.DEVNULL,
            stdout=log, stderr=subprocess.STDOUT, start_new_session=True)

    try:
        health = _wait_ready()
    except Exception:
        details = _run([docker, "logs", "--tail", "100", CONTAINER_NAME], check=False)
        with (paths["aztec_dir"] / "startup-failure.log").open("w", encoding="utf-8") as handle:
            handle.write(details.stdout)
            handle.write(details.stderr)
        raise
    result = status(include_image=False)
    result.update(
        {
            "started": True,
            "generation": generation,
            "runtime": runtime,
            "image": image,
            "container_started_id": container,
            "health": health,
        }
    )
    return result


def stop() -> dict[str, Any]:
    _require_configured_host()
    root = validate_state_root(_state_root())
    paths = _paths(root)
    container = _container_status()
    if container["running"]:
        _run([_docker(), "stop", "--time", "30", CONTAINER_NAME], timeout=45)
    _terminate_owned(
        paths["anvil_pid"],
        ("anvil", f"--port {ANVIL_PORT}", str(paths["anvil_state"])),
        "Anvil",
    )
    return status(include_image=False)


def reset() -> dict[str, Any]:
    _require_configured_host()
    # A reset deletes the root: never for an external (operator-owned) root.
    root = validate_state_root(_state_root(), allow_external=False)
    stopped = stop()
    if stopped["any_running"]:
        raise StackError("refusing reset while a managed service remains running")
    if root.exists():
        shutil.rmtree(root)
    return start()


def status(*, include_image: bool = True) -> dict[str, Any]:
    _require_configured_host()
    root = validate_state_root(_state_root())
    paths = _paths(root)
    anvil_pid = _read_pid(paths["anvil_pid"])
    processes = {
        "anvil": {
            "pid": anvil_pid,
            "running": _process_matches(
                anvil_pid,
                (
                    "anvil",
                    f"--host {SHARED_HOST}",
                    f"--port {ANVIL_PORT}",
                    str(paths["anvil_state"]),
                ),
            ),
        },
    }
    try:
        container = _container_status()
    except StackError as exc:
        container = {"running": False, "name": CONTAINER_NAME, "error": str(exc)}
    health = _service_health()
    all_running = (
        processes["anvil"]["running"]
        and container["running"]
        and container.get("image_reference") == AZTEC_IMAGE
        and container.get("network_mode") != "host"
        and container.get("configured_port_binding") is True
    )
    all_healthy = all(item.get("ok") is True for item in health.values())
    generation = None
    try:
        generation = json.loads(paths["generation"].read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pass
    try:
        generation_matches = (isinstance(generation, dict)
            and generation.get("aztec_image") == AZTEC_IMAGE
            and generation.get("genesis_sha256") == genesis_configuration()["sha256"]
            and generation.get("entrypoint_sha256") == _sha256(Path(__file__).with_name("local_network_v6.mjs"))
            and generation.get("http_fetch_sha256") == _sha256(REPO_ROOT / "aztec/scripts/lib/native_http_fetch.mjs")
            and generation.get("serial_forge_sha256") == _sha256(Path(__file__).with_name("local_network_v6_serial_forge.sh")))
    except StackError:
        generation_matches = False
    runtime = runtime_status()
    result: dict[str, Any] = {
        "schema": "local_v6_stack_status/v1",
        "captured_at_utc": _utc_now(),
        "ready": bool(all_running and all_healthy and runtime["exact"] and generation_matches),
        "generation_matches_source_and_config": generation_matches,
        "any_running": bool(
            processes["anvil"]["running"]
            or container["running"]
        ),
        "state_root": str(root),
        "generation": generation,
        "runtime": runtime,
        "container": container,
        "processes": processes,
        "health": health,
        "shared_endpoints": SHARED_ENDPOINTS,
        "reset_command": "lab/infra/server_stack/local_v6_stack.sh reset",
        "remote_server_contacted": False,
    }
    if include_image:
        try:
            result["image"] = _image_status()
        except StackError as exc:
            result["image"] = {"exact": False, "error": str(exc)}
    return result


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "reset", "status", "stop"))
    parser.add_argument("--json-out", help="also write the public status JSON here")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    try:
        if args.action == "start":
            result = start()
        elif args.action == "reset":
            result = reset()
        elif args.action == "stop":
            result = stop()
        else:
            result = status()
        encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
        print(encoded, end="")
        if args.json_out:
            output = Path(args.json_out)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(encoded, encoding="utf-8")
        if args.action in {"start", "reset", "status"} and not result["ready"]:
            return 1
        if args.action == "stop" and result["any_running"]:
            return 1
        return 0
    except StackError as exc:
        print(f"{ENV_PREFIX}_STACK_ERROR={exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

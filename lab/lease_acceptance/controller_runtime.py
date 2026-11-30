"""First-install generation of the controller runtime JSON (``controller.runtime_json``).

    lease-acceptance --site SITE controller-runtime --write PATH

The file is the scene's v3 runtime metadata for this installation:
``{runtime_image, isaac_version, python, protocol_runtime, runtime_identity}``.
Isaac's version is only available inside a running Kit app, so it comes from
the normal controller's own ``setup.json``. ``protocol_runtime`` comes from the
scene's no-SimulationApp probe (``tools.scene_fixture.protocol_runtime()``),
run with the same interpreter, ROS prefix and PYTHONPATH as the controller.

Through the existing supervisor this starts only the normal controller, or
reuses the verified running one. It starts no coordinator, manager or lease,
and stops the controller afterwards only if it started it. The output is a new
file (never overwritten), mode 0644, and the command prints its SHA-256 for
``controller.runtime_json_sha256``. The file records absolute host paths:
generate it per installation, at the final paths, and never copy it.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
from typing import Any, Callable

from runtime.prc.deployment_manifest import ManifestError, check_runtime_metadata, json_bytes

PROBE_MARKER = 'PRC_RUNTIME_PROBE '
PROBE_SCRIPT = ('import json, sys\n'
                'import tools.scene_fixture as fixture\n'
                'from tools.runtime_provenance import current_runtime\n'
                "print(%r + json.dumps({'protocol_runtime': fixture.protocol_runtime(), "
                "'runtime_identity': current_runtime(), 'python': sys.version.split()[0]}, sort_keys=True))\n"
                % PROBE_MARKER)
MAX_SETUP_BYTES = 1 << 20
_SECRET_ENV = ('SSHPASS', 'JETSON_SSH_PASSWORD', 'PRC_RUNTIME_IMAGE')


class ControllerRuntimeError(RuntimeError):
    pass


def probe_invocation(site) -> tuple[list[str], dict[str, str], str]:
    """argv, environment and working directory of the no-app probe.

    Mirrors the scene's ``tools/run_ros2_native.sh`` as the controller boundary
    starts it, so the recorded module locations are the controller's own."""
    isaac = site.require('controller.isaac_python')
    prefix = site.require('controller.prc_ros_prefix')
    scene = Path(site.require('controller.scene_checkout'))
    isaac_real = os.path.realpath(isaac)
    prefix_real = os.path.realpath(prefix)
    ros_root = Path(os.path.dirname(isaac_real)) / 'exts/isaacsim.ros2.core/jazzy'
    env = {k: v for k, v in os.environ.items() if k not in _SECRET_ENV}
    python_path = site.get('controller.python_path')
    env.update({
        'ISAAC_PYTHON': isaac_real, 'PRC_ROS_PREFIX': prefix_real,
        'PYTHONDONTWRITEBYTECODE': '1', 'OMNICLIENT_HUB_MODE': 'disabled', 'PRC_RUNTIME_KIND': 'native',
        'ROS_DISTRO': 'jazzy', 'RMW_IMPLEMENTATION': 'rmw_fastrtps_cpp', 'FASTDDS_BUILTIN_TRANSPORTS': 'UDPv4',
        'PYTHONPATH': ':'.join([f'{prefix_real}/lib/python3.12/site-packages', str(ros_root / 'rclpy'), str(scene)]
                               + ([str(python_path)] if python_path else [])),
        'LD_LIBRARY_PATH': ':'.join([f'{prefix_real}/lib', str(ros_root / 'lib')]
                                    + ([os.environ['LD_LIBRARY_PATH']] if os.environ.get('LD_LIBRARY_PATH') else [])),
    })
    return [isaac_real, '-B', '-c', PROBE_SCRIPT], env, str(scene)


def run_probe(site, *, runner=subprocess.run, timeout: float = 300) -> dict[str, Any]:
    argv, env, cwd = probe_invocation(site)
    try:
        result = runner(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                        timeout=timeout)
    except (OSError, subprocess.SubprocessError) as e:
        raise ControllerRuntimeError(f'protocol runtime probe could not run: {e}') from None
    if result.returncode != 0:
        tail = (result.stderr or '').strip().splitlines()[-3:]
        raise ControllerRuntimeError(f'protocol runtime probe exited {result.returncode}: ' + ' | '.join(tail))
    lines = [line[len(PROBE_MARKER):] for line in (result.stdout or '').splitlines() if line.startswith(PROBE_MARKER)]
    if len(lines) != 1:
        raise ControllerRuntimeError('protocol runtime probe printed no single result line')
    try:
        value = json.loads(lines[0])
    except ValueError as e:
        raise ControllerRuntimeError(f'protocol runtime probe printed invalid JSON: {e}') from None
    if not isinstance(value, dict) or set(value) != {'protocol_runtime', 'runtime_identity', 'python'}:
        raise ControllerRuntimeError('protocol runtime probe result has an unexpected shape')
    return value


def _check_target(path: Path) -> Path:
    if path.exists() or path.is_symlink():
        raise ControllerRuntimeError(f'{path} already exists; refusing to overwrite')
    parent = path.parent
    try:
        info = os.lstat(parent)
    except OSError as e:
        raise ControllerRuntimeError(f'output directory {parent}: {e.strerror or e}') from None
    if not stat.S_ISDIR(info.st_mode):
        raise ControllerRuntimeError(f'output directory {parent} must be a directory, not a symlink')
    if info.st_mode & stat.S_IWOTH:
        raise ControllerRuntimeError(f'output directory {parent} is world-writable')
    return path


def _write_new(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0), 0o644)
    try:
        os.fchmod(fd, 0o644)
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)


def read_setup(output) -> dict[str, Any]:
    path = Path(output) / 'setup.json'
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_SETUP_BYTES:
            raise ControllerRuntimeError(f'{path} must be a regular file of at most {MAX_SETUP_BYTES} bytes')
        setup = json.loads(path.read_bytes())
    except (OSError, ValueError) as e:
        raise ControllerRuntimeError(f'cannot read {path}: {e}') from None
    if not isinstance(setup, dict):
        raise ControllerRuntimeError(f'{path} is not a JSON object')
    return setup


def assemble(setup: dict[str, Any], probe: dict[str, Any]) -> bytes:
    """The runtime JSON bytes, in the scene's own formatting (indent 2, sorted keys, newline)."""
    if (setup.get('fault') or {}).get('scenario') != 'normal':
        raise ControllerRuntimeError(f'setup.json is not from the normal scene: {setup.get("fault")}')
    identity, version, python = setup.get('runtime_identity'), setup.get('isaac_version'), setup.get('python_version')
    if not isinstance(identity, dict) or not isinstance(version, list) or not isinstance(python, str) or not python.split():
        raise ControllerRuntimeError('setup.json lacks runtime_identity, isaac_version or python_version')
    if probe['runtime_identity'] != identity:
        raise ControllerRuntimeError('the probe ran under a different runtime identity than the controller')
    if probe['python'] != python.split()[0]:
        raise ControllerRuntimeError('the probe ran under a different Python than the controller')
    document = {'runtime_image': identity.get('image_id'), 'isaac_version': version, 'python': python.split()[0],
                'protocol_runtime': probe['protocol_runtime'], 'runtime_identity': identity}
    try:
        check_runtime_metadata(document)
    except ManifestError as e:
        raise ControllerRuntimeError(str(e)) from None
    return json_bytes(document)


def write_runtime_json(site, boundaries, target, *, probe: Callable[[Any], dict[str, Any]] | None = None,
                       echo=print) -> dict[str, Any]:
    """Write ``target`` from the normal controller's setup.json and the no-app probe."""
    from . import services as S
    probe = probe or run_probe
    target = _check_target(Path(target))
    status = S.controller_status(site, boundaries)
    started = False
    if status['up']:
        if status.get('scenario') != 'normal':
            raise ControllerRuntimeError(f'the running controller is in the {status.get("scenario")!r} scene; '
                                         'run `services down` or `services up --controller-scenario normal`')
        rec = status
        echo(f'controller   reusing {status["detail"]}')
    else:
        running = boundaries['controller'].running()
        if running:
            raise ControllerRuntimeError(f'a controller not started by the services is running: {running}')
        rec = S.start_controller(site, boundaries, 'normal')
        started = True
        echo(f'controller   started pid {rec["pid"]}')
    try:
        data = assemble(read_setup(rec['output']), probe(site))
        _check_target(target)
        try:
            _write_new(target, data)
        except FileExistsError:
            raise ControllerRuntimeError(f'{target} already exists; refusing to overwrite') from None
    finally:
        if started:
            echo(f'controller   {S.stop_controller(site, boundaries)}')
    return {'path': str(target), 'sha256': hashlib.sha256(data).hexdigest(),
            'controller': 'started and stopped' if started else 'reused'}

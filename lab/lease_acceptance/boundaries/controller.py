"""The protected PRC controller and its Isaac Sim scene on the workstation.

The controller is the published scene's ROS 2 server
(``tools/run_ros2_native.sh server``), started with one fault scenario per
process: ``normal``, ``obstructed``, ``missed_grasp`` or ``incomplete``. It
signs reports with the evidence key and verifies TA commands against the
authority key. Its output directory keeps the original signed bytes.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import time
from pathlib import Path

from . import Check

SCENARIOS = ('normal', 'obstructed', 'missed_grasp', 'incomplete')
SERVER_PATTERN = 'tools.ros2_server'
READY_LINE = 'PRC_ROS_READY /prc/controller/exchange'
# The three generated controller files and their workstation pins. The policy
# and the deployment manifest are the same bytes on the Jetson.
CONTROLLER_FILES = (('lease_policy', 'lease_policy_sha256', 'jetson.coordinator.policy_sha256'),
                    ('prc_manifest', 'prc_manifest_sha256', 'jetson.coordinator.prc_manifest_sha256'),
                    ('runtime_json', 'runtime_json_sha256', None))
MAX_CONTROLLER_FILE_BYTES = 1024 * 1024
_HEX64 = re.compile(r'[0-9a-f]{64}')


def read_controller_file(path) -> bytes:
    """A regular, non-symlink file of at most 1 MiB, read through one descriptor."""
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f'{path} is not a regular file')
        if info.st_size > MAX_CONTROLLER_FILE_BYTES:
            raise ValueError(f'{path} is larger than {MAX_CONTROLLER_FILE_BYTES} bytes')
        data = os.read(fd, MAX_CONTROLLER_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_CONTROLLER_FILE_BYTES:
        raise ValueError(f'{path} is larger than {MAX_CONTROLLER_FILE_BYTES} bytes')
    return data


def kit_python(isaac_python) -> Path:
    """The Kit interpreter behind Isaac's python.sh, as the controller records it."""
    return Path(os.path.realpath(os.path.dirname(str(isaac_python)))) / 'kit/python/bin/python3'


def controller_file_checks(site) -> list[Check]:
    """Fail-early checks of the generated controller files, before any service or lease.

    Reads only public files (policy, deployment manifest, runtime JSON, the two
    public DERs, the workstation DDS profile); never the evidence private key,
    and never imports the pinned scene."""
    from runtime.prc import deployment_manifest as D

    out: list[Check] = []

    def add(name, ok, detail, **data):
        out.append(Check('controller', name, bool(ok), detail, data=data))

    raw: dict[str, bytes] = {}
    for key, pin_key, _ in CONTROLLER_FILES:
        path, pin = site.get(f'controller.{key}'), site.get(f'controller.{pin_key}')
        if not path or not pin:
            add(f'file {key}', False, f'controller.{key} and controller.{pin_key} must be set'
                + (' (generate it with `lease-acceptance controller-runtime --write PATH`)' if key == 'runtime_json' else ''))
            continue
        if type(pin) is not str or not _HEX64.fullmatch(pin):
            add(f'file {key}', False, f'controller.{pin_key} must be 64 lowercase hex digits')
            continue
        try:
            data = read_controller_file(path)
        except (OSError, ValueError) as e:
            add(f'file {key}', False, f'{path}: {getattr(e, "strerror", None) or e}')
            continue
        actual = hashlib.sha256(data).hexdigest()
        if actual != pin:
            add(f'file {key}', False, f'{path} has SHA-256 {actual[:16]}…, controller.{pin_key} is {pin[:16]}…')
            continue
        raw[key] = data
        add(f'file {key}', True, f'{path} matches controller.{pin_key}')
    for key, pin_key, remote in CONTROLLER_FILES:
        if remote:
            local, other = site.get(f'controller.{pin_key}'), site.get(remote)
            add(f'pin {key} jetson', bool(local) and local == other,
                f'controller.{pin_key} equals {remote}' if local and local == other
                else f'controller.{pin_key} and {remote} differ: the Jetson must use the same bytes')

    def dependent(name, needs, fn):
        missing = [k for k in needs if k not in raw]
        if missing:
            add(name, False, 'not checked: ' + ', '.join(f'file {k}' for k in missing) + ' failed')
            return
        try:
            add(name, True, fn())
        except (OSError, ValueError, KeyError, TypeError) as e:
            add(name, False, str(e))

    def policy():
        document = D.parse_json(raw['lease_policy'], 'lease policy')
        if set(document) != D.POLICY_KEYS:
            raise ValueError('lease policy must have exactly descriptor_cbor_hex and policy_fingerprint_sha256')
        fingerprint = document['policy_fingerprint_sha256']
        expected = site.get('controller.policy_fingerprint')
        if fingerprint != expected:
            raise ValueError(f'lease policy fingerprint {str(fingerprint)[:16]}… differs from controller.policy_fingerprint')
        text = document['descriptor_cbor_hex']
        if type(text) is not str or not re.fullmatch(r'(?:[0-9a-f]{2})+', text):
            raise ValueError('lease policy descriptor_cbor_hex must be lowercase hex')
        if hashlib.sha256(bytes.fromhex(text)).hexdigest() != fingerprint:
            raise ValueError('lease policy fingerprint does not match its descriptor')
        return f'descriptor fingerprint {fingerprint[:16]}… equals controller.policy_fingerprint'

    def runtime():
        document = D.parse_json(raw['runtime_json'], 'runtime JSON')
        identity = D.check_runtime_metadata(document)
        isaac = site.get('controller.isaac_python')
        if isaac:
            expected = kit_python(isaac)
            recorded = identity.get('python_executable')
            if type(recorded) is not str or (recorded != str(expected) and not (
                    Path(recorded).exists() and os.path.realpath(recorded) == os.path.realpath(expected))):
                raise ValueError(f'runtime JSON python_executable {recorded} is not {expected} '
                                 f'(controller.isaac_python)')
        return f'native Isaac {document["isaac_version"][0]}, Python {document["python"]}'

    def manifest():
        keys = Path(site.require('controller.key_dir'))
        profile = site.require('ros_link.workstation_dds_profile')
        document = D.verify_document(
            raw['prc_manifest'], authority=read_controller_file(keys / 'authority.der'),
            evidence=read_controller_file(keys / 'evidence.der'), policy_raw=raw['lease_policy'],
            workstation_profile=read_controller_file(profile), jetson_profile=None,
            remote_profile_sha256={'jetson': site.get('ros_link.jetson_dds_profile_sha256')},
            runtime_raw=raw['runtime_json'])
        ethernet = document['runtime']['physical_ethernet']
        for role in ('workstation', 'jetson'):
            for field in ('ipv4', 'interface'):
                configured = site.get(f'ros_link.{role}_{field}')
                if ethernet[role][field] != configured:
                    raise ValueError(f'manifest {role} {field} {ethernet[role][field]!r} differs from '
                                     f'ros_link.{role}_{field} {configured!r}')
        if document['runtime']['native_runtime_identity'] is None:
            raise ValueError('manifest carries no native_runtime_identity')
        return 'public pins, DERs, DDS profiles, Ethernet and runtime identity match'

    dependent('lease policy', ('lease_policy',), policy)
    dependent('runtime json', ('runtime_json',), runtime)
    dependent('prc manifest', ('prc_manifest', 'lease_policy', 'runtime_json'), manifest)
    return out


_DEPLOYED_FILES = r"""
import hashlib, json, os, stat, sys
request = json.load(sys.stdin)
if not stat.S_ISDIR(os.lstat(request['scene']).st_mode):
    raise ValueError('coordinator scene must be a non-symlink directory')
hashes = {}
for key, path in request['files'].items():
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError('must be a regular file')
            limit = request['max_bytes']
            raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise ValueError('file exceeds size limit')
            hashes[key] = hashlib.sha256(raw).hexdigest()
    except (OSError, ValueError) as exc:
        raise ValueError(f'{key}: {exc}') from None
print(json.dumps(hashes))
"""


# Run inside a running coordinator container (``docker exec -i``) with its own
# interpreter: hashes the policy, manifest and DDS profile at their mounted
# paths. A bind-mounted file atomically replaced on the host keeps the old
# inode inside the container, so host-side bytes alone do not prove what the
# running coordinator reads.
_CONTAINER_FILES = r"""
import hashlib, json, os, stat, sys
request = json.load(sys.stdin)
hashes = {}
for key, path in request['files'].items():
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError('must be a regular file')
            limit = request['max_bytes']
            raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise ValueError('file exceeds size limit')
            hashes[key] = hashlib.sha256(raw).hexdigest()
    except (OSError, ValueError) as exc:
        raise ValueError(f'{key}: {exc}') from None
print(json.dumps(hashes))
"""
# The coordinator image's interpreter (the launcher's entrypoint).
CONTAINER_PYTHON = '/opt/prc/bin/python'


def deployed_controller_checks(site, boundaries, *, coordinator_name=None) -> list[Check]:
    """Read-only checks of the deployed controller inputs and coordinator image."""
    jetson = boundaries.get('jetson')
    if jetson is None:
        return []
    from runtime.cell.installer import jetson_package_coordinator as launcher
    from runtime.prc import deployment_manifest as D

    def remote(argv, **kwargs):
        result = jetson.run(argv, timeout=30, **kwargs)
        if not result.ok:
            raise ValueError((result.stderr or result.stdout or 'remote check failed').strip()[-500:])
        return result.stdout

    try:
        policy = site.require('controller.lease_policy_sha256')
        manifest_pin = site.require('controller.prc_manifest_sha256')
        dds = site.require('ros_link.jetson_dds_profile_sha256')
        raw = read_controller_file(site.require('controller.prc_manifest'))
        if hashlib.sha256(raw).hexdigest() != manifest_pin:
            raise ValueError('workstation PRC manifest differs from its SHA-256 pin')
        document = D.parse_json(raw, 'PRC manifest')
        runtime = document['runtime']
        if (policy != site.require('jetson.coordinator.policy_sha256')
                or policy != document['deployment_provenance']['lease_policy_sha256']
                or manifest_pin != site.require('jetson.coordinator.prc_manifest_sha256')
                or dds != runtime['dds_profile_sha256']['jetson']):
            raise ValueError('Jetson controller file pins differ from the workstation or manifest pins')
        image, platform = launcher.check_image_config({
            'image_id': site.require('jetson.coordinator.image_id'),
            'image_platform': site.require('jetson.coordinator.image_platform'),
        })
        if (runtime['normal_world_images']['jetson'], runtime['normal_world_image_platforms']['jetson']) != (image, platform):
            raise ValueError('Jetson coordinator image ID or platform differs from the PRC manifest')
        pins = {'policy': policy, 'prc_manifest': manifest_pin, 'DDS profile': dds}
        request = {'scene': site.require('jetson.coordinator.scene'), 'max_bytes': MAX_CONTROLLER_FILE_BYTES,
                   'files': {'policy': site.require('jetson.coordinator.policy'),
                             'prc_manifest': site.require('jetson.coordinator.prc_manifest'),
                             'DDS profile': site.require('ros_link.jetson_dds_profile')}}
        hashes = json.loads(remote(['python3', '-c', _DEPLOYED_FILES], input=json.dumps(request)))
        for key, pin in pins.items():
            if hashes.get(key) != pin:
                raise ValueError(f'deployed Jetson {key} SHA-256 differs from its pin')
        docker = [str(Path(site.require('jetson.release_dir')) / 'toolchain/bin/docker'),
                  '--host', f'unix://{site.require("jetson.docker_socket")}']
        inspected = remote([*docker, 'image', 'inspect', image, '--format', launcher.INSPECT_FORMAT])
        launcher.check_image(inspected, image, platform)
        if coordinator_name:
            container = boundaries['coordinator'].container(coordinator_name)
            if container:
                active_image = remote([*docker, 'container', 'inspect', '--format', '{{.Image}}', container])
                if active_image.strip() != image:
                    raise ValueError('running coordinator image ID differs from the pinned image')
                # The bytes the running coordinator actually sees at its mounted paths.
                inside = json.loads(remote([*docker, 'exec', '-i', container, CONTAINER_PYTHON, '-I', '-c',
                                            _CONTAINER_FILES], input=json.dumps(request)))
                for key, pin in pins.items():
                    if inside.get(key) != pin:
                        raise ValueError(f'running coordinator {key} SHA-256 inside its container differs from '
                                         'its pin; refusing to reuse it (run `services down` first)')
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError) as e:
        return [Check('jetson', 'deployed controller inputs', False, str(e))]
    return [Check('jetson', 'deployed controller inputs', True, 'policy, manifest, DDS profile, scene and image match')]


class ControllerError(RuntimeError):
    pass


class Controller:
    def __init__(self, site, shell):
        self.site = site
        self.shell = shell
        self.scene = Path(site.require('controller.scene_checkout'))
        self.scene_commit = site.require('controller.scene_commit')
        self.isaac_python = site.get('controller.isaac_python')
        self.ros_prefix = site.get('controller.prc_ros_prefix')
        self.python_path = site.get('controller.python_path')
        self.keys = Path(site.require('controller.key_dir'))
        self.profile = site.get('ros_link.workstation_dds_profile')
        self.domain = site.get('ros_link.ros_domain_id')
        self.ready_timeout = float(site.get('controller.ready_timeout_seconds', 180))

    def running(self) -> list[str]:
        r = self.shell.run(['pgrep', '-af', SERVER_PATTERN], timeout=5)
        return [line for line in r.stdout.splitlines() if SERVER_PATTERN in line and 'pgrep' not in line]

    def checks(self) -> list[Check]:
        out = []
        r = self.shell.run(['git', '-C', str(self.scene), 'rev-parse', 'HEAD'], timeout=10)
        head = r.stdout.strip()
        out.append(Check('controller', 'scene commit', head == self.scene_commit,
                         f'{self.scene} at {head[:12] or "?"} (expected {self.scene_commit[:12]})'))
        r = self.shell.run(['git', '-C', str(self.scene), 'status', '--porcelain'], timeout=10)
        out.append(Check('controller', 'scene clean', r.ok and not r.stdout.strip(), str(self.scene)))
        for label, path in (('Isaac Python', self.isaac_python), ('prc_interfaces', self.ros_prefix)):
            if path:
                out.append(Check('controller', label, Path(path).exists(), str(path)))
        for name in ('authority.der', 'evidence.der', 'evidence.pem'):
            p = self.keys / name
            out.append(Check('controller', f'key {name}', p.is_file(), str(p)))
        out.extend(controller_file_checks(self.site))
        procs = self.running()
        out.append(Check('controller', 'server process', True,
                         f'{len(procs)} running' + (f': {procs[0][:100]}' if procs else ' (started per run)'),
                         data={'running': procs}))
        return out

    # -- used by steps (LOCAL tier: starting a simulation moves nothing until the TA signs a command)
    def start(self, scenario: str, output_parent: Path, run_name: str) -> dict:
        if scenario not in SCENARIOS:
            raise ControllerError(f'unknown controller scenario {scenario!r}')
        if self.running():
            raise ControllerError('a controller server is already running; stop it first')
        output_parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if (output_parent / run_name).exists():
            raise ControllerError(f'{output_parent / run_name} already exists')
        env = {**{k: v for k, v in os.environ.items() if k not in ('SSHPASS', 'JETSON_SSH_PASSWORD')}, 'ISAAC_PYTHON': str(self.isaac_python), 'PRC_ROS_PREFIX': str(self.ros_prefix),
               'FASTRTPS_DEFAULT_PROFILES_FILE': str(self.profile), 'ROS_DOMAIN_ID': str(self.domain),
               'ACCEPT_EULA': 'Y', 'OMNI_KIT_ACCEPT_EULA': 'YES', 'PRIVACY_CONSENT': 'N'}
        if self.python_path:
            env['PYTHONPATH'] = str(self.python_path)
        log = open(output_parent / f'{run_name}.log', 'ab')
        proc = subprocess.Popen(['bash', str(self.scene / 'tools/run_ros2_native.sh'), 'server',
                                 str(self.keys), str(output_parent), run_name, scenario],
                                stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                env=env, start_new_session=True)
        out_dir = output_parent / run_name
        log_path = Path(log.name)
        deadline = time.monotonic() + self.ready_timeout
        # The server prints this once its ROS 2 service is advertised; the
        # coordinator waits only 15 s for that service when it starts.
        while READY_LINE not in log_path.read_text(errors='replace'):
            if proc.poll() is not None:
                raise ControllerError(f'controller exited with {proc.returncode}; see {log.name}')
            if time.monotonic() > deadline:
                self.stop(proc.pid)
                raise ControllerError(f'controller not ready after {self.ready_timeout}s; see {log.name}')
            time.sleep(1)
        return {'pid': proc.pid, 'scenario': scenario, 'output': str(out_dir), 'log': log.name}

    def stop(self, pid: int, timeout: float = 30) -> bool:
        """SIGINT to the server's process group; SIGTERM if it is still there after ``timeout``.
        Returns True when it stopped on SIGINT."""
        try:
            os.killpg(pid, signal.SIGINT)
        except ProcessLookupError:
            return True
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                os.waitpid(pid, os.WNOHANG)  # reap it if this process started it
            except ChildProcessError:
                pass
            try:
                os.killpg(pid, 0)
            except ProcessLookupError:
                return True
            time.sleep(0.5)
        os.killpg(pid, signal.SIGTERM)
        return False

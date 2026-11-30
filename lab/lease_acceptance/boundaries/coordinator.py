"""The cell coordinator on the Jetson: a TLS server that holds the TEE session
for one lease and talks to the customer's live session.

It runs in the scoped PRC container on the Jetson's own Docker daemon,
started by the checkout's launcher ``runtime/cell/installer/jetson_package_coordinator.py``.
The launcher checks every pin itself (release, tools, helpers, policy, DDS
profile, TEE device, image) and ``exec``s ``docker run --rm``. This boundary:

* writes a per-instance ``lease_coordinator_config/v8`` whose PXE queue, PRC
  archive, withhold observer and event log are in the instance's ``state/``
  directory (the only per-instance path the container can write; the staged
  launcher and configuration beside it stay out of the container). Receipts,
  activations and the control socket are the cell's shared directories
  (``site.cell_paths``), the image ID/platform and the role UID/GID are the
  site's, and the release is pinned by both manifest hashes;
* stages the launcher and checks its hash;
* starts it in its own session (``setsid``), detached from SSH, and waits until
  the TLS port listens;
* stops it with one SIGINT to its container, then confirms the TEE is free.
"""
from __future__ import annotations

import hashlib
import json
import shlex
import time
from pathlib import Path

LAUNCHER = 'runtime/cell/installer/jetson_package_coordinator.py'
CONFIG_SCHEMA = 'lease_coordinator_config/v8'  # the launcher's own schema name
# The channel initializer opens a Unix socket at <tmp_dir>/native-pxe-relay.XXXXXXXX/node.sock;
# a socket path may hold at most 107 bytes.
RELAY_SOCKET_SUFFIX = len('/native-pxe-relay.XXXXXXXX/node.sock')
MAX_SOCKET_PATH = 107


class CoordinatorError(RuntimeError):
    pass


class Coordinator:
    def __init__(self, site, jetson, tee):
        self.site = site
        self.jetson = jetson
        self.tee = tee
        self.repo = Path(site.repository)
        self.release = site.require('jetson.release_dir')
        self.run_root = site.get('jetson.root') or site.get('jetson.run_dir')
        self.port = int(site.require('jetson.coordinator_tls_port'))
        self.ready_timeout = float(site.get('jetson.coordinator.ready_timeout_seconds', 120))

    def _docker(self) -> str:
        q = shlex.quote
        return f'DOCKER_HOST=unix://{q(self.site.require("jetson.docker_socket"))} {q(self.release)}/toolchain/bin/docker'

    def paths(self) -> dict:
        from ..site import cell_paths
        return cell_paths(self.site)

    def directory(self, name: str) -> str:
        from ..site import coordinator_instance
        return coordinator_instance(self.site, name)

    def state_dir(self, name: str) -> str:
        """The instance's writable state (mounted read-write; the launcher is not in it)."""
        return f'{self.directory(name)}/state'

    def event_log(self, name: str) -> str:
        return f'{self.state_dir(name)}/coordinator-events.jsonl'

    def client_ids(self) -> tuple[int, int]:
        """The role UID/GID the coordinator container runs as (``site.role_ids``)."""
        from ..site import SiteError, role_ids
        try:
            return role_ids(self.site)
        except SiteError as e:
            raise CoordinatorError(str(e)) from None

    def config(self, name: str, *, withhold_response: bool = False) -> dict:
        """The launcher configuration. ``withhold_response`` (lab only, change
        request E4-1) adds a new observer directory, which makes the launcher run
        the coordinator under the release's ``lab_withhold_response`` wrapper."""
        from ..site import coordinator_image
        s, state, paths = self.site, self.state_dir(name), self.paths()
        lab = {'lab_withhold_observer': f'{state}/withhold-observer'} if withhold_response else {}
        uid, gid = self.client_ids()
        return {**lab,
            'schema_version': CONFIG_SCHEMA,
            'release': self.release,
            'release_source_manifest_sha256': s.require('jetson.release_source_manifest_sha256'),
            'release_dependency_manifest_sha256': s.require('jetson.release_dependency_manifest_sha256'),
            **dict(zip(('image_id', 'image_platform'), coordinator_image(s))),
            'client_uid': uid, 'client_gid': gid,
            'role_root': paths['root'],
            'scene': s.require('jetson.coordinator.scene'),
            'crs_dir': s.require('jetson.crs_dir'),
            'tls_cert': s.require('cell.coordinator_tls_cert'),
            'tls_key': s.require('jetson.coordinator.tls_key'),
            'policy': s.require('jetson.coordinator.policy'),
            'policy_sha256': s.require('jetson.coordinator.policy_sha256'),
            'prc_manifest': s.require('jetson.coordinator.prc_manifest'),
            'prc_manifest_sha256': s.require('jetson.coordinator.prc_manifest_sha256'),
            'dds_profile': s.require('ros_link.jetson_dds_profile'),
            'dds_profile_sha256': s.require('ros_link.jetson_dds_profile_sha256'),
            'work_root': paths['work_root'],
            'wallet_workdir': paths['wallet_state_dir'],
            # Shared with the cell actors (as in the first lease): a per-lease
            # directory here would make the relay socket path too long.
            'tmp_dir': paths['tmp_dir'],
            'state_dir': state,
            'receipt_dir': paths['receipt_dir'],
            'activation_dir': paths['activation_dir'],
            'control_socket': paths['control_socket'],
            'prc_archive': f'{state}/prc-archive',
            'pxe_queue': f'{state}/pxe_queue.jsonl',
            'policy_fingerprint': s.require('controller.policy_fingerprint'),
            'bind': s.require('ros_link.jetson_ipv4'),
            'port': self.port,
            'ros_domain': int(s.require('ros_link.ros_domain_id')),
            'node_url': s.require('chain.node_url'),
            'wallet_alias': s.require('cell.account.alias'),
            'docker_socket': s.require('jetson.docker_socket'),
            'libteec': s.require('jetson.coordinator.libteec'),
        }

    def prepare(self, name: str, out_dir: Path, *, withhold_response: bool = False) -> dict:
        """Create the coordinator instance directory ``name`` on the Jetson with
        the configuration and the launcher, and run the launcher's own
        validation (it starts nothing without ``--execute``). The provider
        manager activates each lease through the control socket."""
        q = shlex.quote
        d = self.directory(name)
        # A directory from an attempt that never started the coordinator is ours to replace.
        cfg = self.config(name, withhold_response=withhold_response)
        if len(cfg['tmp_dir']) + RELAY_SOCKET_SUFFIX > MAX_SOCKET_PATH:
            raise CoordinatorError(f'tmp_dir {cfg["tmp_dir"]} is too long for the relay socket path')
        r = self.jetson.run(f'set -e; umask 077; test ! -e {q(d)}/started; rm -rf {q(d)}; mkdir -p -m 700 {q(d)}; '
                            f'mkdir -m 700 {q(cfg["state_dir"])}; test -d {q(cfg["tmp_dir"])}', timeout=15)
        if not r.ok:
            raise CoordinatorError(f'cannot create {d} (a coordinator was already started there?): {r.stderr.strip()}')
        local_cfg = out_dir / 'coordinator-config.json'
        local_cfg.write_text(json.dumps(cfg, indent=2, sort_keys=True) + '\n')
        launcher = self.repo / LAUNCHER
        files = ((local_cfg, f'{d}/config.json'), (launcher, f'{d}/launcher.py'))
        for local, remote in files:
            c = self.jetson.copy_to(str(local), remote)
            if not c.ok:
                raise CoordinatorError(f'copy of {local.name} failed: {c.stderr.strip()}')
        listing = ''.join(f'{hashlib.sha256(Path(l).read_bytes()).hexdigest()}  {rem}\n' for l, rem in files)
        r = self.jetson.run(f'chmod 600 {" ".join(q(rem) for _, rem in files)} && sha256sum -c --quiet', input=listing,
                            timeout=15)
        if not r.ok:
            raise CoordinatorError(f'staged coordinator files arrived with different hashes: {r.stdout.strip()}')
        v = self.jetson.run(f'cd {q(d)} && env -u LD_PRELOAD -u LD_LIBRARY_PATH -u NODE_OPTIONS '
                            f'python3 -I -B launcher.py --config config.json', timeout=120)
        try:
            validated = json.loads(v.stdout)
        except ValueError:
            validated = {}
        if not v.ok or validated.get('status') != 'validated_not_started':
            raise CoordinatorError(f'launcher validation failed: {(v.stderr or v.stdout).strip()[:600]}')
        if validated.get('lab_withhold_observer') != cfg.get('lab_withhold_observer'):
            raise CoordinatorError(f'the launcher reports withhold observer {validated.get("lab_withhold_observer")!r}, '
                                   f'expected {cfg.get("lab_withhold_observer")!r}')
        if (validated.get('image_id'), validated.get('image_platform')) != (cfg['image_id'], cfg['image_platform']):
            raise CoordinatorError('the launcher validated a different image than the site selects')
        (out_dir / 'coordinator-argv.json').write_text(json.dumps(validated['argv'], indent=2) + '\n')
        (out_dir / 'coordinator-mounts.json').write_text(json.dumps(validated.get('mounts', []), indent=2) + '\n')
        return {'directory': d, 'event_log': self.event_log(name),
                'config_sha256': hashlib.sha256(local_cfg.read_bytes()).hexdigest(),
                'launcher_sha256': hashlib.sha256(launcher.read_bytes()).hexdigest()}

    def start(self, name: str, *, restart: bool = False, measure: bool = False) -> dict:
        """Start the coordinator detached from SSH and wait for its TLS port.

        A restart reuses the instance and its retained archive and configuration.
        """
        q = shlex.quote
        d = self.directory(name)
        if self.tee.holders():
            raise CoordinatorError(f'the TEE is held: {self.tee.holders()}')
        if self.tee.coordinator_listening():
            raise CoordinatorError(f'port {self.port} already has a listener')
        marker = 'test -e started' if restart else 'test ! -e started && date -u +%FT%TZ > started'
        redirect = '>>' if restart else '>'
        extra = f'LEASE_COORDINATOR_EVENT_LOG={q(self.event_log(name))} ' if measure else ''
        script = (f'cd {q(d)} && {marker} && '
                  f'(env -u LD_PRELOAD -u LD_LIBRARY_PATH -u NODE_OPTIONS {extra}setsid python3 -I -B launcher.py '
                  f'--config config.json --execute {redirect} coordinator.log 2>&1 < /dev/null & echo $! > launcher.pid)')
        r = self.jetson.run(script, timeout=20)
        if not r.ok:
            raise CoordinatorError(f'coordinator launch failed: {r.stderr.strip()}')
        deadline = time.monotonic() + self.ready_timeout
        while time.monotonic() < deadline:
            if self.tee.coordinator_listening():
                return {'directory': d, 'container': self.container(name), 'log': f'{d}/coordinator.log'}
            alive = self.jetson.run(f'kill -0 "$(cat {q(d)}/launcher.pid)"', timeout=10)
            if not alive.ok:
                raise CoordinatorError('the coordinator exited before listening: ' + self.log_tail(name))
            time.sleep(2)
        raise CoordinatorError(f'coordinator not listening after {self.ready_timeout}s: ' + self.log_tail(name))

    def log_tail(self, name: str, lines: int = 20) -> str:
        r = self.jetson.run(['tail', '-n', str(lines), f'{self.directory(name)}/coordinator.log'], timeout=10)
        return r.stdout.strip()[-1500:]

    def container(self, name: str) -> str | None:
        """The container whose command passes this instance's PRC archive.

        The archive (``--prc-archive <instance>/state/prc-archive``) is the one
        per-instance path in the container command. A coordinator-only restart
        reuses the same instance and archive. Receipts are in the shared
        provider directory and do not identify an instance."""
        r = self.jetson.run(f'{self._docker()} ps --no-trunc --format "{{{{.ID}}}} {{{{.Command}}}}"', timeout=20)
        if not r.ok:
            raise CoordinatorError(f'cannot list containers on the Jetson: {r.stderr.strip()[:200]}')
        mark = self.config(name)['prc_archive']
        found = []
        for line in r.stdout.splitlines():
            tokens = [t.strip('"') for t in line.split()]
            if any(a == '--prc-archive' and b == mark for a, b in zip(tokens[1:], tokens[2:])):
                found.append(tokens[0])
        if len(found) > 1:
            raise CoordinatorError(f'{len(found)} containers name {mark}')
        return found[0] if found else None

    def receipt_dir(self) -> str:
        """The coordinator's receipt store: the launcher's default provider
        directory (``site.cell_paths``), the same directory the provider manager reads."""
        return self.paths()['receipt_dir']

    def receipt_store(self, name: str, job_id: str) -> str:
        """The receipt file of ``job_id`` (``ReceiptStore.path_for``); one
        store serves every instance, so ``name`` does not change the path."""
        job = job_id.lower().removeprefix('0x')
        if len(job) != 64 or any(c not in '0123456789abcdef' for c in job):
            raise CoordinatorError(f'invalid job id {job_id!r}')
        return f'{self.receipt_dir()}/{job}.jsonl'

    def stop(self, name: str, timeout: float = 60) -> dict:
        """One SIGINT to this lease's container; ``docker stop`` only if it ignores it."""
        cid = self.container(name)
        escalated = False
        if cid:
            k = self.jetson.run(f'{self._docker()} kill --signal SIGINT {shlex.quote(cid)}', timeout=20)
            if not k.ok:
                raise CoordinatorError(f'docker kill failed: {k.stderr.strip()[:200]}')
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline and self.container(name):
                time.sleep(2)
            if self.container(name):
                escalated = True
                self.jetson.run(f'{self._docker()} stop -t 10 {shlex.quote(cid)}', timeout=40)
        still = self.container(name)
        if still:
            raise CoordinatorError(f'coordinator container {still} is still running')
        return {'container': cid, 'escalated': escalated, 'holders': self.tee.holders(),
                'listening': self.tee.coordinator_listening()}

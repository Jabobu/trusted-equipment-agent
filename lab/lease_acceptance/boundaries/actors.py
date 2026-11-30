"""Aztec actors for the two roles.

* customer: runs on the workstation inside the pinned native actor container
  (``aztec/scripts/run_native_actor.sh``), with its wallet under
  ``customer.role_root``.
* cell: runs on the Jetson from the installed release, with its wallet under
  ``jetson.root`` (role layout: harness work under ``data/lease-acceptance``,
  wallet under ``data/aztec``) or the legacy ``jetson.run_dir``, over SSH.

Both go through ``aztec/scripts/actor_runtime/run_actor.mjs``, which captures
every transaction durably before it is forwarded. The wrapper lives in the
Aztec source tree and the working files live in the role's own directory.
Only public results (the result record and transaction metadata) are copied
back into the run directory; private wallet state, keys and channel seeds stay
with the role.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import shlex
from pathlib import Path
from typing import Any, Mapping, Sequence

from runtime.cell.provider.actors import actor_command
from runtime.client.customer.lifecycle import (
    CUSTOMER_AUTHORIZE_ACTOR, canonical_customer_directory, validate_customer_actor_args,
)

from . import Check


ACTOR_FILES = ('run_actor.mjs', 'capture.mjs', 'guards.mjs', 'private_balance.mjs', 'cell_availability.mjs')
STORE_FAMILIES = ('pxe_data', 'wallet_data')


def store_problems(listing: Mapping[str, Sequence[str] | None], l1_chain_id, rollup: str | None) -> list[str]:
    """Problems with a role's wallet state: each store family must hold exactly
    one store, and it must belong to this chain (``<l1 chain id>-<rollup>-v<schema>``).

    A second store means the wallet was used against another chain or schema;
    an actor could then read stale private state. ``listing`` maps each family
    to its directory entries, or None when the family directory is missing.
    """
    problems = []
    for family in STORE_FAMILIES:
        names = listing.get(family)
        if names is None:
            problems.append(f'{family}-stores is missing')
            continue
        if len(names) != 1:
            problems.append(f'{family}-stores holds {len(names)} stores, expected exactly one: {sorted(names)}')
            continue
        parts = names[0].split('-')
        if len(parts) != 3 or (l1_chain_id is not None and parts[0] != str(l1_chain_id)) \
                or (rollup and parts[1].lower() != rollup.lower()) or not parts[2].startswith('v'):
            problems.append(f'{family} store {names[0]} does not belong to chain {l1_chain_id} rollup {rollup}')
    return problems


class ActorError(RuntimeError):
    """An actor did not finish cleanly.

    ``result`` is the actor's own result record when it wrote one. ``leftover``
    lists processes or containers that could not be confirmed stopped after a
    timeout; while any remain, the actor may still be sending.
    """
    def __init__(self, message: str, result: Mapping[str, Any] | None = None, *,
                 timed_out: bool = False, leftover: Sequence[str] = ()):
        super().__init__(message)
        self.result = dict(result or {})
        self.timed_out = timed_out
        self.leftover = list(leftover)


ACTOR_IMAGE = 'azteclabs/aztec:6.0.0@sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d'
# Keep harness secrets, loader overrides, and implicit mounts out of the actor environment.
SCRUBBED_ENV = ('LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'NODE_OPTIONS', 'NODE_PATH', 'AZTEC_FORCE_WASM',
                'SSHPASS', 'JETSON_SSH_PASSWORD', 'AZTEC_TSX_ACTION_DIR', 'AZTEC_VK_WHITELIST_PATH')


def actor_spec(*, actor: str, args: Sequence[str], capture_dir: str, transactions: int, result_out: str,
               account: Mapping[str, str] | None = None, anchor: Mapping[str, Any] | None = None,
               seed_capture: Mapping[str, str] | None = None, valid_seconds: int = 300) -> dict[str, Any]:
    return {'schema': 'lease_acceptance_actor/v1', 'actor': actor, 'args': list(args),
            'capture_dir': capture_dir, 'transactions': transactions, 'account': dict(account) if account else None,
            'anchor': dict(anchor) if anchor else None,
            'seed_capture': dict(seed_capture) if seed_capture else None,
            'valid_seconds': valid_seconds, 'result_out': result_out}


# Release files that may differ from the checkout. Each entry names the exact
# release copy, the commit whose copy it is, and the flags only the newer
# checkout version supports. A cell step that passes one of them refuses.
RELEASE_ACCEPTED_DIFFERENCES: dict[str, dict[str, Any]] = {}   # empty since the E5-1 release (0177db9)


_FORWARD = re.compile(r'^tx-\d+-forward-\d+\.json$')


class Actors:
    def __init__(self, site, shell, jetson):
        self.site = site
        self.shell = shell
        self.jetson = jetson
        self.repo = Path(site.repository)
        self.node_url = site.require('chain.node_url')
        self.customer_root = Path(site.require('customer.role_root'))
        self.cell_run_dir = site.get('jetson.root') or site.get('jetson.run_dir')
        self.release = site.get('jetson.release_dir')
        self.toolchain = site.get('workstation.toolchain', {}) or {}
        self._release_manifest: dict[str, str] | None = None
        self._measurement_env: dict[str, str] = {}

    def configure_measurement(self, *, scenario: str | None, run_id: str | None) -> None:
        if not scenario or not run_id:
            self._measurement_env = {}
            return
        # One owner-only record file per transaction attempt (aztec/scripts/lib/tx_measurement.ts).
        out = self.customer_root / 'lease-acceptance' / run_id / 'tx_measurements.d'
        self._measurement_env = {
            'TX_MEASUREMENT': '1',
            'TX_MEASUREMENT_SCENARIO_ID': scenario,
            'TX_MEASUREMENT_OUT': str(out),
            'TX_MEASUREMENT_PXE_HOST': 'customer',
        }

    # ------------------------------------------------------------ customer
    def _customer_env(self, run_id: str) -> dict[str, str]:
        t = self.toolchain
        env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
        env.update({
            'NATIVE_ACTOR_NODE': t['node'], 'NATIVE_NOIR_EXECUTE': t['noir_execute'], 'NATIVE_BB': t['bb'],
            'NATIVE_ACTOR_CRS_DIR': t['crs_dir'], 'CRS_PATH': t['crs_dir'],
            'AZTEC_TSX_WORKDIR': str(self.customer_root / 'aztec_runtime_state'),
            'AZTEC_TSX_EXTERNAL_ROOT': str(self.customer_root),
            'ANVIL_RPC_URL': self.site.require('chain.l1_url'),
            'AZTEC_FEE_PAYMENT_MODE': self.site.get('chain.fee_payment_mode', 'sponsored'),
            'RUN_ID': run_id, 'PATH': f'{Path(t["node"]).parent}:{env.get("PATH", "")}',
        })
        if self._measurement_env:
            env.update(self._measurement_env)
            env['TX_MEASUREMENT_ATTEMPT_ID'] = run_id
        return env

    # ------------------------------------------------- customer host python
    def python_env(self) -> dict[str, str]:
        """Environment for the customer's protocol Python on the workstation: the
        checkout on PYTHONPATH and nothing inherited that could change imports."""
        env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'PYTHONPATH': str(self.repo), 'PYTHONSAFEPATH': '1',
               'PYTHONNOUSERSITE': '1', 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONUNBUFFERED': '1', 'LANG': 'C.UTF-8',
               'HOME': os.environ.get('HOME', '/tmp')}
        if self._measurement_env:
            env.update(self._measurement_env)
        return env

    def python(self) -> str:
        return self.site.require('workstation.python')

    def run_customer_python(self, argv: Sequence[str], *, timeout: float = 300):
        """Run ``python argv`` as the customer on the workstation (protocol code
        from this checkout). Returns the shell Result."""
        return self.shell.run([self.python(), *argv], timeout=timeout, env=self.python_env(), cwd=str(self.repo))

    def start_customer_python(self, argv: Sequence[str], log: Path):
        """Start a long-running customer process (the live job session) in its own
        session. The caller owns the returned Popen."""
        import subprocess
        out = open(log, 'ab')
        return subprocess.Popen([self.python(), *argv], stdout=out, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, env=self.python_env(), cwd=str(self.repo),
                                start_new_session=True)

    def customer_workdir(self, run_id: str, step: str) -> Path:
        """A fresh directory per attempt; a retried step never reuses an earlier attempt's files."""
        base = self.customer_root / 'lease-acceptance' / run_id
        base.mkdir(parents=True, mode=0o700, exist_ok=True)
        n = 1
        while (base / f'{step}.{n}').exists():
            n += 1
        d = base / f'{step}.{n}'
        (d / 'capture').mkdir(parents=True, mode=0o700)
        os.chmod(d, 0o700)
        return d

    def outside_customer_mounts(self, args: Sequence[str]) -> list[str]:
        """Preflight customer arguments before staging an actor invocation."""
        bad, _ = validate_customer_actor_args(
            args, role_root=self.customer_root, aztec_dir=self.repo / 'aztec',
            allowed_external_comms_key=self.site.get('customer.comms_private_key'),
        )
        return bad

    def run_customer(self, spec: Mapping[str, Any], *, run_id: str, workdir: Path, timeout: float = 1800) -> dict:
        allowed_key = (self.site.get('customer.comms_private_key')
                       if spec.get('actor') == CUSTOMER_AUTHORIZE_ACTOR else None)
        bad, external_key_used = validate_customer_actor_args(
            spec['args'], role_root=self.customer_root, aztec_dir=self.repo / 'aztec',
            allowed_external_comms_key=allowed_key,
        )
        if bad:
            raise ActorError('customer actor arguments outside the container mounts: ' + ', '.join(bad), {'sent': []})
        if 'staged_outputs' in spec:
            raise ActorError('customer actor spec cannot override staged_outputs', {'sent': []})
        action_dir = None
        if external_key_used:
            action_dir = canonical_customer_directory(workdir, self.customer_root)
            if action_dir is None:
                raise ActorError('customer action directory must be canonical and inside the customer role root',
                                 {'sent': []})
        wrapper = self.repo / 'aztec/scripts/actor_runtime'
        # The wrapper and Aztec tree are mounted read-only. Stage the one
        # harness-owned customer actor under the customer's mounted role root.
        if spec.get('actor') == 'lab_customer:advance_l2_blocks.mjs':
            source = self.repo / 'lab/lease_acceptance/actors/advance_l2_blocks.mjs'
            staged = workdir / 'advance_l2_blocks.mjs'
            shutil.copyfile(source, staged)
            if hashlib.sha256(source.read_bytes()).digest() != hashlib.sha256(staged.read_bytes()).digest():
                raise ActorError('staged lab actor hash mismatch', {'sent': []})
            spec = {**spec, 'actor': os.path.relpath(staged, self.repo / 'aztec')}
        spec = {**spec, 'aztec_dir': str(self.repo / 'aztec')}
        spec_path = workdir / 'actor-spec.json'
        payload = json.dumps(spec, indent=2) + '\n'
        try:
            fd = os.open(spec_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w') as out:
                out.write(payload)
                out.flush()
                os.fsync(out.fileno())
        except OSError as exc:
            raise ActorError('cannot create staged customer actor spec', {'sent': []}) from exc
        # The container's proxy replaces the node URL argument with its loopback relay.
        argv = actor_command(aztec_dir=str(self.repo / 'aztec'), wrapper=str(wrapper),
                             spec_path=str(spec_path), node_url=self.node_url, container=True,
                             wallet_lock=(self.customer_root / 'aztec_runtime_state' / '.wallet.lock'
                                          if spec.get('account') is not None else None))
        # The actor budget starts after the container obtains its lock. Give the
        # wrapper its 300-second lock wait plus a 60-second startup margin.
        caller_timeout = timeout + 360 if spec.get('account') is not None else timeout
        env = self._customer_env(run_id)
        if action_dir is not None:
            env['AZTEC_TSX_ACTION_DIR'] = str(action_dir)
        if self._measurement_env:
            env = {**env, 'TX_MEASUREMENT_ATTEMPT_ID': f'{run_id}/{workdir.name}'}
        r = self.shell.run(argv, timeout=caller_timeout, env=env, cwd=str(self.repo / 'aztec'))
        (workdir / 'actor.log').write_text(r.stdout + r.stderr)
        leftover = self._stop_containers(str(spec_path), remote=False) if r.timed_out else []
        return self._result(Path(spec['result_out']).read_text() if Path(spec['result_out']).exists() else None, r,
                            leftover=leftover)

    # ---------------------------------------------------------------- cell
    def cell_paths(self) -> dict:
        """Jetson paths for this site's layout (``site.cell_paths``): actor containers
        mount ``actor_root`` (role layout: ``<jetson.root>/data/aztec``) and the action directory."""
        from ..site import cell_paths
        return cell_paths(self.site)

    def cell_workdir(self, run_id: str, step: str) -> str:
        base = f'{self.cell_paths()["harness_root"]}/{run_id}'
        r = self.jetson.run(f'set -e; mkdir -p -m 700 {shlex.quote(base)}; n=1; '
                            f'while [ -e {shlex.quote(base)}/{shlex.quote(step)}.$n ]; do n=$((n+1)); done; '
                            f'd={shlex.quote(base)}/{shlex.quote(step)}.$n; mkdir -m 700 "$d" "$d/capture"; echo "$d"',
                            timeout=10)
        if not r.ok or not r.stdout.strip():
            raise ActorError(f'cannot create a work directory under {base} on the Jetson: {r.stderr.strip()}')
        return r.stdout.strip()

    def release_manifest(self) -> dict[str, str]:
        """``{path: sha256}`` from the installed release's source manifest, after checking its pin."""
        if self._release_manifest is None:
            path = f'{self.release}/.package/source-manifest.json'
            r = self.jetson.run(['cat', path], timeout=30)
            if not r.ok:
                raise ActorError(f'cannot read {path}: {r.stderr.strip()}')
            pin = self.site.get('jetson.release_source_manifest_sha256')
            if pin and hashlib.sha256(r.stdout.encode()).hexdigest() != pin:
                raise ActorError('installed release source manifest does not match jetson.release_source_manifest_sha256')
            self._release_manifest = {f['path']: f['sha256'] for f in json.loads(r.stdout)['files']}
        return self._release_manifest

    def release_matches_checkout(self, path: str, args: Sequence[str] = ()) -> str | None:
        """Problem text when the release's copy of ``path`` (repository-relative) is
        not the approved checkout's copy, or ``None`` when the cell may run it.

        A file listed in ``RELEASE_ACCEPTED_DIFFERENCES`` may differ when the
        release holds exactly the recorded earlier version, that version is the
        file at the recorded commit, and ``args`` use none of the flags the
        newer checkout version added.
        """
        manifest = self.release_manifest()
        if path not in manifest:
            return f'{path} is not in the installed release'
        local = self.repo / path
        if local.is_file() and hashlib.sha256(local.read_bytes()).hexdigest() == manifest[path]:
            return None
        accepted = RELEASE_ACCEPTED_DIFFERENCES.get(path)
        if not accepted or accepted['release_sha256'] != manifest[path]:
            return f'{path} in the installed release differs from this checkout; rebuild and install the release first'
        shown = self.shell.run(['git', '-C', str(self.repo), 'show', f'{accepted["commit"]}:{path}'], timeout=30)
        if not shown.ok or hashlib.sha256(shown.stdout.encode()).hexdigest() != accepted['release_sha256']:
            return f'{path}: the release copy is not the file at {accepted["commit"]} as recorded'
        used = sorted(set(args) & set(accepted['unavailable_flags']))
        if used:
            return (f'{path} in the installed release predates {", ".join(used)} '
                    f'({accepted["reason"]}); rebuild and install the release first')
        return None

    def cell_measurement_env(self, *, run_id: str, workdir: str, lease_id: str | None) -> dict[str, str]:
        """Measurement settings for a harness-direct cell actor (including ``dispute``),
        or {} when the run does not measure. Records go to the step's own work
        directory, where the run's collector reads them."""
        if not self._measurement_env:
            return {}
        return {'TX_MEASUREMENT': '1', 'TX_MEASUREMENT_OUT': f'{workdir}/tx_measurements.d',
                'TX_MEASUREMENT_SCENARIO_ID': self._measurement_env['TX_MEASUREMENT_SCENARIO_ID'],
                'TX_MEASUREMENT_LEASE_ID': lease_id or run_id, 'TX_MEASUREMENT_PXE_HOST': 'cell',
                'TX_MEASUREMENT_ATTEMPT_ID': f'{run_id}/{workdir.rstrip("/").rsplit("/", 1)[-1]}'}

    def run_cell(self, spec: Mapping[str, Any], *, run_id: str, workdir: str, timeout: float = 3600,
                 container: bool = True, lease_id: str | None = None) -> dict:
        """Run a cell actor on the Jetson.

        With ``container`` (the default, required for anything that opens the
        cell wallet) the actor runs in the isolated native actor container on
        the Jetson's scoped Docker daemon. Without it the actor runs as plain
        node from the release; that is only for steps that need the TEE device
        and do not open a wallet, such as the opening attestation.

        The remote script runs in its own session with its process group id in
        ``actor.pgid``, so a timeout can stop it on the Jetson (closing SSH
        alone would leave it running).
        """
        if not container and spec.get('account') is not None:
            raise ActorError('a cell wallet actor must run in the native actor container')
        for name in ACTOR_FILES:
            problem = self.release_matches_checkout(f'aztec/scripts/actor_runtime/{name}')
            if problem:
                raise ActorError(problem)
        az = f'{self.release}/aztec'
        wrapper = f'{az}/scripts/actor_runtime'
        spec = {**spec, 'aztec_dir': az}
        crs = self.site.require('jetson.crs_dir')
        q = shlex.quote
        measure = ''.join(f'{k}={q(v)} ' for k, v in
                          self.cell_measurement_env(run_id=run_id, workdir=workdir, lease_id=lease_id).items())
        common = (f'set -euo pipefail; umask 077; echo $$ > {q(workdir)}/actor.pgid; cat > {q(workdir)}/actor-spec.json; '
                  f'unset {" ".join(SCRUBBED_ENV)} DOCKER_CONTEXT; '
                  f'export PATH={q(self.release)}/toolchain/bin:/usr/bin:/bin RUN_ID={q(run_id)} {measure}CRS_PATH={q(crs)} '
                  f'AZTEC_FEE_PAYMENT_MODE={q(self.site.get("chain.fee_payment_mode", "sponsored"))} '
                  f'NATIVE_BB={q(az)}/node_modules/@aztec-foundation/bb.js/build/arm64-linux/bb; ')
        cell = self.cell_paths()
        if container:
            state = cell['wallet_state_dir']
            # The actor spec carries an account only when the step opens the wallet.
            wallet_lock = state + '/.wallet.lock' if spec.get('account') is not None else None
            command = shlex.join(actor_command(aztec_dir=az, wrapper=wrapper,
                                               spec_path=f'{workdir}/actor-spec.json', node_url=self.node_url,
                                               container=True, wallet_lock=wallet_lock))
            script = common + (
                f'export DOCKER_HOST=unix://{q(self.site.require("jetson.docker_socket"))} '
                f'NATIVE_ACTOR_NODE={q(self.release)}/toolchain/bin/node '
                f'NATIVE_NOIR_EXECUTE={q(self.release)}/toolchain/noir/noir-execute NATIVE_ACTOR_CRS_DIR={q(crs)} '
                f'AZTEC_TSX_EXTERNAL_ROOT={q(cell["actor_root"])} AZTEC_TSX_ACTION_DIR={q(workdir)} '
                f'AZTEC_TSX_WORKDIR={q(state)} '
                f'AZTEC_CIRCUIT_TARGET_DIR={q(az)}/circuit/target NATIVE_PXE_THREADS=1; '
                f'{command} '
                f'> {q(workdir)}/actor.log 2>&1')
        else:
            command = shlex.join(actor_command(aztec_dir=az, wrapper=wrapper,
                                               spec_path=f'{workdir}/actor-spec.json', node_url=self.node_url,
                                               container=False))
            script = common + (
                f'cd {q(cell["wallet_state_dir"])}; '
                f'{command} > {q(workdir)}/actor.log 2>&1')
        r = self.jetson.run(f'setsid -w bash -c {q(script)}', timeout=timeout, input=json.dumps(spec))
        leftover: list[str] = []
        if r.timed_out:
            leftover = self._stop_remote_group(workdir)
            if container:
                leftover += self._stop_containers(f'{workdir}/actor-spec.json', remote=True)
        out = self.jetson.run(['cat', spec['result_out']], timeout=15)
        return self._result(out.stdout if out.ok else None, r, leftover=leftover)

    def _stop_remote_group(self, workdir: str) -> list[str]:
        """Stop the actor's process group on the Jetson; return what is still alive."""
        pgid_file = shlex.quote(f'{workdir}/actor.pgid')
        r = self.jetson.run(f'g=$(cat {pgid_file} 2>/dev/null) || exit 0; [ -n "$g" ] || exit 0; '
                            f'kill -TERM -- -$g 2>/dev/null || exit 0; for i in $(seq 20); do '
                            f'kill -0 -- -$g 2>/dev/null || exit 0; sleep 0.5; done; kill -KILL -- -$g 2>/dev/null; sleep 1; '
                            f'kill -0 -- -$g 2>/dev/null && echo "process group $g still alive"; exit 0', timeout=40)
        if not r.ok:
            return [f'could not confirm the Jetson process group stopped: {r.stderr.strip()[:200]}']
        return [l for l in r.stdout.splitlines() if l.strip()]

    def _stop_containers(self, spec_path: str, *, remote: bool) -> list[str]:
        """Kill actor containers whose arguments name ``spec_path`` (unique per step attempt)."""
        find = ("for c in $(docker ps -q --no-trunc); do "
                "docker inspect --format '{{.Id}} {{json .Args}}' \"$c\"; done")
        def sh(cmd, timeout=30):
            if remote:
                prefix = (f'export PATH={shlex.quote(self.release)}/toolchain/bin:/usr/bin:/bin '
                          f'DOCKER_HOST=unix://{shlex.quote(self.site.require("jetson.docker_socket"))}; ')
                return self.jetson.run(prefix + cmd, timeout=timeout)
            return self.shell.run(['bash', '-c', cmd], timeout=timeout)
        r = sh(find)
        if not r.ok:
            return [f'could not list actor containers: {r.stderr.strip()[:200]}']
        ids = [l.split()[0] for l in r.stdout.splitlines() if spec_path in l]
        if not ids:
            return []
        sh('docker kill ' + ' '.join(ids))
        again = sh(find)
        alive = [l.split()[0] for l in again.stdout.splitlines() if spec_path in l] if again.ok else ids
        return [f'actor container {c[:12]} still running' for c in alive]

    def forwarded(self, role: str, workdir) -> list[str] | None:
        """Forward records in a step's capture directory: each one marks a transaction body
        that may have reached the node. None when the directory cannot be read."""
        if role == 'customer':
            d = Path(workdir) / 'capture'
            return sorted(p.name for p in d.iterdir() if _FORWARD.match(p.name)) if d.is_dir() else None
        r = self.jetson.run(['ls', '-1A', f'{workdir}/capture'], timeout=15)
        return sorted(n for n in r.stdout.split() if _FORWARD.match(n)) if r.ok else None

    def fetch_cell_public(self, workdir: str, local_dir: Path, names: Sequence[str]) -> list[Path]:
        """Copy named public files (never wallet state or keys) from a cell work directory."""
        got = []
        for name in names:
            if '/' in name or name.startswith('.'):
                raise ActorError(f'refusing to fetch {name!r}')
            dest = local_dir / name
            r = self.jetson.copy_from(f'{workdir}/{name}', str(dest))
            if not r.ok:
                raise ActorError(f'cannot fetch {name} from the Jetson: {r.stderr.strip()}')
            got.append(dest)
        return got

    @staticmethod
    def _result(raw: str | None, r, *, leftover: Sequence[str] = ()) -> dict:
        timed_out = bool(getattr(r, 'timed_out', False))
        if leftover:
            raise ActorError('actor timed out and could not be confirmed stopped: ' + '; '.join(leftover),
                             {'sent': None, 'returncode': r.returncode}, timed_out=True, leftover=leftover)
        if not raw:
            raise ActorError(f'actor produced no result (exit {r.returncode}): {r.stderr.strip()[-400:]}',
                             {'sent': None, 'returncode': r.returncode}, timed_out=timed_out)
        result = json.loads(raw)
        if not result.get('ok'):
            raise ActorError(f'actor failed: {str(result.get("error"))[:600]}', result, timed_out=timed_out)
        return result

    # --------------------------------------------------------------- doctor
    def release_checks(self) -> list[Check]:
        """The installed Jetson release is the pinned one, its aztec files are intact,
        and which of them differ from this checkout (cell actors run the release's copy)."""
        q = shlex.quote
        out = []
        r = self.jetson.run(f'cd {q(self.release)}/.package && sha256sum source-manifest.json dependency-manifest.json', timeout=30)
        got = {l.split()[1]: l.split()[0] for l in r.stdout.splitlines() if len(l.split()) == 2}
        for name, key in (('source-manifest.json', 'jetson.release_source_manifest_sha256'),
                          ('dependency-manifest.json', 'jetson.release_dependency_manifest_sha256')):
            pin = self.site.get(key)
            out.append(Check('actors', f'release {name.split("-")[0]} pin', bool(pin) and got.get(name) == pin,
                             f'{got.get(name, "unreadable")[:16]} (pin {str(pin)[:16]})'))
        try:
            manifest = self.release_manifest()
        except ActorError as e:
            out.append(Check('actors', 'release aztec files', False, str(e)))
            return out
        aztec = {p: h for p, h in manifest.items() if p.startswith('aztec/')}
        listing = ''.join(f'{h}  {p}\n' for p, h in sorted(aztec.items()))
        r = self.jetson.run(f'cd {q(self.release)} && sha256sum -c --quiet', timeout=120, input=listing)
        out.append(Check('actors', 'release aztec files', r.ok,
                         f'{len(aztec)} files match the release manifest' if r.ok else r.stdout.strip()[:300]))
        differ = sorted(p for p, h in aztec.items()
                        if not (self.repo / p).is_file() or hashlib.sha256((self.repo / p).read_bytes()).hexdigest() != h)
        recorded = [p for p in differ if RELEASE_ACCEPTED_DIFFERENCES.get(p, {}).get('release_sha256') == aztec[p]]
        other = [p for p in differ if p not in recorded]
        detail = 'aztec files identical' if not differ else (
            f'{len(differ)} differ, recorded in approvals. '
            + (f'Recorded earlier versions (refused only with the newer flags): {", ".join(recorded)}. ' if recorded else '')
            + (f'Unrecorded (a cell step running one refuses): {", ".join(other)}' if other else ''))
        out.append(Check('actors', 'release vs checkout', True, detail.strip(),
                         data={'differ': differ, 'recorded': recorded}, warning=bool(differ)))
        return out

    def checks(self) -> list[Check]:
        out = []
        t = self.toolchain
        for key in ('node', 'noir_execute', 'bb', 'crs_dir'):
            p = t.get(key)
            out.append(Check('actors', f'workstation {key}', bool(p) and Path(p).exists(), str(p)))
        if t.get('node'):
            r = self.shell.run([t['node'], '--version'], timeout=10)
            out.append(Check('actors', 'workstation node version', r.stdout.strip() == 'v24.15.0', r.stdout.strip()))
        chain_id, rollup = self.site.get('chain.l1_chain_id'), self.site.get('chain.rollup_address')
        state = self.customer_root / 'aztec_runtime_state'
        out.append(Check('actors', 'customer wallet state', state.is_dir(), str(state)))
        listing = {}
        for family in STORE_FAMILIES:
            d = state / 'aztec-wallet-data' / f'{family}-stores'
            listing[family] = sorted(p.name for p in d.iterdir()) if d.is_dir() else None
        problems = store_problems(listing, chain_id, rollup)
        out.append(Check('actors', 'customer single store', not problems, '; '.join(problems) or 'one store per family, this chain'))
        r = self.shell.run(['docker', 'image', 'inspect', '--format', '{{.Id}}',
                            ACTOR_IMAGE], timeout=15)
        out.append(Check('actors', 'native actor image', r.ok, r.stdout.strip()[:24] or r.stderr.strip()[:120]))
        if self.release:
            out.extend(self.release_checks())
            r = self.jetson.run(f'{shlex.quote(self.release)}/toolchain/bin/node --version', timeout=15)
            out.append(Check('actors', 'jetson node version', r.stdout.strip() == 'v24.15.0',
                             r.stdout.strip() or r.stderr.strip()[:120]))
            crs = self.site.get('jetson.crs_dir')
            if crs:
                r = self.jetson.run(['test', '-d', crs], timeout=10)
                out.append(Check('actors', 'jetson CRS', r.ok, crs))
            sock = self.site.get('jetson.docker_socket')
            if sock:
                r = self.jetson.run(f'PATH={shlex.quote(self.release)}/toolchain/bin:/usr/bin:/bin DOCKER_HOST=unix://{shlex.quote(sock)} '
                                    f'docker image inspect --format {{{{.Id}}}} '
                                    'azteclabs/aztec:6.0.0@sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d',
                                    timeout=20)
                out.append(Check('actors', 'jetson native actor image', r.ok,
                                 (r.stdout.strip()[:24] or r.stderr.strip()[:120]) + f' via {sock}'))
            if self.cell_run_dir:
                cell_state = self.cell_paths()['wallet_state_dir']
                r = self.jetson.run(['test', '-d', cell_state], timeout=10)
                out.append(Check('actors', 'cell wallet state', r.ok, cell_state))
                listing = {}
                for family in STORE_FAMILIES:
                    d = f'{cell_state}/aztec-wallet-data/{family}-stores'
                    r = self.jetson.run(f'test -d {shlex.quote(d)} && ls -1A {shlex.quote(d)}', timeout=10)
                    listing[family] = r.stdout.split() if r.ok else None
                problems = store_problems(listing, chain_id, rollup)
                out.append(Check('actors', 'cell single store', not problems, '; '.join(problems) or 'one store per family, this chain'))
        return out

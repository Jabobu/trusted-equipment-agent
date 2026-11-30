"""The provider's container actors get scoped mounts and see the release's compiled circuits.

These tests run an unmodified copy of ``aztec/scripts/run_native_actor.sh``
with the environment and command the provider's ``ActorRunner`` builds. Only
the external programs are replaced: ``docker`` records its arguments,
``node`` answers the launcher's version, pin and locality queries and holds
the relay socket, and ``uname -m`` reports x86_64 so the arm64 Node pin does
not apply to the fake Node. The recorded ``docker run`` arguments are then
resolved as the container would resolve them: the actor's
``circuitTargetPath(name)`` (``aztec/scripts/lib/circuit_paths.ts``) joins
``AZTEC_CIRCUIT_TARGET_DIR`` (default ``circuit/target``) and the name,
relative to the container workdir, and a path is visible only through a bind
mount. The launcher adds no mount for the circuit directory: it must already
lie in the mounted release or role run tree, and any other existing directory
is refused before ``docker`` runs.

The manager's terminal-release proof and its cosig proof pass no
``--circuit``, so they depend on this. Live run
normal_paid_lifecycle-20261113T201856Z failed with
``circuit not found: circuit/target/terminal_release.json``.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path, PurePosixPath

import pytest

from runtime.cell.provider.actors import ActorRunner, actor_command
from runtime.cell.provider.store import Store

REPO = Path(__file__).resolve().parents[3]
LAUNCHER = REPO / 'aztec/scripts/run_native_actor.sh'
CIRCUITS = ('terminal_release.json', 'receipt_base_cosig_receipt_only.json', 'accept_and_open.json')
TOOL = b'pinned native tool stand-in\n'

FAKE_NODE = r'''#!/bin/bash
set -euo pipefail
case "${1:-}" in
    --version) printf '%s\n' v24.15.0 ;;
    -p) sha256sum "$FAKE_TOOL" | cut -d' ' -f1 ;;
    -e) exec "$FAKE_REAL_NODE" "$@" ;;
    --input-type=module) printf 0 ;;
    */native_actor_host_relay.mjs)
        exec /usr/bin/python3 -c 'import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(1); time.sleep(120)' "$2" ;;
    *) printf 'unexpected fake node arguments: %s\n' "$*" >&2; exit 1 ;;
esac
'''


def _write_exec(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


@pytest.fixture(params=['release-' + 'a' * 64, 'stage-e-v6-' + 'a' * 64])
def lab(tmp_path, request):
    """A release tree with the real launcher, and a cell root with its store, under
    each supported release name (neutral and legacy)."""
    release = tmp_path / 'releases' / request.param
    az = release / 'aztec'
    (az / 'scripts/lib').mkdir(parents=True)
    shutil.copy2(LAUNCHER, az / 'scripts/run_native_actor.sh')
    (az / 'scripts/lib/native_actor_host_relay.mjs').write_text('// not run: the fake node holds the socket\n')
    (az / 'native-toolchain.json').write_text('{}\n')
    target = az / 'circuit/target'
    target.mkdir(parents=True)
    for name in CIRCUITS:
        (target / name).write_text('{"circuit": "%s"}\n' % name)
    bb = az / 'node_modules/@aztec-foundation/bb.js/build/arm64-linux/bb'
    bb.parent.mkdir(parents=True)
    bb.write_bytes(TOOL)
    noir = release / 'toolchain/noir/noir-execute'
    noir.parent.mkdir(parents=True)
    noir.write_bytes(TOOL)
    bin_dir = release / 'toolchain/bin'
    record = tmp_path / 'docker-args'
    _write_exec(bin_dir / 'node', FAKE_NODE)
    _write_exec(bin_dir / 'docker', '#!/bin/bash\nprintf "%%s\\0" "$@" > %s\n' % record)
    _write_exec(bin_dir / 'uname', '#!/bin/bash\nif [[ ${1:-} == -m ]]; then echo x86_64; else exec /bin/uname "$@"; fi\n')
    (tmp_path / 'crs').mkdir()
    cell = tmp_path / 'cell/data/aztec'
    (cell / 'work/aztec_runtime_state').mkdir(parents=True)
    store = Store(cell.parent / 'provider/store')
    (cell.parent.parent / 'keys').mkdir()
    yield {'tmp': tmp_path, 'release': release, 'az': az, 'target': target, 'cell': cell,
           'store': store, 'record': record}
    store.close()


def _runner(lab, release_dir=None):
    return ActorRunner(lab['store'], None, require_trusted_release=False, release_dir=release_dir or lab['release'], cell_run_dir=lab['cell'],
                       node_url='http://127.0.0.1:9', crs_dir=lab['tmp'] / 'crs',
                       docker_socket=lab['tmp'] / 'docker.sock')


def _launch(lab, runner, env_changes=None, *, spec_args=()):
    """Run the launcher exactly as ActorRunner.run does, minus the identity shim."""
    env = runner._environment('0x' + '21' * 32, 'container')
    env['FAKE_TOOL'] = str(lab['az'] / 'node_modules/@aztec-foundation/bb.js/build/arm64-linux/bb')
    env['FAKE_REAL_NODE'] = shutil.which('node') or '/usr/bin/node'
    env['TMPDIR'] = str(lab['tmp'])
    work = lab['store'].lease_dir('ab') / 'actors/example'
    work.mkdir(parents=True, exist_ok=True)
    env['AZTEC_TSX_ACTION_DIR'] = str(work)
    for key, value in (env_changes or {}).items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    az = runner.release / 'aztec'
    spec = work / 'actor-spec.json'
    spec.write_text(json.dumps({'schema': 'lease_acceptance_actor/v1', 'args': list(spec_args)}))
    command = actor_command(aztec_dir=az, wrapper=az / 'scripts/actor_runtime', spec_path=spec,
                            node_url=runner.node_url, container=True)
    lab['record'].unlink(missing_ok=True)
    result = subprocess.run(command, cwd=runner.wallet_state, env=env, capture_output=True, text=True, timeout=60)
    return result


def _docker_run(lab, printed=None):
    args = (printed if printed is not None else lab['record'].read_text()).split('\0')[:-1]
    if printed is not None:
        assert args.pop(0) == 'docker'
    assert args[:2] == ['run', '--rm']
    mounts, env, workdir = [], {}, None
    for flag, value in zip(args, args[1:]):
        if flag == '--mount':
            fields = dict(f.split('=', 1) if '=' in f else (f, True) for f in value.split(','))
            mounts.append((fields['src'], fields['dst'], fields.get('readonly', False)))
        elif flag == '--env':
            key, _, val = value.partition('=')
            env[key] = val if _ else None
        elif flag == '--workdir':
            workdir = value
    return mounts, env, workdir


def _container_file(mounts, env, workdir, name):
    """Host file the actor's circuitTargetPath(name) opens, or None if invisible."""
    directory = env.get('AZTEC_CIRCUIT_TARGET_DIR') or 'circuit/target'
    path = PurePosixPath(workdir) / directory / name
    path = PurePosixPath(os.path.normpath(str(path)))
    best = None
    for src, dst, _ in mounts:
        if path == PurePosixPath(dst) or PurePosixPath(dst) in path.parents:
            if best is None or len(dst) > len(best[1]):
                best = (src, dst)
    if best is None:
        return None
    host = Path(best[0]) / path.relative_to(best[1])
    return host if host.is_file() else None


def test_provider_proof_actors_see_the_release_circuits(lab):
    baseline = _mounts_before(lab)
    result = _launch(lab, _runner(lab))
    assert result.returncode == 0, result.stderr
    mounts, env, workdir = _docker_run(lab)
    # No mount is added for the circuit directory.
    assert _fixed_mounts(mounts) == baseline
    assert env['AZTEC_CIRCUIT_TARGET_DIR'] == str(lab['target'])
    for name in CIRCUITS:
        seen = _container_file(mounts, env, workdir, name)
        assert seen is not None, f'{name} is not visible in the actor container'
        assert seen.read_bytes() == (lab['target'] / name).read_bytes()


def test_provider_mounts_only_wallet_and_action_writable_with_individual_inputs(lab):
    lease = lab['store'].lease_dir('ab')
    work = lease / 'actors/example'
    keys = lab['cell'].parent.parent / 'keys'
    manifest, proof, private = lease / 'manifest.json', lease / 'proof.json', keys / 'cell-state.json'
    for path in (manifest, proof, private):
        path.write_text('{}')
    result = _launch(lab, _runner(lab), {'NATIVE_ACTOR_PRINT_ARGV': '1'},
                     spec_args=('--manifest', str(manifest), '--proof', str(proof), '--private-state', str(private)))
    assert result.returncode == 0, result.stderr
    assert not lab['record'].exists()
    mounts, _, _ = _docker_run(lab, printed=result.stdout)
    writable = {Path(src) for src, _, readonly in mounts if not readonly}
    assert writable == {lab['az'], lab['cell'], work,
                        Path(next(src for src, dst, _ in mounts if dst == '/run/native-pxe'))}
    for path in (manifest, proof, private):
        assert (str(path), str(path), True) in mounts


def test_symlinked_release_path_is_forwarded_canonically(lab):
    link = lab['tmp'] / 'current'
    link.symlink_to(lab['release'])
    result = _launch(lab, _runner(lab, release_dir=link))
    assert result.returncode == 0, result.stderr
    mounts, env, workdir = _docker_run(lab)
    assert env['AZTEC_CIRCUIT_TARGET_DIR'] == str(lab['target'])
    assert _container_file(mounts, env, workdir, 'terminal_release.json') is not None


def _fixed_mounts(mounts):
    """The mounts, without the per-launch relay directory."""
    return [m for m in mounts if m[1] != '/run/native-pxe']


def _mounts_before(lab):
    """The mounts the launcher adds when the variable is unset."""
    result = _launch(lab, _runner(lab), {'AZTEC_CIRCUIT_TARGET_DIR': None})
    assert result.returncode == 0, result.stderr
    return _fixed_mounts(_docker_run(lab)[0])


def test_circuit_directory_in_the_role_run_tree_is_forwarded_without_a_mount(lab):
    baseline = _mounts_before(lab)
    own = lab['cell'] / 'work/circuits'
    own.mkdir()
    (own / 'terminal_release.json').write_text('{"own": true}\n')
    result = _launch(lab, _runner(lab), {'AZTEC_CIRCUIT_TARGET_DIR': str(own)})
    assert result.returncode == 0, result.stderr
    mounts, env, workdir = _docker_run(lab)
    assert _fixed_mounts(mounts) == baseline
    assert env['AZTEC_CIRCUIT_TARGET_DIR'] == str(own)
    assert _container_file(mounts, env, workdir, 'terminal_release.json').read_bytes() == b'{"own": true}\n'


@pytest.mark.parametrize('where', ['outside', 'symlink_in_release', 'root', 'tmp'])
def test_circuit_directory_outside_the_mounted_trees_is_refused_before_docker(lab, where):
    other = lab['tmp'] / 'other-circuits'
    other.mkdir()
    (other / 'terminal_release.json').write_text('{"other": true}\n')
    if where == 'outside':
        value = str(other)
    elif where == 'symlink_in_release':
        # A release path that canonicalizes outside the release is not in the release.
        link = lab['az'] / 'circuit/linked'
        link.symlink_to(other)
        value = str(link)
    else:
        value = '/' if where == 'root' else '/tmp'
    result = _launch(lab, _runner(lab), {'AZTEC_CIRCUIT_TARGET_DIR': value})
    assert result.returncode != 0
    assert 'AZTEC_CIRCUIT_TARGET_DIR must be inside the actor source or role run tree' in result.stderr
    assert not lab['record'].exists()


def test_missing_circuit_directory_is_left_for_the_actor_to_report(lab):
    missing = str(lab['tmp'] / 'no-such-target')
    result = _launch(lab, _runner(lab), {'AZTEC_CIRCUIT_TARGET_DIR': missing})
    assert result.returncode == 0, result.stderr
    mounts, env, workdir = _docker_run(lab)
    assert env['AZTEC_CIRCUIT_TARGET_DIR'] == missing
    assert _container_file(mounts, env, workdir, 'terminal_release.json') is None


def test_circuit_path_that_is_a_file_is_refused_before_docker(lab):
    result = _launch(lab, _runner(lab),
                     {'AZTEC_CIRCUIT_TARGET_DIR': str(lab['target'] / 'terminal_release.json')})
    assert result.returncode != 0
    assert 'AZTEC_CIRCUIT_TARGET_DIR must be a directory' in result.stderr
    assert not lab['record'].exists()


def test_unset_variable_adds_nothing(lab):
    result = _launch(lab, _runner(lab), {'AZTEC_CIRCUIT_TARGET_DIR': None})
    assert result.returncode == 0, result.stderr
    mounts, env, workdir = _docker_run(lab)
    assert 'AZTEC_CIRCUIT_TARGET_DIR' not in env
    # This is the failure the live run hit: the default is relative to the wallet workdir.
    assert _container_file(mounts, env, workdir, 'terminal_release.json') is None

"""Publication under the neutral release name and audit of both supported names."""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from runtime.cell.installer import jetson_package_audit as audit_mod
from runtime.cell.installer import jetson_package_transaction as publish_mod

HERE = Path(__file__).resolve().parent
SOURCE_FILES = ('bin/tee_helper', 'bin/prc_lease_helper', 'coordinator/server.py', 'coordinator/prc_lease.py',
                'runtime/prc/setup.py', 'runtime/prc/transport.py', 'lab/measurement/event_log.py',
                'integration/prc/runtime_manifest.v6.json', 'aztec/scripts/run_native_actor.sh',
                'aztec/scripts/lib/native_witness.ts', 'aztec/scripts/lib/native_wallet.ts',
                'aztec/circuit/target/receipt_base_cosig_receipt_only.json', 'aztec/data/vk_whitelist.json')
DEPENDENCY_FILES = ('bin/node', 'bin/docker', 'noir/noir-execute', 'noir/nargo',
                    'source/aztec/node_modules/@aztec-foundation/ipc-runtime/build/arm64-linux/ipc_runtime_napi.node',
                    'source/aztec/node_modules/@aztec-foundation/bb.js/build/arm64-linux/bb',
                    'source/aztec/node_modules/@aztec-foundation/bb.js/build/arm64-linux/nodejs_module.node')


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def staged(tmp_path):
    src, dep = tmp_path / 'source', tmp_path / 'deps'
    rows, entries = [], []
    for rel in SOURCE_FILES:
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(rel.encode())
        rows.append({'path': rel, 'sha256': sha(rel.encode()), 'mode': 0o755 if rel.startswith('bin/') else 0o644})
    for rel in DEPENDENCY_FILES:
        p = dep / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(rel.encode())
        entries.append({'path': rel, 'type': 'file', 'sha256': sha(rel.encode()), 'mode': 0o755})
    sm, dm = tmp_path / 'source-manifest.json', tmp_path / 'dependency-manifest.json'
    sm.write_text(json.dumps({'schema_version': 'stage_e_public_source_manifest/v6', 'files': rows}))
    dm.write_text(json.dumps({'schema_version': 'stage_e_arm64_candidate_inventory/v6', 'entries': entries}))
    target = tmp_path / 'target'
    target.mkdir()
    yield {'src': src, 'dep': dep, 'sm': sm, 'dm': dm, 'target': target,
           'source_sha': sha(sm.read_bytes()), 'dependency_sha': sha(dm.read_bytes())}
    for dirpath, dirnames, _ in os.walk(target):
        for d in dirnames:
            os.chmod(os.path.join(dirpath, d), 0o755)


def publish(staged):
    argv = [sys.executable, '-I', '-B', str(HERE / 'jetson_package_transaction.py'),
            '--source-root', str(staged['src']), '--source-manifest', str(staged['sm']),
            '--source-sha256', staged['source_sha'], '--dependency-root', str(staged['dep']),
            '--dependency-manifest', str(staged['dm']), '--dependency-sha256', staged['dependency_sha'],
            '--target-root', str(staged['target'])]
    return subprocess.run(argv, capture_output=True, text=True)


def identity(staged):
    return sha((staged['source_sha'] + staged['dependency_sha']).encode())


def releases(staged):
    return staged['target'] / 'opt/manufacturing-cell/releases'


def me():
    return (os.getuid(), os.getgid())


def test_new_publications_use_the_neutral_name_and_markers(staged):
    r = publish(staged)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    dest = releases(staged) / ('release-' + identity(staged))
    assert out['release'] == str(dest) and out['identity'] == identity(staged)
    assert sorted(p.name for p in releases(staged).iterdir()) == [dest.name]   # marker and partial are gone
    assert publish_mod.release_paths(releases(staged), identity(staged))[:3] == (
        releases(staged) / '.release-publication-in-progress',
        releases(staged) / ('.release-' + identity(staged) + '.partial'), dest)


@pytest.mark.parametrize('existing', ['release-{id}', 'stage-e-v6-{id}', '.release-publication-in-progress',
                                      '.stage-e-v6-publication-in-progress', '.release-{id}.partial',
                                      '.stage-e-v6-{id}.partial'])
def test_an_identity_or_publication_of_either_name_is_never_published_over(staged, existing):
    releases(staged).mkdir(parents=True)
    (releases(staged) / existing.format(id=identity(staged))).mkdir()
    r = publish(staged)
    assert r.returncode == 1 and 'existing marker, partial, or release' in r.stderr


@pytest.mark.parametrize('prefix', ['release-', 'stage-e-v6-'])
def test_audit_accepts_each_exact_supported_name(staged, prefix):
    assert publish(staged).returncode == 0
    dest = releases(staged) / ('release-' + identity(staged))
    if prefix != 'release-':
        dest = dest.rename(releases(staged) / (prefix + identity(staged)))
    result = audit_mod.audit(dest, staged['source_sha'], staged['dependency_sha'], parent=releases(staged), owner=me())
    assert result['status'] == 'exact' and result['identity'] == identity(staged)


@pytest.mark.parametrize('name, why', [('release-' + '0' * 64, 'identity mismatch'),
                                       ('stage-e-v6-' + '0' * 64, 'identity mismatch'),
                                       ('release-{ID}', 'identity mismatch'), ('stage-e-v7-{id}', 'identity mismatch'),
                                       ('releases-{id}', 'identity mismatch')])
def test_audit_refuses_a_mismatched_or_malformed_name(staged, name, why):
    assert publish(staged).returncode == 0
    dest = releases(staged) / ('release-' + identity(staged))
    moved = dest.rename(releases(staged) / name.format(id=identity(staged), ID=identity(staged).upper()))
    with pytest.raises(ValueError, match=why):
        audit_mod.audit(moved, staged['source_sha'], staged['dependency_sha'], parent=releases(staged), owner=me())


def test_audit_refuses_wrong_owner_permissions_and_location(staged):
    assert publish(staged).returncode == 0
    dest = releases(staged) / ('release-' + identity(staged))
    args = (dest, staged['source_sha'], staged['dependency_sha'])
    with pytest.raises(ValueError, match='metadata mismatch'):
        audit_mod.audit(*args, parent=releases(staged))          # not root-owned
    with pytest.raises(ValueError, match='publication directory'):
        audit_mod.audit(*args, owner=me())                       # not in /opt/manufacturing-cell/releases
    releases(staged).chmod(0o777)
    try:
        with pytest.raises(ValueError, match='publication directory metadata'):
            audit_mod.audit(*args, parent=releases(staged), owner=me())
    finally:
        releases(staged).chmod(0o755)
    dest.chmod(0o755)
    with pytest.raises(ValueError, match='release root metadata'):
        audit_mod.audit(*args, parent=releases(staged), owner=me())
    dest.chmod(0o555)
    with pytest.raises(ValueError, match='invalid manifest pin'):
        audit_mod.audit(dest, 'X' * 64, staged['dependency_sha'], parent=releases(staged), owner=me())

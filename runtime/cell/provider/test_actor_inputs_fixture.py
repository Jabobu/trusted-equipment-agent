"""Produce provider actor calls for the cross-language validator test.

Invoked by the TypeScript test with a private temporary directory; no chain or
wallet is started. The normal provider and existing test doubles build inputs.
"""
import json
import shutil
import sys
from pathlib import Path

from protocol.opening.test_open_flow import evidence_hex
from runtime.cell.provider.open import open_leases
from runtime.cell.provider.opening import issue_packages
from runtime.cell.provider.settlement import watch
from runtime.cell.provider.store import Store
from runtime.cell.provider.test_open import setup as open_setup
from runtime.cell.provider.test_opening import context as opening_context
from runtime.cell.provider.test_settlement import LEASE, setup as settlement_setup


def build(root):
    opening_dir = root / 'opening'
    opening_dir.mkdir()
    opening_store = Store(opening_dir / 'store')
    opening, _ = opening_context(opening_dir, opening_store)
    package = opening.actors.package
    registration_path = Path(opening.config['opening_manifest'])
    registration = json.loads(registration_path.read_text())
    registration['deployed']['registry_address'] = package['registry_address']
    registration['registry'].update({name: package[name] for name in
        ('registered_cell_leaf', 'chain_context', 'admission_profile_commitment')})
    registration_path.write_text(json.dumps(registration))
    key = opening_dir / 'key.json'
    key.write_text(json.dumps({'private_key': '01' * 32}))
    opening.config['cell_comms_private_key'] = str(key)
    opening.config['tee_helper'] = str(opening_dir / 'absent-tee-helper')
    assert issue_packages(opening, current_block=1)[0]['status'] == 'issued'
    opening_call = opening.actors.calls[0][2]['args']
    opening_store.close()

    open_dir = root / 'open'
    open_dir.mkdir()
    fixture = open_setup.__wrapped__(open_dir)
    opened, *_ = next(fixture)
    opened.config['cell_address'] = '01' * 32
    assert open_leases(opened, current_block=10)[0]['status'] == 'opened'
    open_manifest = opened.store.lease_dir(LEASE) / 'manifest.open.json'
    calls = {'opening': opening_call}
    for name, opts in [('close', dict(terminal=True)),
                       ('zero', dict(work=False, terminal=True)),
                       ('dispute', dict(status=2)),
                       ('finalize', dict(status=2, settled=1)),
                       ('release', dict(terminal=True, status=2, settled=1))]:
        directory = root / name
        directory.mkdir()
        ctx, *_ = settlement_setup(directory, **opts)
        lease_dir = ctx.store.lease_dir(LEASE)
        shutil.copyfile(open_manifest, lease_dir / 'manifest.open.json')
        (lease_dir / 'opening_attestation_evidence.hex').write_text(evidence_hex())
        Path(ctx.config['private_state']).write_text(json.dumps({'schema_version': 'jetson_cell_private_state_v1'}))
        watch(ctx, current_block=1)
        if name == 'finalize':
            watch(ctx, current_block=10)
        calls[name] = {step: args for _, step, args, _ in ctx.actors.calls}
        ctx.store.close()
    next(fixture, None)
    return calls


if __name__ == '__main__':
    print(json.dumps(build(Path(sys.argv[1]))))


def test_provider_inputs_pass_real_actor_validators(tmp_path):
    import os
    import subprocess
    from pathlib import Path

    repo = Path(__file__).resolve().parents[3]
    data = tmp_path / 'calls.json'
    data.write_text(json.dumps(build(tmp_path)))
    result = subprocess.run(['node', '--import=tsx', 'tests/source/provider_actor_inputs.mts', str(data)],
                            cwd=repo / 'aztec', env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'},
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr

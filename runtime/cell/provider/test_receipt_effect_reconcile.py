"""A captured successful receipt and written effects survive an interrupted actor."""
import json
from pathlib import Path

import pytest

from runtime.cell.provider.actors import ActorRunner
from runtime.cell.provider.interfaces import ActorEffect
from runtime.cell.provider.store import Store, digest

TX = '0x' + 'ab' * 32
LEASE = '12' * 32


@pytest.mark.parametrize('step,actor,effect_names', [
    ('accept_open', 'apps/cell/distributed_cell_accept_open.ts', ('open.json',)),
    ('settlement_release', 'apps/cell/distributed_cell_terminal_release.ts', ('release.json', 'private.json')),
])
def test_receipt_effects_reconcile_after_interruption(tmp_path, monkeypatch, step, actor, effect_names):
    cell = tmp_path / 'cell'
    (cell / 'work/aztec_runtime_state').mkdir(parents=True)
    store = Store(cell / 'provider')
    class Chain:
        def transaction_status(self, tx):
            assert tx == TX
            return 'mined'
    runner = ActorRunner(store, Chain(), require_trusted_release=False, release_dir=tmp_path / 'release', cell_run_dir=cell,
                         node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker')
    monkeypatch.setattr(runner, '_stop_group', lambda *args: [])
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])
    try:
        lease_dir = store.lease_dir(LEASE)
        work = lease_dir / 'actors' / 'interrupted'
        (work / 'capture').mkdir(parents=True)
        effects = [ActorEffect(str(lease_dir / name)) for name in effect_names]
        fx = [{'path': e.path, 'check': e.check} for e in effects]
        args = ['--out', effects[0].path]
        account = {'alias': 'cell', 'address': 'cell'}
        value = digest({'actor': actor, 'args': args, 'route': 'container', 'transactions': 1,
                        'account': account, 'effects': fx, 'anchor': None})
        (work / 'actor-spec.json').write_text(json.dumps({'actor': actor, 'args': args,
                                                          'transactions': 1, 'account': account, 'anchor': None}))
        store.append(LEASE, action_id='interrupted', step='actor:' + step, kind='intent', input_digest=value,
                     evidence={'work': str(work), 'route': 'container', 'transactions': 1, 'effects': fx,
                               'effects_before': {e.path: None for e in effects}})
        # The send succeeded and the actor's receipt-derived writes completed.
        # A loss of the actor result leaves only the capture and effects.
        (work / 'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash': TX}))
        for effect in effects:
            Path(effect.path).write_text(json.dumps({'tx_hash': TX}))
        result = runner.run(LEASE, step, actor=actor, args=args, route='container', transactions=1,
                            account=account, effects=effects)
        assert result.status == 'done'
        assert result.sent == [TX]
        assert len(result.outputs) == len(effects)
        assert store.records(LEASE)[-1]['kind'] == 'result'
        assert len([r for r in store.records(LEASE) if r['kind'] == 'intent']) == 1
    finally:
        store.close()

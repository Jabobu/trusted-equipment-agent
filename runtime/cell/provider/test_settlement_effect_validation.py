"""A freshly launched actor cannot complete from an incomplete effect."""
import json
from pathlib import Path

import pytest

from runtime.cell.provider.actors import ActorRunner
from runtime.cell.provider.interfaces import ActorEffect
from runtime.cell.provider.store import Store

LEASE = 'ab' * 32
TX = '0x' + 'cd' * 32


@pytest.mark.parametrize('kind', ['paid', 'zero', 'dispute'])
@pytest.mark.parametrize('contents', ['{', '{}'])
def test_fresh_mined_actor_and_replay_reject_partial_output(tmp_path, monkeypatch, kind, contents):
    cell = tmp_path / 'cell'
    (cell / 'work/aztec_runtime_state').mkdir(parents=True)
    store = Store(cell / 'provider')
    class Chain:
        def transaction_status(self, tx):
            assert tx == TX
            return 'mined'
    runner = ActorRunner(store, Chain(), require_trusted_release=False, release_dir=tmp_path / 'release', cell_run_dir=cell,
                         node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker')
    monkeypatch.setattr(runner, '_stop_group', lambda *a: [])
    monkeypatch.setattr(runner, '_stop_containers', lambda *a: [])
    monkeypatch.setattr(runner, '_other_actors_gone', lambda *a: [])
    monkeypatch.setattr('runtime.cell.provider.paid_close_evidence.prepare_paid_close', lambda *a: None)
    root = store.lease_dir(LEASE)
    (root / 'settlement').mkdir()
    manifest = root / 'manifest.open.json'
    manifest.write_text('{}')
    proof = root / 'settlement/cosig-2.json'
    proof.write_text('{}')
    if kind == 'paid':
        step, actor = 'settlement_close_channel', 'apps/client/distributed_client_close_finalize.ts'
        output = root / 'settlement/close.json'
        args = ['--manifest', str(manifest), '--proof', str(proof), '--out', str(output), '--close-only']
    elif kind == 'zero':
        step, actor = 'settlement_zero_close', 'apps/client/distributed_client_zero_work_close.ts'
        output = root / 'settlement/close.json'
        args = ['--manifest', str(manifest), '--out', str(output)]
    else:
        step, actor = 'settlement_dispute_2', 'apps/cell/distributed_cell_dispute.ts'
        output = root / 'settlement/dispute-report.json'
        args = ['--manifest', str(manifest), '--proof', str(proof), '--report-out', str(output)]
    launched = []
    class Process:
        returncode = 1
        pid = 12345
        def __init__(self, command, **_kwargs):
            intent = next(r for r in store.records(LEASE) if r['step'] == 'actor:' + step and r['kind'] == 'intent')
            work = Path(intent['evidence']['work'])
            (work / 'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash': TX}))
            (work / 'result.json').write_text(json.dumps({'ok': False, 'sent': [TX]}))
            output.write_text(contents)
            launched.append(command)
        def wait(self, timeout=None): return self.returncode
    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen', Process)
    kwargs = {'actor': actor, 'args': args, 'route': 'container', 'transactions': 1,
              'account': {'alias': 'cell'}, 'effects': [ActorEffect(str(output))]}
    try:
        first = runner.run(LEASE, step, **kwargs)
        assert first.status == 'blocked' and first.reason == 'invalid existing settlement effect'
        second = runner.run(LEASE, step, **kwargs)
        assert second.status == 'blocked' and second.reason == first.reason
        assert output.read_text() == contents and len(launched) == 1
    finally:
        store.close()

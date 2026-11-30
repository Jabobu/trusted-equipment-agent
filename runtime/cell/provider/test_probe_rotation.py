"""Probe journals rotate as complete, independently verifiable units."""
import json
from types import SimpleNamespace

from runtime.cell.provider.actors import ActorRunner
from runtime.cell.provider.chain import ChainReader, is_probe_lease
from runtime.cell.provider.store import Store, digest


class SimulatedRunner(ActorRunner):
    def __init__(self, store, root, alive):
        super().__init__(store, None, release_dir=root, cell_run_dir=root, node_url='node',
                         crs_dir=root, docker_socket=root / 'docker.sock', require_trusted_release=False)
        self.alive = alive
        self.action = 0

    def _stop_group(self, work, process=None):
        return ['still running'] if work.name in self.alive else []

    def _stop_containers(self, spec_path, env):
        return []

    def run(self, lease, step, **kwargs):
        assert not self._other_actors_gone(self._environment(lease))
        self.action += 1
        action = step
        work = self.store.lease_dir(lease) / 'actors' / action
        (work / 'capture').mkdir(parents=True)
        (work / 'actor-spec.json').write_text(json.dumps({'actor': kwargs['actor'], 'transactions': 0}))
        intent = self.store.append(lease, action_id=action, step='actor:' + step, kind='intent',
            input_digest=digest({}), evidence={'work': str(work), 'route': 'container',
            'transactions': 0, 'effects': [], 'actor_runner': True})
        if self.action % 137 == 0:
            return SimpleNamespace(status='blocked', record={})  # interrupted manager
        result = SimpleNamespace(status='done', sent=[], outputs={}, record={}, reason='')
        self._finish(lease, intent, result)
        out = kwargs['args'][kwargs['args'].index('--out') + 1]
        with open(out, 'w') as stream:
            data = {'block': 42} if kwargs['actor'].endswith('chain_read.mjs') else {
                'available': True, 'availability_epoch': '02', 'registry': '01',
                'cell_commitment': '02', 'head_number': 42, 'head_after': 42}
            json.dump(data, stream)
        return SimpleNamespace(status='done', record={})


def make_chain(store, root, alive):
    runner = SimulatedRunner(store, root, alive)
    return ChainReader(store, runner, node_url='node', account={'alias': 'cell'},
                       registry='01', cell_commitment='02')


def test_5000_probe_actions_survive_interruptions_and_reopens(tmp_path, monkeypatch):
    other = 'ab' * 32
    alive = set()
    with Store(tmp_path) as store:
        store.append(other, action_id='other', step='business', kind='result',
                     input_digest=digest({}), evidence={})
    class Exited:
        returncode = 1

        def __init__(self, *args, **kwargs):
            pass

        def wait(self, timeout=None):
            return 1

    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen', Exited)
    for batch in range(5):
        with Store(tmp_path) as store:
            chain = make_chain(store, tmp_path, alive)
            for i in range(1000):
                assert chain.current_block() in (42, None)
                if i % 250 == 0:
                    store.journal_snapshot()
            assert store.records(other)[0]['step'] == 'business'
            assert chain.available_at_epoch('02') is True
            startup = ActorRunner.run(chain.actors, other, f'startup-{batch}', actor='x', args=[],
                                      route='container', transactions=0, account=None)
            assert startup.status == 'failed_nothing_sent'
            assert len([p for p in (tmp_path / 'leases').iterdir() if is_probe_lease(p.name)]) <= 2
    with Store(tmp_path) as store:
        chain = make_chain(store, tmp_path, alive)
        assert chain.current_block() == 42  # rotates the full fifth generation
        store.journal_snapshot()
        assert store.records(other)[0]['step'] == 'business'
        generations = [p.name for p in (tmp_path / 'leases').iterdir() if is_probe_lease(p.name)]
        assert generations == ['0000000006']
        assert store.records(generations[0])[0]['sequence'] == 1


def test_unresolved_probe_is_kept_and_blocks_actor_start(tmp_path):
    alive = set()
    with Store(tmp_path) as store:
        chain = make_chain(store, tmp_path, alive)
        runner = chain.actors
        lease = '0000000001'
        work = store.lease_dir(lease) / 'actors' / 'stuck'
        (work / 'capture').mkdir(parents=True)
        (work / 'actor-spec.json').write_text(json.dumps({'actor': 'lease_acceptance:chain_read.mjs', 'transactions': 0}))
        store.append(lease, action_id='stuck', step='actor:chain-stuck', kind='intent', input_digest=digest({}),
                     evidence={'work': str(work), 'route': 'container', 'transactions': 0, 'effects': [], 'actor_runner': True})
        alive.add('stuck')
        runner.prune_probe_generations('0000000002')
        assert store.unresolved_actor_intents(lease)
        assert runner._other_actors_gone(runner._environment(lease)) == ['still running']
        assert store.records(lease)
        alive.clear()
        runner.prune_probe_generations('0000000002')
        assert not (tmp_path / 'leases' / lease).exists()
        assert lease not in store._journal_views


def test_probe_ids_are_disjoint_from_deal_ids():
    assert is_probe_lease('0000000001')
    assert is_probe_lease('00ffffffff')
    assert not is_probe_lease('00')
    assert not is_probe_lease('00' + '0' * 62)
    assert all(not is_probe_lease(f'{i:064x}') for i in (0, 1, 2**256 - 1))


def test_probe_with_transaction_capture_is_never_discarded(tmp_path):
    with Store(tmp_path) as store:
        chain = make_chain(store, tmp_path, set())
        lease = '0000000001'
        work = store.lease_dir(lease) / 'actors' / 'captured'
        (work / 'capture').mkdir(parents=True)
        (work / 'actor-spec.json').write_text(json.dumps({'actor': 'lease_acceptance:chain_read.mjs', 'transactions': 0}))
        (work / 'capture' / 'tx-1-forward-1.json').write_text(json.dumps({'tx_hash': '0x' + 'ab' * 32}))
        store.append(lease, action_id='captured', step='actor:chain-captured', kind='intent', input_digest=digest({}),
                     evidence={'work': str(work), 'route': 'container', 'transactions': 0, 'effects': [], 'actor_runner': True})
        chain.actors.prune_probe_generations('0000000002')
        assert store.unresolved_actor_intents(lease)
        assert (tmp_path / 'leases' / lease).is_dir()

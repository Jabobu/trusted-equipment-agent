from runtime.cell.provider.manager import ProviderManager
from runtime.cell.provider.store import Store, digest


LEASE = 'ab' * 32
GENERATION = 3


class RetiredCoordinator:
    def observe(self, lease_id):
        assert lease_id == LEASE
        return {'job_phase': 'retired', 'ta_lease_state': 'closed',
                'begin_used': True, 'in_flight_operation': None,
                'blocked_reason': None, 'generation': GENERATION,
                'customer_idle_seconds': None, 'ta_pending': None, 'cleanup_block': None}

    def request(self, request):
        raise AssertionError('recovery must not repeat a mutation')


class Chain:
    def open_status(self, lease_id):
        assert lease_id == LEASE
        return 'never_opened'

    def available(self, lease_id):
        assert lease_id == LEASE
        return True

    def release_seen(self, lease_id):
        raise AssertionError('an unopened lease has no release')


def interrupted_store(path, step):
    with Store(path) as store:
        assert store.reserve(LEASE)
        store.append(LEASE, action_id='ab' * 16, step=step, kind='intent',
                     input_digest=digest({'op': step, 'lease_id': LEASE,
                                          'generation': GENERATION}), evidence={})


def test_interrupted_retire_reconciles_before_clearing_slot(tmp_path):
    interrupted_store(tmp_path, 'retire')
    with Store(tmp_path) as store:
        original_clear = store.clear

        def checked_clear(lease_id):
            assert any(record['kind'] == 'resolved' and record['step'] == 'retire'
                       for record in store.records(lease_id))
            original_clear(lease_id)

        store.clear = checked_clear
        manager = ProviderManager(store, RetiredCoordinator(), Chain(), policy=None)
        assert manager.retire(LEASE, GENERATION) == {'status': 'retired'}
        assert store.slot() is None
        assert [r['kind'] for r in store.records(LEASE)] == ['intent', 'uncertain', 'resolved']


def test_unfinished_close_blocks_even_if_coordinator_reports_retired(tmp_path):
    interrupted_store(tmp_path, 'close')
    with Store(tmp_path) as store:
        manager = ProviderManager(store, RetiredCoordinator(), Chain(), policy=None)
        result = manager.retire(LEASE, GENERATION)
        assert result['status'] == 'blocked'
        assert 'close' in result['reason']
        assert store.slot()['lease_id'] == LEASE
        assert not any(r['kind'] == 'resolved' for r in store.records(LEASE))

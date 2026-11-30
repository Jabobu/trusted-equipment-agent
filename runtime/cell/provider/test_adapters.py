import json
from types import SimpleNamespace

import pytest

from runtime.cell.provider.chain import ChainReader
from runtime.cell.provider.store import Store

ACCOUNT = {'alias': 'cell', 'address': '0x' + '11' * 32}


class FakeRunner:
    def __init__(self, output, start=None):
        self.output, self.start, self.calls = output, start, []

    def run(self, lease, step, **kwargs):
        self.calls.append((lease, step, kwargs))
        out = kwargs['args'][kwargs['args'].index('--out') + 1]
        with open(out, 'w') as stream:
            json.dump(self.output, stream)
        return SimpleNamespace(status='done', record={'chain_at_start': self.start})


def test_chain_reads_views_and_never_sends(tmp_path):
    values = {'block': 20, 'status': '2', 'settled_sequence': '4',
              'latest_receipt_hash': '0x12', 'final_receipt_hash': '0x13',
              'challenge_window': '12', 'deal_terms_commitment': '0x14',
              'acceptance_deadline_block': '100'}
    with Store(tmp_path) as store:
        runner = FakeRunner(values)
        chain = ChainReader(store, runner, node_url='node', account=ACCOUNT,
                            registry='21', cell_commitment='22')
        state = chain.channel_state('33')
        assert (state.block, state.status, state.settled_sequence) == (20, 2, 4)
        assert state.latest_receipt_hash == '0' * 62 + '12'
        assert chain.acceptance_deadline('33') == 100
        assert runner.calls[0][2]['account'] == ACCOUNT
        assert runner.calls[0][2]['args'][runner.calls[0][2]['args'].index('--channel') + 1] == '0x' + '0' * 62 + '33'
        assert all(c[2]['transactions'] == 0 and c[2]['route'] == 'container' for c in runner.calls)
        assert runner.calls[0][1] != runner.calls[1][1]
        runner.output = {'status': 'mined'}
        assert chain.transaction_status('aa' * 32) == 'mined'
        assert runner.calls[-1][2]['account'] is None
        runner.output = {'status': 'not_found'}
        assert chain.transaction_status('aa' * 32) == 'not_found'
        runner.output = {'status': 'pending'}
        assert chain.transaction_status('aa' * 32) == 'unknown'
        assert chain.open_status('11') == 'unresolved'
        assert chain.release_seen('11') is None


def test_chain_availability_requires_matching_stable_observation(tmp_path):
    with Store(tmp_path) as store:
        runner = FakeRunner({'available': True, 'availability_epoch': '0x03', 'registry': '0x21',
                             'cell_commitment': '0x22', 'head_number': 10, 'head_after': 10})
        chain = ChainReader(store, runner, node_url='node', account=ACCOUNT,
                            registry='21', cell_commitment='22')
        assert chain.available_at_epoch('03') is True
        assert runner.calls[-1][2]['account'] == ACCOUNT
        assert runner.calls[-1][2]['args'][runner.calls[-1][2]['args'].index('--registry') + 1] == '0x' + '0' * 62 + '21'
        runner.output['head_after'] = 11
        assert chain.available_at_epoch('03') is None
        runner.output['head_after'] = 10
        runner.output['availability_epoch'] = '04'
        assert chain.available_at_epoch('03') is None


@pytest.fixture
def finalized_read(tmp_path):
    requests = [{'lease_id': f'{i:064x}', 'channel': f'0x{i+1:064x}', 'open_tx': f'0x{i+2:064x}'}
                for i in range(1, 8)]
    head = {'number': 51, 'hash': '0x' + '12' * 32}
    result = {'schema': 'provider_finalized_channels/v1', 'before': head.copy(), 'after': head.copy(),
              'rows': [{**row, 'status': status, 'open_mined': mined}
                       for row, status, mined in zip(requests, (4, 2, 4, None, 0, 1, 3),
                                                     (True, False, False, False, False, False, False))]}
    start = {'head_number': '51', 'head_hash': head['hash']}
    with Store(tmp_path) as store:
        runner = FakeRunner(result, start)
        chain = ChainReader(store, runner, node_url='node', account=ACCOUNT,
                            registry='21', cell_commitment='22')
        yield chain, runner, requests


def test_finalized_channels_uses_one_zero_transaction_actor_at_fresh_head(finalized_read):
    chain, runner, requests = finalized_read
    # An earlier step mined a transaction after the poll observed height 50.
    assert chain.finalized_channels(requests, 50) == (
        (51, runner.start['head_hash']), {requests[0]['lease_id']},
        {requests[index]['lease_id'] for index in (1, 4, 5, 6)})
    [(lease, _, call)] = runner.calls
    assert lease == '0000000001' and call['transactions'] == 0 and call['route'] == 'container'
    assert call['actor'] == 'lease_acceptance:chain_read.mjs'
    assert call['account'] == ACCOUNT
    # Keep the shared actor budget, which includes the 300-second wallet lock wait.
    assert 'timeout' not in call
    assert call['args'][:8] == ['--node', '{node}', '--mode', 'finalized-channels',
                               '--wallet-alias', 'cell', '--minimum-block', '50']
    assert json.loads(call['args'][call['args'].index('--requests') + 1]) == requests


@pytest.mark.parametrize('defect', [
    'stale', 'guard_hash', 'guard_height', 'moved_hash', 'moved_height', 'short',
    'identity', 'order', 'boolean_status', 'number_mined', 'mined_nonterminal', 'schema',
])
def test_finalized_channels_refuses_an_unbound_or_malformed_response(finalized_read, defect):
    chain, runner, requests = finalized_read
    result = runner.output
    block = 50
    if defect == 'stale':
        block = 52
    elif defect == 'guard_hash':
        runner.start['head_hash'] = '0x' + 'aa' * 32
    elif defect == 'guard_height':
        runner.start['head_number'] = '50'
    elif defect == 'moved_hash':
        result['after']['hash'] = '0x' + 'aa' * 32
    elif defect == 'moved_height':
        result['after']['number'] = 52
    elif defect == 'short':
        result['rows'].pop()
    elif defect == 'identity':
        result['rows'][1]['open_tx'] = '0x' + 'aa' * 32
    elif defect == 'order':
        result['rows'].reverse()
    elif defect == 'boolean_status':
        result['rows'][1]['status'] = True
    elif defect == 'number_mined':
        result['rows'][1]['open_mined'] = 0
    elif defect == 'mined_nonterminal':
        result['rows'][1]['open_mined'] = True
    elif defect == 'schema':
        result['schema'] = 'wrong'
    assert chain.finalized_channels(requests, block) is None


def test_finalized_channels_rejects_duplicate_and_bad_requests_before_actor(finalized_read):
    chain, runner, requests = finalized_read
    assert chain.finalized_channels([requests[0]] * 2, 50) is None
    assert chain.finalized_channels([{**requests[0], 'channel': '42'}], 50) is None
    assert chain.finalized_channels([{**requests[0], 'unexpected': True}], 50) is None
    assert runner.calls == []


def test_retired_unopened_rows_are_sampled_with_finalized_rows(finalized_read):
    chain, runner, requests = finalized_read
    zero = '0x' + '0' * 64
    retired = [{'kind': 'retired_unopened', 'lease_id': f'{i:064x}', 'channel': f'0x{i+1:064x}'}
               for i in range(20, 28)]
    samples = [(0, zero, zero, 0), (4, zero, zero, 0), (1, zero, zero, 0),
               (2, zero, zero, 0), (3, zero, zero, 0), (4, '0x' + '1' * 64, zero, 0),
               (4, zero, '0x' + '1' * 64, 0), (4, zero, zero, 1)]
    runner.output['rows'].extend({**request, 'status': status, 'latest_receipt_hash': latest,
                                  'final_receipt_hash': final, 'settled_sequence': sequence}
                                 for request, (status, latest, final, sequence) in zip(retired, samples))
    result = chain.finalized_channels(requests + retired, 50)
    assert result == ((51, runner.start['head_hash']),
                      {requests[0]['lease_id'], retired[0]['lease_id'], retired[1]['lease_id']},
                      {requests[i]['lease_id'] for i in (1, 4, 5, 6)} |
                      {request['lease_id'] for request in retired[2:]})
    # One shared maximum applies across the two request kinds.
    extra = {'kind': 'retired_unopened', 'lease_id': 'ab' * 32, 'channel': '0x' + 'ac' * 32}
    runner.output['rows'].append({**extra, 'status': 0, 'latest_receipt_hash': zero,
                                  'final_receipt_hash': zero, 'settled_sequence': 0})
    assert chain.finalized_channels(requests + retired + [extra], 50)[1] == result[1] | {extra['lease_id']}
    assert chain.finalized_channels(requests + retired + [extra, {**extra, 'lease_id': 'ad' * 32,
                                                                   'channel': '0x' + 'ae' * 32}], 50) is None


@pytest.mark.parametrize('defect', [
    'unknown_status', 'unknown_latest', 'bad_hash', 'bad_sequence', 'boolean_sequence',
    'extra_field', 'identity', 'moved_head',
])
def test_retired_unopened_rejects_unknown_or_malformed_batch(finalized_read, defect):
    chain, runner, requests = finalized_read
    request = {'kind': 'retired_unopened', 'lease_id': 'ab' * 32, 'channel': '0x' + 'ac' * 32}
    row = {**request, 'status': 4, 'latest_receipt_hash': '0x' + '0' * 64,
           'final_receipt_hash': '0x' + '0' * 64, 'settled_sequence': 0}
    runner.output['rows'].append(row)
    if defect == 'unknown_status':
        row['status'] = None
    elif defect == 'unknown_latest':
        row['latest_receipt_hash'] = None
    elif defect == 'bad_hash':
        row['final_receipt_hash'] = '0x00'
    elif defect == 'bad_sequence':
        row['settled_sequence'] = 2**53
    elif defect == 'boolean_sequence':
        row['settled_sequence'] = False
    elif defect == 'extra_field':
        row['open_mined'] = False
    elif defect == 'identity':
        row['channel'] = '0x' + 'ad' * 32
    elif defect == 'moved_head':
        runner.output['after']['hash'] = '0x' + 'ad' * 32
    assert chain.finalized_channels(requests + [request], 50) is None


def test_retired_unopened_requests_are_strict_and_unique_across_kinds(finalized_read):
    chain, runner, requests = finalized_read
    valid = {'kind': 'retired_unopened', 'lease_id': 'ab' * 32, 'channel': '0x' + 'ac' * 32}
    invalid = [
        {**valid, 'lease_id': '00'}, {**valid, 'channel': '42'}, {**valid, 'kind': 'other'},
        {**valid, 'open_tx': '0x' + 'ad' * 32}, {**valid, 'unexpected': True},
        {**valid, 'lease_id': requests[0]['lease_id']}, {**valid, 'channel': requests[0]['channel']},
    ]
    for row in invalid:
        assert chain.finalized_channels([requests[0], row], 50) is None
    assert chain.finalized_channels([valid, valid], 50) is None
    assert runner.calls == []


def test_unreadable_retired_row_defers_only_that_lease(finalized_read):
    chain, runner, requests = finalized_read
    zero = '0x' + '0' * 64
    unreadable = {'kind': 'retired_unopened', 'lease_id': 'ab' * 32, 'channel': '0x' + 'ac' * 32}
    readable = {'kind': 'retired_unopened', 'lease_id': 'ad' * 32, 'channel': '0x' + 'ae' * 32}
    runner.output['rows'].append({**unreadable, 'status': None, 'latest_receipt_hash': None,
                                  'final_receipt_hash': None, 'settled_sequence': None})
    runner.output['rows'].append({**readable, 'status': 2, 'latest_receipt_hash': zero,
                                  'final_receipt_hash': zero, 'settled_sequence': 0})
    head, confirmed, nonterminal = chain.finalized_channels(requests + [unreadable, readable], 50)
    # Sibling observations survive, including protective nonterminal hints.
    assert readable['lease_id'] in nonterminal
    assert unreadable['lease_id'] not in confirmed | nonterminal
    assert requests[0]['lease_id'] in confirmed


def test_registry_availability_is_reused_only_within_each_poll(tmp_path):
    from runtime.cell.provider.evidence import LeaseEvidence
    from runtime.cell.provider.manager import run_once

    with Store(tmp_path) as store:
        runner = FakeRunner({'available': True, 'availability_epoch': '0x03', 'registry': '0x21',
                             'cell_commitment': '0x22', 'head_number': 10, 'head_after': 10})
        reader = ChainReader(store, runner, node_url='node', account=ACCOUNT,
                             registry='21', cell_commitment='22')
        ctx = SimpleNamespace(store=store, chain=LeaseEvidence(store, reader))
        observed = []

        def admission(ctx, *, current_block):
            observed.append(ctx.chain.available_at_epoch('03'))
            runner.output['available'] = False
            observed.append(ctx.chain.available_at_epoch('0x03'))
            return []

        assert run_once(ctx, current_block=1, steps=[admission]) == []
        assert observed == [True, True]
        assert len(runner.calls) == 1
        assert run_once(ctx, current_block=2, steps=[admission]) == []
        assert observed == [True, True, False, False]
        assert len(runner.calls) == 2
        assert ctx.chain.available_at_epoch('03') is False
        assert len(runner.calls) == 3


def test_registry_poll_cache_separates_keys_and_clears_after_exception(tmp_path):
    from runtime.cell.provider.manager import run_once

    with Store(tmp_path) as store:
        runner = FakeRunner({'available': True, 'availability_epoch': '03', 'registry': '21',
                             'cell_commitment': '22', 'head_number': 10, 'head_after': 10})
        chain = ChainReader(store, runner, node_url='node', account=ACCOUNT,
                            registry='21', cell_commitment='22')
        ctx = SimpleNamespace(store=store, chain=chain)

        def failing(ctx, *, current_block):
            assert chain.available_at_epoch('03') is True
            runner.output['availability_epoch'] = '04'
            assert chain.available_at_epoch('04') is True
            chain.cell_commitment = runner.output['cell_commitment'] = '23'
            assert chain.available_at_epoch('04') is True
            chain.registry = runner.output['registry'] = '24'
            assert chain.available_at_epoch('04') is True
            runner.output['head_after'] = 11
            assert chain.available_at_epoch('05') is None
            # An invalid observation is reused within the poll, never promoted to True.
            runner.output['head_after'] = 10
            runner.output['availability_epoch'] = '05'
            assert chain.available_at_epoch('05') is None
            raise RuntimeError('interrupted poll')

        with pytest.raises(RuntimeError, match='interrupted poll'):
            run_once(ctx, current_block=1, steps=[failing])
        assert len(runner.calls) == 5
        # Exception cleanup restores direct reads and forces a fresh validated observation.
        assert chain.available_at_epoch('05') is True
        assert len(runner.calls) == 6

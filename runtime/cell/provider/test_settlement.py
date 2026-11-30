import hashlib
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from protocol.opening.open_flow import bytes32_to_field_hex
from protocol.receipts.client_protocol import ReceiptV2
from runtime.cell.provider import settlement
from runtime.cell.provider.chain import ChainReader
from runtime.cell.provider.evidence import LeaseEvidence
from runtime.cell.provider.interfaces import ActorResult, ChannelState, ProviderContext
from runtime.cell.provider.settlement import watch
from runtime.cell.provider.store import Store, digest

LEASE = '12' * 32
OTHER = '34' * 32


def history_budget(count):
    return {'step': 'settlement_history', 'status': 'deferred',
            'reason': 'historical observation budget', 'lease_count': count}


def historical_lease(store, number, *, finalized=True, released=True, sent=True, pending=None):
    lease = f'{number:064x}'
    channel, tx = f'0x{number + 100:064x}', f'0x{number + 200:064x}'

    def append(action, step, kind, **evidence):
        store.append(lease, action_id=action, step=step, kind=kind,
                     input_digest=digest(evidence), evidence=evidence)

    append('claim', 'admission_claim', 'result',
           activation={'authorization_context': {'channel_address': channel}}, generation=1)
    append('open', 'actor:accept_open', 'intent')
    if sent:
        append('open', 'actor:accept_open', 'result', status='done', sent=[tx])
    else:
        append('open', 'actor:accept_open', 'result',
               status='failed_nothing_sent', reason='no forward record', sent=[])
    if finalized:
        append('finalized', 'settlement_finalized', 'result', block=3)
    if released:
        append('release', 'settlement_release_recorded', 'result', next_available_epoch=f'0x{number:x}')
    if pending:
        append('pending', pending, 'intent')
    return {'lease_id': lease, 'channel': channel, 'open_tx': tx}



def retired_records():
    return [
        {'action_id': 'claim', 'step': 'admission_claim', 'kind': 'result',
         'evidence': {'activation': {'authorization_context': {'channel_address': '0x' + '12' * 32}}}},
        {'action_id': 'open', 'step': 'actor:accept_open', 'kind': 'intent', 'evidence': {}},
        {'action_id': 'open', 'step': 'actor:accept_open', 'kind': 'result',
         'evidence': {'status': 'failed_nothing_sent', 'sent': [], 'reason': 'no forward record'}},
        {'action_id': 'retire', 'step': 'retire', 'kind': 'result', 'evidence': {'result': {'retired': True}}},
    ]


@pytest.mark.parametrize('step,kind,result', [
    ('retire', 'result', {'retired': True}),
    ('retire_after_begin', 'result', {'retired': True}),
    ('retire', 'resolved', {'status': 'retired'}),
])
def test_retired_unopened_candidate_accepts_successful_retirement_forms(step, kind, result):
    from runtime.cell.provider.evidence import retired_unopened_candidate
    records = retired_records()
    records[-1].update(step=step, kind=kind, evidence={'result': result})
    assert retired_unopened_candidate(LEASE, records) == {
        'kind': 'retired_unopened', 'lease_id': LEASE, 'channel': '0x' + '12' * 32}
    # No attempted OPEN is also conclusively unsent, as in LeaseEvidence.open_status.
    assert retired_unopened_candidate(LEASE, [records[0], records[-1]]) is not None


@pytest.mark.parametrize('defect', [
    'invalid_lease', 'missing_claim', 'duplicate_claim', 'missing_channel', 'invalid_channel',
    'missing_retirement', 'failed_retirement', 'unresolved_intent', 'unresolved_open',
    'successful_open', 'uncertain_open', 'orphan_uncertain_open', 'sent_open', 'bad_reason', 'second_successful_open',
])
def test_retired_unopened_candidate_rejects_each_ineligible_condition(defect):
    from runtime.cell.provider.evidence import retired_unopened_candidate
    records = retired_records()
    lease = LEASE
    if defect == 'invalid_lease':
        lease = '00'
    elif defect == 'missing_claim':
        records.pop(0)
    elif defect == 'duplicate_claim':
        records.append({**records[0], 'action_id': 'another_claim'})
    elif defect == 'missing_channel':
        records[0]['evidence']['activation']['authorization_context'].pop('channel_address')
    elif defect == 'invalid_channel':
        records[0]['evidence']['activation']['authorization_context']['channel_address'] = 'not hex'
    elif defect == 'missing_retirement':
        records.pop()
    elif defect == 'failed_retirement':
        records[-1]['evidence']['result'] = {'retired': False}
    elif defect == 'unresolved_intent':
        records.append({'action_id': 'pending', 'step': 'post_package_withdrawal', 'kind': 'intent', 'evidence': {}})
    elif defect == 'unresolved_open':
        records.pop(2)
    elif defect == 'successful_open':
        records[2]['evidence'] = {'status': 'done', 'sent': ['0x' + '34' * 32]}
    elif defect == 'uncertain_open':
        records[2]['evidence']['status'] = 'uncertain'
    elif defect == 'orphan_uncertain_open':
        records.append({'action_id': 'orphan', 'step': 'actor:accept_open', 'kind': 'uncertain', 'evidence': {}})
    elif defect == 'sent_open':
        records[2]['evidence']['sent'] = ['0x' + '34' * 32]
    elif defect == 'bad_reason':
        records[2]['evidence']['reason'] = 'some other failure'
    elif defect == 'second_successful_open':
        records.extend([
            {'action_id': 'open2', 'step': 'actor:accept_open', 'kind': 'intent', 'evidence': {}},
            {'action_id': 'open2', 'step': 'actor:accept_open', 'kind': 'result',
             'evidence': {'status': 'done', 'sent': ['0x' + '34' * 32]}},
        ])
    assert retired_unopened_candidate(lease, records) is None


def retired_unopened_lease(store, number):
    request = historical_lease(store, number, finalized=False, released=False, sent=False)
    store.append(request['lease_id'], action_id='retire', step='retire', kind='result',
                 input_digest=digest({'retired': True}), evidence={'result': {'retired': True}})
    return {'kind': 'retired_unopened', 'lease_id': request['lease_id'], 'channel': request['channel']}


def test_watch_rotates_mixed_history_with_one_shared_budget(tmp_path, monkeypatch):
    with Store(tmp_path) as store:
        requests = [retired_unopened_lease(store, n) if n % 2 else historical_lease(store, n)
                    for n in range(1, 19)]
        calls, fallback = [], []
        def batch(rows, block):
            calls.append((rows, block))
            return (block, 'head'), {row['lease_id'] for row in rows}, set()
        monkeypatch.setattr(settlement, '_watch_one', lambda ctx, lease, claim, block: fallback.append(lease))
        ctx = SimpleNamespace(store=store, chain=LeaseEvidence(store, SimpleNamespace(finalized_channels=batch)))
        for block, expected in ((50, requests[:16]), (51, requests[16:]), (52, requests[:16])):
            assert watch(ctx, current_block=block) == [history_budget(len(requests) - len(expected))]
            assert calls[-1] == (expected, block)
        assert not fallback


def test_watch_rechecks_candidate_eligibility_each_poll_and_slot_is_never_batched(tmp_path, monkeypatch):
    with Store(tmp_path) as store:
        slot = retired_unopened_lease(store, 1)
        candidate = retired_unopened_lease(store, 2)
        store.reserve(slot['lease_id'])
        calls, fallback = [], []
        def batch(rows, block):
            calls.append(rows)
            return (block, 'head'), {row['lease_id'] for row in rows}, set()
        monkeypatch.setattr(settlement, '_watch_one', lambda ctx, lease, claim, block: fallback.append(lease))
        ctx = SimpleNamespace(store=store, chain=LeaseEvidence(store, SimpleNamespace(finalized_channels=batch)))
        assert watch(ctx, current_block=50) == []
        assert calls == [[candidate]]
        assert fallback == [slot['lease_id']]
        store.append(candidate['lease_id'], action_id='new-open', step='actor:accept_open', kind='intent',
                     input_digest=digest({}), evidence={})
        assert watch(ctx, current_block=51) == []
        assert calls == [[candidate]]
        assert fallback == [slot['lease_id'], slot['lease_id'], candidate['lease_id']]


def test_watch_skips_probe_generation_before_records(tmp_path, monkeypatch):
    with Store(tmp_path) as store:
        store.lease_dir('0000000001').mkdir(parents=True, exist_ok=True)
        lease = historical_lease(store, 1)
        seen = []
        original = store.records
        def records(lease_id):
            seen.append(lease_id)
            assert lease_id != '0000000001'
            return original(lease_id)
        monkeypatch.setattr(store, 'records', records)
        monkeypatch.setattr(settlement, '_watch_one', lambda ctx, lease, claim, block: None)
        ctx = SimpleNamespace(store=store, chain=SimpleNamespace())
        assert watch(ctx, current_block=50) == []
        assert seen == [lease['lease_id']]


@pytest.mark.parametrize('status,latest,final,sequence,confirmed', [
    (0, 0, 0, 0, True), (4, 0, 0, 0, True),
    (1, 0, 0, 0, False), (2, 0, 0, 0, False), (3, 0, 0, 0, False),
    (4, 1, 0, 0, False), (4, 0, 1, 0, False), (4, 0, 0, 1, False),
])
def test_watch_retired_sample_routes_nonterminal_to_protective_watcher(
        tmp_path, monkeypatch, status, latest, final, sequence, confirmed):
    with Store(tmp_path) as store:
        request = retired_unopened_lease(store, 1)
        fallback, calls = [], []
        chain = ChainReader(store, None, node_url='http://node', account={'alias': 'cell'},
                            registry='', cell_commitment='')
        def read(actor, args, *, wallet, validate):
            requests = json.loads(args[args.index('--requests') + 1])
            calls.append(requests)
            head = {'number': 50, 'hash': '0x' + 'ab' * 32}
            row = {**requests[0], 'status': status, 'latest_receipt_hash': f'0x{latest:064x}',
                   'final_receipt_hash': f'0x{final:064x}', 'settled_sequence': sequence}
            return validate({'schema': 'provider_finalized_channels/v1', 'before': head,
                             'after': head, 'rows': [row]},
                            {'head_number': '50', 'head_hash': head['hash']})
        monkeypatch.setattr(chain, '_read', read)
        monkeypatch.setattr(settlement, '_watch_one', lambda ctx, lease, claim, block: fallback.append(lease))
        ctx = SimpleNamespace(store=store, chain=LeaseEvidence(store, chain))
        before = store.records(request['lease_id'])
        assert watch(ctx, current_block=50) == []
        assert calls == [[request]]
        assert fallback == ([] if confirmed else [request['lease_id']])
        assert store.records(request['lease_id']) == before


@pytest.mark.parametrize('defect', ['moved_head', 'bad_hash', 'missing_sequence', 'bad_sequence', 'bad_status'])
def test_watch_retired_bad_sample_defers_entire_batch(tmp_path, monkeypatch, defect):
    with Store(tmp_path) as store:
        request = retired_unopened_lease(store, 1)
        regular = historical_lease(store, 2)
        fallback = []
        chain = ChainReader(store, None, node_url='http://node', account={'alias': 'cell'},
                            registry='', cell_commitment='')
        def read(actor, args, *, wallet, validate):
            requests = json.loads(args[args.index('--requests') + 1])
            head = {'number': 50, 'hash': '0x' + 'ab' * 32}
            row = {**requests[0], 'status': 4, 'latest_receipt_hash': '0x' + '00' * 32,
                   'final_receipt_hash': '0x' + '00' * 32, 'settled_sequence': 0}
            after = dict(head)
            if defect == 'moved_head':
                after['number'] = 51
            elif defect == 'bad_hash':
                row['latest_receipt_hash'] = '0x00'
            elif defect == 'missing_sequence':
                del row['settled_sequence']
            elif defect == 'bad_sequence':
                row['settled_sequence'] = '0'
            elif defect == 'bad_status':
                row['status'] = None
            rows = [row, {**requests[1], 'status': 4, 'open_mined': True}]
            return validate({'schema': 'provider_finalized_channels/v1', 'before': head,
                             'after': after, 'rows': rows},
                            {'head_number': '50', 'head_hash': head['hash']})
        monkeypatch.setattr(chain, '_read', read)
        monkeypatch.setattr(settlement, '_watch_one', lambda ctx, lease, claim, block: fallback.append(lease))
        ctx = SimpleNamespace(store=store, chain=LeaseEvidence(store, chain))
        assert watch(ctx, current_block=50) == [
            {'lease_id': item['lease_id'], 'status': 'deferred', 'reason': 'historical batch unavailable'}
            for item in (request, regular)]
        assert fallback == []

def test_watch_prioritizes_live_and_actionable_history_and_uses_fresh_batch_each_poll(tmp_path, monkeypatch):
    events = []
    with Store(tmp_path) as store:
        fallback = historical_lease(store, 1)
        confirmed = historical_lease(store, 2)
        older_settling = historical_lease(store, 3, finalized=False)
        missing_release = historical_lease(store, 4, released=False)
        unresolved_settlement = historical_lease(store, 5, pending='actor:settlement_release')
        unresolved_open = historical_lease(store, 6, pending='actor:accept_open')
        never_opened = historical_lease(store, 7, sent=False)
        current = historical_lease(store, 8)
        store.reserve(current['lease_id'])

        class Chain:
            def finalized_channels(self, requests, block):
                events.append(('batch', requests, block))
                # The ordinary watcher can advance the chain before the batch.
                return (block + 1, '0x' + 'ab' * 32), {confirmed['lease_id']}, {fallback['lease_id']}

        def ordinary(ctx, lease, claim, block):
            events.append(('ordinary', lease))
            if lease != fallback['lease_id']:
                return {'lease_id': lease, 'status': 'watching'}

        monkeypatch.setattr(settlement, '_watch_one', ordinary)
        ctx = SimpleNamespace(store=store, chain=LeaseEvidence(store, Chain()))
        ordinary_order = [current, older_settling, missing_release, unresolved_settlement, unresolved_open, never_opened]
        for block in (50, 51):
            assert [outcome['lease_id'] for outcome in watch(ctx, current_block=block)] == sorted(
                row['lease_id'] for row in ordinary_order)
            assert events == ([('ordinary', row['lease_id']) for row in ordinary_order] +
                              [('batch', [fallback, confirmed], block), ('ordinary', fallback['lease_id'])])
            events.clear()


def test_watch_rotates_one_historical_batch_per_poll_at_fresh_heads(tmp_path, monkeypatch):
    with Store(tmp_path) as store:
        leases = [historical_lease(store, n) for n in range(1, 19)]
        calls, fallback = [], []
        chain = ChainReader(store, None, node_url='http://node', account={'alias': 'cell'},
                            registry='', cell_commitment='')

        def read(actor, args, *, wallet, validate):
            requests = json.loads(args[args.index('--requests') + 1])
            calls.append(requests)
            block = int(args[args.index('--minimum-block') + 1])
            head = {'number': block, 'hash': '0x' + f'{block:064x}'}
            rows = [{**row, 'status': 4, 'open_mined': True} for row in requests]
            return validate({'schema': 'provider_finalized_channels/v1', 'before': head,
                             'after': head, 'rows': rows},
                            {'head_number': str(block), 'head_hash': head['hash']})

        monkeypatch.setattr(chain, '_read', read)
        monkeypatch.setattr(settlement, '_watch_one', lambda ctx, lease, claim, block: fallback.append(lease))
        ctx = SimpleNamespace(store=store, chain=LeaseEvidence(store, chain))
        for block, expected in enumerate([leases[:16], leases[16:], leases[:16]], start=50):
            outcomes = watch(ctx, current_block=block)
            assert calls == [expected]
            assert fallback == []
            assert outcomes == [history_budget(len(leases) - len(expected))]
            calls.clear()


def test_watch_defers_a_moved_guarded_head_without_ordinary_history_reads(tmp_path, monkeypatch):
    with Store(tmp_path) as store:
        leases = [historical_lease(store, n) for n in range(1, 19)]
        calls, fallback = [], []
        chain = ChainReader(store, None, node_url='http://node', account={'alias': 'cell'},
                            registry='', cell_commitment='')

        def read(actor, args, *, wallet, validate):
            requests = json.loads(args[args.index('--requests') + 1])
            calls.append(requests)
            head = {'number': 50, 'hash': '0x' + 'ab' * 32}
            rows = [{**row, 'status': 4, 'open_mined': True} for row in requests]
            return validate({'schema': 'provider_finalized_channels/v1', 'before': head,
                             'after': {**head, 'number': 51}, 'rows': rows},
                            {'head_number': '50', 'head_hash': head['hash']})

        monkeypatch.setattr(chain, '_read', read)
        monkeypatch.setattr(settlement, '_watch_one', lambda ctx, lease, claim, block: fallback.append(lease))
        ctx = SimpleNamespace(store=store, chain=LeaseEvidence(store, chain))
        for expected in (leases[:16], leases[16:]):
            outcomes = watch(ctx, current_block=50)
            assert fallback == []
            assert calls == [expected]
            assert outcomes == [{'lease_id': row['lease_id'], 'status': 'deferred',
                                 'reason': 'historical batch unavailable'} for row in expected] + [
                                     history_budget(len(leases) - len(expected))]
            calls.clear()
        assert ctx.chain.finalized_batch(leases[:16], 50) is None


def test_watch_rechecks_all_known_nonterminal_rows_and_defers_inconclusive_rows(tmp_path, monkeypatch):
    with Store(tmp_path) as store:
        leases = [historical_lease(store, n) for n in range(1, 19)]
        calls, fallback = [], []

        def finalized_channels(requests, block):
            calls.append(requests)
            return (block, 'head'), set(), {row['lease_id'] for row in requests if row != leases[0]}

        monkeypatch.setattr(settlement, '_watch_one', lambda ctx, lease, claim, block: fallback.append(lease))
        ctx = SimpleNamespace(store=store, chain=LeaseEvidence(
            store, SimpleNamespace(finalized_channels=finalized_channels)))
        assert watch(ctx, current_block=50) == [
            {'lease_id': leases[0]['lease_id'], 'status': 'deferred', 'reason': 'historical row inconclusive'},
            history_budget(2)]
        assert calls == [leases[:16]]
        assert fallback == [row['lease_id'] for row in leases[1:16]]
        assert watch(ctx, current_block=51) == [history_budget(16)]
        assert calls == [leases[:16], leases[16:]]
        assert fallback == [row['lease_id'] for row in leases[1:]]


def test_watch_continues_pending_individual_checks_during_batch_outage(tmp_path, monkeypatch):
    with Store(tmp_path) as store:
        leases = [historical_lease(store, n)['lease_id'] for n in range(1, 4)]
        fallback = []

        def finalized_channels(requests, block):
            if block == 50:
                return (block, 'head'), set(), set(leases[:2])
            if block == 52:
                return (block, 'head'), set(leases[:2]), set()
            return None

        def ordinary(ctx, lease, claim, block):
            fallback.append((block, lease))
            return {'lease_id': lease, 'status': 'watching'}

        monkeypatch.setattr(settlement, '_watch_one', ordinary)
        ctx = SimpleNamespace(store=store, chain=LeaseEvidence(store, SimpleNamespace(
            finalized_channels=finalized_channels)))
        for block in (50, 51, 52):
            outcomes = watch(ctx, current_block=block)
            assert [row['lease_id'] for row in outcomes if row['status'] == 'watching'] == leases[:2]
            assert [row['lease_id'] for row in outcomes if row['status'] == 'deferred'] == leases[2:]
        assert [row['lease_id'] for row in watch(ctx, current_block=53)] == leases
        assert fallback == [(block, lease) for block in (50, 51, 52) for lease in leases[:2]]


def test_watch_known_nonterminal_hint_uses_fresh_ordinary_chain_evidence(tmp_path):
    with Store(tmp_path) as store:
        lease = historical_lease(store, 1)
        reads = []
        journal = store.records(lease['lease_id'])

        def channel_state(channel):
            reads.append(channel)
            return ChannelState(50, 4, 0, '00' * 32, '00' * 32, 5, '00' * 32)

        def transaction_status(tx):
            reads.append(tx)
            return 'mined'

        chain = SimpleNamespace(channel_state=channel_state, transaction_status=transaction_status,
                                finalized_channels=lambda requests, block: (
                                    (block, 'head'), set(), {lease['lease_id']}) if block == 50 else None)
        ctx = SimpleNamespace(store=store, chain=LeaseEvidence(store, chain))
        assert watch(ctx, current_block=50) == []
        assert reads == [lease['channel'], lease['open_tx'], lease['channel']]
        assert watch(ctx, current_block=51)[0]['status'] == 'deferred'
        assert reads == [lease['channel'], lease['open_tx'], lease['channel']]
        assert store.records(lease['lease_id']) == journal


def test_watch_reclassifies_followup_when_it_owns_the_slot(tmp_path, monkeypatch):
    with Store(tmp_path) as store:
        lease = historical_lease(store, 1)['lease_id']
        calls = []

        def finalized_channels(requests, block):
            calls.append('batch')
            return (block, 'head'), set(), {lease}

        def ordinary(ctx, lease, claim, block):
            calls.append(lease)
            return {'lease_id': lease, 'status': 'watching'}

        monkeypatch.setattr(settlement, '_watch_one', ordinary)
        ctx = SimpleNamespace(store=store, chain=LeaseEvidence(
            store, SimpleNamespace(finalized_channels=finalized_channels)))
        watch(ctx, current_block=50)
        assert calls == ['batch', lease]
        store.reserve(lease)
        watch(ctx, current_block=51)
        assert calls == ['batch', lease, lease]
        assert ctx.settlement_history_followups == set()


def receipt(lease, seq, previous=bytes(32), signed=True):
    return ReceiptV2(bytes.fromhex(lease), seq, previous, bytes(32), 0, bytes(32), False, 1,
                     bytes(32) if seq == 0 else b'o' * 32, b's' * 64, b'c' * 64 if signed else bytes(64))


def field(data):
    return bytes32_to_field_hex(data)


def events(path, lease, work=True, terminal=False):
    zero = receipt(lease, 0)
    rows = [{'event': 'begin_job', 'receipt': zero.to_hex(), 'client_pubkey': '11' * 64},
            {'event': 'confirm_state', 'receipt': zero.to_hex()}]
    last = zero
    if work:
        last = receipt(lease, 1, hashlib.sha256(zero.to_bytes()).digest())
        rows.append({'event': 'prc_receipt_confirmed', 'receipt': last.to_hex()})
    end = receipt(lease, last.sequence + 1, hashlib.sha256(last.to_bytes()).digest(), signed=False)
    if terminal:
        rows.append({'event': 'close_job', 'receipt': end.to_hex()})
    path.write_text(''.join(json.dumps(e) + '\n' for e in rows))
    return zero, last, end


class Chain:
    def __init__(self):
        self.states = {}
        self.released = set()
        self.reads = []

    def open_status(self, lease):
        return 'opened'

    def channel_state(self, channel):
        self.reads.append(channel)
        return self.states[channel]

    def release_seen(self, lease):
        return lease in self.released


class Coordinator:
    def __init__(self, tmp):
        self.tmp = tmp
        self.requests = []
        self.idle = 0
        self.pending = None
        self.cleanup_block = None
        self.blocked_reason = None
        self.ta_state = 'active'
        self.job_phase = 'job_active'

    def observe(self, lease):
        return {'customer_idle_seconds': self.idle, 'ta_pending': self.pending,
                'in_flight_operation': None, 'ta_lease_state': self.ta_state,
                'blocked_reason': self.blocked_reason, 'generation': 1, 'cleanup_block': self.cleanup_block,
                'job_phase': self.job_phase, 'begin_used': True, 'executor_state': 'ready',
                'last_refusal_reason': None}

    def request(self, req):
        if req['op'] == 'evidence':
            path = self.tmp / (req['lease_id'] + '.jsonl')
            data = path.read_bytes()
            return {'ok': True, 'result': {'activation': {},
                    'receipt_events': [json.loads(line) for line in data.splitlines()],
                    'receipt_path': str(path), 'receipt_sha256': hashlib.sha256(data).hexdigest()}}
        self.requests.append(req)
        if req['op'] == 'drain':
            return {'ok': True, 'result': {'status': 'drained'}}
        if req['op'] == 'retire':
            self.job_phase = 'retired'
            return {'ok': True, 'result': {'retired': True}}
        path = self.tmp / (req['lease_id'] + '.jsonl')
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        confirmed = [x['receipt'] for x in rows if x['event'] in ('confirm_state', 'prc_receipt_confirmed')]
        latest = ReceiptV2.from_hex(confirmed[-1] if confirmed else rows[0]['receipt'])
        end = receipt(req['lease_id'], latest.sequence + 1, hashlib.sha256(latest.to_bytes()).digest(), signed=False)
        if not confirmed:
            end = replace(end, origin_hash=hashlib.sha256(latest.to_bytes()).digest())
        with path.open('a') as out:
            out.write(json.dumps({'event': 'close_job', 'receipt': end.to_hex()}) + '\n')
        self.ta_state = self.job_phase = 'closed'
        self.pending = self.cleanup_block = self.blocked_reason = None
        return {'ok': True, 'result': {'terminal_receipt': end.to_hex()}}


class Actors:
    def __init__(self, chain):
        self.calls = []
        self.chain = chain
        self.missed = False

    def run(self, lease, step, *, actor, args, route, transactions, account, effects, timeout):
        self.calls.append((lease, step, args, effects))
        assert route == 'container'
        for effect in effects:
            path = Path(effect.path)
            if path.name == 'private.json':
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            if step.startswith('settlement_dispute'):
                path.write_text(json.dumps({'outcome': 'MISSED_DISPUTE' if self.missed else 'DISPUTED'}))
            elif step == 'settlement_release':
                path.write_text(json.dumps({'release': {'successor_available_epoch': '9', 'terminal_release_batch_tx_hash': 'tx'}}))
                private = Path(args[args.index('--private-state') + 1])
                private.write_text(json.dumps({'availability_epoch_snapshot': '9', 'last_terminal_release_batch_tx_hash': 'tx', 'final_mode': 'AVAILABLE'}))
            else:
                path.write_text('{}')
        if step.startswith('settlement_dispute'):
            if self.missed:
                return ActorResult('failed_nothing_sent')
            channel = 'channel-' + lease
            current = self.chain.states[channel]
            seq = int(step.rsplit('_', 1)[1])
            self.chain.states[channel] = replace(current, status=3, settled_sequence=seq)
        elif step == 'settlement_zero_close':
            channel = 'channel-' + lease
            current = self.chain.states[channel]
            self.chain.states[channel] = replace(current, status=2, settled_sequence=0, final_receipt_hash=current.latest_receipt_hash)
        elif step == 'settlement_release':
            self.chain.released.add(lease)
        return ActorResult('done', sent=('tx',) if transactions else ())


def setup(tmp_path, *, lease=LEASE, work=True, terminal=False, status=1, settled=0, channel=None):
    store = Store(tmp_path / 'provider')
    receipts = tmp_path / 'receipts'
    receipts.mkdir(exist_ok=True)
    zero, last, end = events(receipts / (lease + '.jsonl'), lease, work, terminal)
    channel = channel or 'channel-' + lease
    chain = Chain()
    chain.states[channel] = ChannelState(1, status, settled, field(hashlib.sha256(zero.to_bytes()).digest()),
        field(hashlib.sha256(last.to_bytes()).digest()) if status != 1 else '00' * 32, 5, '00' * 32)
    coordinator = Coordinator(receipts)
    actors = Actors(chain)
    private = tmp_path / 'private.json'
    private.write_text('{"state": "secret"}')
    cfg = {'receipt_store_dir': str(receipts), 'private_state': str(private), 'vk_whitelist': 'vk.json',
           'cell_account': {'alias': 'cell'}}
    ctx = ProviderContext(store, coordinator, chain, None, actors,
                          SimpleNamespace(idle_time_seconds=30, customer_grace_blocks=0), cfg)
    claim = {'activation': {'authorization_context': {'channel_address': channel}}, 'generation': 1}
    store.append(lease, action_id='aa', step='admission_claim', kind='result', input_digest=digest(claim), evidence=claim)
    store.reserve(lease)
    return ctx, zero, last, end


def test_customer_close_fences_and_disputes_without_ta_close(tmp_path):
    ctx, _, _, _ = setup(tmp_path, status=2)
    ctx.policy.customer_grace_blocks = 10
    try:
        assert watch(ctx, current_block=10)[0]['status'] == 'watching'
        assert [r['op'] for r in ctx.coordinator.requests] == ['drain']
        assert ctx.coordinator.requests[0]['refuse_confirm'] is True
        assert [c[1] for c in ctx.actors.calls] == ['settlement_proof_1', 'settlement_dispute_1']
        proof_args, dispute_args = ctx.actors.calls[0][2], ctx.actors.calls[1][2]
        assert proof_args[proof_args.index('--attestation-evidence') + 1] == str(ctx.store.lease_dir(LEASE) / 'opening_attestation_evidence.hex')
        assert dispute_args[dispute_args.index('--manifest') + 1] == str(ctx.store.lease_dir(LEASE) / 'manifest.open.json')
        assert [r['evidence']['block'] for r in ctx.store.records(LEASE) if r['step'] == 'settlement_closed_seen'] == [10]
    finally:
        ctx.store.close()


def test_window_refusal_is_recorded_and_reported(tmp_path):
    ctx, _, _, _ = setup(tmp_path, status=2)
    ctx.actors.missed = True
    try:
        assert watch(ctx, current_block=3) == [{'lease_id': LEASE, 'status': 'missed_dispute'}]
        assert any(r['step'] == 'settlement_missed_dispute' for r in ctx.store.records(LEASE))
    finally:
        ctx.store.close()


def test_idle_pending_closes_without_drain(tmp_path):
    ctx, _, _, _ = setup(tmp_path, work=False)
    try:
        ctx.coordinator.idle = 50
        ctx.coordinator.pending = {'status': 'awaiting_customer', 'sequence': 1}
        assert watch(ctx, current_block=1)[0]['status'] == 'watching'
        assert [r['op'] for r in ctx.coordinator.requests] == ['close']
        assert any(c[1] == 'settlement_zero_close' for c in ctx.actors.calls)
    finally:
        ctx.store.close()


@pytest.mark.parametrize('status,settled', [(1, 0), (2, 0), (3, 1)])
def test_restart_cleanup_disputes_before_grace_then_closes(tmp_path, status, settled):
    ctx, _, last, _ = setup(tmp_path, status=status, settled=settled)
    ctx.coordinator.cleanup_block = 'operation_pending_at_restart'
    ctx.coordinator.blocked_reason = 'operation pending at coordinator restart'
    ctx.coordinator.pending = {'status': 'awaiting_customer', 'sequence': 2}
    ctx.coordinator.idle = 10
    channel = 'channel-' + LEASE
    if status == 2:
        ctx.chain.states[channel] = replace(ctx.chain.states[channel], final_receipt_hash='00' * 32)
    try:
        assert watch(ctx, current_block=10)[0]['status'] == 'watching'
        assert not ctx.coordinator.requests
        if status == 2:
            assert [c[1] for c in ctx.actors.calls] == ['settlement_proof_1', 'settlement_dispute_1']
            assert ctx.chain.states[channel].settled_sequence == last.sequence
            ctx.chain.states[channel] = replace(ctx.chain.states[channel],
                final_receipt_hash=field(hashlib.sha256(last.to_bytes()).digest()))
        else:
            assert not ctx.actors.calls
        ctx.coordinator.idle = 30
        assert watch(ctx, current_block=11)[0]['status'] == 'watching'
        assert [r['op'] for r in ctx.coordinator.requests] == ['close']
        if status in (2, 3):
            assert LEASE in ctx.chain.released
        else:
            assert any(call[1] == 'settlement_close_channel' for call in ctx.actors.calls)
    finally:
        ctx.store.close()


def test_restart_cleanup_rejects_wrong_generation_before_dispute(tmp_path):
    ctx, _, _, _ = setup(tmp_path, status=2)
    ctx.coordinator.cleanup_block = 'operation_pending_at_restart'
    ctx.coordinator.pending = {'status': 'pending', 'sequence': 2}
    old_observe = ctx.coordinator.observe
    ctx.coordinator.observe = lambda lease: {**old_observe(lease), 'generation': 2}
    try:
        assert watch(ctx, current_block=10)[0]['status'] == 'blocked'
        assert not ctx.coordinator.requests and not ctx.actors.calls
    finally:
        ctx.store.close()


def test_restart_cleanup_retries_a_prior_close_refusal(tmp_path):
    ctx, _, _, _ = setup(tmp_path, work=False)
    ctx.coordinator.cleanup_block = 'operation_pending_at_restart'
    ctx.coordinator.blocked_reason = 'operation pending at coordinator restart'
    ctx.coordinator.pending = {'status': 'pending', 'sequence': 1}
    ctx.coordinator.idle = 30
    key = digest({'op': 'close', 'lease_id': LEASE, 'generation': 1})
    ctx.store.append(LEASE, action_id='old-close', step='settlement_close', kind='result',
                     input_digest=key, evidence={'result': {'ok': False, 'error': {
                         'code': 'blocked', 'message': 'old refusal'}}})
    try:
        assert watch(ctx, current_block=1)[0]['status'] == 'watching'
        assert [r['op'] for r in ctx.coordinator.requests] == ['close']
    finally:
        ctx.store.close()


def test_receipt_change_after_snapshot_blocks_proof_actor(tmp_path, monkeypatch):
    ctx, _, _, _ = setup(tmp_path, status=2)
    original = settlement.CoordinatorEvidence.verified_receipt_path
    reads = 0

    def change_after_first_read(self, lease, evidence=None):
        nonlocal reads
        path = original(self, lease, evidence=evidence)
        reads += 1
        if reads == 1:
            with path.open('ab') as f:
                f.write(b'changed\n')
        return path

    monkeypatch.setattr(settlement.CoordinatorEvidence, 'verified_receipt_path', change_after_first_read)
    try:
        outcome = watch(ctx, current_block=10)[0]
        assert outcome['status'] == 'blocked'
        assert 'digest mismatch' in outcome['reason']
        assert not ctx.actors.calls
    finally:
        ctx.store.close()


def test_unconfirmed_receipt0_waits_for_idle_then_ends_and_retires(tmp_path):
    ctx, _, _, _ = setup(tmp_path, work=False)
    ctx.chain.open_status = lambda lease: 'never_opened'
    ctx.chain.available = lambda lease: True
    ctx.coordinator.ta_state = 'receipt0_pending'
    ctx.coordinator.job_phase = 'receipt0_pending'
    initial = receipt(LEASE, 0, signed=False)
    (ctx.coordinator.tmp / (LEASE + '.jsonl')).write_text(
        json.dumps({'event': 'begin_job', 'receipt': initial.to_hex()}) + '\n')
    try:
        ctx.coordinator.idle = 29
        assert watch(ctx, current_block=1) == []
        assert not ctx.coordinator.requests
        ctx.coordinator.idle = 30
        assert watch(ctx, current_block=2) == [{'lease_id': LEASE, 'status': 'retired'}]
        assert [r['op'] for r in ctx.coordinator.requests] == ['close', 'drain', 'retire']
        assert ctx.store.slot() is None
        rows = [json.loads(line) for line in (ctx.coordinator.tmp / (LEASE + '.jsonl')).read_text().splitlines()]
        end = ReceiptV2.from_hex(rows[-1]['receipt'])
        assert end.sequence == 1 and end.prev_hash == end.origin_hash == hashlib.sha256(initial.to_bytes()).digest()
    finally:
        ctx.store.close()


def test_unconfirmed_close_reconciles_after_interruption(tmp_path):
    ctx, _, _, _ = setup(tmp_path, work=False)
    ctx.chain.open_status = lambda lease: 'never_opened'
    ctx.chain.available = lambda lease: True
    initial = receipt(LEASE, 0, signed=False)
    end = replace(receipt(LEASE, 1, hashlib.sha256(initial.to_bytes()).digest(), signed=False),
                  origin_hash=hashlib.sha256(initial.to_bytes()).digest())
    path = ctx.coordinator.tmp / (LEASE + '.jsonl')
    path.write_text(''.join(json.dumps(r) + '\n' for r in [
        {'event': 'begin_job', 'receipt': initial.to_hex()}, {'event': 'close_job', 'receipt': end.to_hex()}]))
    ctx.coordinator.ta_state = ctx.coordinator.job_phase = 'closed'
    data = {'op': 'close', 'lease_id': LEASE, 'generation': 1}
    ctx.store.append(LEASE, action_id='interrupted', step='settlement_close', kind='intent',
                     input_digest=digest(data), evidence={})
    ctx.store.append(LEASE, action_id='interrupted', step='settlement_close', kind='uncertain',
                     input_digest=digest(data), evidence={})
    try:
        assert watch(ctx, current_block=1) == [{'lease_id': LEASE, 'status': 'retired'}]
        assert [r['op'] for r in ctx.coordinator.requests] == ['drain', 'retire']
        assert ctx.store.slot() is None
        assert any(r['action_id'] == 'interrupted' and r['kind'] == 'resolved'
                   for r in ctx.store.records(LEASE))
    finally:
        ctx.store.close()


def test_opened_close_reconciles_after_interruption(tmp_path):
    ctx, _, _, _ = setup(tmp_path, terminal=True, status=2, settled=1)
    ctx.coordinator.ta_state = ctx.coordinator.job_phase = 'closed'
    data = {'op': 'close', 'lease_id': LEASE, 'generation': 1}
    ctx.store.append(LEASE, action_id='interrupted', step='settlement_close', kind='intent',
                     input_digest=digest(data), evidence={})
    try:
        assert watch(ctx, current_block=1)[0]['status'] == 'watching'
        assert any(r['action_id'] == 'interrupted' and r['kind'] == 'resolved'
                   for r in ctx.store.records(LEASE))
        assert LEASE in ctx.chain.released
    finally:
        ctx.store.close()


@pytest.mark.parametrize('unopened', [False, True])
def test_customer_activity_during_reconciliation_resets_grace(tmp_path, unopened):
    ctx, _, _, _ = setup(tmp_path, status=2 if not unopened else 1)
    ctx.coordinator.idle = 30
    ctx.coordinator.pending = {'status': 'pending', 'sequence': 2}
    if unopened:
        ctx.chain.open_status = lambda lease: 'never_opened'
        ctx.coordinator.ta_state = 'receipt0_pending'
    else:
        ctx.coordinator.cleanup_block = 'operation_pending_at_restart'
        ctx.coordinator.blocked_reason = 'operation pending at coordinator restart'
    original = ctx.coordinator.observe
    count = 0
    def observe(lease):
        nonlocal count
        count += 1
        result = original(lease)
        if count >= 2:
            result['customer_idle_seconds'] = 0
        return result
    ctx.coordinator.observe = observe
    try:
        watch(ctx, current_block=10)
        assert not any(r['op'] == 'close' for r in ctx.coordinator.requests)
    finally:
        ctx.store.close()


def test_customer_terminal_grace_survives_restart_and_close_occurs_at_boundary(tmp_path):
    ctx, _, _, _ = setup(tmp_path, terminal=True)
    ctx.policy.customer_grace_blocks = 3
    try:
        watch(ctx, current_block=10)
        watch(ctx, current_block=12)
        assert not ctx.actors.calls
        assert [r['evidence']['block'] for r in ctx.store.records(LEASE)
                if r['step'] == 'settlement_terminal_seen'] == [10]
        root = ctx.store.root
        ctx.store.close()
        ctx.store = Store(root)
        watch(ctx, current_block=13)
        assert sum(c[1] == 'settlement_close_channel' for c in ctx.actors.calls) == 1
    finally:
        ctx.store.close()


def test_customer_closes_during_terminal_grace(tmp_path):
    ctx, _, _, _ = setup(tmp_path, terminal=True)
    ctx.policy.customer_grace_blocks = 3
    try:
        watch(ctx, current_block=10)
        channel = 'channel-' + LEASE
        state = ctx.chain.states[channel]
        last = receipt(LEASE, 1, hashlib.sha256(receipt(LEASE, 0).to_bytes()).digest())
        ctx.chain.states[channel] = replace(state, status=2, settled_sequence=1,
                                             final_receipt_hash=field(hashlib.sha256(last.to_bytes()).digest()))
        watch(ctx, current_block=12)
        watch(ctx, current_block=13)
        assert not any(c[1] in ('settlement_close_channel', 'settlement_zero_close', 'settlement_finalize')
                       for c in ctx.actors.calls)
    finally:
        ctx.store.close()


def test_manager_terminal_closes_without_customer_grace(tmp_path):
    ctx, _, _, _ = setup(tmp_path, work=False)
    ctx.policy.customer_grace_blocks = 10
    ctx.coordinator.idle = 50
    try:
        watch(ctx, current_block=1)
        assert [r['op'] for r in ctx.coordinator.requests] == ['drain', 'close']
        assert any(c[1] == 'settlement_zero_close' for c in ctx.actors.calls)
    finally:
        ctx.store.close()


def test_manager_close_attribution_survives_restart_after_receipt_read_failure(tmp_path, monkeypatch):
    from runtime.cell.provider import settlement

    ctx, _, _, _ = setup(tmp_path, work=False)
    ctx.policy.customer_grace_blocks = 10
    ctx.coordinator.idle = 50
    original = settlement._receipts
    reads = 0

    def fail_after_close(*args):
        nonlocal reads
        reads += 1
        if reads == 2:
            raise OSError('temporary read failure')
        return original(*args)

    monkeypatch.setattr(settlement, '_receipts', fail_after_close)
    try:
        assert watch(ctx, current_block=1)[0]['status'] == 'blocked'
        assert [r['op'] for r in ctx.coordinator.requests] == ['drain', 'close']
        assert [r['evidence']['block'] for r in ctx.store.records(LEASE)
                if r['step'] == 'settlement_terminal_seen'] == [1]
        root = ctx.store.root
        ctx.store.close()
        ctx.store = Store(root)
        assert watch(ctx, current_block=2)[0]['status'] == 'watching'
        assert [r['op'] for r in ctx.coordinator.requests] == ['drain', 'close']
        assert any(c[1] == 'settlement_zero_close' for c in ctx.actors.calls)
    finally:
        ctx.store.close()


def test_release_uses_matching_anchor_and_backup(tmp_path):
    ctx, _, _, _ = setup(tmp_path, terminal=True, status=2, settled=1)
    try:
        assert watch(ctx, current_block=4)[0]['status'] == 'watching'
        assert [c[1] for c in ctx.actors.calls] == ['settlement_terminal_proof', 'settlement_release']
        backup = ctx.store.lease_dir(LEASE) / 'settlement/private-state.before-release.json'
        assert backup.read_text() == '{"state": "secret"}'
        assert backup.stat().st_mode & 0o777 == 0o600
        release = [r for r in ctx.store.records(LEASE) if r['step'] == 'settlement_release_recorded']
        assert release[0]['evidence']['next_available_epoch'] == '9'
    finally:
        ctx.store.close()


def test_older_channel_is_watched_and_disputed(tmp_path):
    ctx, _, _, _ = setup(tmp_path, lease=LEASE, status=2)
    try:
        ctx.store.clear(LEASE)
        ctx.store.reserve(OTHER)
        assert watch(ctx, current_block=10)[0]['status'] == 'watching'
        assert not ctx.coordinator.requests
        assert any(call[1] == 'settlement_dispute_1' for call in ctx.actors.calls)
    finally:
        ctx.store.close()


def test_close_fence_precedes_receipt_and_config_read(tmp_path):
    ctx, _, _, _ = setup(tmp_path, status=2)
    try:
        del ctx.config['vk_whitelist']
        result = watch(ctx, current_block=10)[0]
        assert result['status'] == 'blocked'
        assert ctx.coordinator.requests[0]['refuse_confirm'] is True
        assert any(r['step'] == 'settlement_closed_seen' and r['evidence']['block'] == 10
                   for r in ctx.store.records(LEASE))
    finally:
        ctx.store.close()


def test_confirmation_accepted_before_drain_is_included(tmp_path):
    ctx, _, last, _ = setup(tmp_path, status=2, work=False)
    original = ctx.coordinator.request
    def with_confirmation(request):
        if request['op'] == 'drain':
            new = receipt(LEASE, 1, hashlib.sha256(last.to_bytes()).digest())
            with (Path(ctx.config['receipt_store_dir']) / (LEASE + '.jsonl')).open('a') as out:
                out.write(json.dumps({'event': 'prc_receipt_confirmed', 'receipt': new.to_hex()}) + '\n')
        return original(request)
    ctx.coordinator.request = with_confirmation
    try:
        assert watch(ctx, current_block=10)[0]['status'] == 'watching'
        assert any(c[1] == 'settlement_dispute_1' for c in ctx.actors.calls)
    finally:
        ctx.store.close()


def test_inflight_confirm_prevents_dispute_until_it_finishes(tmp_path):
    ctx, _, _, _ = setup(tmp_path, status=2)
    original = ctx.coordinator.request
    def pending(request):
        ctx.coordinator.requests.append(request)
        return {'ok': True, 'result': {'status': 'pending', 'outstanding': {'name': 'confirm_state'}}}
    ctx.coordinator.request = pending
    try:
        result = watch(ctx, current_block=10)[0]
        assert result['status'] == 'blocked'
        assert not ctx.actors.calls
        ctx.coordinator.request = original
        assert watch(ctx, current_block=11)[0]['status'] == 'watching'
        assert any(c[1] == 'settlement_dispute_1' for c in ctx.actors.calls)
    finally:
        ctx.store.close()


def test_missed_dispute_is_not_repeated(tmp_path):
    ctx, _, _, _ = setup(tmp_path, status=2)
    ctx.actors.missed = True
    try:
        assert watch(ctx, current_block=1)[0]['status'] == 'missed_dispute'
        assert watch(ctx, current_block=2)[0]['status'] == 'missed_dispute'
        assert sum(c[1] == 'settlement_dispute_1' for c in ctx.actors.calls) == 1
    finally:
        ctx.store.close()


def test_finalize_only_after_window_and_not_when_customer_finalized(tmp_path):
    ctx, _, _, _ = setup(tmp_path, status=2, settled=1)
    ctx.policy.customer_grace_blocks = 3
    try:
        watch(ctx, current_block=10)
        watch(ctx, current_block=18)
        assert not any(c[1] == 'settlement_finalize' for c in ctx.actors.calls)
        watch(ctx, current_block=19)
        assert any(c[1] == 'settlement_finalize' and '--finalize-only' in c[2] for c in ctx.actors.calls)
        ctx.chain.states['channel-' + LEASE] = replace(ctx.chain.states['channel-' + LEASE], status=4)
        before = len(ctx.actors.calls)
        watch(ctx, current_block=20)
        assert len(ctx.actors.calls) == before
    finally:
        ctx.store.close()


def test_customer_finalizes_during_grace(tmp_path):
    ctx, _, _, _ = setup(tmp_path, status=2, settled=1)
    ctx.policy.customer_grace_blocks = 3
    try:
        watch(ctx, current_block=10)
        channel = 'channel-' + LEASE
        ctx.chain.states[channel] = replace(ctx.chain.states[channel], status=4)
        watch(ctx, current_block=19)
        assert not ctx.actors.calls
    finally:
        ctx.store.close()


def test_invalid_receipt_event_does_not_prevent_fencing(tmp_path):
    ctx, _, _, _ = setup(tmp_path, status=2)
    try:
        (Path(ctx.config['receipt_store_dir']) / (LEASE + '.jsonl')).write_text('[]\n')
        assert watch(ctx, current_block=1)[0]['status'] == 'blocked'
        assert ctx.coordinator.requests[0]['refuse_confirm']
    finally:
        ctx.store.close()


def test_idle_after_customer_close_closes_ta_without_second_channel_close(tmp_path):
    ctx, _, _, _ = setup(tmp_path, status=2, settled=1)
    ctx.coordinator.idle = 50
    try:
        assert watch(ctx, current_block=1)[0]['status'] == 'watching'
        assert [r['op'] for r in ctx.coordinator.requests] == ['drain', 'drain', 'close']
        assert not any(c[1] in ('settlement_zero_close', 'settlement_close_channel') for c in ctx.actors.calls)
    finally:
        ctx.store.close()


def test_receipt0_anchor_release_and_backup_precede_proof(tmp_path):
    ctx, zero, _, _ = setup(tmp_path, work=False, terminal=True, status=1)
    # The channel's OPEN anchor is the reduced Receipt0 hash.
    assert ctx.chain.states['channel-' + LEASE].latest_receipt_hash == field(hashlib.sha256(zero.to_bytes()).digest())
    try:
        assert watch(ctx, current_block=1)[0]['status'] == 'watching'
        records = ctx.store.records(LEASE)
        assert any(r['step'] == 'settlement_backup' and r['kind'] == 'result' for r in records)
        assert any(c[1] == 'settlement_release' for c in ctx.actors.calls)
        assert ctx.actors.calls[-2][1] == 'settlement_terminal_proof'
        assert ctx.actors.calls[-1][1] == 'settlement_release'
    finally:
        ctx.store.close()


def test_anchor_mismatch_does_not_release(tmp_path):
    ctx, _, _, _ = setup(tmp_path, terminal=True, status=2, settled=1)
    ctx.chain.states['channel-' + LEASE] = replace(ctx.chain.states['channel-' + LEASE], final_receipt_hash='00' * 32)
    try:
        watch(ctx, current_block=1)
        assert not any(c[1] == 'settlement_release' for c in ctx.actors.calls)
    finally:
        ctx.store.close()


def test_release_requires_rewritten_private_state(tmp_path):
    ctx, _, _, _ = setup(tmp_path, terminal=True, status=2, settled=1)
    original = ctx.actors.run
    def broken_release(*args, **kwargs):
        result = original(*args, **kwargs)
        if args[1] == 'settlement_release':
            Path(ctx.config['private_state']).write_text('{"old": true}')
        return result
    ctx.actors.run = broken_release
    try:
        result = watch(ctx, current_block=1)[0]
        assert result['status'] == 'blocked'
        assert not any(r['step'] == 'settlement_release_recorded' for r in ctx.store.records(LEASE))
    finally:
        ctx.store.close()


@pytest.mark.parametrize('failure', [None, RuntimeError('unavailable')])
def test_unknown_release_state_never_sends_and_does_not_stop_other_channels(tmp_path, failure):
    ctx, _, _, _ = setup(tmp_path, terminal=True, status=2, settled=1)
    receipts = Path(ctx.config['receipt_store_dir'])
    zero, _, _ = events(receipts / (OTHER + '.jsonl'), OTHER, work=False)
    other_channel = 'channel-' + OTHER
    ctx.chain.states[other_channel] = ChannelState(
        1, 1, 0, field(hashlib.sha256(zero.to_bytes()).digest()), '00' * 32, 5, '00' * 32)
    claim = {'activation': {'authorization_context': {'channel_address': other_channel}}, 'generation': 2}
    ctx.store.append(OTHER, action_id='bb', step='admission_claim', kind='result',
                     input_digest=digest(claim), evidence=claim)
    def unavailable(lease):
        if lease == LEASE:
            if isinstance(failure, Exception):
                raise failure
            return failure
        return False
    ctx.chain.release_seen = unavailable
    try:
        outcomes = watch(ctx, current_block=1)
        assert outcomes == [{'lease_id': LEASE, 'status': 'blocked', 'reason': 'release state unavailable'},
                            {'lease_id': OTHER, 'status': 'watching'}]
        assert not any(call[1] == 'settlement_release' for call in ctx.actors.calls)
    finally:
        ctx.store.close()


@pytest.mark.parametrize('work,terminal,status,settled,step,sequence', [
    (True, True, 1, 0, 'settlement_close_channel', 1),
    (False, True, 1, 0, 'settlement_zero_close', 0),
    (True, False, 2, 0, 'settlement_dispute_1', 1),
    (True, False, 2, 1, 'settlement_finalize', 1),
])
def test_lab_gate_holds_and_releases_settlement_actions(tmp_path, work, terminal, status, settled, step, sequence):
    ctx, _, _, _ = setup(tmp_path, work=work, terminal=terminal, status=status, settled=settled)
    ctx.config['lab_settlement_gate'] = True
    try:
        if step == 'settlement_finalize':
            assert watch(ctx, current_block=1)[0]['status'] == 'watching'
        result = watch(ctx, current_block=10)
        assert result == [{'lease_id': LEASE, 'status': 'gated'}]
        assert not ctx.actors.calls
        gate = ctx.store.root / 'lab-gate'
        pending = gate / (LEASE + '.' + step + '.pending.json')
        data = json.loads(pending.read_text())
        assert data == {'lease_id': LEASE, 'step': step, 'sequence': sequence,
                        'description': data['description']}
        assert isinstance(data['description'], str) and '\n' not in data['description'] and data['description']
        original = pending.read_bytes()
        assert watch(ctx, current_block=11)[0]['status'] == 'gated'
        assert pending.read_bytes() == original
        (gate / (LEASE + '.' + step + '.release')).touch()
        assert watch(ctx, current_block=12)[0]['status'] == 'watching'
        assert sum(call[1] == step for call in ctx.actors.calls) == 1
        assert pending.read_bytes() == original
    finally:
        ctx.store.close()


def test_gated_dispute_still_reports_actor_window_refusal(tmp_path):
    ctx, _, _, _ = setup(tmp_path, status=2)
    ctx.config['lab_settlement_gate'] = True
    try:
        assert watch(ctx, current_block=1)[0]['status'] == 'gated'
        ctx.actors.missed = True
        (ctx.store.root / 'lab-gate' / (LEASE + '.settlement_dispute_1.release')).touch()
        assert watch(ctx, current_block=20)[0]['status'] == 'missed_dispute'
        assert sum(call[1] == 'settlement_dispute_1' for call in ctx.actors.calls) == 1
    finally:
        ctx.store.close()


def test_gated_lease_does_not_hold_other_lease(tmp_path):
    ctx, _, _, _ = setup(tmp_path, status=2)
    ctx.config['lab_settlement_gate'] = True
    receipts = Path(ctx.config['receipt_store_dir'])
    zero, last, _ = events(receipts / (OTHER + '.jsonl'), OTHER)
    channel = 'channel-' + OTHER
    ctx.chain.states[channel] = ChannelState(
        1, 2, 0, field(hashlib.sha256(zero.to_bytes()).digest()),
        field(hashlib.sha256(last.to_bytes()).digest()), 5, '00' * 32)
    claim = {'activation': {'authorization_context': {'channel_address': channel}}, 'generation': 2}
    ctx.store.append(OTHER, action_id='bb', step='admission_claim', kind='result',
                     input_digest=digest(claim), evidence=claim)
    gate = ctx.store.root / 'lab-gate'
    gate.mkdir()
    (gate / (OTHER + '.settlement_dispute_1.release')).touch()
    try:
        assert watch(ctx, current_block=1) == [{'lease_id': LEASE, 'status': 'gated'},
                                               {'lease_id': OTHER, 'status': 'watching'}]
        assert [call[:2] for call in ctx.actors.calls] == [
            (OTHER, 'settlement_proof_1'), (OTHER, 'settlement_dispute_1')]
        assert ctx.chain.states[channel].settled_sequence == 1
    finally:
        ctx.store.close()

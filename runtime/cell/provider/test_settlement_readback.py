"""Watcher recovery when the TA closed before its terminal event was retained."""
import hashlib
import json
from dataclasses import replace

import pytest

from protocol.coordinator_control import validate_request
from protocol.receipts.client_protocol import ReceiptV2
from runtime.cell.provider.settlement import watch
from runtime.cell.provider.store import digest
from runtime.cell.provider.test_settlement import LEASE, receipt, setup


READBACK_BLOCK = 'terminal receipt missing after coordinator restart'


def closed_without_terminal(ctx, terminal, *, block=READBACK_BLOCK, lose_reply=False,
                            refuse_readback=False, mismatch_reply=False):
    """Model coordinator restart with a closed TA and no close_job event."""
    coordinator = ctx.coordinator
    path = coordinator.tmp / (LEASE + '.jsonl')
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    for row in rows:
        if row.get('event') == 'begin_job':
            begin = ReceiptV2.from_hex(row['receipt'])
            row['receipt'] = replace(begin, client_cosig=bytes(64)).to_hex()
    path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
    coordinator.ta_state = 'closed'
    # Rebuild returns before populating the runtime job; observe can report idle.
    coordinator.job_phase = 'idle'
    coordinator.blocked_reason = block
    coordinator.idle = 0
    old_request = coordinator.request
    calls = []

    def request(req):
        if req['op'] == 'evidence':
            return old_request(req)
        validate_request(req)
        if req['op'] != 'close':
            if coordinator.blocked_reason:
                coordinator.requests.append(req)
                return {'ok': False, 'error': {'code': 'blocked', 'message': coordinator.blocked_reason}}
            return old_request(req)
        calls.append(req)
        coordinator.requests.append(req)
        if coordinator.blocked_reason not in (None, READBACK_BLOCK) or coordinator.ta_state != 'closed':
            return {'ok': False, 'error': {'code': 'blocked', 'message': 'readback refused'}}
        if refuse_readback:
            return {'ok': False, 'error': {'code': 'blocked', 'message': 'TA refused close readback'}}
        with path.open('a') as stream:
            stream.write(json.dumps({'event': 'close_readback_intent'}) + '\n')
            stream.write(json.dumps({'event': 'close_job', 'receipt': terminal.to_hex()}) + '\n')
        coordinator.blocked_reason = None
        coordinator.job_phase = 'closed'
        if lose_reply and len(calls) == 1:
            raise OSError('coordinator reply lost after terminal append')
        returned = replace(terminal, prev_hash=b'x' * 32) if mismatch_reply else terminal
        return {'ok': True, 'result': {'terminal_receipt': returned.to_hex()}}

    coordinator.request = request
    return calls


def unconfirmed_history(ctx):
    initial = receipt(LEASE, 0, signed=False)
    origin = hashlib.sha256(initial.to_bytes()).digest()
    terminal = replace(receipt(LEASE, 1, origin, signed=False), origin_hash=origin)
    path = ctx.coordinator.tmp / (LEASE + '.jsonl')
    path.write_text(json.dumps({'event': 'begin_job', 'receipt': initial.to_hex(),
                                'client_pubkey': '11' * 64}) + '\n')
    return initial, terminal


def confirmed_terminal(initial, end):
    return replace(end, origin_hash=hashlib.sha256(initial.to_bytes()).digest())


def assert_journalled_readback(ctx, calls):
    assert len(calls) == 1
    records = [r for r in ctx.store.records(LEASE) if r['action_id'] == calls[0]['action_id']]
    assert [(r['step'], r['kind']) for r in records] == [
        ('settlement_close_readback', 'intent'), ('settlement_close_readback', 'result')]
    assert records[-1]['evidence']['result']['terminal_receipt']


@pytest.mark.parametrize('opened', [False, True])
def test_customer_close_readback_continues_to_release_or_retirement(tmp_path, opened):
    ctx, zero, _, end = setup(tmp_path, status=2, settled=1)
    if not opened:
        ctx.chain.open_status = lambda lease: 'never_opened'
        ctx.chain.available = lambda lease: True
        zero, terminal = unconfirmed_history(ctx)
    else:
        terminal = confirmed_terminal(zero, end)
    calls = closed_without_terminal(ctx, terminal)
    try:
        result = watch(ctx, current_block=10)
        assert_journalled_readback(ctx, calls)
        rows = [json.loads(line) for line in (ctx.coordinator.tmp / (LEASE + '.jsonl')).read_text().splitlines()]
        assert rows[-1] == {'event': 'close_job', 'receipt': terminal.to_hex()}
        if opened:
            assert result[0]['status'] == 'watching'
            assert LEASE in ctx.chain.released
            assert any(call[1] == 'settlement_release' for call in ctx.actors.calls)
        else:
            assert result == [{'lease_id': LEASE, 'status': 'retired'}]
            assert ctx.store.slot() is None
            assert [req['op'] for req in ctx.coordinator.requests] == ['close', 'drain', 'retire']
        watch(ctx, current_block=11)
        assert len(calls) == 1
    finally:
        ctx.store.close()


def test_customer_close_readback_preserves_customer_channel_close_grace(tmp_path):
    ctx, zero, _, end = setup(tmp_path, status=1, work=False)
    ctx.policy.customer_grace_blocks = 10
    terminal = confirmed_terminal(zero, end)
    calls = closed_without_terminal(ctx, terminal)
    try:
        assert watch(ctx, current_block=10)[0]['status'] == 'watching'
        assert_journalled_readback(ctx, calls)
        assert not any(call[1] in ('settlement_zero_close', 'settlement_close_channel') for call in ctx.actors.calls)
        assert watch(ctx, current_block=19)[0]['status'] == 'watching'
        assert not any(call[1] in ('settlement_zero_close', 'settlement_close_channel') for call in ctx.actors.calls)
        watch(ctx, current_block=20)
        assert any(call[1] == 'settlement_zero_close' for call in ctx.actors.calls)
        assert len(calls) == 1
    finally:
        ctx.store.close()


@pytest.mark.parametrize('block', [None, READBACK_BLOCK])
def test_unresolved_provider_close_reads_back_missing_terminal(tmp_path, block):
    ctx, zero, _, end = setup(tmp_path, status=2, settled=1)
    calls = closed_without_terminal(ctx, confirmed_terminal(zero, end), block=block)
    key = digest({'op': 'close', 'lease_id': LEASE, 'generation': 1})
    ctx.store.append(LEASE, action_id='interrupted', step='settlement_close', kind='intent', input_digest=key, evidence={})
    ctx.store.append(LEASE, action_id='interrupted', step='settlement_close', kind='uncertain', input_digest=key, evidence={})
    try:
        assert watch(ctx, current_block=10)[0]['status'] == 'watching'
        assert_journalled_readback(ctx, calls)
        records = ctx.store.records(LEASE)
        assert any(r['action_id'] == 'interrupted' and r['kind'] == 'resolved' and
                   r['evidence']['result']['terminal_receipt'] == confirmed_terminal(zero, end).to_hex() for r in records)
        assert LEASE in ctx.chain.released
        watch(ctx, current_block=11)
        assert len(calls) == 1
    finally:
        ctx.store.close()


def test_readback_reply_lost_after_append_recovers_without_second_close(tmp_path):
    ctx, zero, _, end = setup(tmp_path, status=2, settled=1)
    calls = closed_without_terminal(ctx, confirmed_terminal(zero, end), lose_reply=True)
    key = digest({'op': 'close', 'lease_id': LEASE, 'generation': 1})
    ctx.store.append(LEASE, action_id='interrupted', step='settlement_close', kind='intent', input_digest=key, evidence={})
    try:
        assert watch(ctx, current_block=10)[0]['status'] == 'blocked'
        assert len(calls) == 1
        assert watch(ctx, current_block=11)[0]['status'] == 'watching'
        assert len(calls) == 1
        records = ctx.store.records(LEASE)
        assert any(r['action_id'] == 'interrupted' and r['kind'] == 'resolved' for r in records)
        assert any(r['action_id'] == calls[0]['action_id'] and r['kind'] == 'resolved' for r in records)
        assert LEASE in ctx.chain.released
    finally:
        ctx.store.close()


@pytest.mark.parametrize('opened', [False, True])
@pytest.mark.parametrize('block', ['receipt history or TA state unavailable after coordinator restart',
                                   'terminal receipt differs from TA after coordinator restart'])
def test_other_restart_blocks_never_trigger_close(tmp_path, block, opened):
    ctx, zero, _, end = setup(tmp_path, status=1, work=False)
    if opened:
        terminal = confirmed_terminal(zero, end)
    else:
        ctx.chain.open_status = lambda lease: 'never_opened'
        _, terminal = unconfirmed_history(ctx)
    calls = closed_without_terminal(ctx, terminal, block=block)
    ctx.coordinator.idle = 60
    try:
        outcome = watch(ctx, current_block=10)
        assert outcome[0]['status'] == 'blocked'
        assert not calls
        assert not any(req['op'] == 'close' for req in ctx.coordinator.requests)
        assert not any(r['step'] == 'settlement_close_readback' for r in ctx.store.records(LEASE))
    finally:
        ctx.store.close()


def test_unresolved_retirement_close_reads_back_then_retires(tmp_path):
    ctx, _, _, _ = setup(tmp_path, status=1, work=False)
    ctx.chain.open_status = lambda lease: 'never_opened'
    ctx.chain.available = lambda lease: True
    _, terminal = unconfirmed_history(ctx)
    calls = closed_without_terminal(ctx, terminal)
    key = digest({'op': 'close', 'lease_id': LEASE, 'generation': 1})
    ctx.store.append(LEASE, action_id='retirement-close', step='close', kind='intent', input_digest=key, evidence={})
    ctx.store.append(LEASE, action_id='retirement-close', step='close', kind='uncertain', input_digest=key, evidence={})
    try:
        assert watch(ctx, current_block=10) == [{'lease_id': LEASE, 'status': 'retired'}]
        assert_journalled_readback(ctx, calls)
        assert any(r['action_id'] == 'retirement-close' and r['kind'] == 'resolved' and
                   r['evidence']['result']['terminal_receipt'] == terminal.to_hex()
                   for r in ctx.store.records(LEASE))
        assert [req['op'] for req in ctx.coordinator.requests] == ['close', 'drain', 'retire']
        assert ctx.store.slot() is None
    finally:
        ctx.store.close()


def test_retained_provider_end_resolves_interrupted_close_without_readback(tmp_path):
    ctx, zero, _, end = setup(tmp_path, status=2, settled=1)
    terminal = confirmed_terminal(zero, end)
    with (ctx.coordinator.tmp / (LEASE + '.jsonl')).open('a') as stream:
        stream.write(json.dumps({'event': 'provider_end', 'receipt': terminal.to_hex()}) + '\n')
    ctx.coordinator.ta_state = ctx.coordinator.job_phase = 'closed'
    key = digest({'op': 'close', 'lease_id': LEASE, 'generation': 1})
    ctx.store.append(LEASE, action_id='interrupted', step='settlement_close', kind='intent', input_digest=key, evidence={})
    try:
        assert watch(ctx, current_block=10)[0]['status'] == 'watching'
        assert any(r['action_id'] == 'interrupted' and r['kind'] == 'resolved' and
                   r['evidence']['result']['terminal_receipt'] == terminal.to_hex()
                   for r in ctx.store.records(LEASE))
        assert not any(req['op'] == 'close' for req in ctx.coordinator.requests)
        assert LEASE in ctx.chain.released
    finally:
        ctx.store.close()


def test_other_block_never_triggers_readback_of_unresolved_close(tmp_path):
    ctx, zero, _, end = setup(tmp_path, status=2, settled=1)
    calls = closed_without_terminal(ctx, confirmed_terminal(zero, end),
                                    block='terminal receipt differs from TA after coordinator restart')
    key = digest({'op': 'close', 'lease_id': LEASE, 'generation': 1})
    ctx.store.append(LEASE, action_id='interrupted', step='settlement_close', kind='intent', input_digest=key, evidence={})
    try:
        assert watch(ctx, current_block=10)[0]['status'] == 'blocked'
        assert not calls
        assert not any(r['step'] == 'settlement_close_readback' for r in ctx.store.records(LEASE))
        assert not any(r['action_id'] == 'interrupted' and r['kind'] == 'resolved' for r in ctx.store.records(LEASE))
    finally:
        ctx.store.close()


@pytest.mark.parametrize('mode', ['refused', 'mismatch'])
def test_readback_refusal_or_mismatched_receipt_keeps_provider_close_unresolved(tmp_path, mode):
    ctx, zero, _, end = setup(tmp_path, status=2, settled=1)
    calls = closed_without_terminal(ctx, confirmed_terminal(zero, end),
                                    refuse_readback=(mode == 'refused'), mismatch_reply=(mode == 'mismatch'))
    key = digest({'op': 'close', 'lease_id': LEASE, 'generation': 1})
    ctx.store.append(LEASE, action_id='interrupted', step='settlement_close', kind='intent', input_digest=key, evidence={})
    try:
        assert watch(ctx, current_block=10)[0]['status'] == 'blocked'
        assert len(calls) == 1
        records = ctx.store.records(LEASE)
        assert not any(r['action_id'] == 'interrupted' and r['kind'] == 'resolved' for r in records)
        assert LEASE not in ctx.chain.released
        assert ctx.store.slot()['lease_id'] == LEASE
        assert not any(call[1] == 'settlement_release' for call in ctx.actors.calls)
        assert watch(ctx, current_block=11)[0]['status'] == 'blocked'
        assert len(calls) == 1
        assert not any(r['action_id'] == 'interrupted' and r['kind'] == 'resolved' for r in ctx.store.records(LEASE))
    finally:
        ctx.store.close()


@pytest.mark.parametrize('mode', ['refused', 'mismatch'])
@pytest.mark.parametrize('opened', [False, True])
def test_customer_readback_failure_stays_blocked_after_store_reopen(tmp_path, opened, mode):
    from runtime.cell.provider.store import Store

    ctx, zero, _, end = setup(tmp_path, status=2, settled=1)
    if opened:
        terminal = confirmed_terminal(zero, end)
    else:
        ctx.chain.open_status = lambda lease: 'never_opened'
        ctx.chain.available = lambda lease: True
        _, terminal = unconfirmed_history(ctx)
    calls = closed_without_terminal(ctx, terminal, refuse_readback=(mode == 'refused'),
                                    mismatch_reply=(mode == 'mismatch'))
    root = ctx.store.root
    try:
        assert watch(ctx, current_block=10)[0]['status'] == 'blocked'
        assert len(calls) == 1
        assert LEASE not in ctx.chain.released
        assert ctx.store.slot()['lease_id'] == LEASE
        ctx.store.close()
        ctx.store = Store(root)
        assert watch(ctx, current_block=11)[0]['status'] == 'blocked'
        assert len(calls) == 1
        assert LEASE not in ctx.chain.released
        assert ctx.store.slot()['lease_id'] == LEASE
        assert not any(call[1] == 'settlement_release' for call in ctx.actors.calls)
        assert not any(req['op'] == 'retire' for req in ctx.coordinator.requests)
    finally:
        ctx.store.close()


@pytest.mark.parametrize('opened', [False, True])
def test_watcher_reads_back_through_real_coordinator_then_finishes(tmp_path, opened):
    from protocol.opening.open_flow import bytes32_to_field_hex
    from runtime.cell.coordinator.test_auth_session import JOB_ID
    from runtime.cell.coordinator.test_restart_recovery import setup_job, restart
    from runtime.cell.coordinator.test_session import make_receipt_hex

    env, initial, accepted = setup_job(tmp_path / 'coordinator', confirmed=opened)
    previous = hashlib.sha256(bytes.fromhex(accepted if opened else initial)).digest()
    terminal = bytearray.fromhex(make_receipt_hex(job_id=bytes.fromhex(JOB_ID), sequence=1,
        command_digest=bytes(32), sensor_digest=bytes(32), origin_hash=previous))
    terminal[36:68] = previous
    env.ta.receipt = env.ta.terminal = terminal.hex()
    control = restart(env)

    class DirectControl:
        def __init__(self):
            self.requests = []
        def observe(self, lease):
            reply = control.observe(lease)
            assert reply['ok']
            return reply['result']
        def request(self, request):
            if request['op'] != 'evidence':
                self.requests.append(request)
            return control.request(request)

    fixture_dir = tmp_path / 'fixture'
    fixture_dir.mkdir()
    ctx, _, _, _ = setup(fixture_dir, lease=JOB_ID, status=2, settled=0)
    ctx.coordinator = DirectControl()
    if opened:
        channel = 'channel-' + JOB_ID
        ctx.chain.states[channel] = replace(ctx.chain.states[channel],
            final_receipt_hash=bytes32_to_field_hex(previous))
    else:
        ctx.chain.open_status = lambda lease: 'never_opened'
        ctx.chain.available = lambda lease: True
    try:
        assert control.observe(JOB_ID)['result']['blocked_reason'] == READBACK_BLOCK
        outcome = watch(ctx, current_block=10)
        assert [req['op'] for req in ctx.coordinator.requests].count('close') == 1
        assert env.ta.calls.count('close_job') == 1
        assert control.observe(JOB_ID)['result']['blocked_reason'] is None
        retained = env.receipts.read_events(JOB_ID)
        assert retained[-1]['event'] == 'close_job' and retained[-1]['receipt'] == terminal.hex()
        if opened:
            assert outcome[0]['status'] == 'watching'
            assert JOB_ID in ctx.chain.released
        else:
            assert outcome == [{'lease_id': JOB_ID, 'status': 'retired'}]
            assert [req['op'] for req in ctx.coordinator.requests] == ['close', 'drain', 'retire']
            assert ctx.store.slot() is None
    finally:
        ctx.store.close()


@pytest.mark.parametrize('steps', [('settlement_close', 'settlement_close'),
                                    ('settlement_close', 'close')])
def test_multiple_unresolved_provider_closes_stay_blocked_without_readback(tmp_path, steps):
    ctx, zero, _, end = setup(tmp_path, status=2, settled=1)
    calls = closed_without_terminal(ctx, confirmed_terminal(zero, end))
    key = digest({'op': 'close', 'lease_id': LEASE, 'generation': 1})
    for number, step in enumerate(steps):
        ctx.store.append(LEASE, action_id=f'interrupted-{number}', step=step, kind='intent',
                         input_digest=key, evidence={})
    try:
        assert watch(ctx, current_block=10)[0]['status'] == 'blocked'
        assert not calls
        assert not any(r['step'] == 'settlement_close_readback' for r in ctx.store.records(LEASE))
        assert not any(r['kind'] == 'resolved' for r in ctx.store.records(LEASE))
        assert LEASE not in ctx.chain.released
        assert ctx.store.slot()['lease_id'] == LEASE
    finally:
        ctx.store.close()

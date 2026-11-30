"""Host checks for the abandoned-customer scenario observations."""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from lab.lease_acceptance.model import StepFailed
from lab.lease_acceptance.scenarios import load
from lab.lease_acceptance.steps import abandonment


class Context:
    def __init__(self, outputs, chain=None):
        self.outputs = outputs
        self.chain = chain
        self.site = SimpleNamespace(get=lambda key, default: default)

    def get(self, key):
        return self.outputs[key]

    def boundary(self, key):
        assert key == 'chain'
        return self.chain


def test_attack_cost_uses_all_transaction_receipts_and_slot_recovery():
    receipts = {'p': {'transactionFee': 2}, 'm': {'transactionFee': 3}, 'd': {'transactionFee': '4'},
                'f': {'transactionFee': '0x5'}, 'c': {'transactionFee': 6}}
    chain = SimpleNamespace(node=lambda method, tx: receipts[tx])
    ctx = Context({'prepare_customer_transactions': ['p', 'm'], 'fund_channel_transactions': ['d', 'f'],
                   'cancel_transactions': ['c'], 'abandonment_started_at': 100, 'provider_slot_recovered_at': 110}, chain)
    with patch.object(abandonment.time, 'time', return_value=110):
        assert abandonment.attack_cost_and_recovery().perform(ctx) == {
            'attack_transaction_fees': 20, 'attack_fee_transactions': ['p', 'm', 'd', 'f', 'c'],
            'attack_fee_components': {'prepare': 5, 'fund': 9, 'cancel': 6}, 'fee_payment_mode': 'sponsored',
            'observed_provider_recovery_seconds': 10}
    receipts['c'] = {}
    with pytest.raises(StepFailed, match='does not report a fee'):
        abandonment.attack_cost_and_recovery().perform(ctx)


def test_unopened_retirement_requires_terminal_and_retirement(tmp_path):
    from runtime.cell.provider.settlement import watch
    from runtime.cell.provider.test_settlement import LEASE, receipt, setup

    # Use the actual watcher and retirement code to write the records the
    # harness reads. A hand-written dictionary can repeat the wrong step name.
    provider, _, _, _ = setup(tmp_path, work=False)
    provider.chain.open_status = lambda lease: 'never_opened'
    provider.chain.available = lambda lease: True
    provider.coordinator.ta_state = provider.coordinator.job_phase = 'receipt0_pending'
    provider.coordinator.idle = 30
    begin = receipt(LEASE, 0, signed=False)
    (provider.coordinator.tmp / (LEASE + '.jsonl')).write_text(
        json.dumps({'event': 'begin_job', 'receipt': begin.to_hex()}) + '\n')
    path = tmp_path / 'receipt.hex'
    path.write_text(begin.to_hex())
    ctx = Context({'deal_id': LEASE, 'unconfirmed_receipt': {'artifact': str(path)}})
    try:
        assert watch(provider, current_block=2) == [{'lease_id': LEASE, 'status': 'retired'}]
        records = {row['step']: row['evidence'] for row in provider.store.records(LEASE)
                   if row['kind'] in ('result', 'resolved')}
        assert 'settlement_close' in records and 'close' not in records
        with patch.object(abandonment.observe_provider, '_journal', side_effect=lambda _ctx, name: records.get(name)):
            assert abandonment.wait_unopened_retirement(timeout=0).perform(ctx) == {'provider_ended': True}
            terminal = records['settlement_close']['result']['terminal_receipt']
            bad = bytearray.fromhex(terminal)
            bad[36] ^= 1
            records['settlement_close']['result']['terminal_receipt'] = bad.hex()
            with pytest.raises(StepFailed, match='does not chain'):
                abandonment.wait_unopened_retirement(timeout=0).perform(ctx)
            records['settlement_close'] = {'result': {}}
            with pytest.raises(StepFailed, match='timed out'):
                abandonment.wait_unopened_retirement(timeout=0).perform(ctx)
    finally:
        provider.store.close()


def test_abandonment_scenarios_order_the_checks_and_readmission():
    for name in ('abandoned_after_begin', 'abandoned_with_operation_pending'):
        scenario = load(name)
        assert scenario.dependency_problems() == []
        ids = [step.id for step in scenario.steps]
        assert ids.index('wait_provider_slot_clear') < ids.index('next_wait_lease_admitted')
    unopened = load('abandoned_after_begin')
    ids = [step.id for step in unopened.steps]
    assert ids.index('finish_unconfirmed') < ids.index('cancel') < ids.index('wait_unopened_retirement')
    pending = load('abandoned_with_operation_pending')
    ids = [step.id for step in pending.steps]
    assert ids.index('pending_operation') < ids.index('wait_provider_close') < ids.index('wait_release_recorded')
    assert pending.outcome.expectations['settled_sequence'] == 1


def test_fee_inputs_are_real_actor_outputs():
    scenario = load('abandoned_after_begin')
    by_id = {step.id: step for step in scenario.steps}
    for name in ('prepare_customer', 'fund_channel', 'cancel'):
        assert name + '_transactions' in by_id[name].provides
        assert name + '_transactions' in by_id['attack_cost_and_recovery'].needs


def test_pending_operation_requires_unconfirmed_second_dispatch(tmp_path):
    work = tmp_path / 'work'
    (work / '00').mkdir(parents=True)
    (work / '01').mkdir()
    (work / '00' / 'confirmed-receipt.bin').write_bytes(b'accepted')
    response = work / '01' / 'response.json'
    response.write_text(json.dumps({'status': 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE'}))
    ctx = Context({'prc_work_output': str(work), 'job_id': 'job', 'receipt0_ready': {},
                   'controller_service': {'output': str(tmp_path)}, 'coordinator_service': {'name': 'coord'}})
    ctx.step_dir = tmp_path / 'artifacts'
    ctx.step_dir.mkdir()
    ctx.boundary = lambda key: SimpleNamespace(config=lambda name: {'prc_archive': '/archive'})
    with patch.object(abandonment.session, 'receipt0_sha256', return_value='origin'), \
            patch.object(abandonment.session, 'check_confirmed_receipt') as check, \
            patch.object(abandonment.session, '_local_listing', return_value={}), \
            patch.object(abandonment.session, '_jetson_listing', return_value={}), \
            patch.object(abandonment.session, 'check_paid_dispatches', return_value={'operations': ['a', 'b']}) as dispatch:
        result = abandonment.pending_operation().perform(ctx)
        assert result['run_operations_accepted_sequence'] == 1
        check.assert_called_once()
        dispatch.assert_called_once_with({}, {}, 2)
        (work / '01' / 'confirmed-receipt.bin').write_bytes(b'wrong')
        with pytest.raises(StepFailed, match='not left pending'):
            abandonment.pending_operation().perform(ctx)

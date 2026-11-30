"""Package expiry is a manager decision that cannot disappear on a later poll."""
from runtime.cell.provider.admission_step import admit_from_inbox
from runtime.cell.provider.manager import ProviderManager, run_once
from runtime.cell.provider.opening import _package_expired, expire_packages
from runtime.cell.provider.store import Store
from runtime.cell.provider.test_admission_step import setup


def expired_records(store, lease):
    return [r for r in store.records(lease) if r['step'] == 'package_expired']


def test_expiry_is_written_once_and_survives_lower_or_unavailable_block(tmp_path):
    with Store(tmp_path) as store:
        ctx, issued, _, _ = setup(store)
        lease = issued.expected_deal_id
        assert expire_packages(ctx, current_block=29) == []
        assert not expired_records(store, lease)
        assert expire_packages(ctx, current_block=30) == [{'lease_id': lease, 'status': 'expired'}]
        record = expired_records(store, lease)[0]
        assert record['kind'] == 'result'
        assert record['evidence'] == {'issued_block': 10, 'lifetime': 20, 'observed_block': 30}
        for block in (31, 2, None):
            assert expire_packages(ctx, current_block=block) == []
            assert _package_expired(store.records(lease), block, 20) is True
        assert expired_records(store, lease) == [record]


def test_recorded_expiry_refuses_admission_at_lower_block_before_claim(tmp_path):
    with Store(tmp_path) as store:
        ctx, issued, authorization, notice = setup(store)
        expire_packages(ctx, current_block=30)
        manager = ProviderManager(store, ctx.coordinator, ctx.chain, ctx.policy, ctx.messages)
        assert manager.admit(issued, authorization, notice, current_block=11) == {
            'status': 'refused', 'reason': 'opening package expired'}
        ctx.messages.messages['OpeningAuthorization'] = [{**authorization, 'delivery_id': '1'}]
        ctx.messages.messages['InitDepositNotice'] = [{**notice, 'delivery_id': '2'}]
        assert admit_from_inbox(ctx, current_block=11)[-1]['reason'] == 'opening package expired'
        assert not any(r['step'] == 'admission_claim' for r in store.records(issued.expected_deal_id))
        assert not ctx.coordinator.requests


def test_claim_written_before_expiry_wins(tmp_path):
    with Store(tmp_path) as store:
        ctx, issued, authorization, notice = setup(store)
        manager = ProviderManager(store, ctx.coordinator, ctx.chain, ctx.policy, ctx.messages)
        assert manager.admit(issued, authorization, notice, current_block=11)['status'] == 'admitted'
        assert expire_packages(ctx, current_block=30) == []
        assert not expired_records(store, issued.expected_deal_id)
        assert _package_expired(store.records(issued.expected_deal_id), 30, 20) is False


def test_paused_intake_records_no_expiry_and_run_once_skips_step(tmp_path):
    with Store(tmp_path) as store:
        ctx, issued, _, _ = setup(store)
        store.set_intake_paused(True)
        before = store.records(issued.expected_deal_id)
        assert expire_packages(ctx, current_block=30) == []
        assert run_once(ctx, current_block=30, steps=[expire_packages]) == []
        assert store.records(issued.expected_deal_id) == before
        store.set_intake_paused(False)
        assert run_once(ctx, current_block=30, steps=[expire_packages]) == [
            {'lease_id': issued.expected_deal_id, 'status': 'expired'}]


def test_withdrawn_and_ended_packages_get_no_expiry_record(tmp_path):
    for step in ('package_withdrawal', 'admission_ended'):
        with Store(tmp_path / step) as store:
            ctx, issued, _, _ = setup(store)
            evidence = {'result': {'outcome': 'withdrawn'}} if step == 'package_withdrawal' else {}
            store.append(issued.expected_deal_id, action_id=step, step=step, kind='result',
                         input_digest=step, evidence=evidence)
            assert expire_packages(ctx, current_block=30) == []
            assert not expired_records(store, issued.expected_deal_id)

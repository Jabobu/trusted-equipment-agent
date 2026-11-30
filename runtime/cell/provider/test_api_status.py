from protocol.setup.messages import sign_message
from protocol.opening.test_open_flow import COMMS_CLIENT_KEY
from runtime.cell.provider.admission_step import admit_from_inbox
from runtime.cell.provider.api_status import lease_response, request_status
from runtime.cell.provider.setup_messages import SetupMessageStore
from runtime.cell.provider.manager import run_once
from runtime.cell.provider.opening import expire_packages
from runtime.cell.provider.store import Store
from runtime.cell.provider.test_admission_step import setup


def test_admission_message_status_tracks_claim_not_failed_pair(tmp_path):
    with Store(tmp_path) as store:
        ctx, issued, authorization, notice = setup(store)
        inbox = SetupMessageStore(store)
        ctx.messages = inbox
        a = inbox.add_inbox(authorization)
        assert request_status(store.conn, a)['status'] == 'received'
        admit_from_inbox(ctx, current_block=11)
        assert request_status(store.conn, a)['reason'] == 'awaiting paired message'
        mismatch = sign_message({**notice, 'deal_terms_commitment': 'ff' * 32}, COMMS_CLIENT_KEY)
        b = inbox.add_inbox(mismatch)
        admit_from_inbox(ctx, current_block=11)
        assert request_status(store.conn, a)['status'] == 'pending'
        assert 'last pairing refused' in request_status(store.conn, b)['reason']
        c = inbox.add_inbox(notice)
        admit_from_inbox(ctx, current_block=12)
        assert request_status(store.conn, a)['status'] == 'admitted'
        assert request_status(store.conn, b)['status'] == 'not used'
        assert request_status(store.conn, c)['status'] == 'admitted'
        assert request_status(store.conn, a, current_block=100, package_lifetime_blocks=20)['status'] == 'admitted'


def test_expiry_and_withdrawal_precede_unclaimed_pair(tmp_path):
    with Store(tmp_path) as store:
        ctx, issued, authorization, _ = setup(store)
        ctx.messages = SetupMessageStore(store)
        a = ctx.messages.add_inbox(authorization)
        admit_from_inbox(ctx, current_block=11)
        assert request_status(store.conn, a, current_block=30, package_lifetime_blocks=20)['status'] == 'pending'
        expire_packages(ctx, current_block=30)
        assert request_status(store.conn, a, current_block=30, package_lifetime_blocks=20)['reason'] == 'package expired'
        store.append(issued.expected_deal_id, action_id='withdrawal', step='package_withdrawal', kind='result', input_digest='x',
                     evidence={'result': {'outcome': 'withdrawn', 'withdrawal_hash': 'a', 'reason': ''}})
        assert request_status(store.conn, a, current_block=30, package_lifetime_blocks=20)['reason'] == 'package withdrawn'


def test_expiry_status_is_final_only_after_manager_record_and_survives_restart(tmp_path):
    with Store(tmp_path) as store:
        ctx, issued, authorization, _ = setup(store)
        ctx.messages = SetupMessageStore(store)
        a = ctx.messages.add_inbox(authorization)
        admit_from_inbox(ctx, current_block=11)
        # A caller's block observation cannot finalize a pending request.
        assert request_status(store.conn, a, current_block=100, package_lifetime_blocks=20)['status'] == 'pending'
        assert lease_response(store.conn, issued.expected_deal_id,
                              issued.expected_client_comms_pubkey, current_block=100,
                              package_lifetime_blocks=20)['projection']['package_state'] == 'issued'
        run_once(ctx, current_block=30, steps=[expire_packages])
        run_once(ctx, current_block=12, steps=[expire_packages])
        for block in (30, 12, None):
            assert request_status(store.conn, a, current_block=block) == {
                'request_id': a, 'status': 'refused', 'reason': 'package expired'}
            assert lease_response(store.conn, issued.expected_deal_id,
                                  issued.expected_client_comms_pubkey, current_block=block)[
                                      'projection']['package_state'] == 'expired'
    with Store(tmp_path) as store:
        assert request_status(store.conn, a) == {
            'request_id': a, 'status': 'refused', 'reason': 'package expired'}


def test_claim_end_and_blocked_then_admitted(tmp_path):
    from runtime.cell.provider.store import digest
    with Store(tmp_path) as store:
        ctx, issued, authorization, notice = setup(store)
        ctx.messages = SetupMessageStore(store)
        a = ctx.messages.add_inbox(authorization)
        admit_from_inbox(ctx, current_block=11)
        records = store.records(issued.expected_deal_id)
        ref = next(r['evidence']['message_ref'] for r in records if r['step'] == 'admission_delivery')
        refs = {'authorization': ref, 'notice': 'f' * 64}
        store.append(issued.expected_deal_id, action_id='claim', step='admission_claim', kind='result',
                     input_digest=digest(refs), evidence={'inputs': refs})
        store.append(issued.expected_deal_id, action_id='pair', step='admission_pair', kind='result',
                     input_digest=digest(refs), evidence={'inputs': refs, 'outcome': {'status': 'blocked', 'reason': 'reconciliation'}})
        assert request_status(store.conn, a)['reason'] == 'blocked: reconciliation'
        store.append(issued.expected_deal_id, action_id='end', step='admission_ended', kind='result',
                     input_digest='end', evidence={})
        assert request_status(store.conn, a)['status'] == 'refused'
        assert request_status(store.conn, a)['reason'] == 'admission ended'


def test_delivery_waits_for_issued_package(tmp_path):
    from types import SimpleNamespace
    from runtime.cell.provider.admission_step import admit_from_inbox
    from protocol.opening.test_coordinator_auth import _materials
    with Store(tmp_path) as store:
        _, _, authorization, _, _ = _materials()
        inbox = SetupMessageStore(store)
        ctx = SimpleNamespace(store=store, messages=inbox, config={})
        delivery = inbox.add_inbox(authorization)
        admit_from_inbox(ctx, current_block=10)
        assert request_status(store.conn, delivery) == {'request_id': delivery, 'status': 'pending', 'reason': 'awaiting issued package'}

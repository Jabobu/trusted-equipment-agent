"""Customer abandons before confirming Receipt0, then cancels the unopened channel."""
from ..model import Outcome, Scenario
from ..steps import namespaced, observe_provider, session
from ..steps.abandonment import attack_cost_and_recovery, finish_unconfirmed, timed_slot_clear, wait_unopened_retirement
from ..steps.balances import read_balance
from ..steps.chain import advance_l1_finality, deadline_guard
from ..steps.manager_mode import configure_manager_step
from ..steps.unopened import unopened_recovery
from .common import OPENED_TERMS, end_session, funded_unopened, opened_lease, settle_and_release

next_open = opened_lease() + end_session()
next_steps = namespaced('next', next_open + settle_and_release(zero_work=True, sequence_from='zero_sequence',
                                                                with_session_end=False))

SCENARIO = Scenario(
    name='abandoned_after_begin',
    purpose='Leave Receipt0 unconfirmed, recover the unopened deposit and verify provider recovery and readmission',
    params={**OPENED_TERMS, 'zero_sequence': 0},
    steps=tuple(funded_unopened(opened=True, manager_mode='short_idle') + [
        session.build_init_deposit_notice(),
        session.post_message('post_init_deposit_notice', name='init_deposit_notice',
                             message_type='InitDepositNotice', from_role='client'),
        observe_provider.wait_lease_admitted(),
        session.start_customer_session(close_job=False, leave_unconfirmed=True),
        finish_unconfirmed(),
        deadline_guard('cancel_window', deadline_from='acceptance_deadline', mode='before'),
        unopened_recovery('cancel', action='cancel'),
        advance_l1_finality('finalize_cancel', block_from='cancel_block'),
        read_balance('balance_after_cancel', role='customer', expect='escrow_amount'),
        read_balance('cell_balance_after_cancel', role='cell', expect=0),
        wait_unopened_retirement(),
        timed_slot_clear(),
        attack_cost_and_recovery(),
        configure_manager_step('restore_manager'),
    ] + next_steps),
    outcome=Outcome({'provider_ended': True, 'provider_slot_clear': True, 'cancel_status': 'CANCELLED_UNOPENED',
                     'balance_after_cancel': 1000, 'cell_balance_after_cancel': 0,
                     'next_settled_sequence': 0}),
)

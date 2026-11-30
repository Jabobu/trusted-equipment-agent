"""Customer accepts one operation and leaves the second pending."""
from ..model import Outcome, Scenario
from ..steps import namespaced, observe_provider, session, settlement
from ..steps.abandonment import pending_operation
from ..steps.balances import read_balance
from ..steps.chain import advance_l2_blocks
from ..steps.manager_mode import configure_manager_step
from .common import OPENED_TERMS, end_session, opened_lease, settle_and_release

old = opened_lease(operations=('A', 'B'), close_job=False, manager_mode='short_idle')
index = next(i for i, step in enumerate(old) if step.id == 'start_customer_session')
old[index] = session.start_customer_session(work=True, close_job=False, leave_pending=True)
next_open = opened_lease() + end_session()
next_steps = namespaced('next', next_open + settle_and_release(zero_work=True, sequence_from='zero_sequence',
                                                                with_session_end=False))

SCENARIO = Scenario(
    name='abandoned_with_operation_pending',
    purpose='Leave the second operation pending and verify provider close, release, settlement and readmission',
    params={**OPENED_TERMS, 'zero_sequence': 0, 'idle_advance_blocks': 1},
    steps=tuple(old + [session.finish_customer_session(), pending_operation(),
        advance_l2_blocks('advance_during_idle', count_from='idle_advance_blocks'),
        observe_provider.wait_provider_close(), observe_provider.wait_release_recorded(),
        observe_provider.wait_cell_available(), observe_provider.wait_provider_slot_clear(),
        observe_provider.calculate_finalize_blocks(),
        advance_l2_blocks('advance_challenge_and_grace', count_from='provider_finalize_blocks'),
        observe_provider.wait_provider_settlement(),
        read_balance('balance_after_settlement', role='customer'),
        read_balance('cell_balance_after_settlement', role='cell'), settlement.check_payout(),
        configure_manager_step('restore_manager'),
    ] + next_steps),
    outcome=Outcome({'run_operations_accepted_sequence': 1, 'settled_sequence': 1,
                     'cell_payout': 10, 'customer_refund': 990, 'next_settled_sequence': 0}),
)

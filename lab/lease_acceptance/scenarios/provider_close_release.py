"""The customer stops after accepted work; the provider closes and releases."""
from ..model import Outcome, Scenario
from ..steps import lease, observe_provider, session, settlement
from ..steps.balances import read_balance
from ..steps.chain import advance_l2_blocks
from ..steps.manager_mode import configure_manager_step
from .common import OPENED_TERMS, opened_lease

SCENARIO = Scenario(
    name='provider_close_release',
    purpose='Customer accepts two operations and leaves; the provider closes at the co-signed receipt and releases the cell',
    params={**OPENED_TERMS, 'idle_advance_blocks': 1},
    steps=tuple(opened_lease(operations=('A', 'B'), close_job=False, manager_mode='short_idle') + [
        lease.run_operations(operations=('A', 'B')),
        session.finish_customer_session(),
        advance_l2_blocks('advance_during_idle', count_from='idle_advance_blocks'),
        observe_provider.wait_provider_close(),
        observe_provider.wait_release_recorded(),
        observe_provider.wait_cell_available(),
        observe_provider.wait_provider_slot_clear(),
        observe_provider.calculate_finalize_blocks(),
        advance_l2_blocks('advance_challenge_and_grace', count_from='provider_finalize_blocks'),
        observe_provider.wait_provider_settlement(),
        read_balance('balance_after_settlement', role='customer'),
        read_balance('cell_balance_after_settlement', role='cell'),
        settlement.check_payout(),
        configure_manager_step('restore_manager'),
    ]),
    outcome=Outcome({'settled_sequence': 2, 'cell_payout': 20, 'customer_refund': 980,
                     'run_operations_accepted_sequence': 2}),
)

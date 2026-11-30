"""Resume a lease after a coordinator restart between accepted operations."""
from ..model import Outcome, Scenario
from ..steps import lease, session
from ..steps.coordinator_restart import restart_coordinator
from .common import OPENED_TERMS, opened_lease, settle_and_release

SCENARIO = Scenario(
    name='coordinator_restart_after_accepted_work',
    purpose='Restart the coordinator after operation A, reconnect for B, and settle at sequence 2',
    params=OPENED_TERMS,
    steps=tuple(opened_lease(operations=('A', 'B'), close_job=False, stop_after_first=True)
                + [lease.run_operations('first_operations', operations=('A',)), restart_coordinator(),
                   session.resume_customer_session(), lease.run_operations(operations=('A', 'B'))]
                + settle_and_release(zero_work=False, sequence_from='run_operations_accepted_sequence')),
    outcome=Outcome({'coordinator_restarted': True, 'first_operations_accepted_sequence': 1,
                     'settled_sequence': 2, 'cell_payout': 20, 'customer_refund': 980}),
)

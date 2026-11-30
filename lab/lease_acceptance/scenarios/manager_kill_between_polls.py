"""R2 live kill 1: the manager is killed between polls during an opened lease and restarted.

The lease is opened with the customer's session connected, then the manager is
killed with SIGKILL right after a poll and only the manager is restarted. The lease
must continue and settle exactly as normal_paid_lifecycle does (S3-1, "Live, in R2").
"""
from ..model import Outcome, Scenario
from ..steps import lease
from ..steps.manager_interrupt import interrupt_manager
from .common import OPENED_TERMS, opened_lease, settle_and_release

SCENARIO = Scenario(
    name='manager_kill_between_polls',
    purpose='Kill the provider manager between polls after OPEN, restart only it, and finish the paid lifecycle',
    params=OPENED_TERMS,
    steps=tuple(opened_lease(operations=('A', 'B')) + [interrupt_manager('between_polls'),
                                                       lease.run_operations(operations=('A', 'B'))]
                + settle_and_release(zero_work=False, sequence_from='run_operations_accepted_sequence')),
    outcome=Outcome({'settled_sequence': 2, 'cell_payout': 20, 'customer_refund': 980}),
)

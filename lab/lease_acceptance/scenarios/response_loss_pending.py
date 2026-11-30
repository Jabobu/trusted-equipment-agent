"""A real controller response is withheld; the operation stays pending and is resolved without earning."""
from ..model import Outcome, Scenario
from ..steps import lease
from .common import OPENED_TERMS, opened_lease, settle_and_release

SCENARIO = Scenario(
    name='response_loss_pending',
    purpose='Withhold one controller response before TA verification; no resend, operation stays pending, non-earning recovery',
    params={**OPENED_TERMS, 'zero_sequence': 0},
    steps=tuple(opened_lease(withhold_response=True) + [
        lease.run_operations(operations=('A',), withhold_response=True),
        lease.record_pending(),
        lease.pending_abort(),
    ] + settle_and_release(zero_work=True, sequence_from='zero_sequence')),
    outcome=Outcome({'settled_sequence': 0, 'cell_payout': 0, 'customer_refund': 1000,
                     'run_operations_accepted_sequence': 0}),
)

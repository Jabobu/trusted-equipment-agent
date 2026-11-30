"""The controller returns signed DEVIATED motion evidence; the customer rejects it and the operation is aborted without earning."""
from ..model import Outcome, Scenario
from ..steps import lease
from .common import OPENED_TERMS, opened_lease, settle_and_release

SCENARIO = Scenario(
    name='deviated_evidence_abort',
    purpose='One operation with signed DEVIATED motion evidence, customer rejection, same-session non-earning abort, then close at 0 and release',
    params={**OPENED_TERMS, 'zero_sequence': 0},
    steps=tuple(opened_lease(controller_scenario='obstructed', fault='deviated') + [
        lease.run_operations(operations=('A',), fault='deviated'),
        lease.pending_abort(fault='deviated'),
    ] + settle_and_release(zero_work=True, sequence_from='zero_sequence')),
    outcome=Outcome({'settled_sequence': 0, 'cell_payout': 0, 'customer_refund': 1000, 'live_receipt_count': 2,
                     'run_operations_accepted_sequence': 0}),
)

"""The controller returns signed partial (incomplete) evidence; the customer rejects it and the operation is aborted without earning."""
from ..model import Outcome, Scenario
from ..steps import lease
from .common import OPENED_TERMS, opened_lease, settle_and_release

SCENARIO = Scenario(
    name='incomplete_evidence_abort',
    purpose='One operation with signed partial (incomplete) evidence, customer rejection, same-session non-earning abort, then close at 0 and release',
    params={**OPENED_TERMS, 'zero_sequence': 0},
    steps=tuple(opened_lease(controller_scenario='incomplete', fault='incomplete') + [
        lease.run_operations(operations=('A',), fault='incomplete'),
        lease.pending_abort(fault='incomplete'),
    ] + settle_and_release(zero_work=True, sequence_from='zero_sequence')),
    outcome=Outcome({'settled_sequence': 0, 'cell_payout': 0, 'customer_refund': 1000, 'live_receipt_count': 2,
                     'run_operations_accepted_sequence': 0}),
)

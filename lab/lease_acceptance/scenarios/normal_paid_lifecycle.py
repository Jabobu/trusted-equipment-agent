"""Two accepted operations are paid, settled and the cell released."""
from ..model import Outcome, Scenario
from ..steps import lease
from .common import OPENED_TERMS, opened_lease, settle_and_release

SCENARIO = Scenario(
    name='normal_paid_lifecycle',
    purpose='Open a lease, run operations A and B with customer-accepted receipts, settle at sequence 2, release the cell',
    params=OPENED_TERMS,
    steps=tuple(opened_lease(operations=('A', 'B')) + [lease.run_operations(operations=('A', 'B'))]
                + settle_and_release(zero_work=False, sequence_from='run_operations_accepted_sequence')),
    outcome=Outcome({'settled_sequence': 2, 'cell_payout': 20, 'customer_refund': 980}),
)

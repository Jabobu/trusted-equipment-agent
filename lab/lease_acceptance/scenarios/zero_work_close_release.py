"""An opened lease with no paid work closes at sequence 0 and the cell is released."""
from ..model import Outcome, Scenario
from .common import OPENED_TERMS, opened_lease, settle_and_release

SCENARIO = Scenario(
    name='zero_work_close_release',
    purpose='Open a lease, do no work, close and finalize at sequence 0, refund the customer in full, release the cell',
    # The open checks that enough blocks remain before the acceptance deadline
    # for proving and inclusion (42 with the actor's defaults), so an opened
    # lease needs a wider window than the unopened cases.
    params={**OPENED_TERMS, 'zero_sequence': 0},
    # The controller service runs although no operation is dispatched: the
    # coordinator requires its ROS 2 service.
    steps=tuple(opened_lease(controller_scenario='normal')
                + settle_and_release(zero_work=True, sequence_from='zero_sequence')),
    outcome=Outcome({'settled_sequence': 0, 'cell_payout': 0, 'customer_refund': 1000, 'live_receipt_count': 2}),
)

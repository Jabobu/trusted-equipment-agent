"""Response loss where the customer's stream also drops: it reconnects and still closes without earning."""
from ..model import Outcome, Scenario
from ..steps import lease
from .common import OPENED_TERMS, opened_lease, settle_and_release

SCENARIO = Scenario(
    name='response_loss_reconnect',
    purpose='Withhold one controller response, then drop the customer stream; a new authenticated connection '
            'reattaches to the open job (E6-3) and takes the non-earning EVIDENCE_UNAVAILABLE abort',
    params={**OPENED_TERMS, 'zero_sequence': 0},
    steps=tuple(opened_lease(withhold_response=True, reconnect=True) + [
        lease.run_operations(operations=('A',), withhold_response=True),
        lease.record_pending(),
        lease.pending_abort(reconnect=True),
    ] + settle_and_release(zero_work=True, sequence_from='zero_sequence')),
    outcome=Outcome({'settled_sequence': 0, 'cell_payout': 0, 'customer_refund': 1000,
                     'run_operations_accepted_sequence': 0}),
)

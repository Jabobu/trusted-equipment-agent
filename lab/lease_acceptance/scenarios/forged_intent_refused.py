"""The real TA refuses an operation for its own job signed with a key that is not the customer's."""
from ..model import Outcome, Scenario
from ..steps.session import verify_refused_probe
from .common import OPENED_TERMS, end_session, opened_lease, settle_and_release

SCENARIO = Scenario(
    name='forged_intent_refused',
    purpose="Offer this job's operation A signed with a non-customer key; the TA refuses it at its signature check "
            '(OP-TEE crypto) before any command exists; the lease closes without work',
    params={**OPENED_TERMS, 'zero_sequence': 0},
    steps=tuple(opened_lease(forged_probe=True) + end_session() + [
        verify_refused_probe('forged_intent_refused', kind='forged', result='forged_intent_rejected'),
    # The refusal leaves the coordinator usable (E5-4); a later lease that dispatches
    # restarts the services anyway, because the controller has answered a HELLO.
    ] + settle_and_release(zero_work=True, sequence_from='zero_sequence', with_session_end=False)),
    outcome=Outcome({'forged_intent_rejected': True, 'settled_sequence': 0, 'cell_payout': 0,
                     'customer_refund': 1000}),
)

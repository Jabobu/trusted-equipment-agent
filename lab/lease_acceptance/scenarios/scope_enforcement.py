"""Paired scope-enforcement test on the same machine and equipment profile.

Lease 1 (scope_mask=3, A+B) completes operations A and B, settles at sequence 2
(payout 20 / refund 980), and releases the unit. Lease 2 (scope_mask=1, A-only)
completes operation A, then offers a valid customer-signed intent for operation B;
the real TA refuses B at its scope check before signing any controller command,
and the lease settles at sequence 1 (payout 10 / refund 990) and releases.
"""
from ..model import Outcome, Scenario
from ..steps import lease, namespaced
from ..steps.session import verify_refused_probe
from .common import OPENED_TERMS, end_session, opened_lease, settle_and_release

AB_LEASE = (
    opened_lease(prc_scope_mask=3, operations=('A', 'B'))
    + [lease.run_operations(operations=('A', 'B'))]
    + settle_and_release(zero_work=False, sequence_from='run_operations_accepted_sequence')
)

A_ONLY_LEASE = namespaced(
    'a_only',
    opened_lease(prc_scope_mask=1, operations=('A',), out_of_scope_probe=True)
    + [lease.run_operations(operations=('A',), with_refused_probe=True)]
    + end_session()
    + [verify_refused_probe('out_of_scope_refused', kind='out_of_scope',
                            result='out_of_scope_intent_rejected', prior_paid_count=1)]
    + settle_and_release(zero_work=False, sequence_from='run_operations_accepted_sequence',
                         with_session_end=False),
)

SCENARIO = Scenario(
    name='scope_enforcement',
    purpose='Paired scope check on one machine: an A+B lease executes A and B (seq 2); '
            'an A-only lease executes A (seq 1) and the TA refuses valid customer-signed B before dispatch',
    params=OPENED_TERMS,
    steps=tuple(AB_LEASE + A_ONLY_LEASE),
    outcome=Outcome({
        'settled_sequence': 2, 'cell_payout': 20, 'customer_refund': 980,
        'a_only_out_of_scope_intent_rejected': True,
        'a_only_settled_sequence': 1, 'a_only_cell_payout': 10, 'a_only_customer_refund': 990,
    }),
)

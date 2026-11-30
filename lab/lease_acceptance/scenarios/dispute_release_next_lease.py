"""Reject an equal dispute, let the manager dispute higher and reuse the cell."""
from ..model import Outcome, Scenario
from ..steps import lease, namespaced, settlement, observe_provider
from ..steps.balances import read_balance
from ..steps.chain import advance_l1_finality
from ..steps.manager_gate import wait_dispute_gate, prepare_equal_dispute_probe, release_dispute_gate
from ..steps.manager_mode import configure_manager_step
from .common import OPENED_TERMS, advance_challenge_window, end_session, opened_lease, settle_and_release

OLD_LEASE = opened_lease(operations=('A', 'B'), manager_mode='gate') + [
    lease.run_operations(operations=('A', 'B')),
    *end_session(),
    settlement.prove_settlement('close_proof', sequence_from='sequence_one'),
    settlement.prove_settlement('final_proof', sequence_from='sequence_two', purpose='finalize'),
    lease.close_channel(sequence_from='sequence_one', proof_from='close_proof'),
    wait_dispute_gate(),
    prepare_equal_dispute_probe(),
    lease.dispute('dispute_equal', sequence_from='sequence_one', proof_from='dispute_equal_proof', expect='reject'),
    release_dispute_gate('dispute_higher'),
    observe_provider.wait_release_recorded(),
    observe_provider.wait_cell_available(),
    observe_provider.wait_provider_slot_clear(),
]

_next_open = opened_lease(stale_probe=True) + end_session()
NEXT_LEASE = namespaced('next', _next_open + settle_and_release(zero_work=True, sequence_from='zero_sequence',
                                                                with_session_end=False))
NEXT_OPEN, NEXT_SETTLE = NEXT_LEASE[:len(_next_open)], NEXT_LEASE[len(_next_open):]

OLD_SETTLEMENT = [
    lease.reject_old_evidence(),
    *advance_challenge_window(),
    lease.finalize_channel(after='dispute', proof_from='final_proof', predecessor_from='dispute_higher'),
    settlement.observe_finalized_channel(sequence_from='sequence_two', proof_from='final_proof'),
    advance_l1_finality('finalize_settlement', block_from='finalize_channel_block'),
    read_balance('balance_after_settlement', role='customer'),
    read_balance('cell_balance_after_settlement', role='cell'),
    settlement.check_payout(),
    settlement.check_old_settlement(),
]

SCENARIO = Scenario(
    name='dispute_release_next_lease',
    purpose='Close at sequence 1, reject an equal dispute, observe the manager dispute at 2 and release before '
            'finalization, then open the next lease and finalize the old channel',
    params={**OPENED_TERMS, 'sequence_one': 1, 'sequence_two': 2, 'zero_sequence': 0},
    steps=tuple(OLD_LEASE + NEXT_OPEN + OLD_SETTLEMENT + NEXT_SETTLE + [configure_manager_step('restore_manager')]),
    outcome=Outcome({'dispute_equal_outcome': 'rejected', 'dispute_higher_outcome': 'accepted',
                     'old_evidence_rejected': True, 'settled_sequence': 2, 'cell_payout': 20, 'customer_refund': 980,
                     'old_settled_after_next_open': True,
                     'next_settled_sequence': 0, 'next_cell_payout': 0, 'next_customer_refund': 1000}),
)

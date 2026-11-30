"""A funded channel that never opens is refunded after its acceptance deadline."""
from ..model import Outcome, Scenario
from ..steps.balances import read_balance
from ..steps.chain import advance_l1_finality, deadline_guard
from ..steps.unopened import advance_past_deadline, unopened_recovery
from ..steps.withdrawal import build_package_withdrawal, post_package_withdrawal, wait_withdrawal_result
from .common import TERMS, funded_unopened

SCENARIO = Scenario(
    name='unopened_deadline_refund',
    purpose='Funded, unopened channel refunded once its acceptance deadline has passed',
    params=TERMS,
    steps=tuple(funded_unopened() + [
        build_package_withdrawal(), post_package_withdrawal(), wait_withdrawal_result(),
        advance_past_deadline(),
        deadline_guard('refund_window', deadline_from='acceptance_deadline', mode='after'),
        unopened_recovery('refund', action='refund'),
        advance_l1_finality('finalize_refund', block_from='refund_block'),
        read_balance('balance_after_refund', role='customer', expect='escrow_amount'),
    ]),
    outcome=Outcome({'balance_after_prepare': 1000, 'balance_after_fund': 0, 'balance_after_refund': 1000,
                     'refund_status': 'REFUNDED_UNOPENED', 'refund_channel_status': 'FINALIZED',
                     'withdrawal_outcome': 'withdrawn'}),
)

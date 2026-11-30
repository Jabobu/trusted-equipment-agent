"""A funded channel that never opens is cancelled before its acceptance deadline."""
from ..model import Outcome, Scenario
from ..steps.balances import read_balance
from ..steps.chain import advance_l1_finality, deadline_guard
from ..steps.unopened import unopened_recovery
from ..steps.withdrawal import build_package_withdrawal, post_package_withdrawal, wait_withdrawal_result
from .common import TERMS, funded_unopened

SCENARIO = Scenario(
    name='unopened_cancel',
    purpose='Funded, unopened channel cancelled before its acceptance deadline; the customer gets the escrow back',
    params=TERMS,
    steps=tuple(funded_unopened() + [
        build_package_withdrawal(), post_package_withdrawal(), wait_withdrawal_result(),
        deadline_guard('cancel_window', deadline_from='acceptance_deadline', mode='before'),
        unopened_recovery('cancel', action='cancel'),
        advance_l1_finality('finalize_cancel', block_from='cancel_block'),
        read_balance('balance_after_cancel', role='customer', expect='escrow_amount'),
    ]),
    outcome=Outcome({'balance_after_prepare': 1000, 'balance_after_fund': 0, 'balance_after_cancel': 1000,
                     'cancel_status': 'CANCELLED_UNOPENED', 'cancel_channel_status': 'FINALIZED',
                     'withdrawal_outcome': 'withdrawn'}),
)

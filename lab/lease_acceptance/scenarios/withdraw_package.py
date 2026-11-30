"""Withdraw an earlier run's package without acting on its escrow or TA lease."""
from ..model import Outcome, Scenario
from ..steps.withdrawal import (build_package_withdrawal, load_prior_package,
                                post_package_withdrawal, wait_withdrawal_result)

SCENARIO = Scenario(
    name='withdraw_package',
    purpose='Withdraw an earlier run package and free its provider allowance if admission has not won',
    params={'from_run': None},
    steps=(load_prior_package(), build_package_withdrawal(), post_package_withdrawal(), wait_withdrawal_result()),
    outcome=Outcome({'withdrawal_outcome': 'withdrawn'}),
)

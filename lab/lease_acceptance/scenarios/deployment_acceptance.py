"""Live acceptance of the installed provider release before leasing."""
from ..model import Outcome, Scenario
from ..steps.deployment_acceptance import ta_lock, wallet_lock, readiness

SCENARIO = Scenario(
    name='deployment_acceptance',
    purpose='Check the installed TA and wallet locks and provider readiness before leasing',
    steps=(ta_lock(), wallet_lock(), readiness()),
    outcome=Outcome({'ta_lock_accepted': True, 'wallet_lock_accepted': True, 'provider_ready': True}),
)

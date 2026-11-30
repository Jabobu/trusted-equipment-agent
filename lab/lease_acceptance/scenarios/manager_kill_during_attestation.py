"""Restart the manager during opening attestation and verify the retry."""
from ..model import Outcome, Scenario
from ..steps.manager_interrupt import interrupt_manager, retried_attestation
from ..steps.observe_provider import wait_opening_package
from .common import TERMS, funded_unopened

_before = []
# The explicit POST must start the attempt this scenario interrupts.
for _step in funded_unopened(prepare_actor_only=True):
    _before.append(_step)
    if _step.id == 'post_opening_request':
        break
else:
    raise RuntimeError('funded_unopened no longer posts the opening request')

SCENARIO = Scenario(
    name='manager_kill_during_attestation',
    purpose='Kill the manager during attestation and verify a single retry issues the requested package',
    params=TERMS,
    steps=tuple(_before + [interrupt_manager('during_attestation'), wait_opening_package(),
                          retried_attestation()]),
    outcome=Outcome({'attestation_attempts': 2}),
)

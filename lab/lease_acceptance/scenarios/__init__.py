"""Scenario registry.

A scenario is a list of steps from ``steps/`` plus the outcome it must show.
To add one: write ``scenarios/<name>.py`` defining ``SCENARIO``, reusing the
fragments in ``common.py``, and add the module name to ``NAMES``.
"""
from __future__ import annotations

import importlib

from ..model import Scenario

NAMES = (
    'normal_paid_lifecycle',
    'abandoned_after_begin',
    'abandoned_with_operation_pending',
    'coordinator_restart_after_accepted_work',
    'provider_close_release',
    'unopened_cancel',
    'unopened_deadline_refund',
    'zero_work_close_release',
    'deviated_evidence_abort',
    'incomplete_evidence_abort',
    'response_loss_pending',
    'response_loss_reconnect',
    'dispute_release_next_lease',
    'forged_intent_refused',
    'scope_enforcement',
)


# Not leases: the mapped original suites (E6), one scenario per environment, built
# from requirements_map.json in original_suites.py. They run through the same runner, so
# their results are in run indexes too.
SUITE_NAMES = ('original_suites_host', 'original_suites_lab', 'original_suites_chain', 'original_suites_controller')

# A recovery of an existing lease is excluded from the lease campaign.
RECOVERY_NAMES = ('recover_stranded_escrow', 'withdraw_package', 'recover_interrupted_paid_lease',
                  'recover_pending_abort_refund', 'recover_restart_payout')

# Lab fault injection. The attestation interruption stays last.
FAULT_NAMES = ('manager_kill_between_polls', 'manager_kill_during_attestation')

# Not leases either: read-only checks over what the runs left (privacy_data_map: PRC-A-DATA-MAP).
CHECK_NAMES = ('privacy_data_map', 'deployment_acceptance')


def load(name: str) -> Scenario:
    if name in SUITE_NAMES:
        return importlib.import_module(f'{__name__}.original_suites').SCENARIOS[name]
    if name not in NAMES + RECOVERY_NAMES + FAULT_NAMES + CHECK_NAMES:
        raise KeyError(f'unknown scenario {name!r}; known: {", ".join(NAMES + SUITE_NAMES + RECOVERY_NAMES + FAULT_NAMES + CHECK_NAMES)}')
    return importlib.import_module(f'{__name__}.{name}').SCENARIO


def all_scenarios() -> list[Scenario]:
    """The lease scenarios (not the suites)."""
    return [load(n) for n in NAMES]

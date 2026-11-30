"""Fragments shared by scenarios."""
from __future__ import annotations

from typing import Sequence

from ..steps import lease, session, settlement
from ..steps.availability import probe_cell_availability
from ..steps.balances import read_balance
from ..steps.chain import advance_l1_finality, advance_l2_blocks, observe_chain
from ..steps.opening import (authorize_opening, build_opening_request, cell_records, derive_lease_registration,
                             fund_channel, prepare_customer)
from ..steps import observe_provider
from ..steps.manager_mode import configure_manager_step
from ..model import Step, StepFailed, Tier

# Lease terms used by every scenario unless it overrides them.
TERMS = {
    'escrow_amount': 1000,
    'max_transitions': 100,
    'rules_cid': 1,
    'acceptance_window': 3,
    'challenge_window': 3,
}

# An opened lease: the open checks that at least 42 blocks remain before the
# acceptance deadline (proving and inclusion), so the window is wider.
OPENED_TERMS = {**TERMS, 'acceptance_window': 100}


def funded_unopened(*, prc_scope_mask: int | None = None, opened: bool = False,
                    controller_scenario: str = 'normal', dispatches: bool = False,
                    withhold_response: bool = False, manager_mode: str | None = None,
                    prepare_actor_only: bool = False):
    """From an AVAILABLE cell to a funded channel that is not yet open, with
    the customer balance measured before and after funding. The customer runtime
    sends the authorization and deposit notice for both opened and unopened leases."""
    scope = prc_scope_mask if prc_scope_mask is not None else 3
    agreement = [session.sign_prc_agreement(scope_mask=scope)]
    after_authorize = []
    if opened:
        after_authorize.append(session.post_message('post_opening_authorization', name='opening_authorization',
                                                    message_type='OpeningAuthorization', from_role='client'))
    if opened:
        after_authorize.append(session.export_prc_terms(scope_mask=scope))
    return [
        observe_chain(),
        cell_records(),
        derive_lease_registration(),
        probe_cell_availability(),
        lease.require_services(controller_scenario=controller_scenario, dispatches=dispatches,
                               withhold_response=withhold_response),
        *([configure_manager_step(lab_settlement_gate=True)] if manager_mode == 'gate' else
          [configure_manager_step(short_idle=True)] if manager_mode == 'short_idle' else []),
        prepare_customer(actor_only=prepare_actor_only),
        read_balance('balance_after_prepare', role='customer', expect='escrow_amount'),
        build_opening_request(),
        session.post_message('post_opening_request', name='opening_request_message',
                             message_type='OpeningRequest', from_role='client'),
        observe_provider.wait_opening_package(),
        *agreement,
        authorize_opening(prc_scope_mask=scope),
        *after_authorize,
        fund_channel(),
        advance_l1_finality('finalize_funding', block_from='deposit_block'),
        read_balance('balance_after_fund', role='customer', expect=0),
    ]


def opened_lease(*, controller_scenario: str = 'normal', prc_scope_mask: int = 3, fault: str | None = None,
                 withhold_response: bool = False, operations: Sequence[str] = (), stale_probe: bool = False,
                 forged_probe: bool = False, out_of_scope_probe: bool = False, reconnect: bool = False,
                 close_job: bool = True, manager_mode: str | None = None, stop_after_first: bool = False):
    """A funded channel opened at Receipt0 with the customer's live session
    still connected. The provider services (``services up``) must be running;
    a fault scenario restarts the controller in its scene mode. A lease that
    dispatches (a fault, a withheld response, or accepted ``operations`` such
    as ('A', 'B')) gets a fresh controller and a work spec. ``stale_probe``
    (the next lease in a run) offers the old lease's signed operation to the TA
    inside this lease's job; ``forged_probe`` offers this job's operation A
    signed with a key that is not the customer's; ``out_of_scope_probe`` runs
    operation A in an A-only lease and then offers a valid customer-signed
    intent for operation B. Refused probes fail before any command exists."""
    dispatches = fault is not None or withhold_response or bool(operations) or forged_probe or out_of_scope_probe
    work_ops = tuple(range(len(operations))) if operations else (0,)
    return funded_unopened(prc_scope_mask=prc_scope_mask, opened=True, controller_scenario=controller_scenario,
                           dispatches=dispatches or stale_probe, withhold_response=withhold_response,
                           manager_mode=manager_mode) + [
        session.build_init_deposit_notice(),
        session.post_message('post_init_deposit_notice', name='init_deposit_notice',
                             message_type='InitDepositNotice', from_role='client'),
        observe_provider.wait_lease_admitted(),
        *([session.build_prc_work_spec(scenario=controller_scenario, operations=work_ops)] if dispatches else []),
        session.start_customer_session(scope_mask=prc_scope_mask, fault=fault, withhold_response=withhold_response,
                                       work=bool(operations), stale_probe=stale_probe, forged_probe=forged_probe,
                                       out_of_scope_probe=out_of_scope_probe, reconnect=reconnect,
                                       close_job=close_job, stop_after_first=stop_after_first),
        observe_provider.wait_open_accepted_notice(),
        session.confirm_open(),
    ]


def end_session():
    """Wait for the customer session to finish."""
    return [session.finish_customer_session()]


def advance_challenge_window():
    """The lab alone advances blocks before the customer's finalization."""
    def count(ctx):
        value = ctx.get('challenge_window')
        if type(value) is not int or not 0 <= value < 16:
            raise StepFailed('challenge_window must fit the lab block-advance limit')
        return {'finalize_advance_count': value + 1}
    return [Step('calculate_finality_advance', Tier.LOCAL, 'local',
                 'Calculate lab blocks needed after the challenge window', count,
                 needs=('challenge_window',), provides=('finalize_advance_count',)),
            advance_l2_blocks('advance_challenge_window', count_from='finalize_advance_count')]


def settle_and_release(*, zero_work: bool, sequence_from: str, with_session_end: bool = True):
    """Session end, settlement, payout check, terminal release and the cell
    AVAILABLE again at the next epoch. Accepted work is closed and finalized
    with the customer's proof of the receipt at ``sequence_from``. The
    services are left as they are: the next lease's ``require_services``
    restarts them if it dispatches or needs another mode.
    ``with_session_end=False`` when ``end_session()`` already ran earlier."""
    close = ([lease.close_channel(sequence_from=sequence_from, zero_work=True)] if zero_work else
             [settlement.prove_settlement('settlement_proof', sequence_from=sequence_from),
              lease.close_channel(sequence_from=sequence_from, proof_from='settlement_proof')])
    finalize = (lease.finalize_channel(zero_work=True) if zero_work else
                lease.finalize_channel(after='close', proof_from='settlement_proof'))
    # The manager releases independently after the close. Wait for it before
    # the customer finalizer advances the lab chain: both actor wrappers refuse
    # to send if an unrelated transaction moves the head during their work.
    return (end_session() if with_session_end else []) + close + [
        observe_provider.wait_release_recorded(),
        observe_provider.wait_cell_available(),
        observe_provider.wait_provider_slot_clear(),
        *advance_challenge_window(),
        finalize,
        settlement.observe_finalized_channel(sequence_from=sequence_from,
                                             proof_from=None if zero_work else 'settlement_proof'),
        advance_l1_finality('finalize_settlement', block_from='finalize_channel_block'),
        read_balance('balance_after_settlement', role='customer'),
        read_balance('cell_balance_after_settlement', role='cell'),
        settlement.check_payout(),
    ]

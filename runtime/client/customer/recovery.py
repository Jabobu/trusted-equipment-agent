"""Bounded recovery decisions using the coordinator's existing read queries.

Decisions do not execute commands. The caller must persist the decision and,
for retry, send only the exact command retained with the intent. Retained work
results must be verified by the normal session verifier before being recorded.
"""
from dataclasses import dataclass
from typing import Any, Mapping


@dataclass(frozen=True)
class RecoveryDecision:
    outcome: str  # done, retry, verify_result, wait, blocked
    reason: str | None = None
    evidence: Mapping[str, Any] | None = None


def recover_session(step, evidence, state, result=None, *, receipt_matches=None,
                    receipt_unsigned=None, terminal_in_store=False):
    """Apply the R2 recovery table to one interrupted coordinator command.

    ``state`` is the actual get_state reply; ``result`` is get_prc_result for
    work and abort. Receipt comparison is performed by the caller against the
    saved signed/unsigned receipt and passed as booleans. Omitted evidence is
    never treated as a match. Authentication failure is represented by None.
    """
    if state is None:
        return RecoveryDecision('blocked', 'session_unavailable')
    if state.get('blocked') is True:
        return RecoveryDecision('blocked', 'coordinator_blocked: ' + str(state.get('blocked_reason')))
    phase = state.get('state')
    if step == 'begin':
        if phase == 'IDLE' and not state.get('job_id') and not state.get('terminal_receipt'):
            return RecoveryDecision('retry')
        if phase == 'RECEIPT0_PENDING':
            return RecoveryDecision('blocked', 'receipt0_unavailable')
        return RecoveryDecision('blocked', 'begin_state_unexpected')
    if step == 'receipt0_cosign':
        if phase == 'RECEIPT0_PENDING':
            return RecoveryDecision('retry')
        if phase in ('WAITING_FOR_OPEN', 'JOB_ACTIVE', 'JOB_CLOSING') and state.get('job_id') == evidence.get('job_id') and state.get('job_id'):
            return RecoveryDecision('done')
        return RecoveryDecision('blocked', 'receipt0_confirmation_unknown')
    if step == 'confirm_open':
        if state.get('open_confirmed') is True:
            return RecoveryDecision('done')
        if state.get('open_confirmed') is False and phase == 'WAITING_FOR_OPEN':
            return RecoveryDecision('retry', 'repeat_open_chain_check')
        return RecoveryDecision('blocked', 'open_confirmation_unknown')
    if step == 'work':
        status = result.get('status') if isinstance(result, Mapping) else None
        if status in ('in_progress', 'pending_abort'):
            return RecoveryDecision('wait', 'operation_in_progress')
        if status is None or status == 'unknown':
            return RecoveryDecision('blocked', 'operation_outcome_unknown')
        return RecoveryDecision('verify_result', evidence=result)
    if step == 'report_cosign':
        if receipt_matches is True and state.get('receipt') is not None:
            return RecoveryDecision('done')
        if receipt_unsigned is True and state.get('receipt') is not None:
            return RecoveryDecision('retry')
        return RecoveryDecision('blocked', 'receipt_confirmation_unknown')
    if step == 'abort':
        if isinstance(result, Mapping) and result.get('status') == 'ABORTED_PENDING_AND_CLOSED' and result.get('terminal_receipt'):
            return RecoveryDecision('verify_result', evidence=result)
        return RecoveryDecision('blocked', 'abort_outcome_unknown')
    if step == 'close':
        if state.get('terminal_receipt') or (phase == 'IDLE' and terminal_in_store):
            return RecoveryDecision('done')
        if phase == 'JOB_ACTIVE' and 'operation_in_flight' in state and state['operation_in_flight'] is None:
            return RecoveryDecision('retry')
        return RecoveryDecision('blocked', 'close_outcome_unknown')
    raise ValueError('unknown session step')

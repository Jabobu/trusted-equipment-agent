"""Steps of an opened lease: coordinator, Receipt0 and OPEN, PRC operations,
settlement, dispute and terminal release.

Implemented steps live in ``session`` (opening an opened lease) and
``settlement`` (close, finalize, payout, release); this module routes each
factory to its implementation or, for a variant not built yet, to a planned
step.

These steps are declared with their full interface (tier, inputs, outputs,
the actors they use) so every scenario can be planned end to end. Each is
implemented and verified live by the workplan step that first needs it;
until then ``run`` refuses and ``plan`` shows ``implemented: no``. The
runner refuses to start a run that contains an unimplemented step.
"""
from __future__ import annotations

import shlex

from typing import Sequence

from ..model import Step, StepFailed, Tier
from .settlement import check_payout  # noqa: F401

PLANNED_FOR: dict[str, str] = {}  # step id -> workplan step, for planned steps only


def planned_step(id: str, *, tier: Tier, boundary: str, summary: str, uses: Sequence[str], planned_for: str,
                 needs: Sequence[str] = (), provides: Sequence[str] = (), notes: str = '') -> Step:
    PLANNED_FOR[id] = planned_for

    def run(ctx):
        raise StepFailed(f'step {id} is not implemented yet (planned for {planned_for})')
    run.planned_for = planned_for

    def describe(ctx):
        return {'implemented': 'no', 'planned_for': planned_for, 'uses': list(uses), **({'notes': notes} if notes else {})}

    return Step(id, tier, boundary, summary, run, tuple(needs), tuple(provides), describe)


def implemented(step: Step) -> bool:
    return getattr(step.run, 'planned_for', None) is None


def planned_for(step: Step) -> str | None:
    return getattr(step.run, 'planned_for', None)


# ---------------------------------------------------------------- services

def require_services(id: str = 'require_services', *, controller_scenario: str = 'normal',
                     dispatches: bool = False, withhold_response: bool = False) -> Step:
    """The provider's long-running services are ready for this lease
    (``services.provider_state`` and its ``TRANSITIONS``): up, current, with no
    lease context installed, in the mode the lease needs. A lease that
    ``dispatches`` always gets freshly restarted services; so does a lease that
    finds them in another mode. Then the Jetson must see the controller, the
    controller must run the expected scene and runtime identity, and the TA must
    be idle (LOCAL: no lease context is installed yet).

    ``withhold_response`` (lab only, change request E4-1): the coordinator runs
    under the release's ``lab_withhold_response`` wrapper, whose observer
    directory must still be empty."""
    def run(ctx):
        from .. import services as S
        b = ctx.boundaries
        # The controller files are checked before anything else, and so before any lease funding.
        try:
            S.controller_preflight(ctx.site, b)
        except S.ServiceError as e:
            raise StepFailed(str(e)) from None
        want_measure = True if ctx.measure else None
        ps = (S.provider_state(ctx.site, b, controller_scenario=controller_scenario,
                               withhold_response=withhold_response, measure=want_measure)
              if want_measure is not None
              else S.provider_state(ctx.site, b, controller_scenario=controller_scenario,
                                    withhold_response=withhold_response))
        if ps['state'] in (S.DOWN, S.STALE):
            raise StepFailed(f'provider services {ps["state"]}: {ps["detail"]}'
                             + ('; run `services up`' if ps['state'] == S.DOWN else ''))
        reason = None
        if ps['state'] == S.WRONG_MODE:
            reason = ps['detail']
        elif dispatches or withhold_response:
            reason = 'a lease that dispatches gets fresh services'
        if reason:
            if want_measure is not None:
                S.restart(ctx.site, b, controller_scenario=controller_scenario,
                          withhold_response=withhold_response, measure=want_measure)
                ps = S.provider_state(ctx.site, b, controller_scenario=controller_scenario,
                                      withhold_response=withhold_response, measure=want_measure)
            else:
                S.restart(ctx.site, b, controller_scenario=controller_scenario, withhold_response=withhold_response)
                ps = S.provider_state(ctx.site, b, controller_scenario=controller_scenario,
                                      withhold_response=withhold_response)
            if ps['state'] != S.READY:
                raise StepFailed(f'services after the restart are {ps["state"]}: {ps["detail"]}')
        c, ctl = ps['coordinator'], ps['controller']
        ok, why = S.controller_identity(ctx.site, ctl)
        if not ok:
            raise StepFailed(f'controller: {why}')
        lab = {}
        if withhold_response:
            observer = c['config']['lab_withhold_observer']
            # WithholdOnce creates the directory when the coordinator starts; it holds files
            # only once an EXECUTE went through it.
            q = shlex.quote(observer)
            if ctx.boundary('jetson').run(f'test -d {q} && [ -z "$(ls -A {q})" ]', timeout=10).ok is not True:
                raise StepFailed(f'the withhold observer {observer} is missing or not empty: the wrapper did not '
                                 f'start, or the coordinator has handled an EXECUTE')
            lab = {'withhold_observer': observer}
        ok, detail = b['ros_link'].service_visible(timeout=30)
        if not ok:
            raise StepFailed(f'controller service not visible from the Jetson: {detail}')
        return {**lab, 'services_restarted': reason,
                'coordinator_service': {k: c[k] for k in ('name', 'directory', 'container', 'source_commit')},
                'controller_service': {'scenario': ctl['scenario'], 'pid': ctl['pid'], 'output': ctl['output']}}

    summary = f'Provider services ready: coordinator, controller ({controller_scenario!r} scene)'
    if dispatches or withhold_response:
        summary = (f'Provider services restarted for this lease: controller ({controller_scenario!r} scene), coordinator'
                   + (' under the lab withhold wrapper (E4-1)' if withhold_response else ''))
    return Step(id, Tier.LOCAL, 'services', summary, run,
                provides=('coordinator_service', 'controller_service', 'services_restarted')
                + (('withhold_observer',) if withhold_response else ()),
                describe=lambda ctx: {'started_by': '`services up`', 'controller_scenario': controller_scenario,
                                      'fresh_controller_required': dispatches or withhold_response,
                                      'withhold_response': withhold_response})


def run_operations(id: str = 'run_operations', *, operations: Sequence[str] = ('A', 'B'),
                   fault: str | None = None, withhold_response: bool = False,
                   with_refused_probe: bool = False) -> Step:
    if fault in ('deviated', 'incomplete') and tuple(operations) == ('A',) and not withhold_response:
        from .session import verify_fault_operation
        return verify_fault_operation(id, fault=fault)
    if withhold_response and fault is None and tuple(operations) == ('A',):
        from .session import verify_withheld_operation
        return verify_withheld_operation(id)
    if not withhold_response and fault is None and tuple(operations) in (('A',), ('A', 'B')):
        from .session import verify_paid_operations
        return verify_paid_operations(id, count=len(operations), with_refused_probe=with_refused_probe)
    label = ', '.join(operations) + (f' with fault {fault}' if fault else '') + (' (response withheld)' if withhold_response else '')
    return planned_step(id, tier=Tier.LIVE, boundary='controller',
                        summary=f'Customer-signed PRC operations {label} over ROS 2, reports verified in the TA, receipts co-signed',
                        uses=['runtime/client/prc_work.py', 'runtime/client/prc_fault_capture.py',
                              'runtime/cell/tee/ta/prc/tests/lab_withhold_response.py' if withhold_response else 'controller'],
                        planned_for={None: 'E5', 'deviated': 'E3', 'incomplete': 'E3'}.get(fault, 'E3') if not withhold_response else 'E4',
                        needs=('customer_session',),
                        provides=(f'{id}_receipts', f'{id}_accepted_sequence', f'{id}_evidence'))


def pending_abort(id: str = 'pending_abort', *, fault: str | None = None, reconnect: bool = False) -> Step:
    if fault in ('deviated', 'incomplete'):
        from .session import verify_pending_abort
        return verify_pending_abort(id, fault=fault)
    if fault is None:
        from .session import verify_unavailable_abort
        return verify_unavailable_abort(id, reconnect=reconnect)
    return planned_step(id, tier=Tier.LIVE, boundary='actors',
                        summary='Customer rejects the pending report and authorizes a same-session non-earning abort',
                        uses=['client pending-abort authorization', 'TA signed abort acknowledgement'], planned_for='E4',
                        needs=('customer_session',), provides=('terminal_receipt', 'abort_ack'))


# ------------------------------------------------------------- settlement

def close_channel(id: str = 'close_channel', *, sequence_from: str, actor_role: str = 'client', zero_work: bool = False,
                  proof_from: str = 'settlement_proof') -> Step:
    if zero_work and actor_role == 'client':
        from .settlement import close_zero_work
        return close_zero_work(id)
    if actor_role == 'client':
        from .settlement import close_paid
        return close_paid(id, sequence_from=sequence_from, proof_from=proof_from)
    raise ValueError(f'only the client close is built (actor_role={actor_role!r})')


def dispute(id: str, *, sequence_from: str, expect: str, proof_from: str | None = None) -> Step:
    from .settlement import dispute as implementation
    return implementation(id, sequence_from=sequence_from, expect=expect, proof_from=proof_from or f'{id}_proof')


def finalize_channel(id: str = 'finalize_channel', *, zero_work: bool = False, after: str = 'close',
                     proof_from: str = 'settlement_proof', predecessor_from: str = 'close_channel') -> Step:
    if zero_work:
        from .settlement import finalize_zero_work
        return finalize_zero_work(id)
    from .settlement import finalize_paid
    return finalize_paid(id, proof_from=proof_from, after=after, predecessor_from=predecessor_from)


def reject_old_evidence(id: str = 'reject_old_evidence', *, lease: str = 'next') -> Step:
    """Inside the ``lease`` lease's job, the old lease's signed operation was
    offered to the TA once (the session's --prc-replay-intent) and refused
    before any command existed. Reads only."""
    from .session import verify_refused_probe
    return verify_refused_probe(id, kind='replay', lease=lease, old_operation_from='prc_work_output',
                                result='old_evidence_rejected')


def record_pending(id: str = 'record_pending') -> Step:
    from .session import record_pending as implementation
    return implementation(id)

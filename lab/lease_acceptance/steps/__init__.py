"""Step library.

Steps are built with small factories so a scenario reads as a list of named
operations. Each factory returns a :class:`~lab.lease_acceptance.model.Step`
with its tier, boundary, inputs (``needs``) and outputs (``provides``).

``actor_step`` covers the common case: run one Aztec actor for one role
through ``run_actor.mjs`` with transaction capture, then collect its public
outputs. ``VERIFIED_LIVE`` records which steps have run successfully against
the real setup; a step not listed there has host tests only.
"""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from ..boundaries.actors import ActorError, actor_spec
from ..model import RunContext, Step, StepFailed, Tier
from ..runner import artifact, sha256_file
from .customer_runtime import SETTLEMENT_PROOF_ACTOR

# Actor paths that have run successfully against the real Jetson, chain and
# controller, with the run that showed it. Updated as each scenario runs live;
# an actor not listed here has host tests only.
VERIFIED_LIVE: dict[str, str] = {
    'lease_acceptance:private_balance.mjs': 'harness_smoke-20261107T101831Z (customer, 1000), '
                                             'harness_smoke-20261107T102044Z (cell on the Jetson, 20)',
    'apps/client/distributed_client_prepare.ts': 'unopened_cancel-20261107T120658Z',
    'apps/client/distributed_client_authorize_open.ts': 'unopened_cancel-20261107T120658Z (without --post); '
                                                        'zero_work_close_release-20261107T141116Z (PRC scope 3)',
    'apps/client/distributed_client_init_deposit.ts': 'unopened_cancel-20261107T120658Z',
    'apps/client/distributed_client_unopened_recovery.ts': 'unopened_cancel-20261107T120658Z (cancel)',
    'lease_acceptance:cell_availability.mjs': 'unopened_cancel-20261107T114917Z (AVAILABLE at epoch 2); '
                                               'negative check at epoch 3 reported O2 stale epoch, nothing sent; '
                                               'zero_work_close_release-20261107T141116Z (AVAILABLE at epoch 4)',
    'apps/client/distributed_client_confirm_open.ts': 'zero_work_close_release-20261107T141116Z',
    'apps/client/distributed_client_zero_work_close.ts': 'zero_work_close_release-20261107T141116Z (block 64)',
    'apps/client/distributed_client_zero_work_finalize.ts': 'zero_work_close_release-20261107T141116Z (12 sends, block 76)',
}
# E3 (8 November): the session's fault path (--prc-work-spec, --prc-fault-mode), build_prc_work_spec,
# run_operations(fault), pending_abort(fault) and require_services(dispatches=True) (and the since-removed
# restore_controller) verified live in deviated_evidence_abort-20261108T214710Z and incomplete_evidence_abort-20261108T220122Z.
# Non-actor steps first verified in the same run: start/stop_controller, start/stop_coordinator,
# start/finish_customer_session (customer live_session --close-job), post_message,
# sign_prc_agreement, export_prc_terms, build_init_deposit_notice.

Args = Callable[[RunContext, Any], Sequence[str]]
Collect = Callable[[RunContext, Any, Mapping[str, Any]], Mapping[str, Any]]


def _work_run_id(ctx: RunContext) -> str:
    label = getattr(ctx, 'lease_label', None)
    return ctx.run_dir.name + (f'-{label}' if label else '')


def run_id(ctx: RunContext) -> str:
    """The protocol run ID. A bound recovery uses the existing lease's ID."""
    return getattr(ctx, 'lease_run_id', None) or _work_run_id(ctx)


def namespaced(label: str, steps: Sequence[Step]) -> list[Step]:
    """The same steps for a second lease in one run (``label``, e.g. 'next').

    Step ids and outputs get the prefix ``<label>_``. Inside each step, an
    output name that one of these steps provides resolves to the prefixed
    output only, so the second lease never reads the first lease's
    ``job_id`` or manifests; every other name (parameters, outputs from outside
    the group) resolves unchanged. ``run_id`` adds ``-<label>``, so the lease
    has its own identity and its own work directories on both machines.
    """
    prefix = f'{label}_'
    internal = {p for s in steps for p in s.provides}

    def view(ctx: RunContext) -> RunContext:
        outputs = {k: v for k, v in ctx._outputs.items() if k not in internal}
        outputs.update({n: ctx._outputs[prefix + n] for n in internal if prefix + n in ctx._outputs})
        inner = RunContext(site=ctx.site, params=ctx.params, outputs=outputs, run_dir=ctx.run_dir,
                           step_dir=ctx.step_dir, boundaries=ctx.boundaries, dry_run=ctx.dry_run,
                           measure=ctx.measure)
        inner.lease_label = label
        return inner

    out = []
    for s in steps:
        if s.check is not None:
            # run is the act: its evidence is not outputs and keeps its names.
            def run(ctx, s=s):
                return s.run(view(ctx))

            def check(ctx, evidence, s=s):
                return {prefix + k: v for k, v in s.check(view(ctx), evidence).items()}
        else:
            def run(ctx, s=s):
                return {prefix + k: v for k, v in s.run(view(ctx)).items()}
            check = None
        if getattr(s.run, 'planned_for', None) is not None:
            run.planned_for = s.run.planned_for
        describe = (lambda ctx, s=s: s.describe(view(ctx) if ctx is not None else ctx)) if s.describe else None
        out.append(Step(prefix + s.id, s.tier, s.boundary, f'[{label} lease] {s.summary}', run,
                        tuple(prefix + n if n in internal else n for n in s.needs),
                        tuple(prefix + p for p in s.provides), describe, check))
    return out


def actor_step(*, id: str, role: str, actor: str, summary: str, args: Args,
               transactions: int | Callable[[RunContext], int],
               collect: Collect, needs: Sequence[str] = (), provides: Sequence[str] = (),
               tier: Tier = Tier.LIVE, seed_capture: bool = False, timeout: float = 3600,
               container: bool = True, wallet: bool = True, effect_without_tx: bool = True,
               customer_actor_only: bool = False, customer_proof_purpose: str | None = None) -> Step:
    """Run ``actor`` as ``role`` ('customer' or 'cell').

    ``transactions`` is the exact number of transactions the actor must send,
    or a function of the context when it depends on chain state at run time.
    ``container=False`` runs a cell actor outside the isolated actor container;
    only for TEE steps that open no wallet (``wallet=False``).
    A customer runtime stage can use ``customer_actor_only`` to leave its follow-up
    protocol exchange to a separate step.
    ``customer_proof_purpose`` selects the journal command for a customer settlement proof.

    When a LIVE step fails, whether it may have changed anything is judged
    from evidence, not from the actor's own report: a forward record in the
    capture directory means a transaction body may have reached the node. A
    LIVE step with no transactions has its effect elsewhere (a TEE call, a
    provider message post), so its failure counts as a possible side effect unless
    ``effect_without_tx=False`` says it has none.
    """
    if role not in ('customer', 'cell'):
        raise ValueError(role)
    if not wallet and container is False and role == 'customer':
        raise ValueError('customer actors always run in the container')
    if customer_proof_purpose is not None and (role != 'customer' or actor != SETTLEMENT_PROOF_ACTOR or wallet):
        raise ValueError('proof purpose requires the wallet-free customer settlement proof actor')

    def account(ctx):
        a = ctx.site.get(f'{role}.account') if wallet else None
        return {'alias': a['alias'], 'address': a['address'].lower()} if a else None

    def describe(ctx):
        return {'role': role, 'actor': actor,
                'transactions': 'computed at run time' if callable(transactions) else transactions,
                'opens_wallet': wallet, 'verified_live': VERIFIED_LIVE.get(actor, 'no')}

    def possible_side_effect(actors, n, wd) -> bool:
        if tier is not Tier.LIVE:
            return False
        if n == 0:
            return effect_without_tx
        forwarded = actors.forwarded(role, wd)
        return forwarded is None or bool(forwarded)

    def act(ctx: RunContext):
        actors = ctx.boundary('actors')
        rid = run_id(ctx)
        work_id = _work_run_id(ctx)
        n = transactions(ctx) if callable(transactions) else transactions
        anchor = ctx.site.get('chain.anchor_block')
        seed = {'channel_class_id': ctx.site.require('chain.channel_class_id')} if seed_capture else None
        if role == 'customer':
            from .customer_runtime import is_runtime_actor, run_customer_stage
            if is_runtime_actor(actor):
                key = hashlib.sha256(work_id.encode()).hexdigest()
                wd = actors.customer_root / 'lease-acceptance' / 'runtime-stages' / key / id
                def runner():
                    _, result = run_customer_stage(ctx, step=id, actor=actor, args=args, transactions=n,
                                                   account=account(ctx), anchor=anchor, seed_capture=seed,
                                                   timeout=timeout, run_id=rid, actor_only=customer_actor_only,
                                                   proof_purpose=customer_proof_purpose)
                    return result
            else:
                wd = actors.customer_workdir(work_id, id)
                spec = actor_spec(actor=actor, args=args(ctx, wd), capture_dir=str(wd / 'capture'),
                                  transactions=n, result_out=str(wd / 'actor-result.json'),
                                  account=account(ctx), anchor=anchor, seed_capture=seed)
                runner = lambda: actors.run_customer(spec, run_id=rid, workdir=wd, timeout=timeout)
        else:
            wd = actors.cell_workdir(work_id, id)
            argv = list(args(ctx, wd))
            if not actor.startswith('lease_acceptance:'):
                problem = actors.release_matches_checkout(f'aztec/{actor}', argv)
                if problem:
                    raise StepFailed(problem)
            spec = actor_spec(actor=actor, args=argv, capture_dir=f'{wd}/capture',
                              transactions=n, result_out=f'{wd}/actor-result.json',
                              account=account(ctx), anchor=anchor, seed_capture=seed)
            # The lease this cell actor acts on, for measurement attribution (namespaced leases resolve here).
            lease = ctx._outputs.get('deal_id') or ctx.params.get('deal_id')
            runner = lambda: actors.run_cell(spec, run_id=rid, workdir=wd, timeout=timeout, container=container,
                                             lease_id=lease if isinstance(lease, str) else None)
        try:
            result = runner()
        except ActorError as e:
            side = bool(e.leftover) and tier is Tier.LIVE or possible_side_effect(actors, n, wd)
            raise StepFailed(str(e), side_effect=side,
                             observed={'sent': e.result.get('sent'), 'workdir': str(wd), 'timed_out': e.timed_out,
                                       'leftover': e.leftover}) from None
        (ctx.step_dir / 'actor-result.json').write_text(json.dumps(result, indent=2) + '\n')
        # The actor finished; whatever it sent is on the chain. The rest is judgement.
        return {'workdir': str(wd), 'result': result}

    def check(ctx: RunContext, evidence):
        # The customer's work directory is local (a Path); the cell's is on the Jetson (a str).
        wd = Path(evidence['workdir']) if role == 'customer' else evidence['workdir']
        out = dict(collect(ctx, wd, evidence['result']))
        out.setdefault(f'{id}_transactions', evidence['result'].get('sent', []))
        return out

    provides = tuple(provides) + (f'{id}_transactions',)
    return Step(id=id, tier=tier, boundary='actors', summary=summary, run=act,
                needs=tuple(needs), provides=provides, describe=describe, check=check)


def customer_input(ctx: RunContext, wd: Path, name: str) -> str:
    """Path, inside the customer's work directory, of a copy of output ``name``.

    The customer actor container mounts only the role root, not the run
    directory, so run-directory artifacts are copied in and re-hashed first.
    """
    value = ctx.get(name)
    src = Path(value['artifact'])
    inputs = Path(wd) / 'inputs'
    inputs.mkdir(mode=0o700, exist_ok=True)
    dest = inputs / f'{name}-{src.name}'
    shutil.copyfile(src, dest)
    if sha256_file(dest) != value['sha256']:
        raise StepFailed(f'{name} changed since it was recorded')
    return str(dest)


def keep_public(ctx: RunContext, src: Path, name: str | None = None) -> dict[str, str]:
    """Copy a public file a customer actor produced into the run directory and record it."""
    dest = ctx.step_dir / (name or src.name)
    shutil.copyfile(src, dest)
    return artifact(dest)


def read_json(value: Mapping[str, str] | str | Path) -> Any:
    path = value['artifact'] if isinstance(value, Mapping) else value
    return json.loads(Path(path).read_text())

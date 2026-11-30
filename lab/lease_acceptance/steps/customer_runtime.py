"""Invoke the customer runtime for a staged customer actor.

Lab block advances and observation actors remain harness-owned. Customer
lifecycle actions and their setup exchange run under the customer runtime.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from ..boundaries.actors import ActorError, actor_spec

SETTLEMENT_PROOF_ACTOR = 'apps/client/generate_live_cosig_proof.ts'

_ACTORS = {
    'apps/client/distributed_client_prepare.ts': 'request',
    'apps/client/distributed_client_authorize_open.ts': 'authorize',
    'apps/client/distributed_client_init_deposit.ts': 'fund',
    'apps/client/distributed_client_confirm_open.ts': 'run',
    'apps/client/distributed_client_zero_work_close.ts': 'close',
    'apps/client/distributed_client_zero_work_finalize.ts': 'finalize',
    'apps/client/distributed_client_unopened_recovery.ts': 'recover',
    SETTLEMENT_PROOF_ACTOR: 'close',
}


def stage_command(actor, args):
    if actor == 'apps/client/distributed_client_close_finalize.ts':
        if '--close-only' in args:
            return 'close'
        if '--finalize-only' in args:
            return 'finalize'
        raise ValueError('settlement actor must select close or finalize')
    return _ACTORS.get(actor)


def is_runtime_actor(actor):
    return actor in _ACTORS or actor == 'apps/client/distributed_client_close_finalize.ts'


def _effect_checks(actor, argv):
    statuses = {
        'apps/client/distributed_client_prepare.ts': 'PRE_DEAL_CLIENT_READY',
        'apps/client/distributed_client_init_deposit.ts': 'DEAL_INIT_DEPOSIT_READY',
        'apps/client/distributed_client_confirm_open.ts': 'OPEN_CONFIRMED',
        'apps/client/distributed_client_zero_work_close.ts': 'ZERO_WORK_CLOSE_PENDING',
        'apps/client/distributed_client_zero_work_finalize.ts': 'FINALIZED',
    }
    if actor == 'apps/client/distributed_client_close_finalize.ts':
        statuses[actor] = 'CLOSE_PENDING' if '--close-only' in argv else 'FINALIZED'
    if actor == 'apps/client/distributed_client_unopened_recovery.ts':
        action = argv[argv.index('--action') + 1]
        statuses[actor] = {'cancel': 'CANCELLED_UNOPENED', 'refund': 'REFUNDED_UNOPENED'}[action]
    effects = []
    for i, arg in enumerate(argv[:-1]):
        if arg == '--out' or arg.endswith('-out'):
            check = 'json_status:' + statuses[actor] if arg == '--out' and actor in statuses else 'exists'
            effects.append({'path': argv[i + 1], 'check': check})
    if actor in {'apps/client/distributed_client_authorize_open.ts',
                 'apps/client/distributed_client_init_deposit.ts'}:
        if '--private-state' not in argv:
            raise ActorError('mutating actor has no private state output')
        effects.append({'path': argv[argv.index('--private-state') + 1], 'check': 'exists'})
    return effects


def _check_settlement_proof(transactions, account):
    if type(transactions) is not int or transactions != 0 or account is not None:
        raise ActorError('customer settlement proof requires zero transactions and no wallet account')


def run_customer_stage(ctx, *, step, actor, args, transactions, account, anchor, seed_capture, timeout, run_id,
                       actor_only=False, proof_purpose=None):
    """Stage one immutable invocation and call the runtime under customer Python."""
    proof = actor == SETTLEMENT_PROOF_ACTOR
    if proof_purpose is not None and (not proof or proof_purpose not in ('close', 'finalize')):
        raise ActorError('proof purpose must be close or finalize and requires the customer settlement proof actor')
    proof_command = (proof_purpose or _ACTORS[SETTLEMENT_PROOF_ACTOR]) if proof else None
    if proof:
        _check_settlement_proof(transactions, account)
    actors = ctx.boundary('actors')
    no_wallet = actor in {'apps/client/distributed_client_authorize_open.ts',
                          SETTLEMENT_PROOF_ACTOR}
    if (account is None) != no_wallet:
        raise ActorError('customer actor wallet declaration does not match its role')
    root = actors.customer_root
    state = Path(ctx.site.get('customer.state_dir', str(root / 'customer')))
    from . import _work_run_id
    work_id = _work_run_id(ctx) if getattr(ctx, 'lease_run_id', None) else run_id
    run_key = hashlib.sha256(work_id.encode()).hexdigest()
    wd = root / 'lease-acceptance' / 'runtime-stages' / run_key / step
    wd.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(wd, 0o700)
    (wd / 'capture').mkdir(mode=0o700, exist_ok=True)
    invocation = wd / 'customer-actor-stage.json'
    config_path = wd / 'customer-actor-config.json'
    if invocation.exists():
        # A durable actor intent binds this exact staged invocation. Reuse it.
        data = json.loads(invocation.read_text())
        if data['actor'] != actor:
            raise ActorError('stored customer actor differs from this step')
        if data.get('actor_only', False) != actor_only:
            raise ActorError('stored customer stage uses a different operation')
        if proof:
            _check_settlement_proof(data['transactions'], data.get('account'))
            if 'proof_purpose' in data and data['proof_purpose'] != proof_command:
                raise ActorError('stored settlement proof uses a different purpose')
    else:
        argv = list(args(ctx, wd))
        bad = actors.outside_customer_mounts(argv)
        if bad:
            raise ActorError('customer actor arguments outside the container mounts: ' + ', '.join(bad))
        command_name = proof_command or stage_command(actor, argv)
        if command_name is None:
            raise ActorError('actor is not a customer lease stage')
        spec = actor_spec(actor=actor, args=argv, capture_dir=str(wd / 'capture'),
                          transactions=transactions, result_out=str(wd / 'actor-result.json'),
                          account=account, anchor=anchor, seed_capture=seed_capture)
        spec['aztec_dir'] = str(actors.repo / 'aztec')
        spec_path = wd / 'actor-spec.json'
        fd = os.open(spec_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as out:
            json.dump(spec, out, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
        effects = _effect_checks(actor, argv)
        if transactions and not effects:
            raise ActorError('customer actor has no output to reconcile')
        data = {**spec, 'spec_path': str(spec_path), 'expected_outputs': effects}
        if proof:
            data['proof_purpose'] = proof_command
        if actor_only:
            data['actor_only'] = True
        config = {'repository': str(actors.repo), 'role_root': str(root), 'node_url': actors.node_url,
                  'toolchain': ctx.site.require('workstation.toolchain'),
                  'l1_url': ctx.site.require('chain.l1_url'),
                  'fee_payment_mode': ctx.site.get('chain.fee_payment_mode', 'sponsored'),
                  'timeout_seconds': timeout}
        if not actor_only and command_name in ('request', 'authorize', 'fund'):
            config.update(provider_endpoint=ctx.site.require('provider.endpoint_file'),
                          cell_comms_public_key=ctx.site.require('cell.comms_public_key'),
                          customer_comms_private_key=ctx.site.require('customer.comms_private_key'),
                          request_wait_seconds=600)
        fd = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as out:
            json.dump(config, out, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
        fd = os.open(invocation, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as out:
            json.dump(data, out, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
    try:
        deal_id = ctx.get('deal_id').lower().removeprefix('0x')
    except KeyError:
        deal_id = hashlib.sha256(('request:' + run_id).encode()).hexdigest()
    # In particular, reuse older proof stages that lack a purpose field as-is.
    command_name = proof_command or stage_command(actor, data['args'])
    # Proofs and the legacy finalizers are lab stages: finalizers advance L2.
    complete = not actor_only and not proof and (
        command_name in ('request', 'authorize', 'fund', 'recover', 'close') or
        (command_name == 'finalize' and '--finalize-only' in data['args']))
    operation = 'complete' if complete else 'actor'
    result = actors.run_customer_python(['-m', 'runtime.client.customer', '--state-dir', str(state), 'lease',
                                         command_name, '--lease-id', deal_id, '--run-id', run_id,
                                         '--operation', operation, '--actor-spec', str(invocation),
                                         '--actor-config', str(config_path)],
                                        timeout=timeout + (1200 if command_name == 'request' else 480))
    try:
        reply = json.loads(result.stdout)
    except (ValueError, TypeError):
        raise ActorError('customer runtime produced no valid response', {'sent': None}) from None
    actor_result = reply if operation == 'actor' else reply.get('actor_result', {})
    if (not result.ok or actor_result.get('status') != 'done' or
            reply.get('status') in ('blocked', 'request_refused', 'request_ignored')):
        raise ActorError('customer runtime blocked: ' + str(reply.get('reason', result.stderr))[:600], {'sent': None})
    return wd, {**actor_result.get('record', {}), 'ok': True, 'sent': actor_result.get('sent', [])}


def call_customer_api(ctx, operation, *, deal_id, run_id, message_path=None, request_id=None):
    """Ask the customer runtime to submit or read through its provider API."""
    from ..model import StepFailed
    actors = ctx.boundary('actors')
    state = Path(ctx.site.get('customer.state_dir', str(actors.customer_root / 'customer')))
    argv = ['-m', 'runtime.client.customer', '--state-dir', str(state), 'lease', 'api-' + operation,
            '--lease-id', deal_id.lower().removeprefix('0x'), '--run-id', run_id,
            '--endpoint', ctx.site.require('provider.endpoint_file'),
            '--cell-pubkey', ctx.site.require('cell.comms_public_key'),
            '--comms-private-key', ctx.site.require('customer.comms_private_key')]
    if message_path:
        argv += ['--message', str(message_path)]
    if request_id:
        argv += ['--request-id', request_id]
    result = actors.run_customer_python(argv, timeout=60)
    if not result.ok:
        error = 'customer API runtime failed: ' + result.stderr[-300:]
        if operation == 'post':
            raise StepFailed(error, side_effect=True)
        raise RuntimeError(error)
    try:
        value = json.loads(result.stdout)
        if not isinstance(value, dict):
            raise ValueError('response is not an object')
    except (ValueError, TypeError):
        error = 'customer API runtime returned invalid JSON: ' + result.stderr[-300:]
        if operation == 'post':
            raise StepFailed(error, side_effect=True) from None
        raise RuntimeError(error) from None
    return value

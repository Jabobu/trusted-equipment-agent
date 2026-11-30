"""Chain steps: observe the chain, advance local L1 finality, guard deadlines."""
from __future__ import annotations

import json
import time

from ..model import RunContext, Step, StepFailed, Tier


def observe_chain(id: str = 'observe_chain') -> Step:
    def run(ctx: RunContext):
        chain = ctx.boundary('chain')
        tips = chain.tips()
        anchor = ctx.site.get('chain.anchor_block')
        if anchor:
            block = chain.node('getBlock', anchor['number'])
            if str(block.get('hash', '')).lower() != anchor['hash']:
                raise StepFailed(f'anchor block {anchor["number"]} differs: this is not the expected chain')
        pending = chain.node('getPendingTxs')
        if pending:
            raise StepFailed(f'{len(pending)} pending transactions: another actor is active')
        return {'chain_at_start': tips}

    return Step(id, Tier.LOCAL, 'chain', 'Record chain tips and confirm the expected, idle chain', run,
                provides=('chain_at_start',), describe=lambda ctx: {'reads': 'node tips, anchor block, pending pool'})


def advance_l1_finality(id: str, *, block_from: str, max_l1_blocks: int = 128) -> Step:
    """Mine empty L1 blocks one at a time until L2 block ``ctx.get(block_from)`` is finalized.

    Local-network only: the L2 head must not move while mining, and the L1 pool
    must be empty before each block.
    """
    def run(ctx: RunContext):
        chain = ctx.boundary('chain')
        target = int(ctx.get(block_from))
        start = chain.tips()
        if start['proposed'] < target:
            raise StepFailed(f'block {target} is not on the chain yet (head {start["proposed"]})')
        log = []
        for i in range(max_l1_blocks + 1):
            tips = chain.tips()
            if tips['finalized'] >= target:
                (ctx.step_dir / 'mined.json').write_text(json.dumps(log, indent=2) + '\n')
                return {f'{id}_finalized': tips['finalized'], f'{id}_l1_blocks_mined': i}
            if tips['proposed'] != start['proposed']:
                raise StepFailed('L2 head moved while advancing L1 finality', side_effect=bool(log))
            pool = chain.l1('txpool_status')
            if int(pool['pending'], 16) or int(pool['queued'], 16):
                raise StepFailed('L1 transaction pool is not empty', side_effect=bool(log))
            if i == max_l1_blocks:
                break
            chain.l1('evm_mine')
            log.append({'ordinal': i + 1, 'l1': chain.l1_block(), 'at': time.time()})
            time.sleep(0.2)
        raise StepFailed(f'block {target} not finalized after {max_l1_blocks} L1 blocks', side_effect=bool(log))

    return Step(id, Tier.LIVE, 'chain', f'Mine empty local L1 blocks until the block in {block_from} is finalized', run,
                needs=(block_from,), provides=(f'{id}_finalized', f'{id}_l1_blocks_mined'),
                describe=lambda ctx: {'rpc': 'evm_mine', 'max_l1_blocks': max_l1_blocks})


def advance_l2_blocks(id: str, *, count_from: str, head_from: str | None = None) -> Step:
    """Advance the lab L2 with guarded customer-account Registry deployments.

    The existing actor wrapper permits at most 16 sends in a step and requires
    a stable chain head between them. Its capture determines failure side effects.
    ``head_from`` names the proposed head the count was computed from: the actor
    then refuses before any send unless the chain is still at that head.
    """
    from . import actor_step, customer_input

    def count(ctx):
        value = ctx.get(count_from)
        if type(value) is not int or not 0 <= value <= 16:
            raise StepFailed(f'{count_from} must be an integer in 0..16')
        return value

    def args(ctx, wd):
        return ['--node', '{node}', '--manifest', customer_input(ctx, wd, 'registration_input'),
                '--wallet-alias', ctx.site.require('customer.account.alias'), '--count', str(count(ctx)),
                '--out', str(wd / 'l2-advance.json'),
                *(['--expected-head', str(int(ctx.get(head_from)))] if head_from else [])]

    def collect(ctx, wd, result):
        record = json.loads((wd / 'l2-advance.json').read_text())
        n = count(ctx)
        start, end = record.get('start_block'), record.get('end_block')
        if (record.get('schema') != 'lease_acceptance_l2_advance/v1' or record.get('count') != n
                or type(start) is not int or type(end) is not int or end < start + n
                or len(result.get('sent', [])) != n):
            raise StepFailed('L2 advance result does not establish the requested blocks', side_effect=bool(n))
        return {f'{id}_start_block': start, f'{id}_end_block': end}

    return actor_step(id=id, role='customer', actor='lab_customer:advance_l2_blocks.mjs',
                      summary=f'Advance L2 by {count_from} blocks with customer lab transactions',
                      args=args, transactions=count, collect=collect, timeout=2400, effect_without_tx=False,
                      needs=('registration_input', count_from) + ((head_from,) if head_from else ()),
                      provides=(f'{id}_start_block', f'{id}_end_block'))


def deadline_guard(id: str, *, deadline_from: str, mode: str) -> Step:
    """Check the acceptance deadline immediately before a recovery transaction.

    ``mode='before'`` (cancel): the next block (head + 1) must be at or before
    the deadline, so the transaction can still be included in time.
    ``mode='after'`` (refund): the head must already be past the deadline.
    The recovery step itself must follow directly; the actor rechecks.
    """
    if mode not in ('before', 'after'):
        raise ValueError(mode)

    def run(ctx: RunContext):
        deadline = int(ctx.get(deadline_from))
        head = ctx.boundary('chain').tips()['proposed']
        ok = head + 1 <= deadline if mode == 'before' else head > deadline
        if not ok:
            raise StepFailed(f'head {head}, deadline {deadline}: a {mode}-deadline action is not possible now')
        return {f'{id}_head': head, f'{id}_margin': deadline - head}

    return Step(id, Tier.LOCAL, 'chain', f'Confirm the acceptance deadline allows an action {mode} it', run,
                needs=(deadline_from,), provides=(f'{id}_head', f'{id}_margin'),
                describe=lambda ctx: {'rule': 'head + 1 <= deadline' if mode == 'before' else 'head > deadline'})

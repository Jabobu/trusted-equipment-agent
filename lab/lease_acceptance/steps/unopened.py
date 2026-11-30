"""Recovery of a funded channel that never opened: cancel before the
acceptance deadline, or refund after it."""
from __future__ import annotations

import json

from ..model import StepFailed
from . import actor_step, customer_input, keep_public


def unopened_recovery(id: str, *, action: str | None = None):
    if action not in ('cancel', 'refund', None):
        raise ValueError(action)

    def selected_action(ctx):
        value = action if action is not None else ctx.get('recovery_action')
        if value not in ('cancel', 'refund'):
            raise StepFailed('invalid unopened recovery action')
        return value

    def args(ctx, wd):
        return ['--node', '{node}', '--manifest', customer_input(ctx, wd, 'deposit_manifest'),
                '--out', str(wd / 'recovery-result.json'),
                '--wallet-alias', ctx.site.require('customer.account.alias'), '--action', selected_action(ctx)]

    def collect(ctx, wd, result):
        selected = selected_action(ctx)
        r = json.loads((wd / 'recovery-result.json').read_text())
        rec = r.get('unopened_recovery', {})
        want = {'cancel': 'CANCELLED_UNOPENED', 'refund': 'REFUNDED_UNOPENED'}[selected]
        if r.get('status') != want or rec.get('action') != selected:
            raise StepFailed(f'recovery ended with status {r.get("status")}', side_effect=True)
        if result.get('sent') != [rec.get('tx_hash')]:
            raise StepFailed('recovery receipt hash does not match the captured transaction', side_effect=True)
        receipt = ctx.boundary('chain').node('getTxReceipt', rec['tx_hash'])
        if str(receipt.get('executionResult', receipt.get('status'))).lower() not in ('success', 'proven', 'finalized'):
            raise StepFailed(f'recovery transaction receipt: {receipt}', side_effect=True)
        return {f'{id}_result': keep_public(ctx, wd / 'recovery-result.json'), f'{id}_status': r['status'],
                f'{id}_channel_status': rec.get('postconditions', {}).get('status_label'),
                f'{id}_block': int(receipt['blockNumber'])}

    summary = {'cancel': 'Customer cancels the unopened deal before its acceptance deadline',
               'refund': 'Customer reclaims the escrow of an unopened deal after its deadline',
               None: 'Recover the escrow using the observed acceptance window'}[action]
    needs = ('deposit_manifest',) + (('recovery_action',) if action is None else ())
    return actor_step(id=id, role='customer', actor='apps/client/distributed_client_unopened_recovery.ts',
                      summary=summary, args=args, transactions=1, collect=collect,
                      needs=needs,
                      provides=(f'{id}_result', f'{id}_status', f'{id}_channel_status', f'{id}_block'))


def advance_past_deadline(id: str = 'advance_past_deadline'):
    """Send the lab's no-op transactions until the head passes the acceptance deadline."""
    def transactions_needed(ctx):
        return max(0, int(ctx.get('acceptance_deadline')) + 1 - ctx.boundary('chain').tips()['proposed'])

    def args(ctx, wd):
        return ['--node', '{node}', '--manifest', customer_input(ctx, wd, 'deposit_manifest'),
                '--out', str(wd / 'deadline-report.json'), '--wallet-alias', ctx.site.require('customer.account.alias')]

    def collect(ctx, wd, result):
        head = ctx.boundary('chain').tips()['proposed']
        if head <= int(ctx.get('acceptance_deadline')):
            raise StepFailed(f'head {head} is still at or before the deadline', side_effect=True)
        return {'deadline_report': keep_public(ctx, wd / 'deadline-report.json'), 'head_after_deadline': head}

    return actor_step(id=id, role='customer', actor='scripts/lab_advance_acceptance_deadline.ts',
                      summary='Advance the local chain past the acceptance deadline with no-op transactions',
                      args=args, transactions=transactions_needed, collect=collect,
                      needs=('deposit_manifest', 'acceptance_deadline'), provides=('deadline_report', 'head_after_deadline'))

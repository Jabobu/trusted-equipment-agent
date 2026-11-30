"""Settlement and terminal release of an opened lease.

    close_zero_work         (customer, live)  zero_work_close(): CLOSE_PENDING at sequence 0, 1 transaction
    finalize_zero_work      (customer, live)  finalize(0) after the lab block advance
    prove_settlement        (either, local)   receipt-only settlement proof of one co-signed receipt
    close_paid              (customer, live)  close_channel(proof): CLOSE_PENDING at that sequence, 1 transaction
    dispute                 (cell)            a strictly higher receipt: DISPUTED, 1 transaction; or an
                                              expected rejection, simulated only (local, nothing sent)
    finalize_paid           (customer, live)  finalize(seq) after the lab block advance, after
                                              the close or the dispute it names
    check_payout            (local)           payout = floor(escrow * min(seq, max) / max), both balances
    check_old_settlement    (local)           old payment settled after the next lease opened, at the
                                              final receipt the pre-final release chained from

The provider manager releases the Registry entry; the harness observes the
release (``observe_provider``).
"""
from __future__ import annotations

import json
from pathlib import Path

from ..model import RunContext, Step, StepFailed, Tier
from ..runner import artifact
from . import actor_step, customer_input, keep_public
from .opening import _field


def _block(manifest: dict, label: str) -> int:
    rows = [t for t in manifest.get('aztec_transactions', []) if t.get('label') == label]
    if not rows or rows[-1].get('block_number') is None:
        raise StepFailed(f'manifest has no {label} block', side_effect=True)
    return int(rows[-1]['block_number'])


def close_zero_work(id: str = 'close_channel') -> Step:
    def args(ctx, wd):
        return ['--node', '{node}', '--manifest', customer_input(ctx, wd, 'open_manifest'),
                '--out', str(wd / 'manifest.close-pending.json'), '--actor-role', 'client',
                '--wallet-alias', ctx.site.require('customer.account.alias')]

    def collect(ctx, wd, result):
        m = json.loads((wd / 'manifest.close-pending.json').read_text())
        if m.get('status') != 'ZERO_WORK_CLOSE_PENDING':
            raise StepFailed(f'close manifest status {m.get("status")}', side_effect=True)
        return {'close_pending_manifest': keep_public(ctx, wd / 'manifest.close-pending.json'),
                f'{id}_block': _block(m, 'zero_work_close'), f'{id}_status': 'CLOSE_PENDING'}

    return actor_step(id=id, role='customer', actor='apps/client/distributed_client_zero_work_close.ts',
                      summary='Customer closes the open channel with no work: CLOSE_PENDING at sequence 0',
                      args=args, transactions=1, collect=collect, needs=('open_manifest',),
                      provides=('close_pending_manifest', f'{id}_block', f'{id}_status'))


def finalize_zero_work(id: str = 'finalize_channel') -> Step:
    def args(ctx, wd):
        return ['--node', '{node}', '--manifest', customer_input(ctx, wd, 'close_pending_manifest'),
                '--out', str(wd / 'manifest.finalized.json'), '--actor-role', 'client',
                '--wallet-alias', ctx.site.require('customer.account.alias'), '--finalize-only']

    def collect(ctx, wd, result):
        m = json.loads((wd / 'manifest.finalized.json').read_text())
        settled = int(m.get('settlement', {}).get('settled_sequence', -1))
        if m.get('status') != 'FINALIZED' or settled != 0:
            raise StepFailed(f'finalized manifest status {m.get("status")} at {settled}', side_effect=True)
        if result.get('sent') != [m['settlement']['finalize_tx_hash']]:
            raise StepFailed('finalization hash does not match its captured transaction', side_effect=True)
        return {'finalized_manifest': keep_public(ctx, wd / 'manifest.finalized.json'),
                f'{id}_block': _block(m, 'finalize_live'), 'settled_sequence': settled}

    return actor_step(id=id, role='customer', actor='apps/client/distributed_client_close_finalize.ts',
                      summary='Finalize at sequence 0 after the lab advances the challenge window',
                      args=args, transactions=1, collect=collect, needs=('close_pending_manifest',),
                      provides=('finalized_manifest', f'{id}_block', 'settled_sequence'))


# ------------------------------------------------------- accepted work

SETTLEMENT_CIRCUIT = 'aztec/circuit/target/receipt_base_cosig_receipt_only.json'
VK_WHITELIST = 'aztec/data/vk_whitelist.json'
DM1 = 'DM1: dispute sequence must exceed current settled sequence'   # aztec/contract/src/main.nr _dispute_public
STATUS = {'1': 'OPEN', '2': 'CLOSE_PENDING', '3': 'DISPUTED', '4': 'FINALIZED'}


def _customer_aztec(ctx, rel: str) -> str:
    return str(ctx.site.repository / rel)


def prove_settlement(id: str, *, sequence_from: str, role: str = 'customer', receipts_from: str = 'live_receipts',
                     purpose: str | None = None) -> Step:
    """Receipt-only settlement proof of the co-signed receipt at ``sequence_from``
    from the session's receipt capture (apps/client/generate_live_cosig_proof.ts;
    nothing can be sent). The cell proves from its own copy of the public capture
    (``cell_<receipts_from>``, see handoff_to_cell). The proof stays with the
    role that made it; only its path and hash are recorded. Customer proofs use
    the close journal command by default, or finalize when selected by purpose."""
    capture = receipts_from if role == 'customer' else f'cell_{receipts_from}'

    def args(ctx, wd):
        if role == 'customer':
            return ['--capture', customer_input(ctx, wd, receipts_from), '--sequence', str(int(ctx.get(sequence_from))),
                    '--out', str(wd / 'live_cosig_proof.json'), '--circuit', _customer_aztec(ctx, SETTLEMENT_CIRCUIT),
                    '--backend', 'native-unix-socket', '--threads', '1']
        return ['--capture', ctx.get(capture), '--sequence', str(int(ctx.get(sequence_from))),
                '--out', f'{wd}/live_cosig_proof.json',
                '--circuit', f'{ctx.site.require("jetson.release_dir")}/{SETTLEMENT_CIRCUIT}',
                '--backend', 'native-unix-socket', '--threads', '1']

    def collect(ctx, wd, result):
        return {id: f'{wd}/live_cosig_proof.json', f'{id}_sequence': int(ctx.get(sequence_from))}

    return actor_step(id=id, role=role, actor='apps/client/generate_live_cosig_proof.ts', tier=Tier.LOCAL,
                      summary=f'{role.capitalize()} proves the co-signed receipt at {sequence_from} (nothing can be sent)',
                      args=args, transactions=0, collect=collect, wallet=False, timeout=2400,
                      customer_proof_purpose=purpose,
                      needs=(capture, sequence_from), provides=(id, f'{id}_sequence'))


def close_paid(id: str = 'close_channel', *, sequence_from: str, proof_from: str) -> Step:
    """Customer closes the open channel with the proof of an accepted receipt
    (distributed_client_close_finalize.ts --close-only). The actor also shows a
    premature finalize is refused by the challenge-window guard."""
    def args(ctx, wd):
        return ['--node', '{node}', '--manifest', customer_input(ctx, wd, 'open_manifest'), '--proof', ctx.get(proof_from),
                '--out', str(wd / 'manifest.close-pending.json'), '--actor-role', 'client',
                '--wallet-alias', ctx.site.require('customer.account.alias'),
                '--vk-whitelist', _customer_aztec(ctx, VK_WHITELIST), '--close-only']

    def collect(ctx, wd, result):
        m = json.loads((wd / 'manifest.close-pending.json').read_text())
        st = m.get('settlement', {})
        want = int(ctx.get(sequence_from))
        if (m.get('status') != 'CLOSE_PENDING' or int(st.get('settled_sequence', -1)) != want
                or st.get('premature_finalize_rejection', {}).get('post_status') != '2'):
            raise StepFailed(f'close manifest status {m.get("status")} at {st.get("settled_sequence")}, expected '
                             f'CLOSE_PENDING at {want}', side_effect=True)
        return {'close_pending_manifest': keep_public(ctx, wd / 'manifest.close-pending.json'),
                f'{id}_block': _block(m, 'close_channel_live'), f'{id}_status': 'CLOSE_PENDING',
                f'{id}_tx_hash': st['close_tx_hash'], f'{id}_sequence': want}

    return actor_step(id=id, role='customer', actor='apps/client/distributed_client_close_finalize.ts',
                      summary=f'Customer closes the open channel at the sequence in {sequence_from}: CLOSE_PENDING',
                      args=args, transactions=1, collect=collect, needs=('open_manifest', sequence_from, proof_from),
                      provides=('close_pending_manifest', f'{id}_block', f'{id}_status', f'{id}_tx_hash', f'{id}_sequence'))


def dispute(id: str, *, sequence_from: str, proof_from: str, expect: str, close_from: str = 'close_channel') -> Step:
    """The cell disputes the customer's close with its own proof
    (apps/cell/distributed_cell_dispute.ts).

    ``expect='reject'``: the proof is not strictly higher than the settled
    sequence. The actor only simulates the dispute, requires the DM1 revert and
    an unchanged channel, and sends nothing (local; the wrapper refuses any
    send). ``expect='accept'``: one transaction; the channel is DISPUTED at the
    proof's sequence with its receipt as the final receipt."""
    if expect not in ('reject', 'accept'):
        raise ValueError(expect)
    reject = expect == 'reject'

    def args(ctx, wd):
        s = ctx.site
        a = ['--node', '{node}', '--manifest', ctx.get('cell_open_manifest'), '--private-state', s.require('cell.private_state'),
             '--proof', ctx.get(proof_from), '--vk-whitelist', f'{s.require("jetson.release_dir")}/{VK_WHITELIST}',
             '--report-out', f'{wd}/dispute-report.json', '--actor-role', 'cell',
             '--wallet-alias', s.require('cell.account.alias')]
        if reject:
            return a + ['--expected-status', 'CLOSE_PENDING', '--expect-revert-pattern', DM1]
        return a + ['--manifest-out', f'{wd}/manifest.disputed.json']

    def collect(ctx, wd, result):
        ctx.boundary('actors').fetch_cell_public(wd, ctx.step_dir, ['dispute-report.json'])
        path = ctx.step_dir / 'dispute-report.json'
        r = json.loads(path.read_text())
        seq, closed = int(ctx.get(sequence_from)), int(ctx.get(f'{close_from}_sequence'))
        before, after = r.get('before', {}), r.get('after', {})
        if reject:
            fields = ('status', 'settled_sequence', 'latest_receipt_hash', 'final_receipt_hash')
            if (r.get('outcome') != 'EXPECTED_REJECTION' or DM1 not in str(r.get('rejection'))
                    or before.get('status_label') != 'CLOSE_PENDING'
                    or any(before.get(f) != after.get(f) for f in fields)
                    or int(after.get('settled_sequence', -1)) != closed or seq > closed):
                raise StepFailed(f'the dispute at {seq} was not the expected DM1 rejection against the close at {closed}: '
                                 f'{r.get("outcome")}')
            return {f'{id}_outcome': 'rejected', f'{id}_report': artifact(path)}
        if (r.get('outcome') != 'DISPUTED' or before.get('status_label') != 'CLOSE_PENDING'
                or after.get('status_label') != 'DISPUTED' or int(after.get('settled_sequence', -1)) != seq
                or seq <= closed):
            raise StepFailed(f'dispute at {seq} did not leave the channel DISPUTED at {seq}: {r.get("outcome")}',
                             side_effect=True)
        tx = r['dispute_tx_hash']
        receipt = ctx.boundary('chain').node('getTxReceipt', tx)
        if str(receipt.get('executionResult', receipt.get('status'))).lower() not in ('success', 'proven', 'finalized') \
                or receipt.get('blockNumber') is None:
            raise StepFailed(f'dispute transaction {tx} receipt: {receipt}', side_effect=True)
        return {f'{id}_outcome': 'accepted', f'{id}_report': artifact(path), f'{id}_tx_hash': tx,
                f'{id}_block': int(receipt['blockNumber']), f'{id}_final_receipt_hash': after['final_receipt_hash'],
                f'{id}_sequence': seq}

    needs = ('cell_open_manifest', sequence_from, proof_from, f'{close_from}_sequence')
    provides = (f'{id}_outcome', f'{id}_report') + (() if reject else (f'{id}_tx_hash', f'{id}_block',
                                                                       f'{id}_final_receipt_hash', f'{id}_sequence'))
    return actor_step(id=id, role='cell', actor='apps/cell/distributed_cell_dispute.ts',
                      tier=Tier.LOCAL if reject else Tier.LIVE,
                      summary=(f'Cell dispute with the receipt at {sequence_from}, not higher than the close: DM1 '
                               'rejection, simulated only (nothing can be sent)') if reject else
                              f'Cell disputes the close with the higher receipt at {sequence_from}: DISPUTED',
                      args=args, transactions=0 if reject else 1, collect=collect, timeout=2400,
                      needs=needs, provides=provides)


def finalize_paid(id: str = 'finalize_channel', *, proof_from: str, after: str = 'close',
                  predecessor_from: str = 'close_channel') -> Step:
    """Finalize the chain's settled sequence after the lab advances the window."""
    if after not in ('close', 'dispute'):
        raise ValueError(after)

    def args(ctx, wd):
        return ['--node', '{node}', '--manifest', customer_input(ctx, wd, 'close_pending_manifest'),
                '--out', str(wd / 'manifest.finalized.json'), '--actor-role', 'client',
                '--wallet-alias', ctx.site.require('customer.account.alias'), '--finalize-only']

    def collect(ctx, wd, result):
        m = json.loads((wd / 'manifest.finalized.json').read_text())
        st = m.get('settlement', {})
        want = int(ctx.get(f'{proof_from}_sequence'))
        if m.get('status') != 'FINALIZED' or int(st.get('settled_sequence', -1)) != want:
            raise StepFailed(f'finalized manifest status {m.get("status")} at {st.get("settled_sequence")}, expected {want}',
                             side_effect=True)
        if result.get('sent') != [st.get('finalize_tx_hash')]:
            raise StepFailed('finalization hash does not match its captured transaction', side_effect=True)
        block = _block(m, 'finalize_live')
        predecessor = ctx.boundary('chain').node('getTxReceipt', ctx.get(f'{predecessor_from}_tx_hash'))
        if (not predecessor or predecessor.get('executionResult') != 'success' or predecessor.get('blockNumber') is None
                or int(predecessor['blockNumber']) >= block):
            raise StepFailed('predecessor transaction is not established before finalization', side_effect=True)
        return {'finalized_manifest': keep_public(ctx, wd / 'manifest.finalized.json'),
                f'{id}_block': block, 'settled_sequence': want}

    return actor_step(id=id, role='customer', actor='apps/client/distributed_client_close_finalize.ts',
                      summary=f'Finalize the on-chain settled sequence after the {after}',
                      args=args, transactions=1, collect=collect,
                      needs=('close_pending_manifest', proof_from, f'{proof_from}_sequence', f'{predecessor_from}_tx_hash'),
                      provides=('finalized_manifest', f'{id}_block', 'settled_sequence'))


def observe_finalized_channel(id: str = 'observe_finalized_channel', *, sequence_from: str,
                              proof_from: str | None = None) -> Step:
    """Read the finalized channel and bind its final receipt to the chosen proof."""
    def args(ctx, wd):
        return ['--node', '{node}', '--mode', 'channel', '--channel', ctx.get('channel_address'),
                '--wallet-alias', ctx.site.require('customer.account.alias'), '--out', str(wd / 'channel.json')]

    def collect(ctx, wd, result):
        channel = json.loads((wd / 'channel.json').read_text())
        seq = int(ctx.get(sequence_from))
        if _field(channel['status']) != 4 or _field(channel['settled_sequence']) != seq:
            raise StepFailed('finalized channel state or sequence differs from expected')
        final_hash = channel['final_receipt_hash']
        if proof_from:
            proof = json.loads(Path(ctx.get(proof_from)).read_text())
            if _field(final_hash) != _field(proof['publicInputs'][0]):
                raise StepFailed('finalized receipt hash differs from the settlement proof')
        return {'finalized_channel_observation': keep_public(ctx, wd / 'channel.json'),
                'finalize_channel_final_receipt_hash': final_hash}

    return actor_step(id=id, role='customer', actor='lease_acceptance:chain_read.mjs',
                      summary='Read finalized channel state and verify its receipt anchor', args=args,
                      tier=Tier.LOCAL, transactions=0, collect=collect,
                      needs=('channel_address', sequence_from) + ((proof_from,) if proof_from else ()),
                      provides=('finalized_channel_observation', 'finalize_channel_final_receipt_hash'))


def check_old_settlement(id: str = 'check_old_settlement', *, dispute_from: str = 'dispute_higher',
                         release_from: str = 'terminal_release', next_open: str = 'next_open_tx_hash') -> Step:
    """The old channel finalized after the next lease opened, at the receipt the
    dispute anchored, which is also the receipt the pre-final release chained
    from (the forward boundary: finalization did not move the final receipt
    after the cell was released)."""
    def run(ctx: RunContext):
        tx = ctx.get(next_open)
        receipt = ctx.boundary('chain').node('getTxReceipt', tx)
        if receipt.get('blockNumber') is None:
            raise StepFailed(f'the next lease\'s open transaction {tx} has no block: {receipt}')
        opened, finalized = int(receipt['blockNumber']), int(ctx.get('finalize_channel_block'))
        anchored = _field(ctx.get(f'{dispute_from}_final_receipt_hash'))
        released = ctx.get(f'{release_from}_onchain')
        final = _field(ctx.get('finalize_channel_final_receipt_hash'))
        checks = {
            f'the old channel finalized (block {finalized}) after the next lease opened (block {opened})': finalized > opened,
            'the release ran before finalization': released.get('status') in ('2', '3'),
            'the release chained from the anchored final receipt': _field(released.get('final_receipt_hash')) == anchored
                                                                   == _field(released.get('proof_prev_receipt_hash')),
            'finalization kept that final receipt': final == anchored,
            'the settled sequence is the dispute\'s': int(ctx.get('settled_sequence')) == int(ctx.get(f'{dispute_from}_sequence')),
        }
        bad = [k for k, ok in checks.items() if not ok]
        if bad:
            raise StepFailed('; '.join(bad))
        return {'old_settled_after_next_open': True, f'{id}_blocks': {'next_open': opened, 'old_finalize': finalized},
                'final_receipt_boundary': format(final, '064x')}

    return Step(id, Tier.LOCAL, 'chain', 'The old payment settled after the next lease opened, at the final receipt '
                                         'the pre-final release chained from', run,
                needs=(next_open, 'finalize_channel_block', 'finalize_channel_final_receipt_hash', 'settled_sequence',
                       f'{dispute_from}_final_receipt_hash', f'{dispute_from}_sequence', f'{release_from}_onchain'),
                provides=('old_settled_after_next_open', f'{id}_blocks', 'final_receipt_boundary'))

def check_payout(id: str = 'check_payout', *, customer_after: str = 'balance_after_settlement',
                 cell_after: str = 'cell_balance_after_settlement',
                 customer_before: str = 'balance_after_fund') -> Step:
    """Compare both measured balances with the contract's payout rule."""
    def run(ctx: RunContext):
        escrow, cap = int(ctx.get('escrow_amount')), int(ctx.get('max_transitions'))
        seq = int(ctx.get('settled_sequence'))
        payout = escrow * min(seq, cap) // cap
        cell = int(ctx.get(cell_after))
        refund = int(ctx.get(customer_after)) - int(ctx.get(customer_before))
        if cell != payout or refund != escrow - payout:
            raise StepFailed(f'payout {cell} / refund {refund}, expected {payout} / {escrow - payout} at sequence {seq}')
        return {'cell_payout': cell, 'customer_refund': refund}

    return Step(id, Tier.LOCAL, 'local', 'Payout matches floor(escrow * min(seq, max) / max) in both measured balances', run,
                needs=('escrow_amount', 'max_transitions', 'settled_sequence', cell_after, customer_after, customer_before),
                provides=('cell_payout', 'customer_refund'))

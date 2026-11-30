"""Observations for the lab-only abandoned-customer traces."""
import hashlib
import json
import time
from pathlib import Path

from ..model import Step, StepFailed, Tier
from ..runner import artifact
from . import keep_public
from . import observe_provider, session


def finish_unconfirmed(id='finish_unconfirmed', *, timeout=300):
    def act(ctx):
        return {'exit_code': session._wait_session_exit(ctx, timeout)}

    def check(ctx, evidence):
        log = Path(ctx.get('customer_session')['log'])
        if evidence['exit_code'] not in (0, None) or 'RECEIPT0_LEFT_UNCONFIRMED' not in log.read_text(errors='replace'):
            raise StepFailed('customer did not exit after leaving Receipt0 unconfirmed', side_effect=True)
        return {'unconfirmed_session_log': artifact(log)}
    return Step(id, Tier.LIVE, 'actors', 'Wait for the customer to leave Receipt0 unconfirmed', act,
                needs=('customer_session',), provides=('unconfirmed_session_log',), check=check)


def pending_operation(id='pending_operation'):
    def run(ctx):
        root = Path(ctx.get('prc_work_output'))
        first, second = root / '00', root / '01'
        receipt = (first / 'confirmed-receipt.bin').read_bytes()
        response = json.loads((second / 'response.json').read_text())
        if response.get('status') != 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE' or (second / 'confirmed-receipt.bin').exists():
            raise StepFailed('second operation was not left pending')
        session.check_confirmed_receipt(receipt, job_id=ctx.get('job_id'), origin_sha256=session.receipt0_sha256(ctx),
                                        sequence=1, prev=session.receipt0_sha256(ctx))
        coord = ctx.boundary('coordinator')
        archive_root = coord.config(ctx.get('coordinator_service')['name'])['prc_archive']
        dispatches = session.check_paid_dispatches(session._local_listing(Path(ctx.get('controller_service')['output'])),
                                                    session._jetson_listing(ctx, archive_root), 2)
        return {'run_operations_accepted_sequence': 1,
                'pending_operation_evidence': keep_public(ctx, second / 'response.json'),
                'pending_operation_dispatches': dispatches}
    return Step(id, Tier.LOCAL, 'controller', 'Verify one accepted operation and the second left pending', run,
                needs=('customer_session', 'prc_work_output', 'job_id', 'receipt0_ready', 'controller_service',
                       'coordinator_service'),
                provides=('run_operations_accepted_sequence', 'pending_operation_evidence', 'pending_operation_dispatches'))


def wait_unopened_retirement(id='wait_unopened_retirement', *, timeout=2400):
    def run(ctx):
        def read():
            close = observe_provider._journal(ctx, 'settlement_close')
            retirement = observe_provider._journal(ctx, 'retire_after_begin') or observe_provider._journal(ctx, 'retire')
            terminal = (close or {}).get('result', {}).get('terminal_receipt')
            retired = (retirement or {}).get('result', {})
            if not terminal or not (retired.get('retired') is True or retired.get('status') == 'retired'):
                return None
            from protocol.receipts.client_protocol import ReceiptV2
            try:
                unconfirmed = bytes.fromhex(Path(ctx.get('unconfirmed_receipt')['artifact']).read_text().strip())
                begin = ReceiptV2.from_bytes(unconfirmed)
                end = ReceiptV2.from_hex(terminal)
            except (OSError, ValueError, TypeError):
                raise StepFailed('provider terminal or unconfirmed Receipt0 is invalid') from None
            digest = hashlib.sha256(unconfirmed).digest()
            if (begin.sequence != 0 or begin.client_cosig != bytes(64) or end.job_id != begin.job_id
                    or end.sequence != 1 or end.prev_hash != digest or end.origin_hash != digest
                    or end.command_digest != bytes(32)):
                raise StepFailed('provider terminal does not chain from the unconfirmed Receipt0')
            return {'provider_ended': True}
        result = observe_provider._wait('provider ending and retiring the unopened lease', timeout, read)
        return result
    return Step(id, Tier.LOCAL, 'jetson', 'Observe the provider terminal receipt and retirement', run,
                needs=('deal_id', 'unconfirmed_receipt'), provides=('provider_ended',))


def timed_slot_clear(id='wait_provider_slot_clear'):
    slot = observe_provider.wait_provider_slot_clear(id)
    def run(ctx):
        result = slot.perform(ctx)
        return {**result, 'provider_slot_recovered_at': time.time()}
    return Step(id, slot.tier, slot.boundary, slot.summary, run, needs=slot.needs,
                provides=slot.provides + ('provider_slot_recovered_at',))


def attack_cost_and_recovery(id='attack_cost_and_recovery'):
    def run(ctx):
        groups = [list(ctx.get('prepare_customer_transactions')), list(ctx.get('fund_channel_transactions')),
                  list(ctx.get('cancel_transactions'))]
        txs = sum(groups, [])
        if [len(group) for group in groups] != [2, 2, 1] or len(set(txs)) != 5:
            raise StepFailed('attack transactions are missing or duplicated')
        fees = []
        for tx in txs:
            receipt = ctx.boundary('chain').node('getTxReceipt', tx)
            value = receipt.get('transactionFee') if receipt else None
            if value is None:
                raise StepFailed('transaction receipt does not report a fee')
            try:
                fee = int(str(value), 0) if str(value).lower().startswith('0x') else int(value)
            except (ValueError, TypeError):
                raise StepFailed('transaction receipt has an invalid fee') from None
            if fee < 0:
                raise StepFailed('transaction receipt has a negative fee')
            fees.append(fee)
        elapsed = ctx.get('provider_slot_recovered_at') - ctx.get('abandonment_started_at')
        if elapsed < 0:
            raise StepFailed('clock moved backwards during recovery')
        return {'attack_transaction_fees': sum(fees), 'attack_fee_transactions': txs,
                'attack_fee_components': {'prepare': sum(fees[:2]), 'fund': sum(fees[2:4]), 'cancel': fees[4]},
                'fee_payment_mode': ctx.site.get('chain.fee_payment_mode', 'sponsored'),
                'observed_provider_recovery_seconds': elapsed}
    return Step(id, Tier.LOCAL, 'chain', 'Record transaction fees and elapsed time between observed Receipt0 and slot clearance', run,
                needs=('prepare_customer_transactions', 'fund_channel_transactions', 'cancel_transactions',
                       'abandonment_started_at', 'provider_slot_recovered_at'),
                provides=('attack_transaction_fees', 'attack_fee_transactions', 'attack_fee_components',
                          'fee_payment_mode', 'observed_provider_recovery_seconds'))

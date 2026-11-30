"""Hold and release the provider's lab-only higher-dispute gate."""
from __future__ import annotations

import json
import re
import shlex

from ..model import Step, StepFailed, Tier
from . import actor_step
from .observe_provider import _journal, _lease, _remote_json, _store, _wait


# Pending records and their release files are retained as evidence. Ignore
# already-released records, and inspect only this lease's dispute gates.
_PENDING = r"""
import json, pathlib, sys
root, lease = pathlib.Path(sys.argv[1]), sys.argv[2]
records = []
for path in sorted(root.glob(lease + '.settlement_dispute*.pending.json')):
    stem = path.name[:-len('.pending.json')]
    if (root / (stem + '.release')).exists():
        continue
    with path.open() as f:
        records.append({'path': str(path), 'pending': json.load(f)})
print(json.dumps(records))
"""
_DISPUTE_STEP = re.compile(r'settlement_dispute[A-Za-z0-9_]*\Z')


def wait_dispute_gate(id='wait_dispute_gate', *, sequence_from='sequence_two', timeout=2400):
    def run(ctx):
        lease, sequence = _lease(ctx), int(ctx.get(sequence_from))
        directory = f'{_store(ctx)}/lab-gate'
        def read():
            rows = _remote_json(ctx, _PENDING, directory, lease)
            if not isinstance(rows, list):
                raise StepFailed('manager dispute gate listing is invalid')
            if not rows:
                return None
            if len(rows) != 1:
                raise StepFailed('multiple pending manager dispute gates for this lease')
            row = rows[0]
            if not isinstance(row, dict) or not isinstance(row.get('pending'), dict):
                raise StepFailed('manager dispute gate record is invalid')
            value = row['pending']
            step = value.get('step')
            if (not isinstance(step, str) or not _DISPUTE_STEP.fullmatch(step)
                    or value.get('lease_id', value.get('lease')) != lease
                    or type(value.get('sequence')) is not int or value['sequence'] != sequence
                    or row.get('path') != f'{directory}/{lease}.{step}.pending.json'):
                raise StepFailed('manager dispute gate has unexpected lease, step, sequence or path')
            return {'path': row['path'], 'step': step, 'sequence': sequence, 'pending': value}
        pending = _wait('manager higher dispute gate', timeout, read)
        return {'dispute_gate_pending': pending}
    return Step(id, Tier.LOCAL, 'jetson', 'Wait until the manager holds its higher dispute at the lab gate', run,
                needs=('deal_id', sequence_from), provides=('dispute_gate_pending',))


def prepare_equal_dispute_probe(id='dispute_equal_proof', *, sequence_from='sequence_one'):
    def args(ctx, wd):
        lease, root = _lease(ctx), _store(ctx)
        release = ctx.site.require('jetson.release_dir')
        from ..site import cell_paths
        receipt_dir = cell_paths(ctx.site)['receipt_dir']
        return ['--receipt-store-jsonl', f'{receipt_dir}/{lease}.jsonl',
                '--attestation-evidence', f'{root}/leases/{lease}/opening_attestation_evidence.hex',
                '--sequence', str(int(ctx.get(sequence_from))), '--out', f'{wd}/live_cosig_proof.json',
                '--circuit', f'{release}/aztec/circuit/target/receipt_base_cosig_receipt_only.json',
                '--backend', 'native-unix-socket', '--threads', '1']
    def collect(ctx, wd, result):
        return {id: f'{wd}/live_cosig_proof.json', f'{id}_sequence': int(ctx.get(sequence_from))}
    return actor_step(id=id, role='cell', actor='apps/client/generate_live_cosig_proof.ts', tier=Tier.LOCAL,
                      summary='Prepare an equal-sequence proof for the lab fault probe', args=args, transactions=0,
                      collect=collect, wallet=False, timeout=2400,
                      needs=('deal_id', sequence_from, 'dispute_gate_pending'), provides=(id, f'{id}_sequence'))


def release_dispute_gate(id='release_dispute_gate', *, timeout=2400):
    def run(ctx):
        gate = ctx.get('dispute_gate_pending')
        lease, step, sequence = _lease(ctx), gate['step'], int(gate['sequence'])
        if not isinstance(step, str) or not _DISPUTE_STEP.fullmatch(step):
            raise StepFailed('invalid dispute gate step')
        root = f'{_store(ctx)}/lab-gate/{lease}.{step}'
        if gate['path'] != root + '.pending.json':
            raise StepFailed('invalid dispute gate path')
        result = ctx.boundary('jetson').run(f'test -f {shlex.quote(root + ".pending.json")} && '
                                            f' : > {shlex.quote(root + ".release")}', timeout=10)
        if not result.ok:
            raise StepFailed('could not release manager dispute gate', side_effect=True)
        def read():
            evidence = _journal(ctx, 'actor:' + step)
            if not evidence or evidence.get('status') != 'done':
                return None
            sent = evidence.get('sent', [])
            if len(sent) != 1:
                raise StepFailed('manager dispute journal does not record exactly one transaction', side_effect=True)
            report_path = f'{_store(ctx)}/leases/{lease}/settlement/dispute-report.json'
            report = _remote_json(ctx, 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))))', report_path)
            after = report.get('after', {})
            if (report.get('outcome') != 'DISPUTED' or report.get('dispute_tx_hash') != sent[0]
                    or after.get('status_label') != 'DISPUTED' or int(after.get('settled_sequence', -1)) != sequence):
                raise StepFailed('manager dispute report does not confirm the expected sequence', side_effect=True)
            receipt = ctx.boundary('chain').node('getTxReceipt', sent[0])
            if str(receipt.get('executionResult', receipt.get('status'))).lower() not in ('success', 'proven', 'finalized') or receipt.get('blockNumber') is None:
                return None
            return {'dispute_higher_outcome': 'accepted', 'dispute_higher_tx_hash': sent[0],
                    'dispute_higher_block': int(receipt['blockNumber']),
                    'dispute_higher_final_receipt_hash': after['final_receipt_hash'], 'dispute_higher_sequence': sequence}
        try:
            return _wait('manager higher dispute accepted on chain', timeout, read)
        except StepFailed as exc:
            raise StepFailed(str(exc), side_effect=True, observed=exc.observed) from None
    return Step(id, Tier.LIVE, 'jetson', 'Release the manager dispute gate and verify its accepted transaction', run,
                needs=('deal_id', 'dispute_gate_pending', 'dispute_equal_outcome'),
                provides=('dispute_higher_outcome', 'dispute_higher_tx_hash', 'dispute_higher_block',
                          'dispute_higher_final_receipt_hash', 'dispute_higher_sequence'))

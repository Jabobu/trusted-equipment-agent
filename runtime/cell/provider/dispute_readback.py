"""Reconcile one journal-bound, mined dispute through a zero-send actor."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from .interfaces import ActorEffect, ActorResult
from .store import digest


def _field_number(value):
    """Match the actor's field parsing for hex-prefixed, 64-hex and decimal inputs."""
    text = str(value)
    if text.startswith('0x'):
        return int(text, 16)
    if re.fullmatch(r'[0-9a-fA-F]{64}', text):
        return int(text, 16)
    if re.fullmatch(r'[0-9]+', text):
        return int(text, 10)
    raise ValueError('invalid proof field')


def validate_dispute_report(report, proof, sequence, tx_hash, manifest_path, proof_path):
    """Validate an original actor report or an explicitly labelled readback report."""
    from .actors import _HASH
    if not isinstance(report, dict) or not isinstance(proof, dict):
        raise ValueError('dispute report or proof is not an object')
    inputs = proof.get('publicInputs')
    if not isinstance(inputs, list) or len(inputs) != 6:
        raise ValueError('invalid dispute proof inputs')
    try:
        after = report['after']
        if (report['schema_version'] != 'distributed_dispute_action_report/v1'
                or report['outcome'] != 'DISPUTED' or report['dispute_tx_hash'] != tx_hash
                or report['manifest_path'] != str(manifest_path) or report['proof_path'] != str(proof_path)
                or not isinstance(after, dict) or after['status'] != '3'
                or after['settled_sequence'] != str(sequence)
                or after['final_receipt_hash'].removeprefix('0x').lower() != format(_field_number(inputs[0]), '064x')
                or after['latest_receipt_hash'].removeprefix('0x').lower() != format(_field_number(inputs[3]), '064x')
                or _field_number(inputs[2]) != int(sequence)):
            raise ValueError('dispute report does not match the proof and captured transaction')
        before = report['before']
        if before is None:
            evidence = report['readback']
            if (report.get('output_manifest_path') is not None or not isinstance(evidence, dict)
                    or not _HASH.fullmatch(evidence['block_hash'])
                    or not str(evidence['block_number']).isdigit()):
                raise ValueError('dispute readback evidence invalid')
        elif (not isinstance(before, dict) or before.get('status') != '2'
              or not str(before.get('settled_sequence', '')).isdigit()
              or int(before['settled_sequence']) >= int(sequence)):
            raise ValueError('dispute original pre-state invalid')
    except (KeyError, TypeError, AttributeError, IndexError) as exc:
        raise ValueError('dispute report missing required evidence') from exc


def recover_dispute(runner, lease_id, intent, result):
    # Imports are local so actors.py can import this helper without a cycle.
    from .actors import _HASH, _WHITELIST_REL
    step = intent['step']
    match = re.fullmatch(r'actor:settlement_dispute_([1-9][0-9]*)', step)
    if not match or len(result.sent) != 1:
        return None
    evidence = intent['evidence']
    root = runner.store.lease_dir(lease_id)
    work = Path(evidence['work'])
    recovery_step = 'dispute_readback_' + intent['action_id']
    try:
        spec = json.loads((work / 'actor-spec.json').read_text())
        args = list(spec['args'])
        output = root / 'settlement/dispute-report.json'
        effects = evidence['effects']
        if (work != root / 'actors' / intent['action_id'] or evidence['route'] != 'container'
                or evidence['transactions'] != 1 or spec['transactions'] != 1
                or spec['actor'] != 'apps/cell/distributed_cell_dispute.ts'
                or effects != [{'path': str(output), 'check': 'exists'}]
                or digest({'actor': spec['actor'], 'args': args, 'route': evidence['route'],
                           'transactions': spec['transactions'], 'account': spec['account'],
                           'effects': effects, 'anchor': spec['anchor']}) != intent['input_digest']
                or args.count('--report-out') != 1 or args[args.index('--report-out') + 1] != str(output)
                or args.count('--manifest') != 1 or args.count('--proof') != 1
                or args.count('--vk-whitelist') != 1 or '--readback-dispute-tx' in args
                or '--expect-revert-pattern' in args):
            return None
        records = runner.store.records(lease_id)
        completed = [r for r in records if r['step'] == 'actor:' + recovery_step
                     and r['kind'] in ('result', 'resolved') and r['evidence'].get('status') == 'done']
        before = evidence.get('effects_before', {}).get(str(output), 'missing')
        if before is not None and (not isinstance(before, str) or not re.fullmatch(r'[0-9a-f]{64}', before)):
            raise ValueError('previous dispute report digest is missing or invalid')
        current = hashlib.sha256(output.read_bytes()).hexdigest() if output.exists() else None
        original_report = output.exists() and not completed and current != before
        if before is not None and current is None:
            raise ValueError('previous dispute report is missing')
        if result.status == 'blocked' and result.reason != 'required actor effects missing or invalid':
            return None
        proof_path = Path(args[args.index('--proof') + 1])
        if proof_path != root / 'settlement' / ('cosig-' + match.group(1) + '.json'):
            raise ValueError('dispute proof path differs from settlement sequence')
        proof_raw = proof_path.read_bytes()
        proof_hash = hashlib.sha256(proof_raw).hexdigest()
        proof = json.loads(proof_raw)
        if not any(r['step'] == 'actor:settlement_proof_' + match.group(1)
                   and r['sequence'] < intent['sequence'] and r['kind'] in ('result', 'resolved')
                   and r['evidence'].get('status') == 'done'
                   and r['evidence'].get('outputs', {}).get(str(proof_path)) == proof_hash for r in records):
            raise ValueError('dispute proof is not the earlier recorded co-signed proof')
        manifest_path = Path(args[args.index('--manifest') + 1])
        if manifest_path != root / 'manifest.open.json':
            raise ValueError('dispute manifest is not the OPEN effect')
        raw = manifest_path.read_bytes()
        manifest_hash = hashlib.sha256(raw).hexdigest()
        manifest = json.loads(raw)
        if (manifest.get('status') != 'OPEN_ACCEPTED'
                or str(manifest['run']['deal_id_hex']).removeprefix('0x').lower() != lease_id.removeprefix('0x').lower()):
            raise ValueError('OPEN manifest does not bind the lease')
        if not any(r['step'] == 'actor:accept_open' and r['sequence'] < intent['sequence']
                   and r['kind'] in ('result', 'resolved') and r['evidence'].get('status') == 'done'
                   and r['evidence'].get('outputs', {}).get(str(manifest_path)) == manifest_hash for r in records):
            raise ValueError('OPEN manifest is not the earlier recorded effect')
        if original_report:
            # A truncated or stale report is not proof of a completed dispute.
            # Existing valid actor effects continue through normal reconciliation.
            report = json.loads(output.read_text())
            validate_dispute_report(report, proof, match.group(1), result.sent[0], manifest_path, proof_path)
            return None
        vk = Path(args[args.index('--vk-whitelist') + 1])
        if vk != runner.release / _WHITELIST_REL or runner.release.is_symlink() or vk.is_symlink():
            raise ValueError('dispute whitelist is not in the active release')
        readback_path = work / 'dispute-readback.json'
        args[args.index('--report-out') + 1] = str(readback_path)
        args += ['--readback-dispute-tx', result.sent[0]]
        prior = [r for r in records if r['step'] == 'actor:' + recovery_step]
        pending = {r['action_id'] for r in prior if r['kind'] == 'intent'} - {
            r['action_id'] for r in prior if r['kind'] in ('result', 'resolved')}
        if prior and not completed and not pending:
            readback_path.unlink(missing_ok=True)
        probe = runner.run(lease_id, recovery_step, actor=spec['actor'], args=args, route='container',
                           transactions=0, account=spec['account'], effects=[ActorEffect(str(readback_path))], timeout=2400)
        if probe.status != 'done' or probe.sent:
            return ActorResult('blocked', sent=result.sent, record=result.record,
                               reason='dispute readback failed: ' + (probe.reason or probe.status))
        report = json.loads(readback_path.read_text())
        validate_dispute_report(report, proof, match.group(1), result.sent[0], manifest_path, proof_path)
        if report['before'] is not None:
            raise ValueError('dispute readback report invented a pre-state')
        # A second dispute reuses this filename. Never clobber a report that
        # changed while the readback actor was running.
        current = hashlib.sha256(output.read_bytes()).hexdigest() if output.exists() else None
        if before is not None and current is None:
            raise ValueError('previous dispute report disappeared during readback')
        if output.exists() and current != before:
            if json.loads(output.read_text()) != report:
                raise ValueError('existing dispute report differs from readback')
        else:
            runner.store._replace(output, report)
        outputs = runner._effects(effects, evidence.get('effects_before'))
        actions = [r for r in runner.store.records(lease_id) if r['step'] == 'actor:' + recovery_step
                   and r['kind'] in ('result', 'resolved') and r['evidence'].get('status') == 'done']
        if outputs is None or not actions:
            raise ValueError('dispute readback effect or journal result missing')
        record = dict(result.record)
        record['readback'] = {'actor_action_id': actions[-1]['action_id'],
                              'effect_sha256': probe.outputs[str(readback_path)],
                              'tx_hash': result.sent[0], 'proof_sha256': proof_hash,
                              'manifest_sha256': manifest_hash}
        return ActorResult('done', sent=result.sent, outputs=outputs, record=record,
                           reason='dispute effect recovered by chain readback')
    except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
        return ActorResult('blocked', sent=result.sent, record=result.record,
                           reason=f'dispute readback failed: {exc}')

"""Recover a mined zero-work close without resending or inventing preflight."""
import hashlib
import json
import re
from pathlib import Path

from .interfaces import ActorEffect, ActorResult
from .store import digest, hex32

_HASH = re.compile(r'^0x[0-9a-f]{64}$')


def recover_zero_close(runner, lease_id, intent, result):
    if intent['step'] != 'actor:settlement_zero_close' or len(result.sent) != 1:
        return None
    evidence = intent['evidence']
    root = runner.store.lease_dir(lease_id)
    work = Path(evidence['work'])
    recovery_step = 'zero_close_readback_' + intent['action_id']
    try:
        spec = json.loads((work / 'actor-spec.json').read_text())
        args = list(spec['args'])
        output = root / 'settlement/close.json'
        effects = evidence['effects']
        if (work != root / 'actors' / intent['action_id'] or evidence['route'] != 'container'
                or evidence['transactions'] != 1 or spec['transactions'] != 1
                or spec['actor'] != 'apps/client/distributed_client_zero_work_close.ts'
                or effects != [{'path': str(output), 'check': 'exists'}]
                or evidence.get('effects_before', {}).get(str(output), 'missing') is not None
                or digest({'actor': spec['actor'], 'args': args, 'route': evidence['route'],
                           'transactions': spec['transactions'], 'account': spec['account'],
                           'effects': effects, 'anchor': spec['anchor']}) != intent['input_digest']
                or args.count('--out') != 1 or args[args.index('--out') + 1] != str(output)
                or args.count('--manifest') != 1 or '--readback-zero-close' in args):
            return None
        records = runner.store.records(lease_id)
        completed = [r for r in records if r['step'] == 'actor:' + recovery_step
                     and r['kind'] in ('result', 'resolved') and r['evidence'].get('status') == 'done']
        if output.exists() and not completed:
            existing = json.loads(output.read_text())
            manifest = json.loads(Path(args[args.index('--manifest') + 1]).read_text())
            validate_original_zero_effect(existing, manifest, result.sent[0], spec['account'])
            return None
        manifest_path = Path(args[args.index('--manifest') + 1])
        if manifest_path != root / 'manifest.open.json':
            raise ValueError('zero-close manifest is not the OPEN effect')
        raw = manifest_path.read_bytes()
        manifest = json.loads(raw)
        manifest_hash = hashlib.sha256(raw).hexdigest()
        channel = hex32(manifest['deployed']['channel_address'])
        if (manifest.get('status') != 'OPEN_ACCEPTED'
                or hex32(manifest['run']['deal_id_hex']) != hex32(lease_id)):
            raise ValueError('zero-close OPEN manifest does not match lease')
        if not any(r['step'] == 'actor:accept_open' and r['sequence'] < intent['sequence']
                   and r['kind'] in ('result', 'resolved') and r['evidence'].get('status') == 'done'
                   and r['evidence'].get('outputs', {}).get(str(manifest_path)) == manifest_hash for r in records):
            raise ValueError('zero-close OPEN manifest is not the recorded actor effect')
        if result.status == 'blocked' and result.reason != 'required actor effects missing or invalid':
            return None
        readback_path = work / 'zero-close-readback.json'
        args[args.index('--out') + 1] = str(readback_path)
        args += ['--readback-zero-close', '--expected-zero-close-tx-hash', result.sent[0]]
        prior = [r for r in records if r['step'] == 'actor:' + recovery_step]
        pending = {r['action_id'] for r in prior if r['kind'] == 'intent'} - {
            r['action_id'] for r in prior if r['kind'] in ('result', 'resolved')}
        if prior and not completed and not pending:
            readback_path.unlink(missing_ok=True)
        probe = runner.run(lease_id, recovery_step, actor=spec['actor'], args=args, route='container',
                           transactions=0, account=spec['account'], effects=[ActorEffect(str(readback_path))], timeout=2400)
        if probe.status != 'done' or probe.sent:
            return ActorResult('blocked', sent=result.sent, record=result.record,
                               reason='zero-close readback failed: ' + (probe.reason or probe.status))
        value = json.loads(readback_path.read_text())
        close = value['zero_work_close']
        read = close['readback']
        latest = read['latest_receipt_hash']
        if (value['status'] != 'ZERO_WORK_CLOSE_PENDING' or close['tx_hash'] != result.sent[0]
                or hex32(close['channel_address']) != channel or close['preflight'] is not None
                or read['tx_hash'] != result.sent[0] or read['status'] != '2' or read['settled_sequence'] != '0'
                or not _HASH.fullmatch(latest) or latest == '0x' + '0' * 64
                or read['final_receipt_hash'] != latest):
            raise ValueError('zero-close readback effect inconsistent')
        if output.exists():
            if json.loads(output.read_text()) != value:
                raise ValueError('existing zero-close effect differs from readback')
        else:
            runner.store._replace(output, value)
        outputs = runner._effects(effects, evidence.get('effects_before'))
        actions = [r for r in runner.store.records(lease_id) if r['step'] == 'actor:' + recovery_step
                   and r['kind'] in ('result', 'resolved') and r['evidence'].get('status') == 'done']
        if outputs is None or not actions:
            raise ValueError('zero-close effect or readback journal result missing')
        proof = {'actor_action_id': actions[-1]['action_id'], 'effect_sha256': probe.outputs[str(readback_path)],
                 'tx_hash': result.sent[0]}
        record = dict(result.record); record['readback'] = proof
        return ActorResult('done', sent=result.sent, outputs=outputs, record=record,
                           reason='zero-close effect recovered by chain readback')
    except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
        return ActorResult('blocked', sent=result.sent, record=result.record, reason=f'zero-close readback failed: {exc}')


def validate_original_zero_effect(existing, manifest, sent, account):
    part = existing['zero_work_close']
    before, after = part['preflight'], part['postconditions']
    latest = after['latest_receipt_hash']
    actor = part['actor']
    def norm(value): return str(value).removeprefix('0x').lower()
    if (existing.get('schema_version') != 'distributed_deployment_manifest_v1'
            or existing.get('status') != 'ZERO_WORK_CLOSE_PENDING'
            or existing['run']['deal_id_hex'] != manifest['run']['deal_id_hex']
            or existing['deployed']['channel_address'] != manifest['deployed']['channel_address']
            or part['schema_version'] != 'distributed_zero_work_close_v0' or part['method'] != 'zero_work_close'
            or hex32(part['channel_address']) != hex32(manifest['deployed']['channel_address'])
            or part['tx_hash'] != sent
            or actor['protocol_role'] != 'cell' or actor['wallet_alias'] != account['alias']
            or norm(actor['caller_address']) != norm(manifest['parties']['cell_address'])
            or before['status'] != '1' or after['status'] != '2' or after['settled_sequence'] != '0'
            or not _HASH.fullmatch(latest) or latest == '0x' + '0' * 64
            or before['latest_receipt_hash'] != latest or after['final_receipt_hash'] != latest
            or before['challenge_window'] != after['challenge_window']
            or not isinstance(part['class_instance_verification'], dict)
            or not {'channel', 'registry'} <= part['class_instance_verification'].keys()
            or part['finalize_guidance']['finalize_claimed_settled_sequence'] != '0'
            or not isinstance(existing['aztec_transactions'], list)
            or not any(isinstance(t, dict) and t.get('label') == 'zero_work_close'
                and t.get('tx_hash') == sent and t.get('execution_result') == 'success'
                and isinstance(t.get('block_number'), str) and t['block_number'].isdigit()
                for t in existing['aztec_transactions'])):
        raise ValueError('existing zero-close effect is incomplete or inconsistent')

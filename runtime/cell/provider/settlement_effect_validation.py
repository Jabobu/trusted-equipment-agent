"""Pure validation of mined settlement effects before journal completion."""
import hashlib
import json
import re
from pathlib import Path

from .store import digest


def valid_settlement_effect(store, intent, hashes):
    """Read only local journal/spec/effects; never starts an actor or reads chain."""
    step = intent.get('step', '')
    if step == 'actor:settlement_close_channel':
        kind, flag, filename = 'close_readback_', '--out', 'close-readback.json'
    elif step == 'actor:settlement_zero_close':
        kind, flag, filename = 'zero_close_readback_', '--out', 'zero-close-readback.json'
    elif re.fullmatch(r'actor:settlement_dispute_[1-9][0-9]*', step):
        kind, flag, filename = 'dispute_readback_', '--report-out', 'dispute-readback.json'
    else:
        return True
    try:
        if len(hashes) != 1:
            return False
        evidence = intent['evidence']
        effects = evidence['effects']
        if len(effects) != 1:
            return False
        output = Path(effects[0]['path'])
        work = Path(evidence['work'])
        if (work.name != intent['action_id'] or work.parent.name != 'actors'
                or work.parent.parent.parent != Path(store.root) / 'leases'):
            return False
        spec = json.loads((work / 'actor-spec.json').read_text())
        args = spec['args']
        if (args.count(flag) != 1 or args[args.index(flag) + 1] != str(output)
                or digest({'actor': spec['actor'], 'args': args, 'route': evidence['route'],
                           'transactions': spec['transactions'], 'account': spec['account'],
                           'effects': effects, 'anchor': spec['anchor']}) != intent['input_digest']):
            return False
        value = json.loads(output.read_text())
        # A crash after publication can leave a complete readback output at the
        # original path. Its own durable result must precede resolution and bind
        # the exact separately retained readback bytes.
        child_path = work / filename
        completed = [r for r in store.records(work.parent.parent.name)
                     if r['step'] == 'actor:' + kind + intent['action_id']
                     and r['kind'] in ('result', 'resolved') and r['evidence'].get('status') == 'done']
        if completed:
            raw = child_path.read_bytes()
            if (completed[-1]['evidence'].get('outputs', {}).get(str(child_path)) != hashlib.sha256(raw).hexdigest()
                    or json.loads(raw) != value):
                return False
            return True  # the recovery's own stricter validation runs before resolution
        if args.count('--manifest') != 1:
            return False
        manifest_path = Path(args[args.index('--manifest') + 1])
        manifest = json.loads(manifest_path.read_text())
        if step == 'actor:settlement_close_channel':
            from .paid_close_evidence import validate_original_paid_effect
            if args.count('--proof') != 1:
                return False
            proof_path = Path(args[args.index('--proof') + 1])
            match = re.fullmatch(r'cosig-([1-9][0-9]*)\.json', proof_path.name)
            if match is None:
                return False
            validate_original_paid_effect(value, manifest, proof_path, match.group(1), hashes[0], spec['account'])
        elif step == 'actor:settlement_zero_close':
            from .zero_close_readback import validate_original_zero_effect
            validate_original_zero_effect(value, manifest, hashes[0], spec['account'])
        else:
            from .dispute_readback import validate_dispute_report
            match = re.fullmatch(r'actor:settlement_dispute_([1-9][0-9]*)', step)
            if args.count('--proof') != 1 or match is None:
                return False
            proof_path = Path(args[args.index('--proof') + 1])
            proof = json.loads(proof_path.read_text())
            validate_dispute_report(value, proof, match.group(1), hashes[0], str(manifest_path), str(proof_path))
        return True
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError):
        return False

"""Retain immutable pre-send bindings needed to reconcile paid closes."""
import hashlib
import json
import re
from pathlib import Path

from .store import digest, hex32

_HASH = re.compile(r'^[0-9a-f]{64}$')
_VK_REL = Path('aztec/data/vk_whitelist.json')


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare_paid_close(runner, lease, action_id, input_digest, args):
    """Journal independently verified inputs before a paid close can send."""
    try:
        root = runner.store.lease_dir(lease)
        if any(args.count(flag) != 1 for flag in ('--manifest', '--proof', '--out', '--vk-whitelist', '--close-only')):
            raise ValueError('ambiguous paid-close inputs')
        manifest_path = Path(args[args.index('--manifest') + 1])
        proof_path = Path(args[args.index('--proof') + 1])
        out = Path(args[args.index('--out') + 1])
        vk = Path(args[args.index('--vk-whitelist') + 1])
        if (manifest_path != root / 'manifest.open.json' or out != root / 'settlement/close.json'
                or out.exists() or proof_path.parent != out.parent or vk != runner.release / _VK_REL):
            raise ValueError('paid-close paths differ from the provider layout')
        match = re.fullmatch(r'cosig-([1-9][0-9]*)\.json', proof_path.name)
        if not match:
            raise ValueError('invalid paid-close proof path')
        manifest_sha, proof_sha = _sha(manifest_path), _sha(proof_path)
        manifest = json.loads(manifest_path.read_bytes())
        channel = hex32(manifest['deployed']['channel_address'])
        if (manifest.get('status') != 'OPEN_ACCEPTED' or
                hex32(manifest['run']['deal_id_hex']) != hex32(lease)):
            raise ValueError('paid-close OPEN manifest differs from lease')
        records = runner.store.records(lease)
        def recorded(step, path, sha):
            return any(r['step'] == step and r['kind'] in ('result', 'resolved')
                       and r['evidence'].get('status') == 'done'
                       and r['evidence'].get('outputs', {}).get(str(path)) == sha for r in records)
        if not recorded('actor:accept_open', manifest_path, manifest_sha):
            raise ValueError('OPEN manifest is not recorded')
        if not recorded('actor:settlement_proof_' + match.group(1), proof_path, proof_sha):
            raise ValueError('paid-close proof is not recorded')
        source_path = runner.release / '.package/source-manifest.json'
        dependency_path = runner.release / '.package/dependency-manifest.json'
        if (runner.release.is_symlink() or source_path.is_symlink() or dependency_path.is_symlink()
                or vk.is_symlink()):
            raise ValueError('release manifest or whitelist is a symlink')
        source_bytes = source_path.read_bytes()
        source_sha = hashlib.sha256(source_bytes).hexdigest()
        dependency_sha = _sha(dependency_path)
        from . import release_identity
        try:
            release_identity.check(runner.release, source_sha, dependency_sha,
                                   trusted=runner.require_trusted_release)
        except ValueError:
            raise ValueError('release manifests do not match the release identity') from None
        source = json.loads(source_bytes)
        entries = [row for row in source['files'] if row.get('path') == str(_VK_REL)]
        if len(entries) != 1 or not _HASH.fullmatch(entries[0].get('sha256', '')):
            raise ValueError('release whitelist pin is invalid')
        vk_sha = _sha(vk)
        if vk_sha != entries[0]['sha256']:
            raise ValueError('release whitelist differs from pin')
        state = runner.chain.channel_state(channel)
        if (state is None or state.status != 1 or type(state.challenge_window) is not int
                or state.challenge_window < 0 or type(state.block) is not int
                or str(state.deal_terms_commitment).removeprefix('0x').lower() !=
                   str(manifest['deal_terms']['deal_terms_commitment']).removeprefix('0x').lower()):
            raise ValueError('OPEN chain state or terms unavailable')
        value = {'close_action_id': action_id, 'close_input_digest': input_digest, 'channel': channel,
                 'window': state.challenge_window, 'block': state.block, 'manifest_sha256': manifest_sha,
                 'proof_sha256': proof_sha, 'whitelist_path': str(vk), 'whitelist_sha256': vk_sha,
                 'source_manifest_sha256': source_sha}
        runner.store.append(lease, action_id='close-inputs-' + action_id, step='settlement_close_inputs',
                            kind='result', input_digest=digest(value), evidence=value)
        return None
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
        return 'paid-close evidence unavailable: ' + str(exc)


def recorded_paid_close(runner, lease, intent, channel, manifest_sha, proof_sha, vk):
    """Resolve only a binding recorded before this exact close intent."""
    candidates = [r for r in runner.store.records(lease)
                  if r['step'] == 'settlement_close_inputs' and r['kind'] == 'result'
                  and r['sequence'] < intent['sequence']
                  and r['evidence'].get('close_action_id') == intent['action_id']
                  and r['evidence'].get('close_input_digest') == intent['input_digest']]
    if len(candidates) != 1:
        raise ValueError('no unique pre-send paid-close evidence')
    row = candidates[0]
    value = row['evidence']
    if (row['input_digest'] != digest(value) or value['channel'] != channel
            or value['manifest_sha256'] != manifest_sha or value['proof_sha256'] != proof_sha
            or value['whitelist_path'] != str(vk)
            or type(value['window']) is not int or value['window'] < 0
            or type(value['block']) is not int or value['block'] < 0
            or not _HASH.fullmatch(value['source_manifest_sha256'])
            or not _HASH.fullmatch(value['whitelist_sha256'])):
        raise ValueError('pre-send paid-close evidence differs from inputs')
    return value


def validate_original_paid_effect(value, manifest, proof_path, sequence, tx, account):
    """Validate a complete original close effect before accepting an exists check."""
    part = value['settlement']
    before = part['onchain_preflight']
    rejection = part['premature_finalize_rejection']
    actor = part['close_actor']
    transactions = value['aztec_transactions']
    latest = before['latest_receipt_hash']
    def norm(text):
        return str(text).removeprefix('0x').lower()
    if (value.get('schema_version') != 'distributed_deployment_manifest_v1'
            or value.get('status') != 'CLOSE_PENDING'
            or value['run']['deal_id_hex'] != manifest['run']['deal_id_hex']
            or value['deployed']['channel_address'] != manifest['deployed']['channel_address']
            or part['close_tx_hash'] != tx or part['close_only'] is not True
            or part['close_continuation'] is not False or part['settled_sequence'] != sequence
            or part['live_cosig_proof_path'] != str(proof_path)
            or not isinstance(part['challenge_window_blocks'], str)
            or not part['challenge_window_blocks'].isdigit()
            or before['status'] != '1' or before['challenge_window'] != part['challenge_window_blocks']
            or not isinstance(latest, str) or not re.fullmatch(r'0x[0-9a-f]{64}', latest)
            or latest == '0x' + '0' * 64 or before['proof_receipt0_baseline'] != latest
            or not isinstance(before['class_instance_verification'], dict)
            or not {'channel', 'registry', 'token'} <= before['class_instance_verification'].keys()
            or rejection['expected_pattern'] != 'Challenge window not expired'
            or 'Challenge window not expired' not in rejection['observed']
            or rejection['post_status'] != '2' or rejection['post_settled_sequence'] != sequence
            or actor['protocol_role'] != 'cell' or actor['wallet_alias'] != account['alias']
            or norm(actor['caller_address']) != norm(manifest['parties']['cell_address'])
            or not isinstance(transactions, list)
            or not any(isinstance(t, dict) and t.get('label') == 'close_channel_live'
                       and t.get('tx_hash') == tx and t.get('execution_result') == 'success'
                       and isinstance(t.get('block_number'), str) and t['block_number'].isdigit()
                       for t in transactions)):
        raise ValueError('existing close effect is incomplete or inconsistent')

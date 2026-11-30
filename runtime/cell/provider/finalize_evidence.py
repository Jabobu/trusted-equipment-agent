"""Bind a finalize attempt to its on-chain state before any transaction."""
import hashlib
import json
import re
from pathlib import Path

from .store import digest, hex32

_HASH = re.compile(r'^[0-9a-f]{64}$')


def prepare_finalize(runner, lease, action_id, input_digest, args):
    try:
        root = runner.store.lease_dir(lease)
        if any(args.count(flag) != 1 for flag in ('--manifest', '--out', '--finalize-only')):
            raise ValueError('ambiguous finalize inputs')
        manifest_path = Path(args[args.index('--manifest') + 1])
        output = Path(args[args.index('--out') + 1])
        if manifest_path != root / 'manifest.open.json' or output != root / 'settlement/finalized.json' or output.exists():
            raise ValueError('finalize paths differ from the provider layout')
        raw = manifest_path.read_bytes()
        manifest_sha = hashlib.sha256(raw).hexdigest()
        manifest = json.loads(raw)
        channel = hex32(manifest['deployed']['channel_address'])
        if (manifest.get('status') != 'OPEN_ACCEPTED'
                or hex32(manifest['run']['deal_id_hex']) != hex32(lease)):
            raise ValueError('finalize OPEN manifest differs from lease')
        if not any(r['step'] == 'actor:accept_open' and r['kind'] in ('result', 'resolved')
                   and r['evidence'].get('status') == 'done'
                   and r['evidence'].get('outputs', {}).get(str(manifest_path)) == manifest_sha
                   for r in runner.store.records(lease)):
            raise ValueError('finalize OPEN manifest is not recorded')
        source = runner.release / '.package/source-manifest.json'
        dependency = runner.release / '.package/dependency-manifest.json'
        if runner.release.is_symlink() or source.is_symlink() or dependency.is_symlink():
            raise ValueError('finalize release inputs are symlinks')
        source_sha = hashlib.sha256(source.read_bytes()).hexdigest()
        dependency_sha = hashlib.sha256(dependency.read_bytes()).hexdigest()
        from . import release_identity
        try:
            release_identity.check(runner.release, source_sha, dependency_sha,
                                   trusted=runner.require_trusted_release)
        except ValueError:
            raise ValueError('finalize release manifests do not match identity') from None
        state = runner.chain.channel_state(channel)
        if (state is None or state.status not in (2, 3)
                or any(type(getattr(state, k)) is not int or getattr(state, k) < 0
                       for k in ('settled_sequence', 'challenge_window', 'block'))
                or not _HASH.fullmatch(state.final_receipt_hash)
                or not _HASH.fullmatch(state.latest_receipt_hash)
                or str(state.deal_terms_commitment).removeprefix('0x').lower() !=
                   str(manifest['deal_terms']['deal_terms_commitment']).removeprefix('0x').lower()):
            raise ValueError('pre-finalize channel state or terms unavailable')
        value = {'finalize_action_id': action_id, 'finalize_input_digest': input_digest,
                 'channel': channel, 'status': state.status, 'sequence': state.settled_sequence,
                 'window': state.challenge_window, 'final_hash': '0x' + state.final_receipt_hash,
                 'anchor': '0x' + state.latest_receipt_hash, 'block': state.block, 'manifest_sha256': manifest_sha,
                 'source_manifest_sha256': source_sha, 'dependency_manifest_sha256': dependency_sha}
        runner.store.append(lease, action_id='finalize-inputs-' + action_id, step='settlement_finalize_inputs',
                            kind='result', input_digest=digest(value), evidence=value)
        return None
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
        return 'pre-finalize evidence unavailable: ' + str(exc)


def recorded_finalize(runner, lease, intent, channel, manifest_sha):
    candidates = [r for r in runner.store.records(lease)
                  if r['step'] == 'settlement_finalize_inputs' and r['kind'] == 'result'
                  and r['sequence'] < intent['sequence']
                  and r['evidence'].get('finalize_action_id') == intent['action_id']
                  and r['evidence'].get('finalize_input_digest') == intent['input_digest']]
    if len(candidates) != 1:
        raise ValueError('no unique pre-finalize evidence')
    row = candidates[0]
    value = row['evidence']
    if (row['input_digest'] != digest(value) or value['channel'] != channel
            or value['manifest_sha256'] != manifest_sha or value['status'] not in (2, 3)
            or any(type(value[k]) is not int or value[k] < 0 for k in ('sequence', 'window', 'block'))
            or any(not _HASH.fullmatch(value[k]) for k in ('source_manifest_sha256', 'dependency_manifest_sha256'))
            or any(not re.fullmatch(r'0x[0-9a-f]{64}', value[k]) for k in ('final_hash', 'anchor'))):
        raise ValueError('pre-finalize evidence differs from inputs')
    return value

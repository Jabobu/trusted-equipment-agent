"""Open admitted leases using only provider records and public chain views.

The files written here have these fields and sources (A signed setup message,
B provider record, C chain view, D configuration; literal schema is local):

* manifest.json: schema_version (local actor schema); run.run_id and
  run.deal_id_hex (A OpeningAuthorization); parties.cell_address (D
  cell_address), parties.client_address (B retained lease_terms); deployed
  registry_address (D registry_address), channel_address (A InitDepositNotice),
  channel_instance_hex (B coordinator activation), token_address (B retained
  lease_terms); deal_terms rules_cid, escrow_amount, max_transitions (B retained
  lease_terms), deal_terms_commitment (C channel_state, checked against A
  OpeningAuthorization); execution_profile (A OpeningAuthorization, if present);
  availability.cell_commitment and availability_epoch_snapshot (B issued package);
  registry.admission_authority_key_hash when absent from the registration bundle
  (B/D configured opening_manifest registration record).
* prc-terms.json: schema_version, signed_agreement_hex, policy_fingerprint_hex,
  scope_mask, original_rules_cid, rules_cid (B retained lease_terms.prc).
* receipt0-ready.json: receipt_0_hex and client_cosig (B confirm_state receipt
  store), receipt_0_hash (field-reduced SHA-256 of that receipt, B).
* opening-authorization.json: A OpeningAuthorization fields schema_version,
  message_type, run_id, deal_id, from_role, generated_at, sender_pubkey,
  signature, opening_authorization_digest, opening_authorization_commitment,
  opening_authorization_hex, client_authorization_signature,
  deal_terms_commitment, registry_merkle_path_json, registry_merkle_index_bits_json,
  and optional execution_profile and execution_profile_signature, unchanged.
* OpeningPackage.json: B issued OpeningPackage fields schema_version,
  message_type, run_id, deal_id, from_role, generated_at, sender_pubkey, signature,
  opening_request_hash, opening_request_hex, registry_root,
  admission_profile_commitment, registered_cell_leaf, cell_commitment,
  device_binding_commitment, availability_epoch_snapshot, session_receipt_key_hash,
  platform_evidence_hash, cell_commitment_statement_hash,
  platform_attestation_evidence_hex, cell_commitment_statement_hex,
  cell_commitment_statement_signature_hex, commitment_epoch, chain_context,
  registry_address, coordinator_tls_host, coordinator_tls_port and
  coordinator_tls_cert_pem, unchanged.

The actor outputs and the signed notice are also retained under the lease store.
The signer receives only a key path; this process never reads key bytes.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

from protocol.setup.messages import verify_signed_message
from protocol.opening.open_flow import bytes32_to_field_hex
from protocol.receipts.client_protocol import ReceiptV2

from .interfaces import ActorEffect
from .manager import ProviderManager
from .coordinator_evidence import CoordinatorEvidence
from .control import CoordinatorControlError
from .store import StoreError, digest


class _Blocked(Exception):
    pass


def _record(store, lease, step, evidence):
    store.append(lease, action_id=secrets.token_hex(16), step=step, kind='result',
                 input_digest=digest(evidence), evidence=evidence)


def _latest(records, step):
    return next((r for r in reversed(records) if r['step'] == step and r['kind'] == 'result'), None)


def _input(ctx, lease, claim, name):
    ref = claim['evidence']['inputs'][name]
    if not isinstance(ref, str) or len(ref) != 64 or any(c not in '0123456789abcdef' for c in ref):
        raise _Blocked('invalid retained input reference')
    value = ctx.store.read_input_json(lease, ref)
    if digest(value) != ref:
        raise _Blocked('retained input digest mismatch')
    return value


def _write(ctx, path, value):
    if path.exists():
        if json.loads(path.read_text()) != value:
            raise _Blocked('retained opening input changed: ' + path.name)
    else:
        ctx.store._replace(path, value)


def _receipt(ctx, job):
    evidence = CoordinatorEvidence(ctx.coordinator)
    try:
        raw = evidence.receipts(job)
    except FileNotFoundError:
        return None
    # Never consume a partial JSON record.
    if raw and not raw.endswith(b'\n'):
        raise _Blocked('receipt store has incomplete record')
    found = []
    for line in raw.splitlines():
        row = json.loads(line)
        if row.get('event') != 'confirm_state' or 'receipt0_hash' not in row:
            continue
        receipt = ReceiptV2.from_hex(row['receipt'])
        raw_receipt = bytes.fromhex(row['receipt'])
        sha = hashlib.sha256(raw_receipt).hexdigest()
        if (receipt.job_id.hex() != job.removeprefix('0x') or receipt.sequence != 0 or
                receipt.client_cosig.hex() != row['client_cosig'] or
                not any(receipt.client_cosig) or sha != row['receipt0_hash']):
            raise _Blocked('confirmed Receipt0 inconsistent')
        found.append({'receipt_0_hex': row['receipt'],
                      'receipt_0_hash': bytes32_to_field_hex(bytes.fromhex(sha)),
                      'client_cosig': row['client_cosig']})
    if any(item != found[0] for item in found):
        raise _Blocked('conflicting confirmed Receipt0 records')
    return found[0] if found else None


def _prepare(ctx, lease, claim):
    issued = _input(ctx, lease, claim, 'issued')
    auth = _input(ctx, lease, claim, 'authorization')
    notice = _input(ctx, lease, claim, 'notice')
    activation = claim['evidence']['activation']
    job = activation['authorization_context']['job_id']
    if job.removeprefix('0x') != lease.removeprefix('0x'):
        raise _Blocked('activation job mismatch')
    retained = CoordinatorEvidence(ctx.coordinator).activation(lease)
    if retained['generation'] != claim['evidence']['generation'] or retained['activation'] != activation:
        raise _Blocked('coordinator activation mismatch')
    terms = retained['lease_terms']
    channel = notice['channel_address']
    if channel != activation['authorization_context']['channel_address']:
        raise _Blocked('channel mismatch')
    state = ctx.chain.channel_state(channel)
    if state is None:
        raise _Blocked('channel state unavailable')
    def norm(value):
        return value.removeprefix('0x').lower()
    if norm(state.deal_terms_commitment) != norm(auth['deal_terms_commitment']):
        raise _Blocked('chain terms commitment mismatch')
    receipt = _receipt(ctx, job)
    if receipt is None:
        return None
    package = issued['package']
    manifest = {'schema_version': 'distributed_deployment_manifest_v1',
                'run': {'run_id': auth['run_id'], 'deal_id_hex': auth['deal_id']},
                'parties': {'cell_address': ctx.config['cell_address'], 'client_address': terms['client_address']},
                'deployed': {'registry_address': ctx.config['registry_address'], 'channel_address': channel,
                             'channel_instance_hex': retained['channel_instance_hex'], 'token_address': terms['token_address']},
                'deal_terms': {'rules_cid': terms['rules_cid'], 'escrow_amount': terms['escrow_amount'],
                               'max_transitions': terms['max_transitions'],
                               'deal_terms_commitment': state.deal_terms_commitment},
                'availability': {'cell_commitment': package['cell_commitment'],
                                 'availability_epoch_snapshot': package['availability_epoch_snapshot']}}
    registration = json.loads(Path(ctx.config['registration_bundle']).read_text())
    if registration.get('admission_authority_key_hash') is None:
        registered = json.loads(Path(ctx.config['opening_manifest']).read_text())
        manifest['registry'] = {'admission_authority_key_hash': registered['registry']['admission_authority_key_hash']}
    if 'execution_profile' in auth:
        manifest['execution_profile'] = auth['execution_profile']
    directory = ctx.store.lease_dir(lease)
    _write(ctx, directory / 'OpeningPackage.json', package)
    _write(ctx, directory / 'manifest.json', manifest)
    _write(ctx, directory / 'receipt0-ready.json', receipt)
    _write(ctx, directory / 'opening-authorization.json', auth)
    if 'prc' in terms:
        fields = ('schema_version', 'signed_agreement_hex', 'policy_fingerprint_hex', 'scope_mask',
                  'original_rules_cid', 'rules_cid')
        _write(ctx, directory / 'prc-terms.json', {k: terms['prc'][k] for k in fields})
    return manifest, 'prc' in terms


def _args(ctx, lease, prc):
    d = ctx.store.lease_dir(lease)
    c = ctx.config
    proof = str(d / 'open-proof.json')
    proof_args = ['--manifest', str(d / 'manifest.json'), '--private-state', str(c['private_state']),
                  '--registration-bundle', str(c['registration_bundle']), '--opening-package', str(d / 'OpeningPackage.json'),
                  '--opening-authorization', str(d / 'opening-authorization.json'), '--receipt0-ready', str(d / 'receipt0-ready.json')]
    if prc:
        proof_args += ['--prc-terms', str(d / 'prc-terms.json')]
    proof_args += ['--backend', 'native-unix-socket', '--threads', '1', '--out', proof,
                   '--circuit', str(Path(c['release_dir']) / 'aztec/circuit/target/accept_and_open.json')]
    # '{node}', never the configured URL: the actor container has no network and reaches
    # the node only through its local proxy, which run_actor.mjs substitutes here.
    accept_args = ['--node', '{node}', '--manifest', str(d / 'manifest.json'), '--private-state', str(c['private_state']),
                   '--proof', proof, '--wallet-alias', c['cell_account']['alias'], '--vk-whitelist', str(c['vk_whitelist']),
                   '--out', str(d / 'manifest.open.json')]
    return proof_args, accept_args


def _actor(ctx, lease, step, args):
    d = ctx.store.lease_dir(lease)
    accept = step == 'accept_open'
    return ctx.actors.run(lease, step,
        actor=('apps/cell/distributed_cell_accept_open.ts' if accept else 'apps/cell/generate_live_accept_and_open_proof.ts'),
        args=args, route='container', transactions=int(accept), account=ctx.config['cell_account'] if accept else None,
        effects=(ActorEffect(str(d / 'manifest.open.json'), 'json_status:OPEN_ACCEPTED') if accept else
                 ActorEffect(str(d / 'open-proof.json')),), timeout=2400)


def _notice(ctx, lease, manifest, sent):
    d = ctx.store.lease_dir(lease)
    opened = json.loads((d / 'manifest.open.json').read_text())
    if len(sent) != 1 or opened['open']['open_tx_hash'].removeprefix('0x').lower() != sent[0].removeprefix('0x').lower():
        raise _Blocked('OPEN manifest transaction does not match captured transaction')
    out = d / 'OpenAcceptedNotice.json'
    if not out.exists():
        tmp = d / '.OpenAcceptedNotice.tmp'
        tmp.unlink(missing_ok=True)
        env = {'PATH': '/usr/bin:/bin', 'PYTHONPATH': str(ctx.config['release_dir']), 'PYTHONDONTWRITEBYTECODE': '1'}
        # Under the release launcher (python3 -I -S), the helper runs the same way, so it
        # imports only the release and its pinned provider-site.
        python = ([sys.executable, '-I', '-S', str(Path(ctx.config['release_dir']) / 'runtime/cell/provider/launch.py')]
                  if sys.flags.no_site else [sys.executable, '-B', '-m'])
        subprocess.run([*python, 'protocol.setup.open_accepted_notice',
                        '--manifest', str(d / 'manifest.open.json'), '--private-key-hex', str(ctx.config['cell_comms_private_key']),
                        '--out', str(tmp)], cwd=ctx.config['release_dir'], env=env, check=True, capture_output=True, timeout=60)
        with tmp.open('rb') as f:
            os.fsync(f.fileno())
        os.replace(tmp, out)
        ctx.store._sync_dir(d)
    message = json.loads(out.read_text())
    verify_signed_message(message, expected_message_type='OpenAcceptedNotice', expected_run_id=manifest['run']['run_id'],
                          expected_deal_id=lease, expected_sender_pubkey=ctx.config['cell_comms_pubkey'])
    for key, expected in (('channel_address', manifest['deployed']['channel_address']),
                          ('tx_hash', opened['open']['open_tx_hash']), ('public_inputs_hash', opened['open']['public_inputs_hash'])):
        if message[key].removeprefix('0x').lower() != expected.removeprefix('0x').lower():
            raise _Blocked('signed notice does not match opening')
    if _latest(ctx.store.records(lease), 'post_open_accepted_notice') is None:
        ctx.messages.post(message)
        _record(ctx.store, lease, 'post_open_accepted_notice', {'notice_digest': digest(message)})


def _retire(ctx, lease, claim):
    # The settlement watcher owns the customer idle grace for abandoned jobs.
    # Deadline retirement must not end an unconfirmed or pending operation early.
    observation = ctx.coordinator.observe(lease)
    if (observation.get('ta_lease_state') == 'receipt0_pending' or
            isinstance(observation.get('ta_pending'), dict) or observation.get('cleanup_block')):
        return {'lease_id': lease, 'status': 'waiting', 'reason': 'customer idle grace'}
    if _latest(ctx.store.records(lease), 'open_refused') is None:
        _record(ctx.store, lease, 'open_refused', {'reason': 'acceptance deadline margin exhausted'})
    manager = ProviderManager(ctx.store, ctx.coordinator, ctx.chain, ctx.policy, ctx.messages)
    outcome = manager.retire(lease, claim['evidence']['generation'])
    return {'lease_id': lease, **outcome}


def open_leases(ctx, *, current_block):
    if type(current_block) is not int or current_block < 0:
        raise ValueError('current_block must be a nonnegative integer')
    outcomes = []
    for directory in sorted((ctx.store.root / 'leases').iterdir()):
        if not directory.is_dir():
            continue
        lease = directory.name
        records = ctx.store.records(lease)
        claim = _latest(records, 'admission_claim')
        admitted = _latest(records, 'admission')
        if claim is None or admitted is None or admitted['evidence']['result'].get('status') != 'admitted':
            continue
        if _latest(records, 'post_open_accepted_notice'):
            continue
        slot = ctx.store.slot()
        if not slot or slot['lease_id'] != lease:
            continue
        try:
            # Always reconcile an attempted accept before a deadline decision.
            attempted = any(r['step'] == 'actor:accept_open' and r['kind'] == 'intent' for r in records)
            completed_actors = {r['action_id']: r for r in records if r['step'] == 'actor:accept_open'
                                and r['kind'] in ('result', 'resolved')}
            intents = [r for r in records if r['step'] == 'actor:accept_open' and r['kind'] == 'intent']
            must_reconcile = any(r['action_id'] not in completed_actors or
                                 completed_actors[r['action_id']]['evidence'].get('status') == 'done'
                                 for r in intents)
            if not must_reconcile:
                channel = claim['evidence']['activation']['authorization_context']['channel_address']
                deadline = ctx.chain.acceptance_deadline(channel)
                if type(deadline) is not int or deadline < 0:
                    raise _Blocked('acceptance deadline unavailable')
                if deadline - current_block <= ctx.policy.deadline_margin_blocks:
                    outcomes.append(_retire(ctx, lease, claim))
                    continue
            # A captured hash remains uncertain even when the node cannot find it.
            # The runner also treats it as unresolved; this check keeps OPEN safe on its own.
            complete = {r['action_id']: r for r in records if r['step'] == 'actor:accept_open'
                        and r['kind'] in ('result', 'resolved')}
            for intent in records:
                if intent['step'] != 'actor:accept_open' or intent['kind'] != 'intent':
                    continue
                result_record = complete.get(intent['action_id'])
                if result_record and result_record['evidence'].get('status') == 'failed_nothing_sent':
                    work = Path(intent['evidence']['work'])
                    expected = ctx.store.lease_dir(lease) / 'actors' / intent['action_id']
                    if work != expected:
                        raise _Blocked('invalid accept-open work directory')
                    if list((work / 'capture').glob('tx-*-forward-*.json')):
                        raise _Blocked('captured OPEN transaction remains unresolved')
            prepared = _prepare(ctx, lease, claim)
            if prepared is None:
                if attempted:
                    raise _Blocked('opening inputs unavailable for reconciliation')
                continue
            manifest, prc = prepared
            proof_args, accept_args = _args(ctx, lease, prc)
            if must_reconcile:
                result = _actor(ctx, lease, 'accept_open', accept_args)
                if result.status == 'blocked':
                    raise _Blocked(result.reason or 'OPEN outcome unresolved')
                if result.status == 'done':
                    _notice(ctx, lease, manifest, result.sent)
                    outcomes.append({'lease_id': lease, 'status': 'opened'})
                    continue
                for intent in intents:
                    work = Path(intent['evidence']['work'])
                    if work != ctx.store.lease_dir(lease) / 'actors' / intent['action_id']:
                        raise _Blocked('invalid accept-open work directory')
                    if list((work / 'capture').glob('tx-*-forward-*.json')):
                        raise _Blocked('captured OPEN transaction remains unresolved')
            deadline = ctx.chain.acceptance_deadline(manifest['deployed']['channel_address'])
            if type(deadline) is not int or deadline < 0:
                raise _Blocked('acceptance deadline unavailable')
            if deadline - current_block <= ctx.policy.deadline_margin_blocks:
                outcomes.append(_retire(ctx, lease, claim))
                continue
            result = _actor(ctx, lease, 'open_proof', proof_args)
            if result.status != 'done':
                raise _Blocked(result.reason or 'OPEN proof unavailable')
            # Proof generation may take a long time; refresh chain height before sending.
            block = ctx.chain.current_block()
            deadline = ctx.chain.acceptance_deadline(manifest['deployed']['channel_address'])
            if type(block) is not int or type(deadline) is not int:
                raise _Blocked('acceptance deadline or current block unavailable')
            if deadline - block <= ctx.policy.deadline_margin_blocks:
                outcomes.append(_retire(ctx, lease, claim))
                continue
            result = _actor(ctx, lease, 'accept_open', accept_args)
            if result.status != 'done':
                raise _Blocked(result.reason or 'OPEN outcome unresolved')
            _notice(ctx, lease, manifest, result.sent)
            outcomes.append({'lease_id': lease, 'status': 'opened'})
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, StoreError, CoordinatorControlError, _Blocked) as exc:
            outcomes.append({'lease_id': lease, 'status': 'blocked', 'reason': str(exc)})
    return outcomes

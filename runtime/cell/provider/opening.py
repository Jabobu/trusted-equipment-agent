"""Issue and publish provider-owned opening packages from inbox requests.

Configuration names here are provider-owned paths/identity, never message fields.
Unadmitted packages expire after the provider-configured number of blocks.
"""
from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import secrets

from protocol.setup.messages import verify_signed_message

from .admission import IssuedPackage
from .interfaces import ActorEffect
from .store import StoreError, digest
from .withdrawal import admission_ended, package_withdrawn


def _append(store, lease_id, step, kind, input_digest, evidence, action_id=None):
    return store.append(lease_id, action_id=action_id or secrets.token_hex(16),
                        step=step, kind=kind, input_digest=input_digest, evidence=evidence)


def _unresolved(records):
    finished = {r['action_id'] for r in records if r['kind'] in ('result', 'resolved')}
    return [r for r in records if r['kind'] == 'intent' and r['action_id'] not in finished
            and not r['step'].startswith('actor:')]


def _failed_attempts(records):
    return [r for r in records if r['step'] == 'actor:opening_package' and r['kind'] == 'result'
            and r['evidence'].get('status') == 'failed_nothing_sent']


def _package_expired(records, current_block, lifetime):
    """Return the provider's durable expiry decision, or None without a usable package.

    Only records decide: a withdrawal, an ended admission or a recorded
    ``package_expired`` result means expired; a claim means not expired. The block
    height is compared in one place only, ``expire_packages``, which records the
    decision first in each poll. So an allowance is freed, or an admission refused,
    only after expiry is durable, and a lower later block cannot undo it.
    ``current_block`` and ``lifetime`` are kept for the callers' signature.
    """
    if admission_ended(records) or package_withdrawn(records):
        return True
    if any(r['step'] == 'package_expired' and r['kind'] == 'result' for r in records):
        return True
    if any(r['step'] == 'admission_claim' and r['kind'] == 'result' for r in records):
        return False
    packages = [r for r in records if r['step'] == 'opening_package' and r['kind'] == 'result']
    if not packages:
        return None
    issued_block = packages[-1]['evidence'].get('issued_block')
    if type(issued_block) is not int or issued_block < 0:
        return None
    return False


def expire_packages(ctx, *, current_block):
    """Record expiry once, before withdrawal or admission can claim the package."""
    if getattr(ctx.store, 'intake_paused', lambda: False)():
        return []
    lifetime = ctx.config.get('package_lifetime_blocks')
    if type(current_block) is not int or current_block < 0:
        return []
    if type(lifetime) is not int or lifetime <= 0:
        raise ValueError('invalid package_lifetime_blocks')
    outcomes = []
    for directory in sorted((ctx.store.root / 'leases').iterdir()):
        if not directory.is_dir():
            continue
        lease_id = directory.name
        records = ctx.store.records(lease_id)
        packages = [r for r in records if r['step'] == 'opening_package' and r['kind'] == 'result']
        if (not packages or admission_ended(records) or package_withdrawn(records) or
                any(r['step'] in ('admission_claim', 'package_expired') and r['kind'] == 'result'
                    for r in records)):
            continue
        issued_block = packages[-1]['evidence'].get('issued_block')
        if type(issued_block) is not int or issued_block < 0 or current_block < issued_block + lifetime:
            continue
        evidence = {'issued_block': issued_block, 'lifetime': lifetime, 'observed_block': current_block}
        _append(ctx.store, lease_id, 'package_expired', 'result', digest(evidence), evidence)
        outcomes.append({'lease_id': lease_id, 'status': 'expired'})
    return outcomes


def _field(value):
    """Read the decimal and 32-byte hexadecimal field encodings used by actors."""
    if type(value) is int:
        number = value
    elif isinstance(value, str):
        value = value.lower()
        number = int(value, 16 if value.startswith('0x') or len(value) == 64 or
                     any(c in 'abcdef' for c in value) else 10)
    else:
        raise ValueError('invalid field')
    if number < 0:
        raise ValueError('negative field')
    return number


def _availability_manifest(ctx):
    """Retain registration with the latest verified release's availability.

    Registration supplies the stable identity, commitments and registry root.
    A release supplies the successor epoch and available mode; the private
    state independently confirms that epoch, mode and release transaction.
    """
    manifest = json.loads(Path(ctx.config['opening_manifest']).read_text())
    from .bootstrap import availability_source
    source = availability_source(ctx.store)
    if source is None:
        raise ValueError('no verified availability source')
    releases = []
    for directory in (ctx.store.root / 'leases').iterdir():
        if not directory.is_dir():
            continue
        for record in ctx.store.records(directory.name):
            if record['step'] == 'settlement_release_recorded' and record['kind'] == 'result':
                releases.append((_field(record['evidence']['next_available_epoch']),
                                 directory.name, record['evidence']))
    if source['type'] == 'bootstrap':
        manifest['availability']['availability_epoch_snapshot'] = source['epoch']
        manifest['availability']['initial_mode'] = 'AVAILABLE'
    else:
        releases.sort(key=lambda item: item[0])
        if len(releases) > 1 and releases[-1][0] == releases[-2][0]:
            raise ValueError('ambiguous latest release')
        epoch, previous_lease, evidence = releases[-1]
        if ctx.chain.release_seen(previous_lease) is not True:
            raise ValueError('latest release is not verified')
        released = json.loads(Path(evidence['manifest']).read_text())
        release = released['release']
        availability = released['availability']
        private = json.loads(Path(ctx.config['private_state']).read_text())
        if (released['status'] != 'TERMINAL_RELEASED' or
                availability['final_mode'] != 'AVAILABLE' or private['final_mode'] != 'AVAILABLE' or
                _field(release['successor_available_epoch']) != epoch or
                _field(availability['availability_epoch_snapshot']) != epoch or
                _field(private['availability_epoch_snapshot']) != epoch or
                release['terminal_release_batch_tx_hash'] != evidence['tx_hash'] or
                private['last_terminal_release_batch_tx_hash'] != evidence['tx_hash'] or
                released['parties']['cell_address'] != manifest['parties']['cell_address'] or
                released['deployed']['registry_address'] != manifest['deployed']['registry_address'] or
                _field(availability['cell_commitment']) != _field(manifest['availability']['cell_commitment'])):
            raise ValueError('release and provider state disagree')
        manifest['availability']['availability_epoch_snapshot'] = release['successor_available_epoch']
        manifest['availability']['initial_mode'] = 'AVAILABLE'
    return manifest


def _opening_manifest(ctx, lease_id):
    manifest = _availability_manifest(ctx)
    ref = ctx.store.retain(lease_id, manifest)
    return ctx.store.materialize_input(lease_id, ref), manifest


def _outstanding(store, sender, lease_id, current_block, lifetime):
    # Store is a single-writer store; its lease journals are the durable index.
    for directory in (store.root / 'leases').iterdir():
        if not directory.is_dir() or directory.name == lease_id:
            continue
        records = store.records(directory.name)
        claims = [r for r in records if r['step'] == 'opening_claim' and r['kind'] == 'result']
        if not claims or claims[0]['evidence']['sender_pubkey'] != sender:
            continue
        packages = [r for r in records if r['step'] == 'opening_package' and r['kind'] == 'result']
        if not packages:
            # A known failed attempt issued nothing; an unresolved attempt may
            # have produced a package and must continue to hold the limit.
            attempts = [r for r in records if r['step'] == 'actor:opening_package']
            if attempts and not (attempts[-1]['kind'] == 'result' and
                                 attempts[-1]['evidence'].get('status') == 'failed_nothing_sent'):
                return True
            continue
        if _package_expired(records, current_block, lifetime) is True:
            continue
        # A retirement result and a cleared slot establish that this lease is done.
        retired = any(r['step'] in ('retire', 'retire_after_begin') and
                      r['kind'] in ('result', 'resolved') and
                      (r['evidence'].get('result', {}).get('retired') is True or
                       r['evidence'].get('result', {}).get('status') == 'retired')
                      for r in records)
        slot = store.slot()
        if not retired or (slot and slot['lease_id'] == directory.name):
            return True
    return False


def issue_packages(ctx, *, current_block):
    """Process validated OpeningRequest messages, returning one outcome per request."""
    if getattr(ctx.store, 'intake_paused', lambda: False)():
        return []
    outcomes = []
    seen = set()
    batch_results = {}
    for delivery in ctx.messages.fetch('OpeningRequest'):
        message = dict(delivery)
        delivery_id = message.pop('delivery_id')
        if not isinstance(delivery_id, str) or not delivery_id:
            raise ValueError('invalid OpeningRequest delivery_id')
        lease_id = message['deal_id']
        request_hash = message['opening_request_hash']
        input_digest = digest(message)
        records = ctx.store.records(lease_id)
        prior = [r for r in records if r['step'] == 'opening_delivery' and r['kind'] == 'result'
                 and r['evidence']['delivery_id'] == delivery_id]
        if prior:
            if prior[0]['input_digest'] != input_digest:
                raise ValueError('delivery_id reused for different OpeningRequest')
            decision = prior[0]['evidence']['decision']
        else:
            decision = _claim(ctx, message, current_block)
            message_ref = ctx.store.retain(lease_id, message)
            _append(ctx.store, lease_id, 'opening_delivery', 'result', input_digest,
                    {'delivery_id': delivery_id, 'message_ref': message_ref, 'decision': decision})
        # The claim or refusal is durable before the cursor moves. If ack fails,
        # stop here; redelivery uses the recorded decision and cannot run an actor.
        ctx.messages.ack('OpeningRequest', delivery_id)
        key = (lease_id, request_hash)
        if decision is not None:
            result = decision
        elif key not in batch_results:
            batch_results[key] = _issue(ctx, message, current_block)
            result = batch_results[key]
        else:
            result = batch_results[key]
        claims = [r for r in ctx.store.records(lease_id)
                  if r['step'] == 'opening_claim' and r['kind'] == 'result']
        if decision is None and (not claims or claims[0]['evidence']['request_hash'] == request_hash):
            seen.add(lease_id)
        outcomes.append({'request_hash': request_hash, **result})

    # Ack advances the cursor, so unfinished work is driven from retained
    # claims on every poll, including polls that fetch other messages.
    for directory in sorted((ctx.store.root / 'leases').iterdir()):
        if not directory.is_dir() or directory.name in seen:
            continue
        records = ctx.store.records(directory.name)
        if package_withdrawn(records) or admission_ended(records):
            continue
        claims = [r for r in records if r['step'] == 'opening_claim' and r['kind'] == 'result']
        if not claims:
            continue
        packages = [r for r in records if r['step'] == 'opening_package' and r['kind'] == 'result']
        unfinished = _unresolved(records)
        if packages:
            if any(r['step'] == 'post_opening_package' and r['kind'] == 'result' for r in records):
                continue
            lifetime = ctx.config.get('package_lifetime_blocks')
            if (type(current_block) is int and current_block >= 0 and
                    type(lifetime) is int and lifetime > 0 and
                    _package_expired(records, current_block, lifetime) is True):
                continue
        else:
            failed = _failed_attempts(records)
            if len(failed) >= 3 or unfinished:
                continue
        message = ctx.store.read_input_json(directory.name, claims[0]['evidence']['message_ref'])
        result = _issue(ctx, message, current_block)
        outcomes.append({'request_hash': message['opening_request_hash'], **result})
    return outcomes


def _claim(ctx, message, current_block):
    """Record a new claim or return a refusal without invoking the actor."""
    store = ctx.store
    lease_id = message['deal_id']
    request_hash = message['opening_request_hash']
    records = store.records(lease_id)
    claims = [r for r in records if r['step'] == 'opening_claim' and r['kind'] == 'result']
    # The claim belongs to the customer who made it: the same request bytes signed by
    # another key are refused, so its package is never served to that key.
    if claims and claims[0]['evidence']['sender_pubkey'] != message['sender_pubkey']:
        return {'status': 'refused', 'reason': 'different sender for deal id'}
    if claims and claims[0]['evidence']['request_hash'] != request_hash:
        return {'status': 'refused', 'reason': 'different request for deal id'}
    if claims:
        message = store.read_input_json(lease_id, claims[0]['evidence']['message_ref'])
    if type(current_block) is not int or current_block < 0:
        return {'status': 'refused', 'reason': 'invalid current block'}
    lifetime = ctx.config.get('package_lifetime_blocks')
    if type(lifetime) is not int or lifetime <= 0:
        return {'status': 'refused', 'reason': 'invalid package_lifetime_blocks'}
    completed = [r for r in records if r['step'] == 'opening_package' and r['kind'] == 'result']
    if completed:
        issued = completed[-1]['evidence']['issued']
        expired = _package_expired(records, current_block, lifetime)
        if expired is None:
            return {'status': 'blocked', 'reason': 'package issuance block unavailable', 'issued': issued}
        if expired:
            return {'status': 'expired', 'issued': issued}
        return None
    failed = _failed_attempts(records)
    if len(failed) >= 3:
        return {'status': 'refused', 'reason': failed[-1]['evidence'].get('reason')}
    slot = store.slot()
    if slot and slot['lease_id'] != lease_id:
        return {'status': 'refused', 'reason': 'slot occupied'}
    if _outstanding(store, message['sender_pubkey'], lease_id, current_block, lifetime):
        return {'status': 'refused', 'reason': 'sender already has an outstanding package'}
    if not claims:
        artifact = {'schema_version': 'mfg_opening_request_artifact/v1', 'status': 'OUTSTANDING',
                    'opening_request_hex': message['opening_request_hex'],
                    'opening_request_hash': request_hash}
        request_ref = store.retain(lease_id, artifact)
        message_ref = store.retain(lease_id, message)
        _append(store, lease_id, 'opening_claim', 'result', digest(message),
                {'request_hash': request_hash, 'sender_pubkey': message['sender_pubkey'],
                 'request_ref': request_ref, 'message_ref': message_ref})
    return None


def _issue(ctx, message, current_block):
    store = ctx.store
    if getattr(store, 'intake_paused', lambda: False)():
        return {'status': 'pending', 'reason': 'intake paused'}
    lease_id = message['deal_id']
    request_hash = message['opening_request_hash']
    if type(current_block) is not int or current_block < 0:
        return {'status': 'refused', 'reason': 'invalid current block'}
    lifetime = ctx.config.get('package_lifetime_blocks')
    if type(lifetime) is not int or lifetime <= 0:
        return {'status': 'refused', 'reason': 'invalid package_lifetime_blocks'}
    records = store.records(lease_id)
    claims = [r for r in records if r['step'] == 'opening_claim' and r['kind'] == 'result']
    if claims and claims[0]['evidence']['request_hash'] != request_hash:
        return {'status': 'refused', 'reason': 'different request for deal id'}
    if claims:
        # A repeated hash retains the original envelope identity and sender limit.
        message = store.read_input_json(lease_id, claims[0]['evidence']['message_ref'])
    completed = [r for r in records if r['step'] == 'opening_package' and r['kind'] == 'result']
    if completed:
        issued = completed[-1]['evidence']['issued']
        expired = _package_expired(records, current_block, lifetime)
        if expired is None:
            return {'status': 'blocked', 'reason': 'package issuance block unavailable', 'issued': issued}
        if expired:
            return {'status': 'expired', 'issued': issued}
        return _post(ctx, lease_id, issued, records)
    failed = _failed_attempts(records)
    if len(failed) >= 3:
        return {'status': 'refused', 'reason': failed[-1]['evidence'].get('reason')}
    slot = store.slot()
    if slot and slot['lease_id'] != lease_id:
        return {'status': 'refused', 'reason': 'slot occupied'}
    if _outstanding(store, message['sender_pubkey'], lease_id, current_block, lifetime):
        return {'status': 'refused', 'reason': 'sender already has an outstanding package'}
    unfinished = _unresolved(records)
    if unfinished:
        for intent in unfinished:
            if not any(r['action_id'] == intent['action_id'] and r['kind'] == 'uncertain' for r in records):
                _append(store, lease_id, intent['step'], 'uncertain', intent['input_digest'], {}, intent['action_id'])
        return {'status': 'blocked', 'reason': 'outcome cannot be established'}
    if not claims:
        artifact = {'schema_version': 'mfg_opening_request_artifact/v1', 'status': 'OUTSTANDING',
                    'opening_request_hex': message['opening_request_hex'],
                    'opening_request_hash': request_hash}
        request_ref = store.retain(lease_id, artifact)
        message_ref = store.retain(lease_id, dict(message))
        _append(store, lease_id, 'opening_claim', 'result', digest(dict(message)),
                {'request_hash': request_hash, 'sender_pubkey': message['sender_pubkey'],
                 'request_ref': request_ref, 'message_ref': message_ref})
    else:
        request_ref = claims[0]['evidence']['request_ref']
    config = ctx.config
    directory = store.lease_dir(lease_id)
    package_path = directory / 'OpeningPackage.json'
    manifest_path = directory / 'opening-manifest.json'
    try:
        actor_manifest, registration = _opening_manifest(ctx, lease_id)
    except (OSError, ValueError, KeyError, TypeError, StoreError):
        return {'status': 'blocked', 'reason': 'opening availability unavailable or inconsistent'}
    try:
        request_path = store.materialize_input(lease_id, request_ref)
    except (OSError, StoreError):
        return {'status': 'blocked', 'reason': 'opening request input unavailable'}
    args = ['--manifest', str(actor_manifest), '--run-id', message['run_id'],
            '--deal-id', lease_id, '--opening-request', str(request_path),
            '--comms-private-key', str(config['cell_comms_private_key']),
            '--coordinator-tls-cert', str(config['coordinator_tls_cert']),
            '--coordinator-tls-host', str(config['coordinator_tls_host']),
            '--coordinator-tls-port', str(config['coordinator_tls_port']),
            '--tee-helper', str(config['tee_helper']), '--no-sudo', '--out-dir', str(directory),
            '--out', str(package_path), '--manifest-out', str(manifest_path)]
    effects = [ActorEffect(str(directory / name)) for name in (
        'OpeningPackage.json', 'opening-manifest.json', 'opening_attestation_evidence.hex',
        'opening_cell_commitment_statement.hex', 'opening_cell_commitment_statement_signature.hex')]
    input_digest = digest({'request_hash': request_hash, 'args': args})
    try:
        result = ctx.actors.run(lease_id, 'opening_package',
                                actor='apps/cell/distributed_cell_opening_package.ts', args=args,
                                route='host', transactions=0, account=None, effects=effects)
        if result.status != 'done':
            if result.status == 'failed_nothing_sent':
                if len(failed) + 1 >= 3:
                    return {'status': 'refused', 'reason': result.reason}
                return {'status': 'failed', 'reason': result.reason}
            raise RuntimeError(result.reason or 'actor outcome uncertain')
        package = json.loads(package_path.read_text())
        verify_signed_message(package, expected_message_type='OpeningPackage',
                              expected_run_id=message['run_id'], expected_deal_id=lease_id,
                              expected_sender_pubkey=config['cell_comms_pubkey'])
        cert = Path(config['coordinator_tls_cert']).read_text().replace('\r\n', '\n').replace('\r', '\n').strip() + '\n'
        if (package['opening_request_hash'] != request_hash or
                package['opening_request_hex'] != message['opening_request_hex'] or
                package['coordinator_tls_host'] != config['coordinator_tls_host'] or
                package['coordinator_tls_port'] != str(config['coordinator_tls_port']) or
                package['coordinator_tls_cert_pem'] != cert or
                _field(package['availability_epoch_snapshot']) !=
                _field(registration['availability']['availability_epoch_snapshot'])):
            raise ValueError('opening package does not match request or provider configuration')
        issued = asdict(IssuedPackage(package=package, expected_run_id=message['run_id'],
            expected_deal_id=lease_id, expected_cell_comms_pubkey=config['cell_comms_pubkey'],
            expected_client_comms_pubkey=message['sender_pubkey'], coordinator_certificate_pem=cert,
            cell_address=config['cell_address']))
        store.retain(lease_id, issued)
        _append(store, lease_id, 'opening_package', 'result', input_digest,
                {'issued': issued, 'issued_block': current_block})
    except Exception:
        return {'status': 'blocked', 'reason': 'opening package outcome uncertain'}
    return _post(ctx, lease_id, issued, store.records(lease_id))


def _post(ctx, lease_id, issued, records):
    if package_withdrawn(records):
        return {'status': 'withdrawn', 'issued': issued}
    if admission_ended(records):
        return {'status': 'expired', 'issued': issued}
    package = issued['package']
    step = 'post_opening_package'
    posted = [r for r in records if r['step'] == step and r['kind'] == 'result']
    if posted:
        return {'status': 'issued', 'issued': issued}
    input_digest = digest(package)
    unfinished = _unresolved(records)
    if any(r['step'] != step or r['input_digest'] != input_digest for r in unfinished):
        return {'status': 'blocked', 'reason': 'publication outcome cannot be established', 'issued': issued}
    if len(unfinished) > 1:
        return {'status': 'blocked', 'reason': 'multiple publication intents', 'issued': issued}
    if unfinished:
        action = unfinished[0]['action_id']
        if not any(r['action_id'] == action and r['kind'] == 'uncertain' for r in records):
            _append(ctx.store, lease_id, step, 'uncertain', input_digest, {}, action)
    else:
        action = secrets.token_hex(16)
        _append(ctx.store, lease_id, step, 'intent', input_digest, {}, action)
    try:
        ctx.messages.post(package)
    except Exception:
        _append(ctx.store, lease_id, step, 'uncertain', input_digest, {}, action)
        return {'status': 'pending', 'reason': 'publication outcome uncertain', 'issued': issued}
    _append(ctx.store, lease_id, step, 'result', input_digest, {'result': {'posted': True}}, action)
    return {'status': 'issued', 'issued': issued}

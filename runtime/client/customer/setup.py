"""Customer-owned setup message retention and provider result verification."""
from __future__ import annotations

import hashlib
import json

from protocol.setup.messages import message_hash_hex, verify_signed_message
from protocol.setup.signing import private_key_to_public_key_hex
from protocol.opening.open_flow import make_init_deposit_notice, verify_opening_package
from .delivery import post_message
from .store import StoreError


def _retained(store, lease_id, message_type):
    lease_id = store.canonical_lease_id(lease_id)
    rows = store.db.execute('SELECT envelope FROM requests WHERE lease_id=? ORDER BY rowid', (lease_id,))
    for (raw,) in rows:
        message = json.loads(raw)
        if message['message_type'] == message_type:
            return raw
    return None


def _retain(store, lease_id, message):
    raw = (json.dumps(message, sort_keys=True, separators=(',', ':')) + '\n').encode()
    with store.db:
        store.db.execute('INSERT INTO requests(message_hash,lease_id,envelope,delivery_state) VALUES(?,?,?,?)',
                         (message_hash_hex(message), store.canonical_lease_id(lease_id), raw, 'unsent'))
    return raw


def opening_request(store, client, lease_id, opening_request_artifact, private_key):
    """Sign once, retain, and submit the customer's prepared request."""
    from protocol.setup.messages import make_unsigned_message, sign_message
    status = store.lease_status(lease_id)
    request = opening_request_artifact['opening_request_hex']
    digest = hashlib.sha256(bytes.fromhex(request)).hexdigest()
    raw = _retained(store, lease_id, 'OpeningRequest')
    if raw is None:
        message = sign_message(make_unsigned_message('OpeningRequest', run_id=status['run_id'], deal_id=lease_id,
            sender_pubkey=private_key_to_public_key_hex(private_key), opening_request_hex=request,
            opening_request_hash=digest), private_key)
        raw = _retain(store, lease_id, message)
    retained = json.loads(raw)
    if retained['opening_request_hex'] != request or retained['opening_request_hash'] != digest:
        raise StoreError('retained opening request differs from prepared request')
    return post_message(store, client, lease_id, raw)


def authorization(store, client, lease_id, envelope_bytes):
    """Retain the actor's signed authorization bytes before delivery."""
    message = json.loads(envelope_bytes)
    if message.get('message_type') != 'OpeningAuthorization':
        raise StoreError('expected opening authorization')
    raw = _retained(store, lease_id, 'OpeningAuthorization')
    if raw is None:
        verify_signed_message(message, expected_message_type='OpeningAuthorization',
                              expected_deal_id=lease_id, expected_sender_pubkey=client.key_id)
        raw = envelope_bytes
        with store.db:
            store.db.execute('INSERT INTO requests(message_hash,lease_id,envelope,delivery_state) VALUES(?,?,?,?)',
                             (message_hash_hex(message), store.canonical_lease_id(lease_id), raw, 'unsent'))
    elif raw != envelope_bytes:
        raise StoreError('authorization differs from the retained envelope')
    return post_message(store, client, lease_id, raw)


def deposit_notice(store, client, lease_id, manifest, private_key, *, authorization_message=None):
    """Sign once from the durable deposit actor output and deliver."""
    from runtime.client.customer.common import _hex32, _last_tx_hash
    raw = _retained(store, lease_id, 'InitDepositNotice')
    terms = _hex32(manifest['deal_terms']['deal_terms_commitment'], 'deal_terms_commitment')
    channel = _hex32(manifest['deployed']['channel_address'], 'channel_address')
    tx_hash = _last_tx_hash(manifest, 'init_and_deposit')
    if raw is None:
        message = make_init_deposit_notice(run_id=manifest['run']['run_id'], deal_id=lease_id,
            comms_private_key_hex=private_key, channel_address=channel, tx_hash=tx_hash,
            deal_terms_commitment=terms)
        raw = _retain(store, lease_id, message)
    retained = json.loads(raw)
    if (retained['channel_address'], retained['tx_hash'], retained['deal_terms_commitment']) != (channel, tx_hash, terms):
        raise StoreError('retained deposit notice differs from actor output')
    if authorization_message is not None:
        from protocol.opening.open_flow import verify_init_deposit_notice
        verify_init_deposit_notice(authorization_message, retained, expected_deal_id=lease_id,
                                   expected_sender_pubkey=client.key_id)
    return post_message(store, client, lease_id, raw)


def record_package(store, lease_id, package, *, cell_key, opening_request_artifact):
    """Verify the provider's complete opening package against our request."""
    lease = store.lease_status(lease_id)
    verify_opening_package(package, expected_run_id=lease['run_id'], expected_deal_id=lease_id,
                           expected_sender_pubkey=cell_key)
    request_hex = opening_request_artifact['opening_request_hex']
    if package['opening_request_hex'] != request_hex:
        raise StoreError('provider package names a different customer request')
    raw = (json.dumps(package, sort_keys=True, separators=(',', ':')) + '\n').encode()
    with store.db:
        store.db.execute('INSERT OR IGNORE INTO provider_messages VALUES(?,?,?,?)',
                         (message_hash_hex(package), store.canonical_lease_id(lease_id), 'OpeningPackage', raw))
    return package


def complete_setup(store, command, lease_id, spec, config, actor_result):
    """Post the actor's durable output; for request, await a verified package.

    Caller holds the lease lock. The returned status is persisted before return.
    """
    import time
    from pathlib import Path
    from protocol.opening.open_flow import verify_opening_authorization, verify_init_deposit_notice
    from runtime.client.customer.common import _private_key_hex
    from .https import ProviderClient

    endpoint = json.loads(Path(config['provider_endpoint']).read_text())
    private = _private_key_hex(config['customer_comms_private_key'])
    client = ProviderClient(endpoint, config['cell_comms_public_key'], private)
    store.record_endpoint(endpoint, config['cell_comms_public_key'], lease_id=lease_id)
    args = spec['args']
    def output(flag):
        if flag not in args or args.index(flag) + 1 >= len(args):
            raise StoreError('actor output flag is missing: ' + flag)
        path = args[args.index(flag) + 1]
        raw = Path(path).read_bytes()
        if actor_result.get('outputs', {}).get(path) != hashlib.sha256(raw).hexdigest():
            raise StoreError('actor output is missing or changed: ' + flag)
        return json.loads(raw)
    def retained_message(message_type):
        rows = store.db.execute('SELECT envelope FROM provider_messages WHERE lease_id=? AND message_type=? ORDER BY rowid DESC',
                                (store.canonical_lease_id(lease_id), message_type)).fetchall()
        if not rows:
            raise StoreError('missing verified provider message: ' + message_type)
        return json.loads(rows[0][0])
    if command == 'request':
        artifact = output('--opening-request-out')
        response = opening_request(store, client, lease_id, artifact, private)
        until = time.monotonic() + float(config.get('request_wait_seconds', 600))
        while True:
            current = client.get_request(response['request_id'])
            if current.get('request_id') != response['request_id']:
                raise StoreError('provider returned a different request id')
            status = current.get('status')
            if status == 'issued':
                package = current.get('result')
                if package is None:
                    view = client.get_lease(lease_id)
                    package = next((m for m in view.get('messages', []) if m.get('message_type') == 'OpeningPackage'), None)
                if not isinstance(package, dict):
                    raise StoreError('issued request has no opening package')
                if package.get('registry_address') != endpoint['registry_address']:
                    raise StoreError('provider package names another registry')
                record_package(store, lease_id, package, cell_key=config['cell_comms_public_key'],
                               opening_request_artifact=artifact)
                store.record_poll(lease_id, response['request_id'], status, current)
                state = 'package_issued'
                response = {'request_id':response['request_id'], 'status':state, 'package':package}
                break
            if status in ('refused', 'ignored'):
                store.record_poll(lease_id, response['request_id'], status, current)
                state = 'request_' + status
                response = {'request_id':response['request_id'], 'status':state, 'provider_response':current}
                break
            if status not in ('received', 'pending'):
                raise StoreError('invalid opening request status')
            store.record_poll(lease_id, response['request_id'], status, current)
            if time.monotonic() >= until:
                state = 'request_pending'
                response = {'request_id':response['request_id'], 'status':state}
                break
            time.sleep(min(1, max(0, until - time.monotonic())))
    elif command == 'authorize':
        if '--prc-signed-agreement' in args:
            export_prc_terms(store, lease_id, spec, config)
        path = Path(args[args.index('--out') + 1])
        raw = path.read_bytes()
        if actor_result.get('outputs', {}).get(str(path)) != hashlib.sha256(raw).hexdigest():
            raise StoreError('authorization actor output is missing or changed')
        message = json.loads(raw)
        package = retained_message('OpeningPackage')
        verify_opening_authorization(package, message, expected_run_id=store.lease_status(lease_id)['run_id'],
                                     expected_deal_id=lease_id, expected_sender_pubkey=client.key_id)
        response = authorization(store, client, lease_id, raw)
        state = 'authorization_sent'
    elif command == 'fund':
        manifest = output('--out')
        auth_raw = _retained(store, lease_id, 'OpeningAuthorization')
        if auth_raw is None:
            raise StoreError('missing retained opening authorization')
        response = deposit_notice(store, client, lease_id, manifest, private,
                                  authorization_message=json.loads(auth_raw))
        state = 'funded_notice_sent'
    else:
        raise StoreError('no setup flow for this command')
    current = store.lease_status(lease_id)['state']
    order = {'new':0, 'request_pending':1, 'request_refused':1, 'request_ignored':1, 'package_issued':2,
             'authorization_sent':3, 'funded_notice_sent':4}
    if current in order and state in order and order[state] >= order[current]:
        with store.db:
            store.db.execute('UPDATE leases SET state=?,updated_at=CURRENT_TIMESTAMP WHERE lease_id=?',
                             (state, store.canonical_lease_id(lease_id)))
    return response


def withdraw(store, client, lease_id, private_state_path, private_key, *, wait_seconds=600):
    """Persist and submit a withdrawal, and verify the deciding result.

    A provider refusal does not affect escrow recovery rights. Caller holds
    the lease lock throughout the submission and each recorded transition.
    """
    import os
    import time
    from pathlib import Path
    from types import SimpleNamespace
    from lab.lease_acceptance.actors.customer_protocol import package_withdrawal, validate_withdrawal_result
    canonical = store.canonical_lease_id(lease_id)
    row = store.db.execute('SELECT envelope FROM provider_messages WHERE lease_id=? AND message_type=? ORDER BY rowid DESC',
                           (canonical, 'OpeningPackage')).fetchone()
    if row is None:
        raise StoreError('missing verified opening package')
    package = json.loads(row[0])
    raw = _retained(store, lease_id, 'PackageWithdrawal')
    if raw is None:
        directory = store.root / 'leases' / canonical
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        package_path = directory / 'withdrawal-package.json'
        package_raw = (json.dumps(package, sort_keys=True, separators=(',', ':')) + '\n').encode()
        try:
            fd = os.open(package_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            if package_path.read_bytes() != package_raw:
                raise StoreError('retained withdrawal package changed')
        else:
            with os.fdopen(fd, 'wb') as handle:
                handle.write(package_raw)
                handle.flush()
                os.fsync(handle.fileno())
        output = directory / 'withdrawal.json'
        package_withdrawal(SimpleNamespace(opening_package=str(package_path), private_state=private_state_path,
            comms_private_key=private_key, cell_pubkey=client.cell_comms_key, out=str(output)))
        message = json.loads(output.read_bytes())
        raw = _retain(store, lease_id, message)
    result = post_message(store, client, lease_id, raw)
    deadline = time.monotonic() + max(0, wait_seconds)
    while True:
        status = client.get_request(result['request_id'])
        if status.get('request_id') != result['request_id']:
            raise StoreError('provider returned a different request id')
        if status.get('status') in ('withdrawn', 'refused'):
            decision = status.get('result')
            if not isinstance(decision, dict):
                raise StoreError('withdrawal decision is not signed')
            deciding = validate_withdrawal_result(package, decision, client_pubkey=client.key_id)
            if status['status'] != decision['outcome']:
                raise StoreError('provider withdrawal status contradicts signed outcome')
            store.record_poll(lease_id, result['request_id'], status['status'], status)
            response = {'status':status['status'], 'request_id':result['request_id'],
                        'deciding_withdrawal_hash':deciding, 'result':decision}
            encoded = (json.dumps(decision, sort_keys=True, separators=(',', ':')) + '\n').encode()
            with store.db:
                store.db.execute('INSERT OR IGNORE INTO provider_messages VALUES(?,?,?,?)',
                                 (message_hash_hex(decision), canonical, 'PackageWithdrawalResult', encoded))
            break
        if status.get('status') == 'ignored':
            store.record_poll(lease_id, result['request_id'], status['status'], status)
            response = {'status':'ignored', 'request_id':result['request_id'], 'reason':status.get('reason')}
            break
        if status.get('status') not in ('received', 'pending'):
            raise StoreError('invalid withdrawal status')
        store.record_poll(lease_id, result['request_id'], status['status'], status)
        if time.monotonic() >= deadline:
            response = {'status':'withdrawal_pending', 'request_id':result['request_id']}
            break
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    with store.db:
        store.db.execute('UPDATE leases SET state=?,updated_at=CURRENT_TIMESTAMP WHERE lease_id=?',
                         ('withdrawal_' + response['status'], canonical))
    return response


def ensure_prc_agreement(spec, lease_id):
    """Create once and verify the customer-selected agreement before authorize."""
    from pathlib import Path
    from types import SimpleNamespace
    from lab.lease_acceptance.actors.customer_protocol import _private, sign_agreement
    from protocol.opening.atomic_protocol import parse_opening_request_v1
    from protocol.prc.lease import verify_agreement
    import os
    args = spec['args']
    def flag(name):
        if name not in args or args.index(name) + 1 >= len(args):
            raise StoreError('authorization is missing ' + name)
        return args[args.index(name) + 1]
    path = Path(flag('--prc-signed-agreement'))
    state_path = flag('--private-state')
    fingerprint = flag('--prc-policy-fingerprint')
    scope = int(flag('--prc-scope-mask'), 0)
    state = _private(state_path)
    request = parse_opening_request_v1(bytes.fromhex(state['opening_request_hex']))
    if request.deal_id.hex() != lease_id.removeprefix('0x'):
        raise StoreError('agreement request names a different lease')
    if not path.exists():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sign_agreement(SimpleNamespace(private_state=state_path, policy_fingerprint=fingerprint,
                                       scope_mask=scope, out=str(path)))
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    raw = path.read_bytes()
    if len(raw) != 216:
        raise StoreError('retained agreement has invalid framing')
    agreement = verify_agreement(raw[:152], raw[152:], job_id=request.deal_id,
                                 customer_xy=request.client_authorization_public_key,
                                 policy_fingerprint=bytes.fromhex(fingerprint))
    if agreement['scope_mask'] != scope:
        raise StoreError('retained agreement has a different scope')
    return str(path)


def export_prc_terms(store, lease_id, spec, config):
    from pathlib import Path
    from types import SimpleNamespace
    from lab.lease_acceptance.actors.customer_protocol import _private, export_terms
    args = spec['args']
    def flag(name):
        return args[args.index(name) + 1]
    authorization_path = flag('--out')
    path = Path(config.get('prc_terms_out') or str(Path(authorization_path).parent / 'prc-terms.json'))
    state_path = flag('--private-state')
    if not path.exists():
        export_terms(SimpleNamespace(private_state=state_path, agreement=flag('--prc-signed-agreement'),
                    authorized_manifest=flag('--manifest-out'), authorization=authorization_path,
                    policy_fingerprint=flag('--prc-policy-fingerprint'), scope_mask=int(flag('--prc-scope-mask'), 0),
                    rules_cid=int(flag('--rules-cid'), 0), out=str(path)))
    else:
        if json.loads(path.read_text()) != _private(state_path).get('prc_lease'):
            raise StoreError('retained PRC terms differ from private state')
    raw = path.read_bytes()
    with store.db:
        store.db.execute('INSERT OR REPLACE INTO artifacts VALUES(?,?,?,?)',
                         (store.canonical_lease_id(lease_id), str(path), hashlib.sha256(raw).hexdigest(), 'prc_terms'))
    return str(path)

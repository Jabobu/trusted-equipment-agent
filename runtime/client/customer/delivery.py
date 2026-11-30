"""Durable, idempotent submission of customer-signed setup envelopes."""
from __future__ import annotations

import hashlib
import json

from protocol import provider_api
from protocol.setup.messages import message_hash_hex, verify_signed_message
from .store import StoreError


def post_message(store, client, lease_id, envelope_bytes):
    """Submit the original bytes, or repeat those bytes after a lost response.

    The caller holds the lease lock. A different unresolved action prevents
    advancement; an uncertain POST is safe to repeat by API identity.
    """
    if not isinstance(envelope_bytes, bytes) or len(envelope_bytes) > provider_api.MAX_BODY_BYTES:
        raise StoreError('invalid envelope bytes')
    message = json.loads(envelope_bytes)
    if message.get('message_type') not in provider_api.CUSTOMER_MESSAGE_TYPES:
        raise StoreError('unsupported customer message')
    lease = store.lease_status(lease_id)
    verify_signed_message(message, expected_run_id=lease['run_id'], expected_deal_id=lease_id.removeprefix('0x'),
                          expected_sender_pubkey=client.key_id)
    message_hash = message_hash_hex(message)
    digest = hashlib.sha256(envelope_bytes).hexdigest()
    action_id = 'post:' + message_hash
    for record in lease['unresolved']:
        if record['action_id'] != action_id:
            raise StoreError('an earlier action is unresolved: ' + record['action_id'])
    canonical_lease_id = store.canonical_lease_id(lease_id)
    row = store.db.execute('SELECT envelope, request_id, delivery_state FROM requests WHERE message_hash=?',
                           (message_hash,)).fetchone()
    if row is not None and row[0] != envelope_bytes:
        raise StoreError('message identity already retained with different envelope bytes')
    if row is not None and row[1] is not None:
        return {'request_id': row[1], 'status': row[2]}
    if row is None:
        with store.db:
            store.db.execute('INSERT INTO requests(message_hash, lease_id, envelope, delivery_state) VALUES(?,?,?,?)',
                             (message_hash, canonical_lease_id, envelope_bytes, 'unsent'))
    records = [r for r in store.records(lease_id) if r['action_id'] == action_id]
    if records and records[-1]['kind'] == 'result':
        response = records[-1]['evidence']['response']
        with store.db:
            store.db.execute('UPDATE requests SET request_id=?, delivery_state=? WHERE message_hash=?',
                             (response['request_id'], response['status'], message_hash))
        return response
    if not records:
        store.append(lease_id, action_id=action_id, step='post_message', kind='intent', input_digest=digest,
                     evidence={'message_hash': message_hash})
    try:
        response = client.post_message(envelope_bytes)
        if (not isinstance(response, dict) or not isinstance(response.get('request_id'), str)
                or not response['request_id'] or response.get('status') not in provider_api.RequestStatus.__args__):
            raise StoreError('invalid provider POST response')
    except Exception as exc:
        store.append(lease_id, action_id=action_id, step='post_message', kind='uncertain', input_digest=digest,
                     evidence={'message_hash': message_hash, 'error': str(exc)})
        raise
    store.append(lease_id, action_id=action_id, step='post_message', kind='result', input_digest=digest,
                 evidence={'message_hash': message_hash, 'response': response})
    with store.db:
        store.db.execute('UPDATE requests SET request_id=?, delivery_state=? WHERE message_hash=?',
                         (response['request_id'], response['status'], message_hash))
    return response

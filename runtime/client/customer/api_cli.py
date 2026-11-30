"""Authenticated provider API operations for a customer's recorded lease."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from protocol import provider_api
from protocol.setup.messages import message_hash_hex, verify_signed_message
from runtime.client.customer.common import _private_key_hex
from .delivery import post_message
from .https import ProviderClient
from .setup import record_package
from .store import StoreError


def _retained(store, lease_id, table, kind):
    lease_id = store.canonical_lease_id(lease_id)
    rows = store.db.execute(f'SELECT envelope FROM {table} WHERE lease_id=? ORDER BY rowid', (lease_id,))
    return [message for (raw,) in rows if (message := json.loads(raw)).get('message_type') == kind]


def _provider_messages(store, client, lease_id, run_id, messages):
    if not isinstance(messages, list) or len(messages) > 512:
        raise StoreError('invalid provider messages')
    if any(not isinstance(m, dict) for m in messages):
        raise StoreError('invalid provider message')
    for m in messages:
        if m.get('message_type') not in provider_api.PROVIDER_MESSAGE_TYPES:
            raise StoreError('unexpected provider message type')
        verify_signed_message(m, expected_run_id=run_id, expected_deal_id=lease_id,
                              expected_sender_pubkey=client.cell_comms_key, expected_from_role='cell')
    # Establish a package against our own request before accepting dependent messages.
    requests = _retained(store, lease_id, 'requests', 'OpeningRequest')
    packages = _retained(store, lease_id, 'provider_messages', 'OpeningPackage')
    for msg in messages:
        if msg['message_type'] == 'OpeningPackage':
            if len(requests) != 1:
                raise StoreError('no unique customer opening request')
            verify_signed_message(requests[0], expected_run_id=run_id, expected_deal_id=lease_id,
                                  expected_sender_pubkey=client.key_id)
            if msg['registry_address'] != client.endpoint['registry_address']:
                raise StoreError('provider package names another registry')
            record_package(store, lease_id, msg, cell_key=client.cell_comms_key,
                           opening_request_artifact=requests[0])
            packages.append(msg)
    for msg in messages:
        kind = msg['message_type']
        if kind == 'OpeningPackage':
            continue
        if not packages:
            raise StoreError('provider message has no verified opening package')
        if kind == 'OpenAcceptedNotice':
            deposits = _retained(store, lease_id, 'requests', 'InitDepositNotice')
            if not any(m.get('channel_address') == msg['channel_address'] for m in deposits):
                raise StoreError('OPEN notice names another channel')
        elif kind == 'PackageWithdrawalResult':
            if not any(msg['opening_package_hash'] == message_hash_hex(p)
                       and msg['opening_request_hash'] == p['opening_request_hash']
                       and msg['client_comms_pubkey'] == client.key_id for p in packages):
                raise StoreError('withdrawal result names another package or customer')
        raw = (json.dumps(msg, sort_keys=True, separators=(',', ':')) + '\n').encode()
        with store.db:
            store.db.execute('INSERT OR IGNORE INTO provider_messages VALUES(?,?,?,?)',
                             (message_hash_hex(msg), store.canonical_lease_id(lease_id), kind, raw))
    return messages


def call_api(store, operation, lease_id, run_id, endpoint_file, cell_pubkey, comms_key_path,
             message_file=None, request_id=None):
    """Post retained bytes or read and verify owner-scoped provider messages."""
    lease_id = lease_id.lower().removeprefix('0x')
    if operation not in ('post', 'lease', 'request'):
        raise StoreError('unsupported API operation')
    endpoint = json.loads(Path(endpoint_file).read_text())
    client = ProviderClient(endpoint, cell_pubkey, _private_key_hex(comms_key_path))
    with store.lease_lock(lease_id):
        lease = store.lease_status(lease_id)
        if lease['run_id'] != run_id:
            raise StoreError('lease belongs to another run')
        store.record_endpoint(endpoint, cell_pubkey, lease_id=lease_id)
        if operation == 'post':
            if not message_file:
                raise StoreError('message file is required')
            return post_message(store, client, lease_id, Path(message_file).read_bytes())
        if operation == 'lease':
            result = client.get_lease(lease_id)
            if not isinstance(result, dict) or result.get('deal_id', '').lower().removeprefix('0x') != lease_id:
                raise StoreError('provider lease response names another deal')
            _provider_messages(store, client, lease_id, run_id, result.get('messages'))
            store.record_provider_read(lease_id, 'lease', lease_id, result)
            return result
        if not request_id:
            raise StoreError('request id is required')
        row = store.db.execute('SELECT 1 FROM requests WHERE lease_id=? AND request_id=?',
                               (store.canonical_lease_id(lease_id), request_id)).fetchone()
        if not row:
            raise StoreError('request does not belong to this lease')
        result = client.get_request(request_id)
        if (not isinstance(result, dict) or result.get('request_id') != request_id
                or result.get('status') not in provider_api.RequestStatus.__args__):
            raise StoreError('invalid provider request response')
        if result.get('result') is not None:
            _provider_messages(store, client, lease_id, run_id, [result['result']])
        store.record_poll(lease_id, request_id, result['status'], result)
        return result

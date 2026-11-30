"""The provider's durable inbox and outbox of signed setup messages.

The API stores customer deliveries in the inbox; the poll loop fetches them by
type, records its decision and then acknowledges each delivery. Messages the
provider signs are stored in the outbox, where the API serves them to their
recipient.
"""
from __future__ import annotations

import json

from protocol.setup.messages import verify_signed_message


class SetupMessageStore:
    """Provider inbox and outbox in the provider database."""

    def __init__(self, store):
        self.store = store

    def add_inbox(self, message, *, retained_ref=None):
        from datetime import datetime, timezone
        from protocol.setup.messages import canonical_json_text, message_hash_hex

        verify_signed_message(message)
        conn = self.store.conn
        envelope = canonical_json_text(message)
        message_hash = message_hash_hex(message)
        self.store.hook('inbox_before_begin')
        conn.execute('BEGIN IMMEDIATE')
        try:
            existing = conn.execute('SELECT delivery_id, envelope_json FROM inbox WHERE message_type=? AND message_hash=?',
                                    (message['message_type'], message_hash)).fetchone()
            if existing:
                if existing[1] != envelope:
                    raise ValueError('message hash reused with different envelope')
                self.store.hook('inbox_before_commit')
                conn.commit()
                self.store.hook('inbox_after_commit')
                return existing[0]
            ids = conn.execute("SELECT delivery_id FROM inbox WHERE delivery_id LIKE 'api-%'").fetchall()
            delivery_id = 'api-' + str(max((int(row[0][4:]) for row in ids), default=0) + 1)
            conn.execute('INSERT INTO inbox (delivery_id, message_type, sender_pubkey, deal_id, message_hash, '
                         'retained_ref, envelope_json, received_at, acked_at) VALUES (?,?,?,?,?,?,?,?,NULL)',
                         (delivery_id, message['message_type'], message['sender_pubkey'], message['deal_id'],
                          message_hash, retained_ref, envelope, datetime.now(timezone.utc).isoformat()))
            self.store.hook('inbox_after_insert')
            self.store.hook('inbox_before_commit')
            conn.commit()
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise
        self.store.hook('inbox_after_commit')
        return delivery_id

    def fetch(self, message_type):
        rows = self.store.conn.execute('SELECT delivery_id, envelope_json FROM inbox '
                                       'WHERE message_type=? AND acked_at IS NULL ORDER BY rowid',
                                       (message_type,)).fetchall()
        accepted = []
        for delivery_id, envelope in rows:
            message = json.loads(envelope)
            verify_signed_message(message, expected_message_type=message_type)
            accepted.append({**message, 'delivery_id': delivery_id})
        return accepted

    def ack(self, message_type, delivery_id):
        from datetime import datetime, timezone

        conn = self.store.conn
        self.store.hook('ack_before_begin')
        conn.execute('BEGIN IMMEDIATE')
        try:
            row = conn.execute('SELECT acked_at FROM inbox WHERE message_type=? AND delivery_id=?',
                               (message_type, delivery_id)).fetchone()
            if row is None:
                raise ValueError('unknown inbox delivery')
            if row[0] is None:
                conn.execute('UPDATE inbox SET acked_at=? WHERE message_type=? AND delivery_id=?',
                             (datetime.now(timezone.utc).isoformat(), message_type, delivery_id))
            self.store.hook('ack_after_update')
            self.store.hook('ack_before_commit')
            conn.commit()
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise
        self.store.hook('ack_after_commit')

    def post(self, message):
        from datetime import datetime, timezone
        from protocol.setup.messages import canonical_json_text, message_hash_hex

        verify_signed_message(message)
        lease_id = message['deal_id']
        recipient = message.get('client_comms_pubkey')
        if recipient is None:
            claims = [r for r in self.store.records(lease_id)
                      if r['step'] == 'opening_claim' and r['kind'] == 'result']
            if claims:
                recipient = claims[0]['evidence']['sender_pubkey']
        if not recipient:
            raise ValueError('outbox recipient is unavailable')
        envelope = canonical_json_text(message)
        key = (message['message_type'], message_hash_hex(message))
        conn = self.store.conn
        self.store.hook('outbox_before_begin')
        conn.execute('BEGIN IMMEDIATE')
        try:
            row = conn.execute('SELECT envelope_json, recipient_pubkey FROM outbox '
                               'WHERE message_type=? AND message_hash=?', key).fetchone()
            if row:
                if row != (envelope, recipient):
                    raise ValueError('message hash reused with different envelope or recipient')
            else:
                conn.execute('INSERT INTO outbox (deal_id, message_type, recipient_pubkey, message_hash, '
                             'envelope_json, created_at) VALUES (?,?,?,?,?,?)',
                             (lease_id, key[0], recipient, key[1], envelope,
                              datetime.now(timezone.utc).isoformat()))
            self.store.hook('outbox_after_insert')
            self.store.hook('outbox_before_commit')
            conn.commit()
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise
        self.store.hook('outbox_after_commit')

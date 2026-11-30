"""Customer-owned SQLite state and append-only action journal."""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import sqlite3
from pathlib import Path


class StoreError(RuntimeError):
    pass


def wal_fixed(version):
    """SQLite releases with the WAL-reset fix, including upstream backports."""
    version = tuple(version)
    return (version >= (3, 51, 3) or (3, 50, 7) <= version < (3, 51, 0)
            or (3, 44, 6) <= version < (3, 45, 0))


def configure_connection(db, *, journal_mode='delete', sqlite_version=None):
    mode = journal_mode.lower()
    fixed = wal_fixed(sqlite_version or sqlite3.sqlite_version_info)
    existing_mode = db.execute('PRAGMA journal_mode').fetchone()[0].lower()
    if (mode == 'wal' or existing_mode == 'wal') and not fixed:
        raise StoreError('WAL requires a SQLite build with the WAL-reset fix')
    if mode not in ('delete', 'truncate', 'wal'):
        raise StoreError('unsupported journal mode')
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('PRAGMA busy_timeout=10000')
    actual = db.execute('PRAGMA journal_mode=' + mode).fetchone()[0].lower()
    db.execute('PRAGMA synchronous=FULL')
    if (actual != mode or db.execute('PRAGMA foreign_keys').fetchone()[0] != 1
            or db.execute('PRAGMA synchronous').fetchone()[0] != 2
            or db.execute('PRAGMA busy_timeout').fetchone()[0] != 10000):
        raise StoreError('SQLite connection settings could not be applied')


_SCHEMA = '''
CREATE TABLE IF NOT EXISTS providers (
  provider_id TEXT PRIMARY KEY, endpoint TEXT NOT NULL, cell_comms_key TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS provider_endpoints (
  message_hash TEXT PRIMARY KEY, provider_id TEXT NOT NULL REFERENCES providers(provider_id),
  endpoint TEXT NOT NULL, cell_comms_key TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS leases (
  lease_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, provider_id TEXT REFERENCES providers(provider_id),
  state TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS lease_aliases (
  deal_id TEXT PRIMARY KEY, lease_id TEXT NOT NULL UNIQUE REFERENCES leases(lease_id)
);
CREATE TABLE IF NOT EXISTS requests (
  message_hash TEXT PRIMARY KEY, lease_id TEXT NOT NULL REFERENCES leases(lease_id),
  envelope BLOB NOT NULL, request_id TEXT, delivery_state TEXT NOT NULL, last_poll TEXT
);
CREATE TABLE IF NOT EXISTS provider_messages (
  message_hash TEXT PRIMARY KEY, lease_id TEXT NOT NULL REFERENCES leases(lease_id),
  message_type TEXT NOT NULL, envelope BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS artifacts (
  lease_id TEXT NOT NULL REFERENCES leases(lease_id), path TEXT NOT NULL,
  sha256 TEXT NOT NULL, kind TEXT NOT NULL, PRIMARY KEY(lease_id, path)
);
CREATE TABLE IF NOT EXISTS chain_observations (
  id INTEGER PRIMARY KEY, lease_id TEXT NOT NULL REFERENCES leases(lease_id),
  observation TEXT NOT NULL, block_number INTEGER NOT NULL, block_hash TEXT NOT NULL,
  finality TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS commands (
  id INTEGER PRIMARY KEY, lease_id TEXT NOT NULL REFERENCES leases(lease_id),
  command TEXT NOT NULL, input_digest TEXT NOT NULL, state TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(lease_id, command, input_digest)
);
CREATE TABLE IF NOT EXISTS actions (
  lease_id TEXT NOT NULL REFERENCES leases(lease_id), sequence INTEGER NOT NULL,
  action_id TEXT NOT NULL, step TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('intent', 'result', 'uncertain', 'resolved', 'blocked')),
  input_digest TEXT NOT NULL, evidence TEXT NOT NULL,
  PRIMARY KEY(lease_id, sequence)
);
CREATE TRIGGER IF NOT EXISTS actions_no_update BEFORE UPDATE ON actions
BEGIN SELECT RAISE(ABORT, 'actions are append-only'); END;
CREATE TRIGGER IF NOT EXISTS actions_no_delete BEFORE DELETE ON actions
BEGIN SELECT RAISE(ABORT, 'actions are append-only'); END;
'''


class CustomerStore:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        self.locks = self.root / 'locks'
        self.locks.mkdir(mode=0o700, exist_ok=True)
        os.chmod(self.locks, 0o700)
        path = self.root / 'customer.sqlite'
        # Set permissions at creation, rather than after SQLite creates the file.
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        os.close(fd)
        os.chmod(path, 0o600)
        self.db = sqlite3.connect(path, timeout=10)
        try:
            configure_connection(self.db)
            self.db.executescript(_SCHEMA)
        except BaseException:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def record_endpoint(self, endpoint, cell_comms_key, *, lease_id=None):
        """Verify and retain endpoint history before using a provider."""
        import hashlib
        from protocol.setup.messages import verify_provider_endpoint
        message_hash = verify_provider_endpoint(endpoint, expected_cell_comms_pubkey=cell_comms_key)
        provider_id = hashlib.sha256(cell_comms_key.encode()).hexdigest()
        encoded = json.dumps(endpoint, sort_keys=True, separators=(',', ':'))
        with self.db:
            self.db.execute('INSERT INTO providers(provider_id,endpoint,cell_comms_key) VALUES(?,?,?) '
                            'ON CONFLICT(provider_id) DO UPDATE SET endpoint=excluded.endpoint, '
                            'cell_comms_key=excluded.cell_comms_key', (provider_id, encoded, cell_comms_key))
            row = self.db.execute('SELECT endpoint FROM provider_endpoints WHERE message_hash=?', (message_hash,)).fetchone()
            if row is not None and row[0] != encoded:
                raise StoreError('endpoint identity already retained with different bytes')
            self.db.execute('INSERT OR IGNORE INTO provider_endpoints VALUES(?,?,?,?)',
                            (message_hash, provider_id, encoded, cell_comms_key))
            if lease_id is not None:
                canonical = self.canonical_lease_id(lease_id)
                row = self.db.execute('SELECT provider_id FROM leases WHERE lease_id=?', (canonical,)).fetchone()
                if row is None:
                    raise StoreError('lease not found')
                if row[0] not in (None, provider_id):
                    raise StoreError('lease is bound to another provider')
                self.db.execute('UPDATE leases SET provider_id=? WHERE lease_id=?', (provider_id, canonical))
        return provider_id

    def record_poll(self, lease_id, request_id, status, response=None):
        from protocol.provider_api import RequestStatus
        if status not in RequestStatus.__args__:
            raise StoreError('invalid provider request status')
        with self.db:
            cursor = self.db.execute('UPDATE requests SET delivery_state=?,last_poll=CURRENT_TIMESTAMP '
                                     'WHERE lease_id=? AND request_id=?',
                                     (status, self.canonical_lease_id(lease_id), request_id))
            if cursor.rowcount != 1:
                raise StoreError('request does not belong to this lease')
        if response is not None:
            self.record_provider_read(lease_id, 'request', request_id, response)

    def record_provider_read(self, lease_id, operation, identity, response):
        """Retain a provider answer before exposing it to a caller."""
        import hashlib
        raw = json.dumps(response, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
        digest = hashlib.sha256(raw).hexdigest()
        self.append(lease_id, action_id='provider-read:' + operation + ':' + identity + ':' + digest,
                    step='provider_observation', kind='result', input_digest=digest,
                    evidence={'operation': operation, 'identity': identity, 'response': response})

    def canonical_lease_id(self, lease_id):
        row = self.db.execute('SELECT lease_id FROM lease_aliases WHERE deal_id=?', (lease_id,)).fetchone()
        return row[0] if row else lease_id

    def bind_deal(self, lease_id, deal_id):
        if not re.fullmatch(r'[0-9a-f]{64}', deal_id):
            raise StoreError('invalid deal id')
        lease_id = self.canonical_lease_id(lease_id)
        with self.db:
            old = self.db.execute('SELECT lease_id FROM lease_aliases WHERE deal_id=?', (deal_id,)).fetchone()
            if old and old[0] == lease_id:
                return
            if self.db.execute('SELECT 1 FROM leases WHERE lease_id=? AND lease_id!=?', (deal_id, lease_id)).fetchone():
                raise StoreError('deal id already belongs to another lease')
            self.db.execute('INSERT INTO lease_aliases(deal_id, lease_id) VALUES(?,?)', (deal_id, lease_id))

    @contextlib.contextmanager
    def lease_lock(self, lease_id):
        if not isinstance(lease_id, str) or not re.fullmatch(r'(?:0x)?[0-9a-f]+', lease_id):
            raise StoreError('invalid lease id')
        lease_id = self.canonical_lease_id(lease_id)
        path = self.locks / (lease_id + '.lock')
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise StoreError('lease already has a writer') from exc
            yield
        finally:
            os.close(fd)

    def create_lease(self, lease_id, run_id, provider_id=None, state='new'):
        with self.db:
            self.db.execute('INSERT INTO leases(lease_id, run_id, provider_id, state) VALUES(?,?,?,?)',
                            (lease_id, run_id, provider_id, state))

    def records(self, lease_id):
        lease_id = self.canonical_lease_id(lease_id)
        rows = self.db.execute('SELECT sequence, action_id, step, kind, input_digest, evidence '
                               'FROM actions WHERE lease_id=? ORDER BY sequence', (lease_id,))
        return [dict(sequence=r[0], action_id=r[1], step=r[2], kind=r[3], input_digest=r[4],
                     evidence=json.loads(r[5])) for r in rows]

    def append(self, lease_id, *, action_id, step, kind, input_digest, evidence):
        lease_id = self.canonical_lease_id(lease_id)
        if kind not in {'intent', 'result', 'uncertain', 'resolved', 'blocked'}:
            raise StoreError('invalid journal kind')
        data = json.dumps(evidence, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
        # IMMEDIATE makes sequence allocation safe even if clients forget the lease lock.
        self.db.execute('BEGIN IMMEDIATE')
        try:
            sequence = self.db.execute('SELECT COALESCE(MAX(sequence),0)+1 FROM actions WHERE lease_id=?',
                                       (lease_id,)).fetchone()[0]
            self.db.execute('INSERT INTO actions VALUES(?,?,?,?,?,?,?)',
                            (lease_id, sequence, action_id, step, kind, input_digest, data))
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise
        return dict(sequence=sequence, action_id=action_id, step=step, kind=kind,
                    input_digest=input_digest, evidence=evidence)

    def lease_status(self, lease_id):
        lease_id = self.canonical_lease_id(lease_id)
        row = self.db.execute('SELECT lease_id, run_id, provider_id, state, created_at, updated_at '
                              'FROM leases WHERE lease_id=?', (lease_id,)).fetchone()
        if row is None:
            raise StoreError('lease not found')
        result = dict(zip(('lease_id', 'run_id', 'provider_id', 'state', 'created_at', 'updated_at'), row))
        alias = self.db.execute('SELECT deal_id FROM lease_aliases WHERE lease_id=?', (lease_id,)).fetchone()
        result['deal_id'] = alias[0] if alias else None
        rows = self.db.execute('SELECT command,input_digest,state,created_at,updated_at FROM commands WHERE lease_id=? ORDER BY id', (lease_id,))
        result['commands'] = [dict(zip(('command','input_digest','state','created_at','updated_at'), row)) for row in rows]
        result['actions'] = self.records(lease_id)
        latest = {}
        for record in result['actions']:
            latest[record['action_id']] = record
        result['unresolved'] = [record for record in latest.values()
                                if record['kind'] in ('intent', 'uncertain', 'blocked')]
        return result

    def leases(self):
        ids = self.db.execute('SELECT lease_id FROM leases ORDER BY created_at DESC, lease_id').fetchall()
        return [self.lease_status(row[0]) for row in ids]

    def resolve(self, lease_id, action_id, *, by, resolution, evidence):
        import base64
        import hashlib
        if not by or resolution not in ('completed', 'not_executed') or not isinstance(evidence, bytes) or not evidence:
            raise StoreError('resolution requires operator, outcome, and evidence')
        if len(evidence) > 1024 * 1024:
            raise StoreError('resolution evidence is too large')
        records = [r for r in self.records(lease_id) if r['action_id'] == action_id]
        if not records or records[-1]['kind'] not in ('intent', 'uncertain', 'blocked'):
            raise StoreError('action is not unresolved')
        original = next((r for r in records if r['kind'] == 'intent'), None)
        if original is None:
            raise StoreError('action has no intent')
        record = self.append(lease_id, action_id=action_id, step=original['step'], kind='resolved',
                             input_digest=original['input_digest'], evidence={
                                 'by': by, 'resolution': resolution,
                                 'sha256': hashlib.sha256(evidence).hexdigest(),
                                 'evidence_base64': base64.b64encode(evidence).decode('ascii')})
        if not self.lease_status(lease_id)['unresolved']:
            with self.db:
                self.db.execute('UPDATE leases SET state=?,updated_at=CURRENT_TIMESTAMP WHERE lease_id=?',
                                ('ready_to_reconcile', self.canonical_lease_id(lease_id)))
        return record

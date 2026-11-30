"""Durable single-writer provider store: slot, retained inputs and lease journal in SQLite."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')


def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def hex32(value):
    """Canonical '0x' + 64 lowercase hex for a 32-byte field.

    Provider-built records (manifest.open.json, notices) write fields such as
    the channel address and deal id without '0x'; actor outputs write '0x'.
    Compare across those sources only through this form.
    """
    if not isinstance(value, str) or not re.fullmatch(r'(?:0x)?[0-9a-fA-F]{64}', value):
        raise ValueError('invalid 32-byte hex field')
    return '0x' + value.removeprefix('0x').lower()


SCHEMA_VERSION = 2


class StoreError(RuntimeError):
    pass


def sync_dir(path):
    """fsync a directory, so a rename or new entry in it is durable."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_json(path, value):
    """Replace ``path`` atomically with canonical JSON and make the rename durable."""
    write_bytes(path, encoded(value) + b'\n')


def write_bytes(path, data):
    """Publish owner-only bytes atomically and make the rename durable."""
    path = Path(path)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.tmp-')
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
        sync_dir(path.parent)
    finally:
        if os.path.exists(name):
            os.unlink(name)


# SQLite's WAL-reset race is fixed in these upstream versions. No vendor builds
# are currently on the reviewed allowlist.
def wal_is_safe(version):
    if isinstance(version, str):
        version = tuple(int(part) for part in version.split('.')[:3])
    version = tuple(version)
    return version >= (3, 51, 3) or (3, 50, 7) <= version < (3, 51, 0) or (3, 44, 6) <= version < (3, 45, 0)


def connect_db(path, journal_mode='truncate', *, version=None):
    import sqlite3
    mode = journal_mode.lower()
    if mode not in ('truncate', 'delete', 'wal'):
        raise StoreError('unsupported SQLite journal mode')
    if mode == 'wal' and not wal_is_safe(version or sqlite3.sqlite_version):
        raise StoreError('SQLite WAL is unsafe on this build')
    conn = sqlite3.connect(str(path), timeout=10, isolation_level=None)
    try:
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('PRAGMA journal_mode=' + mode.upper()).fetchone()
        conn.execute('PRAGMA synchronous=FULL')
        conn.execute('PRAGMA busy_timeout=10000')
        checks = (conn.execute('PRAGMA foreign_keys').fetchone()[0],
                  conn.execute('PRAGMA journal_mode').fetchone()[0].lower(),
                  conn.execute('PRAGMA synchronous').fetchone()[0],
                  conn.execute('PRAGMA busy_timeout').fetchone()[0])
        if checks != (1, mode, 2, 10000):
            raise StoreError('SQLite pragma mismatch: ' + repr(checks))
        return conn
    except BaseException:
        conn.close()
        raise


def sqlite_package_version(runner=None):
    """Read the installed SQLite package version, or state why it is unavailable."""
    import subprocess
    runner = runner or subprocess.run
    try:
        result = runner(['dpkg-query', '-W', '-f=${Version}', 'libsqlite3-0'],
                        capture_output=True, text=True, timeout=3, check=False)
        version = result.stdout.strip()
        if result.returncode == 0 and version:
            return {'package_version': version, 'package_version_reason': 'dpkg-query'}
        return {'package_version': 'unknown', 'package_version_reason': 'dpkg-query failed or returned no version'}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'package_version': 'unknown', 'package_version_reason': type(exc).__name__}


def initialize_db(conn, source_digest=''):
    import sqlite3
    conn.executescript('''
        CREATE TABLE schema_meta (id INTEGER PRIMARY KEY CHECK(id=1), schema_version INTEGER NOT NULL,
            source_digest TEXT NOT NULL, sqlite_version TEXT NOT NULL, package_version TEXT NOT NULL, package_version_reason TEXT NOT NULL,
            intake_paused INTEGER NOT NULL CHECK(intake_paused IN (0,1)));
        CREATE TABLE journal (lease_id TEXT NOT NULL, sequence INTEGER NOT NULL, action_id TEXT NOT NULL,
            step TEXT NOT NULL, kind TEXT NOT NULL, input_digest TEXT NOT NULL,
            record_json TEXT NOT NULL, record_sha256 TEXT NOT NULL, PRIMARY KEY(lease_id, sequence));
        CREATE TABLE retained_inputs (lease_id TEXT NOT NULL, digest TEXT NOT NULL, bytes BLOB NOT NULL,
            PRIMARY KEY(lease_id,digest));
        CREATE TABLE slot (id INTEGER PRIMARY KEY CHECK(id=1), lease_id TEXT NOT NULL);
        CREATE TABLE availability_source (id INTEGER PRIMARY KEY CHECK(id=1), record_json TEXT NOT NULL);
        CREATE TABLE packages (lease_id TEXT PRIMARY KEY, client_pubkey TEXT, request_hash TEXT,
            package_hash TEXT, issued_block INTEGER);
        CREATE TABLE withdrawals (lease_id TEXT PRIMARY KEY, withdrawal_hash TEXT, outcome TEXT, reason TEXT);
        CREATE TABLE admissions (lease_id TEXT PRIMARY KEY, claim_sequence INTEGER NOT NULL, ended_sequence INTEGER);
        CREATE TABLE inbox (delivery_id TEXT PRIMARY KEY, message_type TEXT NOT NULL, sender_pubkey TEXT NOT NULL,
            deal_id TEXT NOT NULL, message_hash TEXT NOT NULL, retained_ref TEXT, envelope_json TEXT NOT NULL,
            received_at TEXT NOT NULL, acked_at TEXT,
            envelope_sha256 TEXT,
            UNIQUE(message_type,message_hash));
        CREATE TABLE api_nonces (keyid TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL,
            PRIMARY KEY(keyid, nonce));
        CREATE TABLE outbox (id INTEGER PRIMARY KEY, deal_id TEXT NOT NULL, message_type TEXT NOT NULL,
            recipient_pubkey TEXT NOT NULL, message_hash TEXT NOT NULL, envelope_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(message_type,message_hash));
    ''')
    conn.execute('INSERT INTO schema_meta VALUES (1, ?, ?, ?, ?, ?, 1)',
                 (SCHEMA_VERSION, source_digest, sqlite3.sqlite_version, 'unknown', 'not queried by library initializer'))


def check_mount(path, mounts_text):
    """Reject unsafe mount options for the filesystem containing path."""
    target = os.path.realpath(path)
    matches = []
    for line in mounts_text.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        mount = fields[1].replace('\\040', ' ').replace('\\011', '\t').replace('\\134', '\\')
        if target == mount or target.startswith(mount.rstrip('/') + '/'):
            matches.append((len(mount), fields[2], set(fields[3].split(','))))
    if not matches:
        raise StoreError('mount for provider database not found')
    _, fs, options = max(matches, key=lambda entry: entry[0])
    if fs != 'ext4' or 'nobarrier' in options or 'barrier=0' in options or 'data=writeback' in options:
        raise StoreError('provider database requires ext4 with barriers and without data=writeback')
    return True


class SqliteStore:
    """SQLite authority, with a lease directory tree under root for actor artifacts.

    Omitting db_path creates or reopens an unguarded local fixture store under
    root. Production callers supply db_path and require the completed fresh-install
    provenance record (``install.json``, written by ``install.py``).
    """
    def __init__(self, root, db_path=None, *, create=False, source_digest='', journal_mode='truncate',
                 require_guard=True, hook=None, initial_intake_paused=None):
        if initial_intake_paused is not None and type(initial_intake_paused) is not bool:
            raise ValueError('initial_intake_paused must be a boolean')
        self.root = Path(root)
        fixture_default = db_path is None
        if fixture_default:
            db_path = self.root / '.sqlite-test-state' / 'provider.sqlite'
            create = not db_path.exists()
            require_guard = False
        self.db_path = Path(db_path)
        self.hook = hook or (lambda _name: None)
        self._journal_views = {}
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        (self.root / 'leases').mkdir(mode=0o700, exist_ok=True)
        self.db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.db_path.parent, 0o700)
        if require_guard:
            # install.py creates slot.lock as a directory, so an older release that
            # takes a file lock at that path cannot open this store.
            if not (self.root / 'slot.lock').is_dir():
                raise StoreError('provider install guard is missing')
            if not self.db_path.is_file():
                raise StoreError('provider database is missing')
            install = self.root / 'install.json'
            if not install.is_file():
                raise StoreError('provider install state is missing')
            try:
                state = json.loads(install.read_text())
            except (OSError, ValueError) as exc:
                raise StoreError('provider install state is invalid') from exc
            if (not isinstance(state, dict) or state.get('schema') != 'provider_install/v1' or
                    not isinstance(state.get('release_identity'), str) or
                    not state.get('release_identity') or
                    not isinstance(state.get('completed_at'), str) or
                    not state.get('completed_at') or
                    not isinstance(state.get('source_digest'), str) or
                    not re.fullmatch(r'[0-9a-f]{64}', state['source_digest'])):
                raise StoreError('provider install state is invalid')
            if state.get('phase') != 'completed':
                raise StoreError('provider install is not completed')
        if not create and not self.db_path.is_file():
            raise StoreError('provider database is missing')
        self._lock = open(self.db_path.parent / 'writer.lock', 'a+b')
        os.chmod(self.db_path.parent / 'writer.lock', 0o600)
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self._lock.close()
            raise StoreError('provider store already has a writer')
        try:
            self.conn = connect_db(self.db_path, journal_mode)
            if create:
                initialize_db(self.conn, source_digest)
                if initial_intake_paused is not None:
                    self.set_intake_paused(initial_intake_paused)
                elif fixture_default:
                    self.set_intake_paused(False)
            meta = self.conn.execute('SELECT schema_version, source_digest FROM schema_meta WHERE id=1').fetchone()
            if meta is None or meta[0] != SCHEMA_VERSION:
                raise StoreError('unsupported provider database schema')
            if require_guard and meta[1] != state.get('source_digest'):
                raise StoreError('provider install source digest mismatch')
            os.chmod(self.db_path, 0o600)
        except BaseException:
            if hasattr(self, 'conn'):
                self.conn.close()
            self._unlock()
            raise

    def _unlock(self):
        if not self._lock.closed:
            fcntl.flock(self._lock, fcntl.LOCK_UN)
            self._lock.close()

    def close(self):
        if hasattr(self, 'conn'):
            self.conn.close()
            del self.conn
        self._unlock()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def lease_dir(self, lease_id):
        if not isinstance(lease_id, str) or not re.fullmatch(r'(?:0x)?[0-9a-f]+', lease_id):
            raise StoreError('invalid lease id')
        path = self.root / 'leases' / lease_id
        path.mkdir(mode=0o700, exist_ok=True)
        return path

    def _sync_dir(self, directory):
        sync_dir(directory)

    def _replace(self, path, value):
        write_json(path, value)

    def intake_paused(self):
        return bool(self.conn.execute('SELECT intake_paused FROM schema_meta WHERE id=1').fetchone()[0])

    def set_intake_paused(self, paused):
        self.conn.execute('UPDATE schema_meta SET intake_paused=? WHERE id=1', (int(bool(paused)),))

    def availability(self):
        row = self.conn.execute('SELECT record_json FROM availability_source WHERE id=1').fetchone()
        return json.loads(row[0]) if row else None

    def set_availability(self, value):
        self.conn.execute('INSERT INTO availability_source VALUES (1,?)', (encoded(value).decode(),))

    def slot(self):
        row = self.conn.execute('SELECT lease_id FROM slot WHERE id=1').fetchone()
        return {'lease_id': row[0]} if row else None

    def reserve(self, lease_id):
        self.lease_dir(lease_id)
        self.conn.execute('BEGIN IMMEDIATE')
        try:
            current = self.slot()
            if current is not None and current['lease_id'] != lease_id:
                self.conn.execute('ROLLBACK')
                return False
            if current is None:
                self.conn.execute('INSERT INTO slot VALUES (1,?)', (lease_id,))
            self.conn.execute('COMMIT')
            return True
        except BaseException:
            self.conn.execute('ROLLBACK')
            raise

    def clear(self, lease_id):
        cursor = self.conn.execute('DELETE FROM slot WHERE id=1 AND lease_id=?', (lease_id,))
        if cursor.rowcount != 1:
            raise StoreError('slot is not held by lease')

    def retain_bytes(self, lease_id, data):
        self.lease_dir(lease_id)
        data = bytes(data)
        ref = hashlib.sha256(data).hexdigest()
        self.conn.execute('INSERT OR IGNORE INTO retained_inputs VALUES (?,?,?)', (lease_id, ref, data))
        if self.read_input(lease_id, ref) != data:
            raise StoreError('retained input does not match digest')
        return ref

    def retain(self, lease_id, value):
        return self.retain_bytes(lease_id, encoded(value))

    def read_input(self, lease_id, ref):
        self.lease_dir(lease_id)
        if not isinstance(ref, str) or not re.fullmatch(r'[0-9a-f]{64}', ref):
            raise StoreError('invalid retained input reference')
        row = self.conn.execute('SELECT bytes FROM retained_inputs WHERE lease_id=? AND digest=?', (lease_id, ref)).fetchone()
        if row is None:
            raise StoreError('retained input missing')
        data = bytes(row[0])
        if hashlib.sha256(data).hexdigest() != ref:
            raise StoreError('retained input does not match digest')
        return data

    def read_input_json(self, lease_id, ref):
        return json.loads(self.read_input(lease_id, ref))

    def materialize_input(self, lease_id, ref):
        data = self.read_input(lease_id, ref)
        directory = self.lease_dir(lease_id) / 'inputs'
        directory.mkdir(mode=0o700, exist_ok=True)
        path = directory / ref
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        except FileExistsError:
            if path.read_bytes() != data:
                raise StoreError('materialized input does not match digest')
        else:
            with os.fdopen(fd, 'wb') as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            self._sync_dir(directory)
        os.chmod(path, 0o400)
        return path

    @staticmethod
    def _decode_record(row, expected_sequence):
        sequence, text, sha = row
        if sequence != expected_sequence or hashlib.sha256(text.encode()).hexdigest() != sha:
            raise StoreError('invalid journal sequence or digest')
        value = json.loads(text)
        if value.get('sequence') != sequence or encoded(value).decode() != text:
            raise StoreError('invalid journal record')
        return value

    def _journal_rows(self, lease_id):
        self.lease_dir(lease_id)
        return self.conn.execute('SELECT sequence, record_json, record_sha256 FROM journal '
                                 'WHERE lease_id=? ORDER BY sequence', (lease_id,))

    def records(self, lease_id):
        return [self._decode_record(row, sequence) for sequence, row in enumerate(self._journal_rows(lease_id), start=1)]

    def journal_snapshot(self):
        """Read every journal row once and validate it against the current database.

        Every call compares the complete current contents of every lease journal
        with the previously validated rows. Only an exactly identical prefix is
        reused; appended or changed rows are validated (digest, contiguous
        sequence, canonical encoding). A change or deletion anywhere is
        detected. The view keeps raw rows and indexes only; returned records are
        decoded and checked again on each request, so callers never share
        cached objects. On any invalid row the cache is dropped.
        """
        grouped = {}
        for lease_id, sequence, text, sha in self.conn.execute(
                'SELECT lease_id, sequence, record_json, record_sha256 FROM journal ORDER BY lease_id, sequence'):
            grouped.setdefault(lease_id, []).append((sequence, text, sha))
        previous, views = self._journal_views, {}
        try:
            for lease_id, rows in grouped.items():
                views[lease_id] = _JournalView.refresh(previous.get(lease_id), rows, self._decode_record)
        except BaseException:
            self._journal_views = {}
            raise
        self._journal_views = views
        return _SqliteSnapshot(self, views)

    def records_for_step(self, lease_id, step):
        return self.journal_snapshot().records_for_step(lease_id, step)

    def unresolved_actor_intents(self, lease_id):
        return self.journal_snapshot().unresolved_actor_intents(lease_id)

    def append(self, lease_id, *, action_id, step, kind, input_digest, evidence):
        if kind not in {'intent', 'result', 'uncertain', 'resolved', 'blocked'}:
            raise StoreError('invalid journal kind')
        self.lease_dir(lease_id)
        self.hook('before_begin')
        self.conn.execute('BEGIN IMMEDIATE')
        try:
            sequence = self.conn.execute('SELECT COALESCE(MAX(sequence),0)+1 FROM journal WHERE lease_id=?', (lease_id,)).fetchone()[0]
            record = {'sequence': sequence, 'action_id': action_id, 'step': step, 'kind': kind,
                      'input_digest': input_digest, 'evidence': evidence}
            text = encoded(record).decode()
            sha = hashlib.sha256(text.encode()).hexdigest()
            self.conn.execute('INSERT INTO journal VALUES (?,?,?,?,?,?,?,?)',
                              (lease_id, sequence, action_id, step, kind, input_digest, text, sha))
            self.hook('after_journal_insert')
            self._project(lease_id, record)
            self.hook('before_commit')
            self.conn.execute('COMMIT')
        except BaseException:
            if self.conn.in_transaction:
                self.conn.execute('ROLLBACK')
            raise
        self.hook('after_commit')
        return record

    def probe_action_count(self, lease_id):
        from .chain import is_probe_lease
        if not is_probe_lease(lease_id):
            raise StoreError('not a probe lease')
        return self.conn.execute("SELECT COUNT(*) FROM journal WHERE lease_id=? AND kind='intent'",
                                 (lease_id,)).fetchone()[0]

    def delete_complete_probe(self, lease_id):
        """Delete one complete reserved probe journal atomically."""
        from .chain import is_probe_lease
        if not is_probe_lease(lease_id):
            raise StoreError('not a probe lease')
        self.conn.execute('BEGIN IMMEDIATE')
        try:
            records = self.records(lease_id)
            completed = {(r['action_id'], r['step'], r['input_digest']) for r in records
                         if r['kind'] == 'result'}
            if any((r['action_id'], r['step'], r['input_digest']) not in completed
                   for r in records if r['kind'] == 'intent'):
                self.conn.execute('ROLLBACK')
                return False
            self.conn.execute('DELETE FROM journal WHERE lease_id=?', (lease_id,))
            self.conn.execute('COMMIT')
            self._journal_views.pop(lease_id, None)
            return True
        except BaseException:
            if self.conn.in_transaction:
                self.conn.execute('ROLLBACK')
            raise

    def _project(self, lease_id, record):
        if record['kind'] != 'result':
            return
        step, evidence, seq = record['step'], record['evidence'], record['sequence']
        if step == 'admission_claim':
            self.conn.execute('INSERT INTO admissions VALUES (?,?,NULL)', (lease_id, seq))
        elif step == 'admission_ended':
            self.conn.execute('UPDATE admissions SET ended_sequence=? WHERE lease_id=?', (seq, lease_id))
        elif step == 'package_withdrawal':
            result = evidence['result']
            self.conn.execute('INSERT INTO withdrawals VALUES (?,?,?,?)',
                              (lease_id, result.get('withdrawal_hash'), result.get('outcome'), result.get('reason')))
        elif step == 'opening_package':
            from protocol.setup.messages import message_hash_hex
            issued = evidence['issued']
            package = issued['package']
            self.conn.execute('INSERT INTO packages VALUES (?,?,?,?,?)',
                              (lease_id, issued.get('expected_client_comms_pubkey'), package.get('opening_request_hash'),
                               message_hash_hex(package), evidence.get('issued_block')))


class _JournalView:
    """Validated raw rows of one lease journal with step and actor-intent indexes."""
    __slots__ = ('rows', 'by_step', 'actor_intents', 'completed')

    def __init__(self):
        self.rows, self.by_step, self.actor_intents, self.completed = [], {}, [], set()

    @classmethod
    def refresh(cls, view, rows, decode):
        if view is not None and rows == view.rows:
            return view
        # Copy on write: a view already handed to a snapshot never changes.
        new = cls()
        start = 0
        if view is not None and rows[:len(view.rows)] == view.rows:
            start = len(view.rows)
            new.by_step, new.actor_intents, new.completed = (
                dict(view.by_step), list(view.actor_intents), set(view.completed))
        for position in range(start, len(rows)):
            record = decode(rows[position], position + 1)
            new.by_step[record['step']] = new.by_step.get(record['step'], []) + [position]
            if record['kind'] == 'intent' and record.get('evidence', {}).get('actor_runner'):
                new.actor_intents.append((position, record['action_id']))
            elif record['kind'] in ('result', 'resolved'):
                new.completed.add(record['action_id'])
        new.rows = rows
        return new


class _SqliteSnapshot:
    def __init__(self, store, views):
        self._store, self._views = store, views

    def _decoded(self, lease_id, positions):
        self._store.lease_dir(lease_id)
        view = self._views.get(lease_id)
        if view is None:
            return []
        return [self._store._decode_record(view.rows[position], position + 1) for position in positions]

    def records_for_step(self, lease_id, step):
        view = self._views.get(lease_id)
        return self._decoded(lease_id, view.by_step.get(step, ()) if view else ())

    def unresolved_actor_intents(self, lease_id):
        view = self._views.get(lease_id)
        positions = [position for position, action_id in view.actor_intents
                     if action_id not in view.completed] if view else ()
        return self._decoded(lease_id, positions)


Store = SqliteStore

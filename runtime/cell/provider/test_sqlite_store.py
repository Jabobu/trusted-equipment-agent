import hashlib
import json
import sqlite3

import pytest

from runtime.cell.provider.store import (SqliteStore, StoreError, check_mount,
                                         connect_db, encoded, wal_is_safe)


@pytest.fixture
def store(tmp_path):
    with SqliteStore(tmp_path / 'store', tmp_path / 'state' / 'provider.sqlite',
                     create=True, require_guard=False) as value:
        yield value


def test_rollback_pragmas_and_wal_versions(store, tmp_path):
    assert [store.conn.execute('PRAGMA ' + key).fetchone()[0] for key in
            ('foreign_keys', 'journal_mode', 'synchronous', 'busy_timeout')] == [1, 'truncate', 2, 10000]
    assert not wal_is_safe('3.37.2')
    assert not wal_is_safe('3.45.1')
    assert wal_is_safe('3.51.3')
    assert wal_is_safe('3.44.6')
    assert wal_is_safe('3.50.7')
    with pytest.raises(StoreError, match='unsafe'):
        connect_db(tmp_path / 'wal.db', 'wal', version='3.45.1')
    conn = connect_db(tmp_path / 'wal.db', 'wal', version='3.51.3')
    conn.close()


def test_mount_safety():
    assert check_mount('/run/provider/state', '/dev/a / ext4 rw,barrier=1,data=ordered 0 0')
    for opts in ('rw,nobarrier', 'rw,barrier=0', 'rw,data=writeback'):
        with pytest.raises(StoreError, match='ext4'):
            check_mount('/run/provider/state', '/dev/a / ext4 ' + opts + ' 0 0')


def test_input_access_and_materialization(store):
    ref = store.retain('ab', {'value': 4})
    expected = b'{"value":4}'
    assert store.read_input('ab', ref) == expected
    assert store.read_input_json('ab', ref) == {'value': 4}
    path = store.materialize_input('ab', ref)
    assert path == store.root / 'leases' / 'ab' / 'inputs' / ref
    assert path.read_bytes() == expected
    assert path.stat().st_mode & 0o777 == 0o400
    path.chmod(0o600)
    path.write_bytes(b'wrong')
    with pytest.raises(StoreError, match='materialized'):
        store.materialize_input('ab', ref)
    store.conn.execute('UPDATE retained_inputs SET bytes=? WHERE digest=?', (b'bad', ref))
    with pytest.raises(StoreError, match='digest'):
        store.read_input('ab', ref)


def test_projection_constraints_are_atomic(store):
    def append(step, evidence):
        return store.append('ab', action_id='a', step=step, kind='result',
                            input_digest='input', evidence=evidence)
    append('admission_claim', {})
    with pytest.raises(sqlite3.IntegrityError):
        append('admission_claim', {})
    assert len(store.records('ab')) == 1
    append('admission_ended', {'reason': 'done'})
    assert store.conn.execute('SELECT claim_sequence, ended_sequence FROM admissions').fetchone() == (1, 2)
    append('package_withdrawal', {'result': {'withdrawal_hash': 'h', 'outcome': 'withdrawn', 'reason': ''}})
    with pytest.raises(sqlite3.IntegrityError):
        append('package_withdrawal', {'result': {'withdrawal_hash': 'h2', 'outcome': 'refused', 'reason': 'admitted'}})
    assert [r['sequence'] for r in store.records('ab')] == [1, 2, 3]
    row = store.conn.execute('SELECT record_json, record_sha256 FROM journal WHERE sequence=1').fetchone()
    assert hashlib.sha256(row[0].encode()).hexdigest() == row[1]


def append_probe(store, action, *, kind='intent'):
    return store.append('00', action_id=action, step=f'actor:probe-{action}', kind=kind,
                        input_digest='digest', evidence={'actor_runner': True, 'nested': {'action': action}})


def test_snapshot_validates_only_rows_added_to_an_identical_prefix(store, monkeypatch):
    for number in range(512):
        append_probe(store, str(number), kind='result')
    store.append('aa', action_id='x', step='admission_claim', kind='result', input_digest='d', evidence={})
    checked = []
    decode = store._decode_record

    def count(row, expected):
        checked.append(expected)
        return decode(row, expected)

    monkeypatch.setattr(store, '_decode_record', count)
    snapshot = store.journal_snapshot()
    assert sorted(checked) == sorted(list(range(1, 513)) + [1])
    checked.clear()
    assert snapshot.unresolved_actor_intents('00') == []
    assert checked == []
    appended = append_probe(store, 'new')
    snapshot = store.journal_snapshot()
    assert checked == [513]
    checked.clear()
    # Selected records are decoded and checked again when returned.
    assert snapshot.records_for_step('00', 'actor:probe-new') == [appended]
    assert snapshot.unresolved_actor_intents('00') == [appended]
    assert checked == [513, 513]
    checked.clear()
    store.journal_snapshot()
    assert checked == []
    # records() keeps its complete validation.
    assert store.records('00')[-1] == appended
    assert checked == list(range(1, 514))


def test_snapshot_detects_an_old_row_changed_with_a_consistent_digest(store):
    first = append_probe(store, 'first')
    for number in range(3):
        append_probe(store, str(number), kind='result')
    assert store.journal_snapshot().unresolved_actor_intents('00') == [first]
    # Mark the old intent completed by rewriting its own row consistently:
    # the tail and maximum sequence are unchanged, the content is not.
    changed = {**first, 'kind': 'result'}
    text = encoded(changed).decode()
    store.conn.execute("UPDATE journal SET record_json=?, record_sha256=?, kind='result' WHERE lease_id='00' AND sequence=1",
                       (text, hashlib.sha256(text.encode()).hexdigest()))
    assert store.journal_snapshot().unresolved_actor_intents('00') == []
    assert store.journal_snapshot().records_for_step('00', first['step']) == [changed]


def test_snapshot_covers_every_lease_and_drops_cache_after_invalid_row(store):
    probe = append_probe(store, 'probe')
    other = store.append('bb', action_id='act', step='actor:open', kind='intent', input_digest='d',
                         evidence={'actor_runner': True})
    snapshot = store.journal_snapshot()
    assert snapshot.unresolved_actor_intents('00') == [probe]
    assert snapshot.unresolved_actor_intents('bb') == [other]
    assert snapshot.unresolved_actor_intents('cc') == []
    store.conn.execute("UPDATE journal SET record_sha256='bad' WHERE lease_id='bb' AND sequence=1")
    with pytest.raises(StoreError, match='invalid journal'):
        store.journal_snapshot()
    assert store._journal_views == {}
    store.conn.execute("UPDATE journal SET record_sha256=? WHERE lease_id='bb' AND sequence=1",
                       (hashlib.sha256(encoded(other)).hexdigest(),))
    assert store.journal_snapshot().unresolved_actor_intents('bb') == [other]


def test_snapshot_rejects_invalid_lease_ids(store):
    with pytest.raises(StoreError, match='invalid lease id'):
        store.journal_snapshot().records_for_step('../x', 'step')


@pytest.mark.parametrize('external', [False, True])
@pytest.mark.parametrize('damage', ['text', 'digest', 'gap', 'reorder', 'noncanonical'])
def test_probe_views_reject_invalid_current_history(store, external, damage):
    first = append_probe(store, 'first')
    second = append_probe(store, 'second')
    append_probe(store, 'third')
    assert store.records_for_step('00', 'actor:probe-first') == [first]
    conn = connect_db(store.db_path) if external else store.conn
    try:
        if damage == 'text':
            conn.execute("UPDATE journal SET record_json='{}' WHERE lease_id='00' AND sequence=2")
        elif damage == 'digest':
            conn.execute("UPDATE journal SET record_sha256='invalid' WHERE lease_id='00' AND sequence=2")
        elif damage == 'gap':
            conn.execute("DELETE FROM journal WHERE lease_id='00' AND sequence=2")
        else:
            text = encoded(first if damage == 'reorder' else second).decode()
            if damage == 'noncanonical':
                text += ' '
            conn.execute("UPDATE journal SET record_json=?, record_sha256=? WHERE lease_id='00' AND sequence=2",
                         (text, hashlib.sha256(text.encode()).hexdigest()))
        with pytest.raises(StoreError, match='invalid journal'):
            store.records_for_step('00', 'actor:probe-first')
        with pytest.raises(StoreError, match='invalid journal'):
            list(store.unresolved_actor_intents('00'))
        with pytest.raises(StoreError, match='invalid journal'):
            store.records('00')
    finally:
        if external:
            conn.close()


def test_probe_views_track_transaction_rollback_and_do_not_expose_cached_records(store):
    first = append_probe(store, 'first')
    assert store.records('00') == [first]
    store.conn.execute('BEGIN')
    try:
        changed = {**first, 'evidence': {'actor_runner': False}}
        encoded_change = encoded(changed).decode()
        store.conn.execute("UPDATE journal SET record_json=?, record_sha256=? WHERE lease_id='00' AND sequence=1",
                           (encoded_change, hashlib.sha256(encoded_change.encode()).hexdigest()))
        assert list(store.unresolved_actor_intents('00')) == []
        assert store.records_for_step('00', first['step']) == [changed]
    finally:
        store.conn.execute('ROLLBACK')
    for read in (lambda: store.records('00'), lambda: store.records_for_step('00', first['step']),
                 lambda: list(store.unresolved_actor_intents('00'))):
        result = read()
        assert result == [first]
        result[0]['evidence']['nested']['action'] = 'changed by caller'
        result.clear()
        assert read() == [first]


def test_probe_views_refresh_when_valid_suffix_is_deleted(store):
    first = append_probe(store, 'first')
    append_probe(store, 'second')
    assert len(store.records('00')) == 2
    store.conn.execute("DELETE FROM journal WHERE lease_id='00' AND sequence=2")
    assert store.records_for_step('00', 'actor:probe-second') == []
    assert list(store.unresolved_actor_intents('00')) == [first]


def test_start_requires_guard_and_completed_matching_install(tmp_path):
    root, db = tmp_path / 'provider' / 'store', tmp_path / 'provider' / 'state' / 'provider.sqlite'
    source = 'ab' * 32
    with SqliteStore(root, db, create=True, source_digest=source, require_guard=False):
        pass
    with pytest.raises(StoreError, match='guard'):
        SqliteStore(root, db)
    (root / 'slot.lock').mkdir()
    with pytest.raises(StoreError, match='install state is missing'):
        SqliteStore(root, db)
    install = root / 'install.json'
    record = {'schema': 'provider_install/v1', 'phase': 'started', 'release_identity': '/release',
              'source_digest': source, 'completed_at': '2026-11-19T00:00:00+00:00'}
    install.write_text(json.dumps(record))
    with pytest.raises(StoreError, match='not completed'):
        SqliteStore(root, db)
    for key, value in (('schema', 'provider_migration/v1'), ('release_identity', ''),
                       ('completed_at', ''), ('source_digest', 'not-hex')):
        install.write_text(json.dumps(dict(record, phase='completed', **{key: value})))
        with pytest.raises(StoreError, match='install state is invalid'):
            SqliteStore(root, db)
    install.write_text(json.dumps(dict(record, phase='completed', source_digest='cd' * 32)))
    with pytest.raises(StoreError, match='digest'):
        SqliteStore(root, db)
    # A migration control directory is not provenance: only install.json opens the store.
    install.unlink()
    control = tmp_path / 'provider' / 'migration' / '001'
    control.mkdir(parents=True)
    (control / 'state.json').write_text(json.dumps({'phase': 'completed', 'source_digest': source}))
    with pytest.raises(StoreError, match='install state is missing'):
        SqliteStore(root, db)
    install.write_text(json.dumps(dict(record, phase='completed')))
    with SqliteStore(root, db) as store:
        assert store.intake_paused()
        store.set_intake_paused(False)
        assert not store.intake_paused()


@pytest.mark.parametrize('pragma,bad_value', [
    ('foreign_keys', 0), ('journal_mode', 'delete'), ('synchronous', 1), ('busy_timeout', 1),
])
def test_pragma_mismatch_refuses_connection(monkeypatch, tmp_path, pragma, bad_value):
    real_connect = sqlite3.connect

    class BadCursor:
        def fetchone(self):
            return (bad_value,)

    class BadReadback:
        def __init__(self, connection):
            self.connection = connection

        def execute(self, statement):
            if statement == 'PRAGMA ' + pragma:
                return BadCursor()
            return self.connection.execute(statement)

        def close(self):
            self.connection.close()

    monkeypatch.setattr(sqlite3, 'connect', lambda *a, **kw: BadReadback(real_connect(*a, **kw)))
    with pytest.raises(StoreError, match='pragma mismatch'):
        connect_db(tmp_path / 'bad.db')


@pytest.mark.parametrize('point,committed', [
    ('before_begin', False), ('after_journal_insert', False),
    ('before_commit', False), ('after_commit', True),
])
def test_injected_append_failure_leaves_atomic_state(tmp_path, point, committed):
    root, db = tmp_path / 'store', tmp_path / 'state' / 'provider.sqlite'

    def fail(name):
        if name == point:
            raise OSError('injected storage failure')

    with SqliteStore(root, db, create=True, require_guard=False, hook=fail) as store:
        with pytest.raises(OSError, match='injected'):
            store.append('ab', action_id='claim', step='admission_claim', kind='result',
                         input_digest='digest', evidence={})
    with SqliteStore(root, db, require_guard=False) as store:
        records = store.records('ab')
        projection = store.conn.execute('SELECT lease_id, claim_sequence FROM admissions').fetchall()
        if committed:
            assert len(records) == 1 and records[0]['step'] == 'admission_claim'
            assert projection == [('ab', 1)]
        else:
            assert records == [] and projection == []


def test_sqlite_package_version_query_is_injectable():
    from types import SimpleNamespace
    from runtime.cell.provider.store import sqlite_package_version
    calls = []

    def runner(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=0, stdout='3.37.2-2ubuntu0.8\n')

    assert sqlite_package_version(runner) == {
        'package_version': '3.37.2-2ubuntu0.8', 'package_version_reason': 'dpkg-query'}
    assert calls[0][0] == ['dpkg-query', '-W', '-f=${Version}', 'libsqlite3-0']
    assert sqlite_package_version(lambda *args, **kwargs: SimpleNamespace(returncode=1, stdout=''))['package_version'] == 'unknown'


def test_fixture_default_reopen_preserves_pause(tmp_path):
    from runtime.cell.provider.store import Store
    with Store(tmp_path) as store:
        assert not store.intake_paused()
        store.set_intake_paused(True)
    with Store(tmp_path) as store:
        assert store.intake_paused()


def test_explicit_database_defaults_to_paused(tmp_path):
    with SqliteStore(tmp_path / 'store', tmp_path / 'state' / 'provider.sqlite',
                     create=True, require_guard=False) as store:
        assert store.intake_paused()


def test_snapshot_taken_earlier_is_not_changed_by_a_later_refresh(store):
    intent = append_probe(store, 'pending')
    earlier = store.journal_snapshot()
    assert earlier.unresolved_actor_intents('00') == [intent]
    store.conn.execute('BEGIN')
    try:
        store.conn.execute('INSERT INTO journal VALUES (?,?,?,?,?,?,?,?)', (
            '00', 2, 'pending', 'actor:probe-pending', 'result', 'digest',
            encoded({'sequence': 2, 'action_id': 'pending', 'step': 'actor:probe-pending', 'kind': 'result',
                     'input_digest': 'digest', 'evidence': {}}).decode(),
            hashlib.sha256(encoded({'sequence': 2, 'action_id': 'pending', 'step': 'actor:probe-pending',
                                    'kind': 'result', 'input_digest': 'digest', 'evidence': {}})).hexdigest()))
        later = store.journal_snapshot()
        assert later.unresolved_actor_intents('00') == []
        assert len(later.records_for_step('00', 'actor:probe-pending')) == 2
    finally:
        store.conn.execute('ROLLBACK')
    # The earlier snapshot still shows exactly what it saw.
    assert earlier.unresolved_actor_intents('00') == [intent]
    assert earlier.records_for_step('00', 'actor:probe-pending') == [intent]
    assert store.journal_snapshot().unresolved_actor_intents('00') == [intent]

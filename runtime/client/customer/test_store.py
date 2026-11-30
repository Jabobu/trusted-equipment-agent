import os
import sqlite3

import pytest

from .store import CustomerStore, StoreError, configure_connection, wal_fixed


def test_connection_and_action_journal(tmp_path):
    with CustomerStore(tmp_path) as store:
        assert os.stat(tmp_path).st_mode & 0o777 == 0o700
        assert os.stat(tmp_path / 'customer.sqlite').st_mode & 0o777 == 0o600
        assert store.db.execute('pragma journal_mode').fetchone()[0] == 'delete'
        assert store.db.execute('pragma synchronous').fetchone()[0] == 2
        assert store.db.execute('pragma foreign_keys').fetchone()[0] == 1
        assert store.db.execute('pragma busy_timeout').fetchone()[0] == 10000
        store.create_lease('ab', 'run')
        intent = store.append('ab', action_id='id', step='x', kind='intent', input_digest='d', evidence={'bytes':'abc'})
        assert intent['sequence'] == 1
        with pytest.raises(sqlite3.IntegrityError):
            store.db.execute('delete from actions')
        store.db.rollback()
    with CustomerStore(tmp_path) as store:
        assert store.records('ab') == [intent]


@pytest.mark.parametrize('version,fixed', [((3,44,5),False),((3,44,6),True),((3,45,1),False),((3,50,7),True),((3,51,2),False),((3,51,3),True)])
def test_wal_version_gate(version, fixed):
    assert wal_fixed(version) is fixed
    if not fixed:
        with sqlite3.connect(':memory:') as db, pytest.raises(StoreError, match='WAL-reset'):
            configure_connection(db, journal_mode='wal', sqlite_version=version)


def test_lease_lock_excludes_other_writers(tmp_path):
    with CustomerStore(tmp_path) as first, CustomerStore(tmp_path) as second:
        with first.lease_lock('ab'):
            with pytest.raises(StoreError, match='already has a writer'):
                with second.lease_lock('ab'):
                    pass
            with second.lease_lock('cd'):
                pass
        with second.lease_lock('ab'):
            pass


def test_operator_resolution_requires_evidence_and_preserves_it(tmp_path):
    with CustomerStore(tmp_path) as store:
        store.create_lease('ab', 'run')
        store.append('ab', action_id='id', step='work', kind='intent', input_digest='digest', evidence={})
        store.append('ab', action_id='id', step='work', kind='blocked', input_digest='digest', evidence={'reason':'unknown'})
        assert store.lease_status('ab')['unresolved'][0]['kind'] == 'blocked'
        with pytest.raises(StoreError):
            store.resolve('ab', 'id', by='operator', resolution='completed', evidence=b'')
        store.resolve('ab', 'id', by='operator', resolution='completed', evidence=b'proof')
        assert store.lease_status('ab')['unresolved'] == []
        assert store.lease_status('ab')['state'] == 'ready_to_reconcile'
        assert store.records('ab')[-1]['evidence']['evidence_base64'] == 'cHJvb2Y='
        with pytest.raises(StoreError):
            store.resolve('ab', 'id', by='operator', resolution='completed', evidence=b'proof')


def test_provider_endpoint_rotation_keeps_verified_history(tmp_path):
    from datetime import datetime, timedelta, timezone
    from protocol.setup.messages import make_unsigned_message, sign_message
    from protocol.setup.signing import private_key_to_public_key_hex
    now = datetime.now(timezone.utc)
    private = '01' * 32
    public = private_key_to_public_key_hex(private)
    def make(pin):
        return sign_message(make_unsigned_message('ProviderEndpoint', run_id='registration', deal_id='00'*32,
            sender_pubkey=public, api_url='https://example.test:9444',
            tls_certificate_pem='-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n',
            tls_spki_sha256=pin*32, valid_from=(now-timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ'),
            valid_until=(now+timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ'),
            cell_address='11'*32, registry_address='22'*32), private)
    with CustomerStore(tmp_path) as store:
        store.create_lease('ab','run')
        store.record_endpoint(make('aa'), public, lease_id='ab')
        store.record_endpoint(make('bb'), public, lease_id='ab')
        assert store.db.execute('SELECT count(*) FROM provider_endpoints').fetchone()[0] == 2
        assert store.db.execute('SELECT count(*) FROM providers').fetchone()[0] == 1
        assert store.lease_status('ab')['provider_id'] is not None
        with pytest.raises(ValueError):
            store.record_endpoint({**make('aa'), 'tls_spki_sha256':'ff'*32}, public, lease_id='ab')
        assert store.db.execute('SELECT count(*) FROM provider_endpoints').fetchone()[0] == 2


def test_existing_wal_database_is_refused_before_changing_mode_on_unfixed_build(tmp_path):
    import sqlite3
    from .store import configure_connection, StoreError
    connection = sqlite3.connect(tmp_path / 'wal.sqlite')
    try:
        assert connection.execute('PRAGMA journal_mode=WAL').fetchone()[0] == 'wal'
        with pytest.raises(StoreError, match='WAL requires'):
            configure_connection(connection, sqlite_version=(3, 45, 1))
        assert connection.execute('PRAGMA journal_mode').fetchone()[0] == 'wal'
    finally:
        connection.close()

"""Process-kill evidence for committed and interrupted SQLite appends."""
import os
import random
import select
import signal
import sqlite3
import time

import pytest

from runtime.cell.provider.store import SqliteStore


def _kill_append(root, db, lease, point=None, delay=0, step='admission_claim'):
    ready_r, ready_w = os.pipe()
    go_r, go_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(ready_r)
            os.close(go_w)

            def hook(name):
                if name == point:
                    os.write(ready_w, b'X')
                    signal.pause()

            with SqliteStore(root, db, require_guard=False, hook=hook) as store:
                os.write(ready_w, b'R')
                os.read(go_r, 1)
                evidence = {'result': {'withdrawal_hash': lease, 'outcome': 'withdrawn'}} if step == 'package_withdrawal' else {}
                store.append(lease, action_id=lease, step=step, kind='result',
                             input_digest='d', evidence=evidence)
                os.write(ready_w, b'A')
                signal.pause()
        except BaseException:
            os.write(ready_w, b'E')
        finally:
            os._exit(0)
    os.close(ready_w)
    os.close(go_r)
    try:
        assert select.select([ready_r], [], [], 10)[0], 'child did not become ready'
        assert os.read(ready_r, 1) == b'R'
        os.write(go_w, b'G')
        if point is not None:
            assert select.select([ready_r], [], [], 10)[0], 'child did not reach boundary'
            marker = os.read(ready_r, 1)
            assert marker == (b'A' if point == 'after_ack' else b'X')
            acknowledged = marker == b'A'
        else:
            time.sleep(delay)
            ready = select.select([ready_r], [], [], 0)[0]
            marker = os.read(ready_r, 1) if ready else None
            assert marker in (None, b'A'), 'child failed before it could be killed'
            acknowledged = marker == b'A'
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        pid = None
        return acknowledged
    finally:
        if pid is not None:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.close(ready_r)
        os.close(go_w)


@pytest.mark.parametrize(('point', 'present'), [
    ('before_begin', False), ('after_journal_insert', False), ('before_commit', False),
    ('after_commit', True), ('after_ack', True),
])
def test_append_survives_deterministic_kill_boundaries(tmp_path, point, present):
    root, db = tmp_path / 'store', tmp_path / 'state' / 'provider.sqlite'
    with SqliteStore(root, db, create=True, require_guard=False):
        pass
    _kill_append(root, db, 'a', point)
    with SqliteStore(root, db, require_guard=False) as store:
        records = store.records('a')
        assert bool(records) is present
        assert bool(store.conn.execute('SELECT * FROM admissions').fetchall()) is present


def test_random_kills_preserve_acknowledged_atomic_appends(tmp_path):
    from types import SimpleNamespace
    import json
    from protocol.setup.messages import message_hash_hex, sign_message, verify_signed_message
    from protocol.setup.signing import private_key_to_public_key_hex
    from protocol.opening.test_coordinator_auth import _materials
    from protocol.opening.test_open_flow import COMMS_CELL_KEY, COMMS_CLIENT_KEY
    from runtime.cell.provider.setup_messages import SetupMessageStore
    from runtime.cell.provider.store import connect_db

    count = int(os.environ.get('PROVIDER_RANDOM_KILLS', '500'))
    assert count >= 500
    root, db = tmp_path / 'store', tmp_path / 'state' / 'provider.sqlite'
    with SqliteStore(root, db, create=True, require_guard=False):
        pass
    _, package, authorization, _, _ = _materials()
    recipient = private_key_to_public_key_hex(COMMS_CLIENT_KEY)
    rng = random.Random(7331)
    acknowledged_journal, acknowledged_inbox = set(), set()
    acknowledged_ack, acknowledged_outbox = set(), set()
    inbox_candidates, outbox_candidates = set(), set()
    operations = ('journal', 'inbox', 'ack', 'outbox')
    for i in range(count):
        operation = operations[i % len(operations)]
        delay = rng.uniform(0, 0.004)
        if operation == 'journal':
            lease = format(i + 1, 'x')
            step = ('admission_claim', 'package_withdrawal', 'observation')[(i // 4) % 3]
            if _kill_append(root, db, lease, delay=delay, step=step):
                acknowledged_journal.add((lease, step))
        elif operation == 'outbox':
            message = sign_message({**package, 'run_id': 'random-outbox-%d' % i}, COMMS_CELL_KEY)
            key = message_hash_hex(message)
            outbox_candidates.add(key)
            if _inbox_kill(db, operation, message, recipient, delay=delay):
                acknowledged_outbox.add(key)
        else:
            message = sign_message({**authorization, 'run_id': 'random-%s-%d' % (operation, i)}, COMMS_CLIENT_KEY)
            key = message_hash_hex(message)
            inbox_candidates.add(key)
            delivery_id = None
            if operation == 'ack':
                conn = connect_db(db)
                try:
                    inbox = SetupMessageStore(SimpleNamespace(conn=conn, hook=lambda name: None))
                    delivery_id = inbox.add_inbox(message)
                finally:
                    conn.close()
                acknowledged_inbox.add(key)
            if _inbox_kill(db, operation, message, recipient, delay=delay, delivery_id=delivery_id):
                if operation == 'ack':
                    acknowledged_ack.add(key)
                else:
                    acknowledged_inbox.add(key)
    with sqlite3.connect(db) as conn:
        rows = conn.execute('SELECT lease_id, sequence, step FROM journal').fetchall()
        claims = conn.execute('SELECT lease_id, claim_sequence FROM admissions').fetchall()
        withdrawals = conn.execute('SELECT lease_id FROM withdrawals').fetchall()
        assert acknowledged_journal <= {(lease, step) for lease, _, step in rows}
        for lease in {row[0] for row in rows}:
            sequences = sorted(sequence for row_lease, sequence, _ in rows if row_lease == lease)
            assert sequences == list(range(1, len(sequences) + 1))
        assert {(lease, sequence) for lease, sequence, step in rows if step == 'admission_claim'} == set(claims)
        assert {(lease,) for lease, _, step in rows if step == 'package_withdrawal'} == set(withdrawals)
        inbox = conn.execute('SELECT message_hash, acked_at, envelope_json FROM inbox').fetchall()
        stored_inbox = {key for key, _, _ in inbox}
        assert acknowledged_inbox <= stored_inbox <= inbox_candidates
        assert acknowledged_ack <= {key for key, acked_at, _ in inbox if acked_at is not None}
        outbox_rows = conn.execute('SELECT message_hash, envelope_json FROM outbox').fetchall()
        outbox = {key for key, _ in outbox_rows}
        assert acknowledged_outbox <= outbox <= outbox_candidates
        for key, envelope in [(key, envelope) for key, _, envelope in inbox] + outbox_rows:
            message = json.loads(envelope)
            assert message_hash_hex(message) == key
            verify_signed_message(message)
        assert conn.execute('PRAGMA integrity_check').fetchone() == ('ok',)


def _inbox_kill(db, operation, message, recipient, point=None, delay=0, delivery_id='api-1'):
    """Use an API-style independent connection; kill at the requested boundary."""
    from types import SimpleNamespace
    from runtime.cell.provider.setup_messages import SetupMessageStore
    from runtime.cell.provider.store import connect_db

    ready_r, ready_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(ready_r)
            conn = connect_db(db)
            def hook(name):
                if name == point:
                    os.write(ready_w, b'X')
                    signal.pause()
            store = SimpleNamespace(conn=conn, hook=hook,
                                    records=lambda lease: [{'step': 'opening_claim', 'kind': 'result',
                                                            'evidence': {'sender_pubkey': recipient}}])
            inbox = SetupMessageStore(store)
            os.write(ready_w, b'R')
            if operation == 'inbox':
                inbox.add_inbox(message)
            elif operation == 'ack':
                inbox.ack(message['message_type'], delivery_id)
            else:
                inbox.post(message)
            os.write(ready_w, b'A')
            signal.pause()
        except BaseException:
            os.write(ready_w, b'E')
        finally:
            os._exit(0)
    os.close(ready_w)
    try:
        assert select.select([ready_r], [], [], 10)[0], 'inbox child did not become ready'
        assert os.read(ready_r, 1) == b'R'
        if point is not None:
            assert select.select([ready_r], [], [], 10)[0], 'inbox child did not reach boundary'
            marker = os.read(ready_r, 1)
            assert marker == (b'A' if point == 'after_ack' else b'X')
            acknowledged = marker == b'A'
        else:
            time.sleep(delay)
            ready = select.select([ready_r], [], [], 0)[0]
            marker = os.read(ready_r, 1) if ready else None
            assert marker in (None, b'A'), 'child failed before it could be killed'
            acknowledged = marker == b'A'
        return acknowledged
    finally:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        os.close(ready_r)


@pytest.mark.parametrize('operation', ['inbox', 'ack', 'outbox'])
@pytest.mark.parametrize('boundary,committed', [
    ('before_begin', False), ('after_insert', False), ('before_commit', False),
    ('after_commit', True), ('after_ack', True),
])
def test_inbox_transactions_survive_kill_boundaries(tmp_path, operation, boundary, committed):
    from protocol.opening.test_coordinator_auth import _materials
    from protocol.opening.test_open_flow import COMMS_CLIENT_KEY
    from protocol.setup.signing import private_key_to_public_key_hex
    from runtime.cell.provider.setup_messages import SetupMessageStore
    root, db = tmp_path / 'store', tmp_path / 'state' / 'provider.sqlite'
    _, package, authorization, _, _ = _materials()
    message = package if operation == 'outbox' else authorization
    recipient = private_key_to_public_key_hex(COMMS_CLIENT_KEY)
    with SqliteStore(root, db, create=True, require_guard=False) as store:
        if operation == 'ack':
            assert SetupMessageStore(store).add_inbox(message) == 'api-1'
    hook = ('ack_after_update' if operation == 'ack' and boundary == 'after_insert'
            else operation + '_' + boundary if boundary != 'after_ack' else boundary)
    _inbox_kill(db, operation, message, recipient, hook)
    with sqlite3.connect(db) as conn:
        if operation == 'inbox':
            assert bool(conn.execute('SELECT 1 FROM inbox').fetchall()) is committed
        elif operation == 'ack':
            row = conn.execute('SELECT acked_at FROM inbox').fetchone()
            assert row is not None
            assert (row[0] is not None) is committed
        else:
            assert bool(conn.execute('SELECT 1 FROM outbox').fetchall()) is committed
        assert conn.execute('PRAGMA integrity_check').fetchone() == ('ok',)


def test_concurrent_api_inbox_commit_and_manager_append(tmp_path):
    from types import SimpleNamespace
    from protocol.opening.test_coordinator_auth import _materials
    from runtime.cell.provider.setup_messages import SetupMessageStore
    from runtime.cell.provider.store import connect_db
    root, db = tmp_path / 'store', tmp_path / 'state' / 'provider.sqlite'
    _, _, authorization, _, _ = _materials()
    with SqliteStore(root, db, create=True, require_guard=False) as store:
        ready_r, ready_w = os.pipe()
        resume_r, resume_w = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(ready_r)
                os.close(resume_w)
                conn = connect_db(db)
                def hook(name):
                    if name == 'inbox_after_insert':
                        os.write(ready_w, b'R')
                        os.read(resume_r, 1)
                inbox = SetupMessageStore(SimpleNamespace(conn=conn, hook=hook))
                inbox.add_inbox(authorization)
                os.write(ready_w, b'A')
            finally:
                os._exit(0)
        os.close(ready_w)
        os.close(resume_r)
        try:
            assert select.select([ready_r], [], [], 10)[0]
            assert os.read(ready_r, 1) == b'R'
            # Release the API writer from another process while append waits.
            release_pid = os.fork()
            if release_pid == 0:
                time.sleep(.1)
                os.write(resume_w, b'G')
                os._exit(0)
            store.append('aa', action_id='a', step='admission_claim', kind='result',
                         input_digest='d', evidence={})
            assert select.select([ready_r], [], [], 10)[0]
            assert os.read(ready_r, 1) == b'A'
            assert os.waitpid(release_pid, 0)[1] == 0
            assert os.waitpid(pid, 0)[1] == 0
            pid = None
            assert len(store.records('aa')) == 1
            assert len(store.conn.execute('SELECT * FROM admissions').fetchall()) == 1
            assert len(store.conn.execute('SELECT * FROM inbox').fetchall()) == 1
        finally:
            if pid is not None:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            os.close(ready_r)
            os.close(resume_w)

"""Crash durability of committed and interrupted action transactions."""
import os
import signal

from .store import CustomerStore


def test_action_transactions_survive_500_kills(tmp_path):
    with CustomerStore(tmp_path) as store:
        store.create_lease('ab', 'run')
    committed = []
    for index in range(500):
        action = 'action-' + str(index)
        boundary = index % 3  # before write, after insert, after commit
        child = os.fork()
        if child == 0:
            db = CustomerStore(tmp_path)
            if boundary:
                db.db.execute('BEGIN IMMEDIATE')
                seq = db.db.execute('SELECT COALESCE(MAX(sequence),0)+1 FROM actions WHERE lease_id=?', ('ab',)).fetchone()[0]
                db.db.execute('INSERT INTO actions VALUES(?,?,?,?,?,?,?)', ('ab',seq,action,'test','intent','digest','{}'))
                if boundary == 2:
                    db.db.commit()
            os.kill(os.getpid(), signal.SIGKILL)
            os._exit(1)
        _, status = os.waitpid(child, 0)
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
        if boundary == 2:
            committed.append(action)
        with CustomerStore(tmp_path) as store:
            assert [r['action_id'] for r in store.records('ab')] == committed

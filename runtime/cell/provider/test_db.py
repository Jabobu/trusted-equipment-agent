import sqlite3

import pytest

from .db import backup_database
from .store import SqliteStore


def test_online_backup_includes_committed_rows_and_refuses_overwrite(tmp_path):
    root = tmp_path / 'store'
    db = tmp_path / 'state/provider.sqlite'
    store = SqliteStore(root, db, create=True, require_guard=False)
    store.append('abc', action_id='a', step='step', kind='result', input_digest='d', evidence={})
    output = tmp_path / 'backup.sqlite'
    backup_database(db, output)
    with sqlite3.connect(output) as copy:
        assert copy.execute('select lease_id, sequence from journal').fetchall() == [('abc', 1)]
        assert copy.execute('pragma integrity_check').fetchall() == [('ok',)]
    with pytest.raises(FileExistsError):
        backup_database(db, output)
    store.close()

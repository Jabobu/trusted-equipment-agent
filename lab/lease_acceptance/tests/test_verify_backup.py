from pathlib import Path
import sqlite3

import pytest

from lab.lease_acceptance.verify_backup import check_database, inventory
from runtime.cell.provider.store import initialize_db, StoreError


def test_inventory_tracks_contents_and_modes_and_refuses_symlinks(tmp_path):
    path = tmp_path / 'file'
    path.write_bytes(b'first')
    original = inventory(tmp_path)
    path.write_bytes(b'other')
    assert inventory(tmp_path) != original
    path.write_bytes(b'first')
    path.chmod(0o400)
    assert inventory(tmp_path) != original
    (tmp_path / 'link').symlink_to(path)
    with pytest.raises(ValueError, match='unsupported entry'):
        inventory(tmp_path)


def test_checks_journal_and_rejects_hot_journal(tmp_path):
    db = tmp_path / 'provider.sqlite'
    conn = sqlite3.connect(db)
    initialize_db(conn, 'source')
    record = {'sequence': 1, 'action_id': 'a', 'step': 'x', 'kind': 'intent',
              'input_digest': 'x', 'evidence': {}}
    from runtime.cell.provider.store import encoded
    import hashlib
    text = encoded(record).decode()
    conn.execute('INSERT INTO journal VALUES (?,?,?,?,?,?,?,?)',
                 ('a', 1, 'a', 'x', 'intent', 'x', text, hashlib.sha256(text.encode()).hexdigest()))
    conn.commit()
    conn.close()
    check_database(db)
    sidecar = tmp_path / 'provider.sqlite-journal'
    sidecar.write_bytes(b'hot')
    with pytest.raises(ValueError, match='sidecar'):
        check_database(db)
    sidecar.unlink()
    conn = sqlite3.connect(db)
    conn.execute("UPDATE journal SET record_sha256='wrong'")
    conn.commit()
    conn.close()
    with pytest.raises(StoreError, match='digest'):
        check_database(db)


def test_cli_verifies_scratch_against_external_manifest(tmp_path, capsys):
    from lab.lease_acceptance.verify_backup import main
    import shutil

    backup = tmp_path / 'backup'
    backup.mkdir(mode=0o700)
    db = backup / 'provider.sqlite'
    conn = sqlite3.connect(db)
    initialize_db(conn, 'source')
    conn.close()
    assert main(['manifest', '--root', str(backup)]) == 0
    manifest = tmp_path / 'manifest.json'
    manifest.write_text(capsys.readouterr().out)
    scratch = tmp_path / 'scratch'
    shutil.copytree(backup, scratch)
    args = ['verify', '--root', str(scratch), '--manifest', str(manifest),
            '--db', str(scratch / 'provider.sqlite')]
    assert main(args) == 0
    (scratch / 'changed').write_text('changed')
    assert main(args) == 1
    assert 'inventory differs' in capsys.readouterr().err


def test_cli_subprocess_checks_scratch_and_db_boundary(tmp_path):
    import shutil
    import subprocess
    import sys

    backup = tmp_path / 'backup'
    backup.mkdir()
    db = backup / 'provider.sqlite'
    conn = sqlite3.connect(db)
    initialize_db(conn, 'source')
    conn.close()
    command = [sys.executable, '-m', 'lab.lease_acceptance.verify_backup']
    manifest = tmp_path / 'manifest.json'
    capture = subprocess.run(command + ['manifest', '--root', str(backup)],
                             text=True, capture_output=True, check=True)
    manifest.write_text(capture.stdout)
    scratch = tmp_path / 'scratch'
    shutil.copytree(backup, scratch)
    args = command + ['verify', '--root', str(scratch), '--manifest', str(manifest)]
    assert subprocess.run(args + ['--db', str(scratch / 'provider.sqlite')],
                          capture_output=True).returncode == 0
    assert subprocess.run(args + ['--db', str(db)], capture_output=True).returncode != 0
    with (scratch / 'provider.sqlite').open('ab') as out:
        out.write(b'tampered')
    result = subprocess.run(args + ['--db', str(scratch / 'provider.sqlite')],
                            text=True, capture_output=True)
    assert result.returncode != 0
    assert 'inventory differs' in result.stderr


@pytest.mark.parametrize('unreadable', ['', 'subdirectory'])
def test_traversal_permission_error_is_fatal(tmp_path, monkeypatch, capsys, unreadable):
    import errno
    import os
    from lab.lease_acceptance import verify_backup

    root = tmp_path / 'backup'
    root.mkdir()
    subdirectory = root / 'subdirectory'
    subdirectory.mkdir()
    (subdirectory / 'required-state').write_text('must be inventoried')
    denied = root / unreadable
    scandir = os.scandir

    def checked_scandir(path):
        if Path(path) == denied:
            raise PermissionError(errno.EACCES, 'Permission denied', str(path))
        return scandir(path)

    monkeypatch.setattr(os, 'scandir', checked_scandir)
    with pytest.raises(PermissionError, match='Permission denied'):
        inventory(root)
    assert verify_backup.main(['manifest', '--root', str(root)]) == 1
    output = capsys.readouterr()
    assert output.out == ''
    assert 'Permission denied' in output.err

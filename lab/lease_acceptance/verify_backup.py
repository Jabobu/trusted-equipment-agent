"""Read-only inventory and offline checks for a quiescent provider backup."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys

from runtime.cell.provider.store import SqliteStore, StoreError


def _raise_traversal_error(error):
    raise error


def inventory(root):
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError('root must be a real directory')
    result = {'.': {'type': 'directory', 'mode': stat.S_IMODE(root.stat().st_mode)}}
    for directory, names, files in os.walk(root, followlinks=False, onerror=_raise_traversal_error):
        for name in sorted(names + files):
            path = Path(directory) / name
            info = path.lstat()
            relative = path.relative_to(root).as_posix()
            mode = stat.S_IMODE(info.st_mode)
            if stat.S_ISDIR(info.st_mode):
                result[relative] = {'type': 'directory', 'mode': mode}
            elif stat.S_ISREG(info.st_mode):
                h = hashlib.sha256()
                with path.open('rb') as source:
                    for block in iter(lambda: source.read(1024 * 1024), b''):
                        h.update(block)
                result[relative] = {'type': 'file', 'mode': mode,
                                    'size': info.st_size, 'sha256': h.hexdigest()}
            else:
                raise ValueError(f'unsupported entry: {relative}')
    return result


def check_database(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('database must be a regular file')
    for suffix in ('-journal', '-wal', '-shm'):
        sidecar = Path(str(path) + suffix)
        if sidecar.exists() and (suffix != '-journal' or sidecar.stat().st_size):
            raise ValueError(f'database has a nonempty or unexpected sidecar: {suffix}')
    conn = sqlite3.connect(path.resolve().as_uri() + '?mode=ro&immutable=1', uri=True)
    try:
        if conn.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise ValueError('SQLite integrity check failed')
        if conn.execute('PRAGMA foreign_key_check').fetchall():
            raise ValueError('SQLite foreign key check failed')
        last = None
        sequence = 0
        for lease, number, record, digest in conn.execute(
                'SELECT lease_id, sequence, record_json, record_sha256 '
                'FROM journal ORDER BY lease_id, sequence'):
            if lease != last:
                sequence = 0
                last = lease
            sequence += 1
            SqliteStore._decode_record((number, record, digest), sequence)
    finally:
        conn.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['manifest', 'verify'])
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, help='expected manifest for verify')
    parser.add_argument('--db', type=Path, help='provider database inside restored root')
    args = parser.parse_args(argv)
    try:
        data = inventory(args.root)
        if args.action == 'manifest':
            if args.manifest or args.db:
                parser.error('manifest accepts only --root')
            print(json.dumps(data, sort_keys=True, indent=2))
        else:
            if not args.manifest:
                parser.error('verify requires --manifest')
            if args.manifest.resolve().is_relative_to(args.root.resolve()):
                raise ValueError('manifest must be outside root')
            if args.db and not args.db.resolve().is_relative_to(args.root.resolve()):
                raise ValueError('database must be inside root')
            if data != json.loads(args.manifest.read_text()):
                raise ValueError('inventory differs from manifest')
            if args.db:
                check_database(args.db)
                print('inventory, SQLite integrity, foreign keys and provider journals: ok')
            else:
                print('inventory: ok')
    except (OSError, ValueError, sqlite3.Error, StoreError) as exc:
        print(f'verification failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

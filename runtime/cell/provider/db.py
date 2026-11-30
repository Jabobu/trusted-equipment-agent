"""Online backups of the provider database."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sqlite3
import sys


def backup_database(source, destination):
    """Use SQLite's backup API and refuse to overwrite an existing destination."""
    source, destination = Path(source), Path(destination)
    if not source.is_file():
        raise ValueError('provider database does not exist')
    if source.resolve() == destination.resolve():
        raise ValueError('backup destination is the source database')
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    try:
        src = sqlite3.connect(source.resolve().as_uri() + '?mode=ro', uri=True)
        try:
            dst = sqlite3.connect(destination)
            try:
                src.backup(dst)
                if dst.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                    raise ValueError('backup integrity check failed')
                if dst.execute('PRAGMA foreign_key_check').fetchall():
                    raise ValueError('backup foreign key check failed')
            finally:
                dst.close()
        finally:
            src.close()
        fd = os.open(destination, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description='Provider database maintenance')
    subparsers = parser.add_subparsers(dest='command', required=True)
    backup = subparsers.add_parser('backup')
    backup.add_argument('--db', default=os.environ.get('PROVIDER_DB'))
    backup.add_argument('--to', required=True)
    args = parser.parse_args(argv)
    if not args.db:
        parser.error('--db or PROVIDER_DB is required to identify the source database')
    try:
        backup_database(args.db, args.to)
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(f'backup failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

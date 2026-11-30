"""Owner controls for provider API intake."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from .store import connect_db


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    intake = sub.add_parser('intake')
    intake.add_argument('action', choices=('pause', 'resume', 'status'))
    source = intake.add_mutually_exclusive_group()
    source.add_argument('--config', help='provider manager configuration JSON')
    source.add_argument('--db-path', help='provider SQLite database')
    args = parser.parse_args(argv)
    try:
        if args.config:
            db_path = json.loads(Path(args.config).read_text())['db_path']
        else:
            db_path = args.db_path or os.environ.get('PROVIDER_DB')
        if not db_path or not Path(db_path).is_file():
            raise ValueError('an existing --db-path, --config, or PROVIDER_DB is required')
        conn = connect_db(db_path)
        try:
            if args.action != 'status':
                paused = args.action == 'pause'
                conn.execute('UPDATE schema_meta SET intake_paused=? WHERE id=1', (int(paused),))
            row = conn.execute('SELECT intake_paused FROM schema_meta WHERE id=1').fetchone()
            if row is None:
                raise ValueError('provider database has no schema metadata')
            print('paused' if row[0] else 'resumed')
        finally:
            conn.close()
    except (OSError, ValueError, KeyError) as exc:
        print(f'intake: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

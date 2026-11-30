"""Create a fresh, paused provider database for an installed release."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path

from .store import SqliteStore, sync_dir as _sync_dir, write_json


def install(config):
    root, db = Path(config['store_dir']), Path(config['db_path'])
    lock = root / 'slot.lock'
    if any(os.path.lexists(path) for path in (root, db, lock)):
        raise ValueError('provider root, database or slot.lock already exists')
    release = Path(config['release_dir'])
    source_digest = hashlib.sha256((release / '.package' / 'source-manifest.json').read_bytes()).hexdigest()

    # Creating the root and database exclusively also resolves concurrent installs.
    # On failure, leave the incomplete root in place for operator review.
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    _sync_dir(root.parent)
    lock.mkdir(mode=0o700)
    with (lock / 'README').open('x') as stream:
        stream.write('fresh provider installation; see install.json\n')
        stream.flush()
        os.fsync(stream.fileno())
    _sync_dir(lock)
    _sync_dir(root)
    db.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(db, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    _sync_dir(db.parent)
    with SqliteStore(root, db, create=True, source_digest=source_digest, require_guard=False):
        pass
    with db.open('rb') as stream:
        os.fsync(stream.fileno())
    record = {'schema': 'provider_install/v1', 'phase': 'completed',
              'release_identity': str(release), 'source_digest': source_digest,
              'completed_at': datetime.now(timezone.utc).isoformat()}
    write_json(root / 'install.json', record)
    return record


def main(argv=None):
    from .__main__ import validate_config

    parser = argparse.ArgumentParser(description='Install a fresh provider store')
    parser.add_argument('--config', required=True)
    args = parser.parse_args(argv)
    config = validate_config(json.loads(Path(args.config).read_text(encoding='utf-8')))
    print(json.dumps(install(config)))


if __name__ == '__main__':
    main()

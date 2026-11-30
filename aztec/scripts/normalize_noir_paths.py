#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Rewrite the absolute source paths that nargo records in compiled artifacts to neutral relative ones.

Only the debug ``file_map`` paths change; bytecode, ABI, verification keys and hashes do not. Paths under the
checkout's ``aztec`` directory become ``aztec/...``; paths under the nargo dependency cache become ``nargo/...``.
Any other absolute path is refused, so a build in a different folder produces the same artifacts.
"""
import argparse
import json
import os
from pathlib import Path


def normalize(path, root, nargo_home):
    if not path.startswith('/'):
        return path
    nargo_homes = (nargo_home,) if isinstance(nargo_home, (str, os.PathLike)) else tuple(nargo_home)
    for prefix, name in ((str(root), 'aztec'), *((str(h), 'nargo') for h in nargo_homes)):
        if path == prefix or path.startswith(prefix + '/'):
            return name + path[len(prefix):]
    raise ValueError(f'unexpected absolute source path in artifact: {path}')


def rewrite(artifact, root, nargo_home):
    data = json.loads(artifact.read_text())
    changed = False
    for entry in (data.get('file_map') or {}).values():
        new = normalize(entry['path'], root, nargo_home)
        changed |= new != entry['path']
        entry['path'] = new
    if changed:
        tmp = artifact.with_name(artifact.name + '.tmp')
        tmp.write_text(json.dumps(data, separators=(',', ':')))
        os.replace(tmp, artifact)
    return changed


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('target_dir', type=Path)
    ap.add_argument('--root', type=Path, required=True, help='the checkout\'s aztec directory')
    ap.add_argument('--nargo-home', type=Path, default=None)
    a = ap.parse_args()
    root = str(a.root.resolve())
    if a.nargo_home is not None:
        homes = (str(a.nargo_home.resolve()),)
    else:
        default_home = str((Path.home() / 'nargo').resolve())
        env_raw = os.environ.get('NARGO_HOME', '')
        candidates = [default_home]
        if env_raw:
            env_home = str(Path(env_raw).expanduser().resolve())
            if env_home not in candidates:
                candidates.append(env_home)
        homes = tuple(candidates)
    for artifact in sorted(a.target_dir.glob('*.json')):
        rewrite(artifact, root, homes)


if __name__ == '__main__':
    main()

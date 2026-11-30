#!/usr/bin/env python3
"""Build the provider's pinned Python site from hash-checked wheels (workstation).

The provider runs with ``python3 -I -S`` through ``runtime/cell/provider/launch.py``:
only the standard library, the release and this directory are importable, so the
Jetson's system packages (for example its old ``cryptography``) are never used.

Each requirement line is ``name==version --hash=sha256:<hex>``. Exactly one wheel in
the wheelhouse must match each pin's hash. Wheels are unpacked as pip would install
them; this is exact only for wheels without ``.data`` directories, which are refused.
The output is listed file by file in the release's source manifest, so the existing
closed-world audit covers it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import zipfile
from pathlib import Path, PurePosixPath

_LINE = re.compile(r'^([A-Za-z0-9._-]+)==([A-Za-z0-9.+!_-]+)\s+--hash=sha256:([0-9a-f]{64})$')


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def requirements(path: Path) -> list[tuple[str, str, str]]:
    pins = []
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        match = _LINE.match(line)
        if not match:
            raise ValueError(f'unsupported requirement line: {line}')
        pins.append(match.groups())
    if not pins:
        raise ValueError('no pinned requirements')
    return pins


def build(requirements_file: Path, wheelhouse: Path, output: Path) -> dict:
    if output.exists():
        raise ValueError('output already exists')
    pins = requirements(requirements_file)
    by_hash = {}
    for wheel in sorted(wheelhouse.glob('*.whl')):
        if wheel.is_symlink() or not wheel.is_file():
            raise ValueError(f'wheel is not a regular file: {wheel.name}')
        by_hash.setdefault(_sha256(wheel), []).append(wheel)
    output.mkdir(mode=0o755, parents=False)
    installed, seen_paths = [], set()
    for name, version, sha in pins:
        matches = by_hash.get(sha, [])
        if len(matches) != 1:
            raise ValueError(f'{name}=={version}: expected exactly one wheel with the pinned hash, found {len(matches)}')
        wheel = matches[0]
        normalized = re.sub(r'[-_.]+', '_', name).lower()
        if not wheel.name.lower().startswith(f'{normalized}-{version}-'):
            raise ValueError(f'{wheel.name} does not match {name}=={version}')
        with zipfile.ZipFile(wheel) as archive:
            for info in archive.infolist():
                member = PurePosixPath(info.filename)
                if info.filename.endswith('/'):
                    continue
                if member.is_absolute() or '..' in member.parts or not member.parts:
                    raise ValueError(f'{wheel.name}: unsafe path {info.filename}')
                if '.data' in member.parts[0] and member.parts[0].endswith('.data'):
                    raise ValueError(f'{wheel.name}: .data directories are not supported')
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError(f'{wheel.name}: symlink {info.filename}')
                rel = str(member)
                if rel in seen_paths:
                    raise ValueError(f'two wheels install {rel}')
                seen_paths.add(rel)
                target = output / rel
                target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                with archive.open(info) as source, target.open('wb') as sink:
                    sink.write(source.read())
                os.chmod(target, 0o644)
        installed.append({'name': name, 'version': version, 'wheel': wheel.name, 'sha256': sha})
    provenance = {'schema': 'provider_site/v1', 'requirements_sha256': _sha256(requirements_file),
                  'python': 'cp310 (Jetson host python3.10)', 'wheels': installed}
    (output / 'PROVENANCE.json').write_text(json.dumps(provenance, indent=2, sort_keys=True) + '\n')
    os.chmod(output / 'PROVENANCE.json', 0o644)
    return provenance


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--requirements', type=Path, required=True)
    parser.add_argument('--wheelhouse', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        provenance = build(args.requirements, args.wheelhouse, args.output)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1
    print(json.dumps({'status': 'built', 'wheels': len(provenance['wheels'])}))
    return 0


if __name__ == '__main__':
    sys.exit(main())

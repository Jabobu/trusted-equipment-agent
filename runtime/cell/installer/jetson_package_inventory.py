#!/usr/bin/env python3
"""Capture or verify a candidate ARM64 v6 staging inventory; never installs.

A captured inventory is evidence, not independent authorization or an install
transaction. Verify its digest and provenance before using it as an input.

``--source-commit`` optionally records the 40-hex commit the staged source was
taken from as ``source_base_commit``. Without it the key is omitted: candidate
provenance belongs in an external record, outside the hashed content identity.
``verify`` compares file content and, only when both sides carry it, the commit.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys

SCHEMA = 'stage_e_arm64_candidate_inventory/v6'
COMMIT = re.compile(r'[0-9a-f]{40}')

ROOTS = ('source', 'bin', 'noir')
PINS = {
    'bin/docker': 'cc53d3b464e1dc784eeea00608a6efb8a4bf98b7d849fc35305a93842ff05fff',
    'bin/node': 'd0b9f94a9771bba3c30a54f0aee622fa0bee37be684cc1df6da2d3448606d98d',
    'noir/noir-execute': '5a1cb8f8b79a5d1485e848d5720f17828ac5e78b33088a08def1393e4edc8c33',
    'noir/nargo': '563b5cb9eb616feca13e27cf95468d8c81016edc309411853cebafb1935fb43f',
    'source/aztec/node_modules/@aztec-foundation/bb.js/build/arm64-linux/bb': 'd43cdeac2e1506ee751e4428ebec224884108957dfaedcf69170671548b35b97',
    'source/aztec/node_modules/@aztec-foundation/bb.js/build/arm64-linux/nodejs_module.node': '67916658c077bb8a3922f0ec40ba35d4f97908391ac1a876947858d7e9230c16',
    'source/aztec/node_modules/@aztec-foundation/ipc-runtime/build/arm64-linux/ipc_runtime_napi.node': '5ed286976dba62ec69fc8b51dc4a1f6fed70699fac4fef9abcb2679ed321b59a',
    'source/aztec/package.json': 'a6333eac7638be146e20d06d3ffaa26cabc0bce1d6f78c1513a63ffeefc2cef6',
    'source/aztec/yarn.lock': 'bcc718d6a1414c1a10d63d4f0ecfa05cbc99ecd072e1c84e1cc577b44bfcd589',
    'source/aztec/data/vk_whitelist.json': 'c3d527fa4e58a1e25ccfe5c3f1104bbeba80f66588d48fec12e3159cdaef005a',
    'source/aztec/circuit/target/receipt_base_cosig_receipt_only.json': '4a8f0294a4d3e5d1ad460aaa57edc0bbb4d8bbfa1647d5ee6e9b522fdec44691',
}
ELFS = ('bin/docker', 'bin/node', 'noir/noir-execute', 'noir/nargo',
        'source/aztec/node_modules/@aztec-foundation/bb.js/build/arm64-linux/bb',
        'source/aztec/node_modules/@aztec-foundation/bb.js/build/arm64-linux/nodejs_module.node',
        'source/aztec/node_modules/@aztec-foundation/ipc-runtime/build/arm64-linux/ipc_runtime_napi.node')


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def source_commit(text):
    if not isinstance(text, str) or not COMMIT.fullmatch(text):
        raise argparse.ArgumentTypeError('source commit must be 40 lowercase hex digits')
    return text


def inventory(root, commit=None):
    if commit is not None:
        source_commit(commit)
    root = root.resolve(strict=True)
    rows = []
    for name in ROOTS:
        base = root / name
        if not base.is_dir() or base.is_symlink():
            raise ValueError(f'missing or invalid root: {name}')
        for directory, dirs, files in os.walk(base, followlinks=False):
            for item in sorted(dirs + files):
                p = Path(directory) / item
                rel = p.relative_to(root).as_posix()
                s = p.lstat()
                mode = stat.S_IMODE(s.st_mode)
                row = {'path': rel, 'mode': mode}
                if stat.S_ISLNK(s.st_mode):
                    target = os.readlink(p)
                    if os.path.isabs(target) or not (p.parent / target).resolve().is_relative_to(base):
                        raise ValueError(f'escaping symlink: {rel}')
                    row.update(type='symlink', target=target)
                elif stat.S_ISDIR(s.st_mode):
                    row.update(type='directory')
                elif stat.S_ISREG(s.st_mode):
                    row.update(type='file', sha256=digest(p))
                else:
                    raise ValueError(f'special file: {rel}')
                rows.append(row)
    rows.sort(key=lambda x: x['path'])
    lookup = {r['path']: r for r in rows}
    for name, expected in PINS.items():
        if lookup.get(name, {}).get('sha256') != expected:
            raise ValueError(f'pin missing or mismatched: {name}')
    for name in ELFS:
        with (root / name).open('rb') as f:
            header = f.read(20)
        if len(header) < 20 or header[:6] != b'\x7fELF\x02\x01' or int.from_bytes(header[18:20], 'little') != 183:
            raise ValueError(f'not aarch64 ELF64: {name}')
    document = {'schema_version': SCHEMA, 'entries': rows}
    if commit is not None:
        document['source_base_commit'] = commit
    return document


def compare(current, expected):
    """Equal content; the external source commit is compared only when both sides record it."""
    if not isinstance(expected, dict) or set(expected) - {'schema_version', 'entries', 'source_base_commit'}:
        raise ValueError('candidate inventory has unexpected keys')
    if 'source_base_commit' in expected and not (isinstance(expected['source_base_commit'], str)
                                                 and COMMIT.fullmatch(expected['source_base_commit'])):
        raise ValueError('candidate inventory source_base_commit is malformed')
    content = lambda d: {k: v for k, v in d.items() if k != 'source_base_commit'}
    if content(current) != content(expected):
        raise ValueError('candidate inventory mismatch')
    if ('source_base_commit' in current and 'source_base_commit' in expected
            and current['source_base_commit'] != expected['source_base_commit']):
        raise ValueError('candidate inventory source commit mismatch')


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=('capture', 'verify'))
    p.add_argument('--root', required=True, type=Path)
    p.add_argument('--manifest', required=True, type=Path)
    p.add_argument('--source-commit', type=source_commit,
                   help='optional 40-hex commit of the staged source (recorded as source_base_commit)')
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if platform.system() != 'Linux' or platform.machine() not in ('aarch64', 'arm64'):
        raise ValueError('candidate inventory must run on Linux ARM64')
    current = inventory(args.root, args.source_commit)
    if args.action == 'capture':
        with args.manifest.open('x', encoding='utf-8') as f:
            json.dump(current, f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    else:
        with args.manifest.open(encoding='utf-8') as f:
            expected = json.load(f)
        compare(current, expected)
        for name, token in [('bin/node', 'v24.15.0'), ('noir/noir-execute', '1.0.0-rc.3'), ('noir/nargo', '1.0.0-rc.3'), ('source/aztec/node_modules/@aztec-foundation/bb.js/build/arm64-linux/bb', '6.0.0')]:
            out = subprocess.run([str(args.root / name), '--version'], capture_output=True, text=True, timeout=30, check=True).stdout
            if token not in out:
                raise ValueError(f'version mismatch: {name}')
    print(f'{args.action.upper()}_OK entries={len(current["entries"])}')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        print(f'ERROR: {e}', file=sys.stderr)
        sys.exit(1)

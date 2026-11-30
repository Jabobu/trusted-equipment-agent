"""Repeat the customer's existing read-only OPEN actor during reconciliation."""
from __future__ import annotations

import hashlib
import json
import os
import signal
import shutil
import subprocess
import tempfile
from pathlib import Path

from .store import StoreError


def repeat_open_check(store, lease_id, *, validate, timeout_seconds=1260):
    """Read chain authority anew, never use an old OPEN_CONFIRMED as authority."""
    rows = [r for r in store.records(lease_id) if r['kind'] == 'intent'
            and r['step'] == 'actor:run:apps/client/distributed_client_confirm_open.ts']
    if not rows:
        raise StoreError('open_confirmation_unknown: no retained read-only OPEN actor')
    evidence = rows[-1]['evidence']
    spec_path = Path(evidence['spec_path'])
    raw = spec_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != evidence['spec_sha256']:
        raise StoreError('open_confirmation_unknown: retained OPEN actor changed')
    spec = json.loads(raw)
    environment = evidence.get('read_environment')
    if (spec.get('actor') != 'apps/client/distributed_client_confirm_open.ts'
            or spec.get('transactions') != 0 or not isinstance(environment, dict) or not environment):
        raise StoreError('open_confirmation_unknown: missing read-only OPEN invocation')
    mounted_root = environment.get('AZTEC_TSX_EXTERNAL_ROOT')
    if not mounted_root or not store.root.resolve().is_relative_to(Path(mounted_root).resolve()):
        raise StoreError('open_confirmation_unknown: customer state must be inside the mounted role root')
    from .actor import _containers_gone
    for previous in store.root.glob('open-read-*'):
        if not _containers_gone(previous / 'actor-spec.json', environment):
            raise StoreError('open_confirmation_unknown: previous read container may still run')
        shutil.rmtree(previous)
    directory = Path(tempfile.mkdtemp(prefix='open-read-', dir=store.root))
    try:
        output = directory / 'OPEN_CONFIRMED.json'
        capture = directory / 'capture'
        capture.mkdir(mode=0o700)
        args = list(spec['args'])
        if '--out' not in args:
            raise StoreError('open_confirmation_unknown: OPEN actor has no output')
        args[args.index('--out') + 1] = str(output)
        fresh = directory / 'actor-spec.json'
        spec.update(args=args, result_out=str(directory / 'actor-result.json'), capture_dir=str(capture))
        fresh.write_text(json.dumps(spec, sort_keys=True) + '\n')
        os.chmod(fresh, 0o600)
        command = [str(fresh) if item == str(spec_path) else item for item in evidence['command']]
        process = subprocess.Popen(command, env=environment, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   start_new_session=True)
        try:
            process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise StoreError('open_confirmation_unknown: chain read timed out') from None
        if process.returncode or not output.is_file():
            raise StoreError('open_confirmation_unknown: chain read failed')
        value = json.loads(output.read_bytes())
        validate(value)
        shutil.rmtree(directory)
        return value
    except BaseException:
        # Keep the spec and output until a later invocation confirms that a
        # container outliving its launcher has stopped. A timeout never proves
        # the wallet lock was released.
        raise

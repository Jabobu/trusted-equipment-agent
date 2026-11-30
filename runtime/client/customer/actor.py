"""Journal a customer actor and reconcile its captured transaction forwards.

The caller holds the lease lock and supplies the already-staged actor spec and
container command. Unknown outcomes are blocked; this module never replays an
actor after an intent exists.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import signal
import stat
import subprocess
import sys
import urllib.request
from pathlib import Path

_HASH = re.compile(r'^0x[0-9a-f]{64}$')
_FORWARD = re.compile(r'^tx-\d+-forward-\d+\.json$')
_STAGED_SPEC_FIELDS = ('actor', 'args', 'capture_dir', 'transactions', 'result_out', 'aztec_dir', 'account')
_LAUNCH = '''import json, os, sys
p = sys.argv[1]
s = open('/proc/self/stat').read().rsplit(')', 1)[1].split()[19]
b = open('/proc/sys/kernel/random/boot_id').read().strip()
fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w') as f:
 json.dump({'pgid': os.getpgrp(), 'start': s, 'boot': b}, f); f.flush(); os.fsync(f.fileno())
d = os.open(os.path.dirname(p), os.O_RDONLY | os.O_DIRECTORY)
os.fsync(d); os.close(d)
os.execvpe(sys.argv[2], sys.argv[2:], os.environ)
'''


def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _read_staged_spec(path):
    # Nonblocking open lets the descriptor check reject a substituted FIFO.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('staged actor spec must be a regular non-symlink file')
        with os.fdopen(fd, 'rb', closefd=False) as source:
            return source.read()
    finally:
        os.close(fd)


def _group_gone(identity):
    """Stop the original process group only if its identity still matches."""
    try:
        data = json.loads(Path(identity).read_text())
        pgid, start = data['pgid'], data['start']
        if not isinstance(pgid, int) or isinstance(pgid, bool) or pgid <= 1:
            return False
        if data['boot'] != Path('/proc/sys/kernel/random/boot_id').read_text().strip():
            return True  # the recorded boot's processes no longer exist
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return True
        stat = Path(f'/proc/{pgid}/stat').read_text().rsplit(')', 1)[1].split()[19]
        if stat != start:
            return False
        os.killpg(pgid, signal.SIGTERM)
        # Never infer disappearance merely because a signal was sent.
        for _ in range(20):
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                return True
            import time
            time.sleep(.1)
        return False
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        return False


def _containers_gone(spec_path, env):
    """Refuse reconciliation if a container for this spec may still run."""
    try:
        listing = subprocess.run(['docker', 'ps', '-q', '--no-trunc'], env=env,
                                 capture_output=True, text=True, timeout=30, check=True)
        for container_id in listing.stdout.split():
            info = subprocess.run(['docker', 'inspect', '--format', '{{json .Args}}', container_id], env=env,
                                  capture_output=True, text=True, timeout=30, check=True)
            args = json.loads(info.stdout)
            if not isinstance(args, list):
                return False
            if str(spec_path) in args:
                return False
        return True
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        return False


def _tx_status(node_url, tx):
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'node_getTxReceipt', 'params': [tx]}).encode()
    req = urllib.request.Request(node_url, data=body, headers={'Content-Type': 'application/json'})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10) as response:
        data = json.load(response)
    if data.get('error'):
        return 'unknown'
    receipt = data.get('result')
    if receipt is None:
        return 'not_found'
    if not isinstance(receipt, dict):
        return 'unknown'
    if receipt.get('status') in ('proposed', 'checkpointed', 'proven', 'finalized'):
        return {'success': 'mined', 'reverted': 'reverted'}.get(receipt.get('executionResult'), 'unknown')
    return 'not_found' if receipt.get('status') == 'dropped' else 'unknown'


def _effects(effects, before):
    hashes = {}
    for effect in effects:
        path, check = effect['path'], effect['check']
        raw = Path(path).read_bytes()
        if check.startswith('json_status:'):
            if json.loads(raw).get('status') != check.split(':', 1)[1]:
                raise ValueError('unexpected output status')
        elif check != 'exists':
            raise ValueError('unsupported output check')
        digest = hashlib.sha256(raw).hexdigest()
        if digest == before.get(path):
            raise ValueError('output did not change')
        hashes[path] = digest
    return hashes


def _reconcile(intent, *, env, node_url):
    e = intent['evidence']
    if not _group_gone(e['identity']) or not _containers_gone(e['spec_path'], env):
        return {'status': 'blocked', 'reason': 'actor process or container may still run'}
    try:
        try:
            record = json.loads(Path(e['result_out']).read_text())
        except FileNotFoundError:
            record = {}
        if not isinstance(record, dict) or not isinstance(record.get('sent', []), list):
            raise ValueError('invalid result record')
        paths = sorted(p for p in Path(e['capture_dir']).iterdir() if _FORWARD.fullmatch(p.name))
        hashes = []
        for path in paths:
            tx = json.loads(path.read_text())['tx_hash']
            if not isinstance(tx, str) or not _HASH.fullmatch(tx):
                raise ValueError('invalid forward hash')
            if tx not in hashes:
                hashes.append(tx)
        if any(tx not in hashes for tx in record.get('sent', [])):
            raise ValueError('result contradicts capture')
        if len(hashes) != e['transactions']:
            raise ValueError('transaction capture is incomplete')
        if any(_tx_status(node_url, tx) != 'mined' for tx in hashes):
            raise ValueError('captured transaction outcome unresolved or reverted')
        if not hashes and record.get('ok') is not True:
            raise ValueError('no successful actor result')
        outputs = _effects(e['expected_outputs'], e['effects_before'])
        return {'status': 'done', 'sent': hashes, 'outputs': outputs, 'record': record}
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        return {'status': 'blocked', 'reason': str(exc)}


def run_actor(store, lease_id, step, spec, *, command, env, timeout_seconds, node_url, allow_session_blocks=False,
              expected_spec_hash=None):
    """Run once or reconcile an existing intent; caller must hold lease_lock."""
    if not isinstance(spec, dict) or not isinstance(command, (list, tuple)) or not command or timeout_seconds <= 0:
        raise ValueError('invalid actor invocation')
    if any(not isinstance(arg, str) for arg in command):
        raise ValueError('actor command must contain strings')
    count = spec.get('transactions')
    effects = spec.get('expected_outputs')
    if (not isinstance(count, int) or isinstance(count, bool) or count < 0
            or not isinstance(effects, list) or (count and not effects)):
        raise ValueError('transaction count and expected outputs required')
    spec_path = Path(spec['spec_path'])
    spec_path = spec_path.parent.resolve() / spec_path.name
    capture = Path(spec['capture_dir']).resolve()
    result_out = Path(spec['result_out']).resolve()
    if not capture.is_dir():
        raise ValueError('actor capture directory must exist')
    raw = _read_staged_spec(spec_path)
    spec_hash = hashlib.sha256(raw).hexdigest()
    staged = json.loads(raw.decode('utf-8'))
    if not isinstance(staged, dict) or any(staged.get(key) != spec.get(key) for key in _STAGED_SPEC_FIELDS):
        raise ValueError('staged actor spec differs from invocation')
    if 'staged_outputs' in staged or 'staged_outputs' in spec:
        raise ValueError('customer actor spec cannot override staged_outputs')
    if expected_spec_hash is not None and spec_hash != expected_spec_hash:
        raise ValueError('staged actor spec changed after validation')
    if str(spec_path) not in command:
        raise ValueError('actor command does not name the staged spec')
    invocation = {'command': list(command), 'spec_sha256': spec_hash, 'spec_path': str(spec_path),
                  'capture_dir': str(capture), 'result_out': str(result_out), 'transactions': count,
                  'expected_outputs': effects, 'node_url': node_url}
    if spec.get('actor') == 'apps/client/distributed_client_confirm_open.ts' and count == 0:
        permitted = {'PATH', 'RUN_ID', 'ANVIL_RPC_URL', 'CRS_PATH', 'NATIVE_ACTOR_NODE',
                     'NATIVE_NOIR_EXECUTE', 'NATIVE_BB', 'NATIVE_ACTOR_CRS_DIR', 'NATIVE_PXE_THREADS',
                     'AZTEC_TSX_WORKDIR', 'AZTEC_TSX_EXTERNAL_ROOT', 'AZTEC_FEE_PAYMENT_MODE',
                     'AZTEC_CIRCUIT_TARGET_DIR'}
        invocation['read_environment'] = {k:v for k,v in env.items() if k in permitted}
    digest = _hash(invocation)
    journal_step = 'actor:' + step
    records = store.records(lease_id)
    intents = [r for r in records if r['kind'] == 'intent' and r['step'] == journal_step]
    if intents:
        intent = intents[-1]
        if intent['input_digest'] != digest:
            return {'status': 'blocked', 'reason': 'actor step inputs changed'}
        history = [r for r in records if r['action_id'] == intent['action_id']]
        if history[-1]['kind'] in ('result', 'resolved'):
            evidence = history[-1]['evidence']
            if evidence.get('status') == 'done':
                try:
                    if all(_file_hash(p) == h for p, h in evidence['outputs'].items()):
                        return evidence
                except OSError:
                    pass
                return {'status': 'blocked', 'reason': 'recorded actor outputs missing or changed'}
            if history[-1]['kind'] == 'resolved' and evidence.get('resolution') == 'completed':
                checked = _reconcile(intent, env=env, node_url=node_url)
                if checked['status'] == 'done':
                    store.append(lease_id, action_id=intent['action_id'], step=journal_step, kind='resolved',
                                 input_digest=digest, evidence=checked)
                return checked
            if history[-1]['kind'] == 'resolved' and evidence.get('resolution') == 'not_executed':
                if not _group_gone(intent['evidence']['identity']) or not _containers_gone(spec_path, env):
                    return {'status': 'blocked', 'reason': 'actor process or container may still run'}
                if any(capture.iterdir()):
                    return {'status': 'blocked', 'reason': 'capture is not empty after not_executed resolution'}
                intents = []
            else:
                return {'status': 'blocked', 'reason': 'recorded actor outputs missing or changed'}
    if not intents:
        unresolved = store.lease_status(lease_id)['unresolved']
        if allow_session_blocks:
            session_actions = {r['action_id'] for r in records if r['kind'] == 'intent'
                               and r['evidence'].get('coordinator_command')}
            unresolved = [r for r in unresolved if r['action_id'] not in session_actions]
        if unresolved:
            return {'status': 'blocked', 'reason': 'earlier action unresolved'}
        if any(capture.iterdir()):
            return {'status': 'blocked', 'reason': 'new actor capture is not empty'}
        before = {}
        for effect in effects:
            path = effect['path']
            try:
                before[path] = _file_hash(path)
            except FileNotFoundError:
                before[path] = None
        identity = str(spec_path.parent / ('actor-' + secrets.token_hex(16) + '.identity'))
        intent = store.append(lease_id, action_id=secrets.token_hex(16), step=journal_step, kind='intent',
                              input_digest=digest, evidence={**invocation, 'identity': identity, 'effects_before': before})
        try:
            process = subprocess.Popen([sys.executable, '-c', _LAUNCH, identity, *command], env=env,
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, start_new_session=True)
            try:
                process.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                pass
        except OSError:
            pass
    result = _reconcile(intent, env=env, node_url=node_url)
    store.append(lease_id, action_id=intent['action_id'], step=journal_step,
                 kind='result' if result['status'] == 'done' else 'blocked', input_digest=digest, evidence=result)
    return result

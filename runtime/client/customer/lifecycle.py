"""Invocation of the existing customer actors under the action journal.

The actor stage is separate from setup-message exchange and live session
recovery; an actor's successful result alone is not lease acceptance.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
from collections.abc import Sequence
from pathlib import Path

from .actor import _STAGED_SPEC_FIELDS, _read_staged_spec, run_actor
from .store import StoreError

CUSTOMER_AUTHORIZE_ACTOR = 'apps/client/distributed_client_authorize_open.ts'

_ACTORS = {
    'request': {'apps/client/distributed_client_prepare.ts'},
    'authorize': {CUSTOMER_AUTHORIZE_ACTOR},
    'fund': {'apps/client/distributed_client_init_deposit.ts'},
    'run': {'apps/client/distributed_client_confirm_open.ts'},
    'close': {'apps/client/distributed_client_zero_work_close.ts',
              'apps/client/distributed_client_close_finalize.ts', 'apps/client/generate_live_cosig_proof.ts'},
    'finalize': {'apps/client/distributed_client_zero_work_finalize.ts',
                 'apps/client/distributed_client_close_finalize.ts', 'apps/client/generate_live_cosig_proof.ts'},
    'recover': {'apps/client/distributed_client_unopened_recovery.ts'},
}

_COMMS_KEY_FLAG = '--comms-private-key'
# Setup and post-actor stages also interpret these paths on the host.
_ABSOLUTE_FILE_FLAGS = {
    '--private-state', '--prc-signed-agreement', '--out', '--manifest-out', '--opening-authorization',
    '--opening-package', '--manifest', _COMMS_KEY_FLAG, '--private-state-out', '--opening-request-out',
}
# The native launcher scans these input flags. The customer actors also use
# file flags of their own, including outputs that may not exist yet.
_FILE_FLAGS = _ABSOLUTE_FILE_FLAGS | {
    '--device-cert', '--registration-witness', '--device-reg-vk',
    '--proof', '--bundle', '--registration-bundle', '--context', '--circuit', '--vk-whitelist',
    '--opening-request', '--receipt0-ready', '--open-accepted-notice', '--receipt-store-jsonl',
    '--attestation-evidence', '--coordinator-tls-cert', '--prc-terms', '--capture', '--registry-cache', '--report-out',
}
_URL = re.compile(r'^[a-zA-Z][a-zA-Z0-9+.-]*://')


def _is_canonical_mount_root(path: Path) -> bool:
    if path.anchor != '/' or '..' in path.parts:
        return False
    for component in (*reversed(path.parents), path):
        try:
            if not stat.S_ISDIR(component.lstat().st_mode):
                return False
        except FileNotFoundError:
            # A future mount root may be absent, but its existing ancestors must be directories.
            return True
        except (OSError, ValueError):
            return False
    return True


def validate_customer_actor_args(
    args: Sequence[str], *, role_root: Path, aztec_dir: Path, allowed_external_comms_key: str | None = None,
) -> tuple[list[str], bool]:
    """Return invalid arguments and whether the configured external key needs a bind."""
    if (not isinstance(args, Sequence) or isinstance(args, (str, bytes))
            or any(not isinstance(arg, str) or '\0' in arg for arg in args)):
        return ['invalid actor arguments'], False
    duplicate_flags = [flag for flag in sorted(_ABSOLUTE_FILE_FLAGS) if args.count(flag) > 1]
    if duplicate_flags:
        return duplicate_flags, False

    for name, root in (('role_root', role_root), ('aztec_dir', aztec_dir)):
        if not _is_canonical_mount_root(root):
            return [f'{name} must be a canonical absolute path'], False

    roots = (role_root, aztec_dir)
    workdir = (role_root / 'aztec_runtime_state').resolve()
    bad = []
    external_key_used = False
    for i, arg in enumerate(args):
        flag = args[i - 1] if i else None
        if arg in _FILE_FLAGS and (i + 1 == len(args) or not args[i + 1] or args[i + 1].startswith('--')):
            bad.append(arg)
            continue
        path_like = arg in ('.', '..') or ('/' in arg and not _URL.match(arg))
        if flag not in _FILE_FLAGS and not path_like:
            continue
        path = Path(arg)
        if flag in _ABSOLUTE_FILE_FLAGS and not path.is_absolute():
            bad.append(arg)
            continue
        path = workdir / path
        try:
            resolved = path.resolve()
            if flag in _ABSOLUTE_FILE_FLAGS and os.path.normpath(arg) != str(resolved):
                bad.append(arg)
                continue
            lexical = Path(os.path.abspath(path))
            # The launcher follows symlinks in the raw path. Actors may
            # normalize '..' first with Node's path.resolve().
            if all(any(candidate.is_relative_to(root) for root in roots)
                   for candidate in (lexical, resolved, lexical.resolve())):
                continue
            if (flag == _COMMS_KEY_FLAG and isinstance(allowed_external_comms_key, str)
                    and allowed_external_comms_key and arg == allowed_external_comms_key
                    and arg == str(resolved) and stat.S_ISREG(path.lstat().st_mode)):
                external_key_used = True
                continue
        except (OSError, RuntimeError, ValueError):
            pass
        bad.append(arg)
    return bad, external_key_used


def canonical_customer_directory(path: Path, role_root: Path) -> Path | None:
    """Return an existing canonical directory inside the customer role root."""
    try:
        resolved = path.resolve(strict=True)
        if path == resolved and resolved.is_dir() and resolved.is_relative_to(role_root.resolve()):
            return resolved
    except (OSError, RuntimeError, ValueError):
        pass
    return None


def _validate_staged_spec(spec, role_root, aztec_dir) -> str:
    try:
        path = Path(spec['spec_path'])
        if canonical_customer_directory(path.parent, role_root) is None:
            raise StoreError('actor spec parent must be a canonical directory inside the customer role root')
        if not stat.S_ISREG(path.lstat().st_mode):
            raise StoreError('staged actor spec must be a regular non-symlink file')
        raw = _read_staged_spec(path)
        staged = json.loads(raw.decode('utf-8'))
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise StoreError('cannot read staged customer actor spec') from exc
    if not isinstance(staged, dict):
        raise StoreError('staged actor spec differs from invocation')
    if staged.get('aztec_dir') != str(aztec_dir):
        raise StoreError('staged actor Aztec directory differs from canonical installation')
    if any(staged.get(key) != spec.get(key) for key in _STAGED_SPEC_FIELDS):
        raise StoreError('staged actor spec differs from invocation')
    if 'staged_outputs' in staged or 'staged_outputs' in spec:
        raise StoreError('customer actor spec cannot override staged_outputs')
    return hashlib.sha256(raw).hexdigest()


def actor_stage(store, command_name, lease_id, run_id, invocation, *, acquire_lock=True):
    """Execute one allowed customer actor stage and persist its outcome."""
    if command_name not in _ACTORS or not isinstance(invocation, dict):
        raise StoreError('invalid customer actor command')
    spec = invocation['spec']
    config = invocation['config']
    node_url = config['node_url']
    timeout = invocation['timeout_seconds']
    if spec.get('actor') not in _ACTORS[command_name]:
        raise StoreError('actor is not allowed for this customer command')
    no_wallet = spec['actor'] in {CUSTOMER_AUTHORIZE_ACTOR, 'apps/client/generate_live_cosig_proof.ts'}
    if no_wallet and spec.get('account') is not None:
        raise StoreError('proof-only actor must not open the wallet')
    if not no_wallet and spec.get('account') is None:
        raise StoreError('wallet-opening actor requires a wallet account')
    az = Path(config['repository']) / 'aztec'
    if spec.get('aztec_dir') != str(az):
        raise StoreError('actor Aztec directory differs from installation')
    root = Path(config['role_root'])
    wallet = root / 'aztec_runtime_state'
    authorize = command_name == 'authorize' and spec['actor'] == CUSTOMER_AUTHORIZE_ACTOR
    bad, external_key_used = validate_customer_actor_args(
        spec.get('args'), role_root=root, aztec_dir=az,
        allowed_external_comms_key=config.get('customer_comms_private_key') if authorize else None,
    )
    if bad:
        raise StoreError('customer actor arguments outside the container mounts: ' + ', '.join(bad))
    tools = config['toolchain']
    scrub = {'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'NODE_OPTIONS',
             'NODE_PATH', 'AZTEC_FORCE_WASM', 'SSHPASS', 'JETSON_SSH_PASSWORD', 'DOCKER_CONTEXT',
             'AZTEC_TSX_ACTION_DIR', 'AZTEC_VK_WHITELIST_PATH'}
    env = {k: v for k, v in os.environ.items() if k not in scrub}
    env.update(NATIVE_ACTOR_NODE=tools['node'], NATIVE_NOIR_EXECUTE=tools['noir_execute'],
               NATIVE_BB=tools['bb'], NATIVE_ACTOR_CRS_DIR=tools['crs_dir'], CRS_PATH=tools['crs_dir'],
               AZTEC_TSX_WORKDIR=str(wallet), AZTEC_TSX_EXTERNAL_ROOT=str(root),
               ANVIL_RPC_URL=config['l1_url'], AZTEC_FEE_PAYMENT_MODE=config.get('fee_payment_mode', 'sponsored'),
               RUN_ID=run_id, PATH=str(Path(tools['node']).parent) + ':' + env.get('PATH', ''))
    command = ['bash', str(az / 'scripts/run_native_actor.sh'), '--node', node_url]
    if spec.get('account') is not None:
        command += ['--wallet-lock', str(wallet / '.wallet.lock')]
        timeout += 360
    provisional = hashlib.sha256(('request:' + run_id).encode()).hexdigest()
    if command_name == 'request' and lease_id != provisional:
        raise StoreError('request must use its run-derived provisional lease id')
    with (store.lease_lock(lease_id) if acquire_lock else contextlib.nullcontext()):
        spec_hash = _validate_staged_spec(spec, root, az)
        spec_path = Path(spec['spec_path'])
        if external_key_used:
            env['AZTEC_TSX_ACTION_DIR'] = str(spec_path.parent)
        if env.get('TX_MEASUREMENT') == '1':
            # The work directory names the attempt only as a label; each send has its own
            # invocation ID. The lease is recorded separately: the caller's value, else this
            # command's deal ID (a request has only its provisional ID, so RUN_ID stands in).
            env.setdefault('TX_MEASUREMENT_ATTEMPT_ID', f'{run_id}/{spec_path.parent.name}')
            if not env.get('TX_MEASUREMENT_LEASE_ID') and command_name != 'request':
                env['TX_MEASUREMENT_LEASE_ID'] = lease_id
        command += ['--', 'node', str(az / 'scripts/actor_runtime/run_actor.mjs'), str(spec_path), node_url]
        try:
            lease = store.lease_status(lease_id)
        except StoreError:
            if command_name != 'request':
                raise
            store.create_lease(lease_id, run_id)
            lease = store.lease_status(lease_id)
        if lease['run_id'] != run_id:
            raise StoreError('lease belongs to another run')
        if command_name == 'authorize' and '--prc-signed-agreement' in spec['args']:
            from .setup import ensure_prc_agreement
            ensure_prc_agreement(spec, lease_id)
        spec_digest = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        canonical = store.canonical_lease_id(lease_id)
        with store.db:
            store.db.execute('INSERT OR IGNORE INTO commands(lease_id,command,input_digest,state) VALUES(?,?,?,?)',
                             (canonical, command_name, spec_digest, 'started'))
            if _validate_staged_spec(spec, root, az) != spec_hash:
                raise StoreError('staged actor spec changed after validation')
        result = run_actor(store, lease_id, command_name + ':' + spec['actor'], spec,
                           command=command, env=env, timeout_seconds=timeout, node_url=node_url,
                           allow_session_blocks=command_name in ('recover', 'close', 'finalize'),
                           expected_spec_hash=spec_hash)
        with store.db:
            store.db.execute('UPDATE commands SET state=?,updated_at=CURRENT_TIMESTAMP WHERE lease_id=? AND command=? AND input_digest=?',
                             (result['status'], canonical, command_name, spec_digest))
        if result['status'] == 'done' and command_name == 'request':
            args = spec['args']
            if '--out' not in args or args.index('--out') + 1 >= len(args):
                raise StoreError('prepare actor has no output manifest')
            manifest_path = args[args.index('--out') + 1]
            if manifest_path not in result['outputs']:
                raise StoreError('prepare manifest is not a verified actor output')
            manifest = json.loads(Path(manifest_path).read_bytes())
            deal_id = str(manifest['run']['deal_id_hex']).lower().removeprefix('0x')
            store.bind_deal(lease_id, deal_id)
            result = {**result, 'lease_id': deal_id}
        return result


def validate_complete_contract(command, spec):
    """Exclude proof-only and lab block-advance actors from contract commands."""
    actor, args = spec['actor'], spec['args']
    if command == 'recover':
        if actor != 'apps/client/distributed_client_unopened_recovery.ts' or '--action' not in args:
            raise StoreError('recovery requires the unopened recovery actor and action')
        if args[args.index('--action') + 1] not in ('cancel', 'refund'):
            raise StoreError('invalid unopened recovery action')
    elif command == 'close':
        allowed = (actor == 'apps/client/distributed_client_zero_work_close.ts' or
                   (actor == 'apps/client/distributed_client_close_finalize.ts' and '--close-only' in args))
        if not allowed:
            raise StoreError('close requires a channel close actor')
    elif command == 'finalize':
        if actor != 'apps/client/distributed_client_close_finalize.ts' or '--finalize-only' not in args:
            raise StoreError('finalize requires the post-window finalize-only actor')
    else:
        raise StoreError('invalid contract command')


def _rpc(node_url, method, params):
    import urllib.request
    payload = json.dumps({'jsonrpc':'2.0', 'id':1, 'method':method, 'params':params}).encode()
    request = urllib.request.Request(node_url, data=payload, headers={'Content-Type':'application/json'})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10) as response:
        data = json.load(response)
    if data.get('error') or 'result' not in data:
        raise StoreError('chain query failed')
    return data['result']


def complete_contract(store, command, lease_id, spec, config, result):
    """Record actor output and mined transaction evidence, without provider API."""
    validate_complete_contract(command, spec)
    args = spec['args']
    if result.get('status') != 'done' or '--out' not in args:
        raise StoreError('contract actor has not completed')
    path = args[args.index('--out') + 1]
    outputs = result.get('outputs', {})
    if path not in outputs or hashlib.sha256(Path(path).read_bytes()).hexdigest() != outputs[path]:
        raise StoreError('contract actor output is missing or changed')
    manifest = json.loads(Path(path).read_bytes())
    if command == 'recover':
        action = args[args.index('--action') + 1]
        state = {'cancel':'CANCELLED_UNOPENED', 'refund':'REFUNDED_UNOPENED'}[action]
        if manifest.get('unopened_recovery', {}).get('action') != action:
            raise StoreError('recovery output action differs')
    elif command == 'close':
        state = 'ZERO_WORK_CLOSE_PENDING' if spec['actor'].endswith('zero_work_close.ts') else 'CLOSE_PENDING'
    else:
        state = 'FINALIZED'
    if manifest.get('status') != state:
        raise StoreError('contract actor output has unexpected status')
    transactions = result.get('sent')
    if not isinstance(transactions, list) or not transactions:
        raise StoreError('contract actor has no captured transaction')
    observations = []
    for tx_hash in transactions:
        receipt = _rpc(config['node_url'], 'node_getTxReceipt', [tx_hash])
        if not isinstance(receipt, dict) or receipt.get('executionResult') != 'success':
            raise StoreError('contract transaction is not established as successful')
        number, finality = receipt.get('blockNumber'), receipt.get('status')
        if number is None or finality not in ('proposed', 'checkpointed', 'proven', 'finalized'):
            raise StoreError('contract transaction block or finality unavailable')
        if isinstance(number, str):
            number = int(number, 0) if number.startswith('0x') else int(number)
        block_hash = receipt.get('blockHash')
        if not block_hash:
            block = _rpc(config['node_url'], 'node_getBlock', [number])
            block_hash = block.get('hash') if isinstance(block, dict) else None
        if not isinstance(block_hash, str) or not block_hash:
            raise StoreError('contract transaction block hash unavailable')
        observations.append((tx_hash, number, block_hash, finality))
    canonical = store.canonical_lease_id(lease_id)
    with store.db:
        store.db.execute('INSERT OR REPLACE INTO artifacts(lease_id,path,sha256,kind) VALUES(?,?,?,?)',
                         (canonical, path, outputs[path], command))
        for tx_hash, number, block_hash, finality in observations:
            value = json.dumps({'transaction_hash':tx_hash}, sort_keys=True)
            exists = store.db.execute('SELECT 1 FROM chain_observations WHERE lease_id=? AND observation=? AND block_number=? AND block_hash=? AND finality=?',
                                      (canonical, value, number, block_hash, finality)).fetchone()
            if not exists:
                store.db.execute('INSERT INTO chain_observations(lease_id,observation,block_number,block_hash,finality) VALUES(?,?,?,?,?)',
                                 (canonical, value, number, block_hash, finality))
        store.db.execute('UPDATE leases SET state=?,updated_at=CURRENT_TIMESTAMP WHERE lease_id=?', (state, canonical))
    return {'status':state, 'transactions':transactions, 'artifact':path}

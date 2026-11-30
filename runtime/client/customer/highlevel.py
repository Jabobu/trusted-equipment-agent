"""Build the fixed customer actor stages from durable lease artifacts."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from .lifecycle import _rpc
from .store import StoreError


def _write_once(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        if path.read_bytes() != data:
            raise StoreError('retained input changed: ' + str(path))
        return
    with os.fdopen(fd, 'wb') as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _artifact(store, lease_id, kind):
    canonical = store.canonical_lease_id(lease_id)
    row = store.db.execute('SELECT path,sha256 FROM artifacts WHERE lease_id=? AND kind=? ORDER BY rowid DESC LIMIT 1',
                           (canonical, kind)).fetchone()
    if row is None:
        raise StoreError('missing retained artifact: ' + kind)
    path = Path(row[0])
    if hashlib.sha256(path.read_bytes()).hexdigest() != row[1]:
        raise StoreError('retained artifact changed: ' + kind)
    return str(path)



def _phase_private(store, lease_id, work, earlier_kind):
    try:
        source = _artifact(store, lease_id, earlier_kind)
    except StoreError as exc:
        if not str(exc).startswith('missing retained artifact:'):
            raise
        source = _artifact(store, lease_id, 'customer_private_state')
    immutable = work / 'private-input.json'
    mutable = work / 'client-private-state.json'
    raw = Path(source).read_bytes()
    _write_once(immutable, raw)
    if not (work / 'actor-spec.json').exists():
        _write_once(mutable, raw)
    elif not mutable.is_file():
        raise StoreError('phase private state is missing')
    return str(mutable)

def _package(store, lease_id, path):
    canonical = store.canonical_lease_id(lease_id)
    row = store.db.execute('SELECT envelope FROM provider_messages WHERE lease_id=? AND message_type=? ORDER BY rowid DESC LIMIT 1',
                           (canonical, 'OpeningPackage')).fetchone()
    if row is None:
        raise StoreError('missing verified opening package')
    _write_once(path, row[0])
    return str(path)


def _base(store, lease_id, run_id, config):
    lease = store.lease_status(lease_id)
    if lease['run_id'] != run_id:
        raise StoreError('lease belongs to another run')
    return Path(config['role_root']).resolve() / 'customer-runtime' / hashlib.sha256(run_id.encode()).hexdigest()


def _stage_spec(work, config, actor, args, transactions, account, outputs, *, seed=None):
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(work, 0o700)
    capture = work / 'capture'
    capture.mkdir(mode=0o700, exist_ok=True)
    az = Path(config['repository']).resolve() / 'aztec'
    spec_path = work / 'actor-spec.json'
    spec = {'schema':'lease_acceptance_actor/v1', 'actor':actor, 'args':args,
            'capture_dir':str(capture), 'transactions':transactions, 'account':account,
            'anchor':config.get('chain_anchor'), 'seed_capture':seed, 'valid_seconds':300,
            'result_out':str(work / 'actor-result.json'), 'aztec_dir':str(az)}
    _write_once(spec_path, (json.dumps(spec, sort_keys=True, separators=(',', ':')) + '\n').encode())
    return {**spec, 'spec_path':str(spec_path), 'expected_outputs':outputs}


def build_stage(store, command, lease_id, run_id, config, *, registration=None, escrow=None):
    """Create one immutable invocation; existing invocations must match."""
    root = Path(config['role_root']).resolve() / 'customer-runtime' / hashlib.sha256(run_id.encode()).hexdigest()
    az = Path(config['repository']).resolve() / 'aztec'
    account = config['customer_account']
    if not isinstance(account, dict) or not account.get('alias') or not account.get('address'):
        raise StoreError('customer account alias and address required')
    account = {'alias':account['alias'], 'address':account['address'].lower()}
    if command == 'request':
        if registration is None or escrow is None:
            raise StoreError('request requires registration and escrow')
        work = root / 'request'
        registration_path = work / 'registration.json'
        _write_once(registration_path, Path(registration).read_bytes())
        manifest, private, opening = (work / 'prepared-manifest.json', work / 'client-private-state.json', work / 'opening-request.json')
        args = ['--node','{node}','--run-id',run_id,'--manifest',str(registration_path), '--out',str(manifest),
                '--private-state-out',str(private),'--opening-request-out',str(opening),
                '--wallet-alias',account['alias'],'--escrow-amount',str(escrow)]
        checks = [{'path':str(manifest),'check':'json_status:PRE_DEAL_CLIENT_READY'},
                  {'path':str(private),'check':'exists'}, {'path':str(opening),'check':'exists'}]
        spec = _stage_spec(work, config, 'apps/client/distributed_client_prepare.ts', args, 2, account, checks)
    elif command == 'authorize':
        root = _base(store, lease_id, run_id, config)
        work = root / 'authorize'
        prepared = _artifact(store, lease_id, 'prepared_manifest')
        private = _phase_private(store, lease_id, work, 'request_private_state')
        package = _package(store, lease_id, work / 'OpeningPackage.json')
        authorization, manifest, agreement = work/'opening-authorization.json', work/'authorized-manifest.json', work/'agreement.bin'
        args = ['--node','{node}','--manifest',prepared,'--opening-package',package,'--private-state',private,
                '--comms-private-key',config['customer_comms_private_key'],'--out',str(authorization),
                '--manifest-out',str(manifest),'--rules-cid',str(config['rules_cid']),
                '--max-transitions',str(config['max_transitions']),'--expected-cell-comms-pubkey',config['cell_comms_public_key'],
                '--prc-signed-agreement',str(agreement),'--prc-policy-fingerprint',config['prc_policy_fingerprint'],
                '--prc-scope-mask',str(config['prc_scope_mask'])]
        checks = [{'path':str(authorization),'check':'exists'}, {'path':str(manifest),'check':'exists'},
                  {'path':str(private),'check':'exists'}]
        spec = _stage_spec(work, config, 'apps/client/distributed_client_authorize_open.ts', args, 0, None, checks)
    elif command == 'fund':
        root = _base(store, lease_id, run_id, config)
        work = root / 'fund'
        manifest = work / 'deposit-manifest.json'
        private = _phase_private(store, lease_id, work, 'authorized_private_state')
        args = ['--node','{node}','--manifest',_artifact(store, lease_id, 'authorized_manifest'),
                '--opening-package',_package(store, lease_id, work/'OpeningPackage.json'),
                '--opening-authorization',_artifact(store, lease_id, 'opening_authorization'),
                '--private-state',private, '--out',str(manifest),
                '--wallet-alias',account['alias'],'--vk-whitelist',str(az/'data/vk_whitelist.json'),
                '--max-transitions',str(config['max_transitions']),
                '--acceptance-window',str(config['acceptance_window']), '--challenge-window',str(config['challenge_window'])]
        checks = [{'path':str(manifest),'check':'json_status:DEAL_INIT_DEPOSIT_READY'},
                  {'path':private,'check':'exists'}]
        spec = _stage_spec(work, config, 'apps/client/distributed_client_init_deposit.ts', args, 2, account, checks,
                           seed={'channel_class_id':config['channel_class_id']})
    elif command == 'close':
        root = _base(store, lease_id, run_id, config)
        capture, sequence = settlement_sequence(store, lease_id, run_id, config)
        work = root / 'close'
        out = work / 'manifest.close-pending.json'
        args = ['--node','{node}','--manifest',_artifact(store, lease_id, 'deposit_manifest'),
                '--out',str(out),'--actor-role','client','--wallet-alias',account['alias']]
        if sequence == 0:
            actor = 'apps/client/distributed_client_zero_work_close.ts'
            status = 'ZERO_WORK_CLOSE_PENDING'
        else:
            actor = 'apps/client/distributed_client_close_finalize.ts'
            proof = _artifact(store, lease_id, 'settlement_proof')
            args += ['--proof',proof,'--vk-whitelist',str(az/'data/vk_whitelist.json'),'--close-only']
            status = 'CLOSE_PENDING'
        spec = _stage_spec(work, config, actor, args, 1, account,
                           [{'path':str(out),'check':'json_status:'+status}])
    elif command == 'finalize':
        root = _base(store, lease_id, run_id, config)
        work = root / 'finalize'
        out = work / 'manifest.finalized.json'
        args = ['--node','{node}','--manifest',_artifact(store, lease_id, 'close'),
                '--out',str(out),'--actor-role','client','--wallet-alias',account['alias'],'--finalize-only']
        spec = _stage_spec(work, config, 'apps/client/distributed_client_close_finalize.ts', args, 1, account,
                           [{'path':str(out),'check':'json_status:FINALIZED'}])
    elif command == 'recover':
        root = _base(store, lease_id, run_id, config)
        manifest = _artifact(store, lease_id, 'deposit_manifest')
        deposited = json.loads(Path(manifest).read_bytes())
        rows = [r for r in deposited.get('aztec_transactions', []) if r.get('label') == 'manufacturing_channel_deploy']
        if not rows or rows[-1].get('block_number') is None:
            raise StoreError('channel deployment block is unavailable')
        deadline = int(rows[-1]['block_number']) + int(deposited['deal_terms']['acceptance_window'])
        head = _rpc(config['node_url'], 'node_getBlockNumber', ['proposed'])
        if isinstance(head, str):
            head = int(head, 0) if head.startswith('0x') else int(head)
        if not isinstance(head, int) or isinstance(head, bool) or head < 0:
            raise StoreError('chain height is unavailable')
        action = 'cancel' if head <= deadline else 'refund'
        work = root / ('recover-' + action)
        output = work / 'recovery-result.json'
        args = ['--node','{node}','--manifest',manifest,'--out',str(output),
                '--wallet-alias',account['alias'],'--action',action]
        checks = [{'path':str(output),'check':'json_status:' + ('CANCELLED_UNOPENED' if action == 'cancel' else 'REFUNDED_UNOPENED')}]
        spec = _stage_spec(work, config, 'apps/client/distributed_client_unopened_recovery.ts', args, 1, account, checks)
    else:
        raise StoreError('no automatic actor stage for this command')
    return spec


def retain_stage_outputs(store, lease_id, command, spec, result):
    """Keep checked output references for later customer-owned stages."""
    flags = {'request':{'--out':'prepared_manifest','--private-state-out':'customer_private_state', '--opening-request-out':'opening_request'},
             'authorize':{'--out':'opening_authorization','--manifest-out':'authorized_manifest'},
             'fund':{'--out':'deposit_manifest'}}.get(command, {})
    canonical = store.canonical_lease_id(lease_id)
    with store.db:
        for flag, kind in flags.items():
            args = spec['args']
            path = args[args.index(flag) + 1]
            raw = Path(path).read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if result.get('outputs', {}).get(path) != digest:
                raise StoreError('actor output missing or changed: ' + flag)
            existing = store.db.execute('SELECT kind FROM artifacts WHERE lease_id=? AND path=?', (canonical,path)).fetchone()
            if kind == 'customer_private_state' and existing and existing[0] == 'request_private_state':
                kind = 'request_private_state'
            store.db.execute('INSERT OR REPLACE INTO artifacts VALUES(?,?,?,?)', (canonical, path, digest, kind))
        if command in ('authorize', 'fund'):
            prior_kind = 'request_private_state' if command == 'authorize' else 'authorized_private_state'
            path = spec['args'][spec['args'].index('--private-state') + 1]
            raw = Path(path).read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if result.get('outputs', {}).get(path) != digest:
                raise StoreError('phase private state changed after actor')
            current = store.db.execute('SELECT path FROM artifacts WHERE lease_id=? AND kind=?',
                                       (canonical, 'customer_private_state')).fetchone()
            prior = store.db.execute('SELECT path FROM artifacts WHERE lease_id=? AND kind=?',
                                     (canonical, prior_kind)).fetchone()
            if current and current[0] == path:
                store.db.execute('UPDATE artifacts SET sha256=? WHERE lease_id=? AND path=?', (digest, canonical, path))
            elif not prior:
                store.db.execute('UPDATE artifacts SET kind=? WHERE lease_id=? AND kind=?',
                                 (prior_kind, canonical, 'customer_private_state'))
                store.db.execute('INSERT INTO artifacts VALUES(?,?,?,?)', (canonical, path, digest, 'customer_private_state'))
        if command == 'authorize':
            agreement = spec['args'][spec['args'].index('--prc-signed-agreement') + 1]
            store.db.execute('INSERT OR REPLACE INTO artifacts VALUES(?,?,?,?)',
                             (canonical, agreement, hashlib.sha256(Path(agreement).read_bytes()).hexdigest(), 'prc_agreement'))


def build_session_args(store, lease_id, run_id, config):
    """Construct the live session from retained customer and provider evidence."""
    from protocol.setup.signing import private_key_to_public_key_hex
    from runtime.client.customer.common import _private_key_hex
    root = _base(store, lease_id, run_id, config)
    work = root / 'session'
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    package_path = _package(store, lease_id, work / 'OpeningPackage.json')
    package = json.loads(Path(package_path).read_bytes())
    cert = work / 'coordinator-cert.pem'
    _write_once(cert, str(package['coordinator_tls_cert_pem']).encode())
    canonical = store.canonical_lease_id(lease_id)
    rows = store.db.execute('SELECT envelope FROM requests WHERE lease_id=? ORDER BY rowid', (canonical,)).fetchall()
    notices = [raw for (raw,) in rows if json.loads(raw).get('message_type') == 'InitDepositNotice']
    if len(notices) != 1:
        raise StoreError('missing unique retained init deposit notice')
    notice = work / 'InitDepositNotice.json'
    _write_once(notice, notices[0])
    private = _artifact(store, lease_id, 'customer_private_state')
    agreement = _artifact(store, lease_id, 'prc_agreement')
    comms_key = config['customer_comms_private_key']
    public_key = private_key_to_public_key_hex(_private_key_hex(comms_key))
    return ['--manifest',_artifact(store, lease_id, 'deposit_manifest'), '--client-private-state',private,
            '--opening-package',package_path, '--opening-authorization',_artifact(store, lease_id, 'opening_authorization'),
            '--init-deposit-notice',str(notice), '--comms-private-key',comms_key, '--client-auth-private-key',private,
            '--expected-client-comms-pubkey',public_key, '--expected-cell-comms-pubkey',config['cell_comms_public_key'],
            '--host',package['coordinator_tls_host'], '--port',package['coordinator_tls_port'], '--cafile',str(cert),
            '--prc-signed-agreement',agreement, '--prc-policy-fingerprint',config['prc_policy_fingerprint'],
            '--prc-scope-mask',str(config['prc_scope_mask']), '--out',str(work/'Receipt0Ready.json'),
            '--wait-open-accepted', '--open-accepted-out',str(work/'OpenAcceptedNotice.json'),
            '--open-confirmed-file',str(work/'OPEN_CONFIRMED.json'), '--save-receipts',str(work/'receipts.json'),
            '--close-job']


def settlement_sequence(store, lease_id, run_id, config):
    """Verify the capture or reconstruct co-signed receipts from the journal."""
    from protocol.opening.atomic_protocol import parse_opening_request_v1
    from protocol.receipts.client_protocol import ReceiptV2, verify_chain_v2, verify_client_cosig_v2
    from protocol.receipts.platform_attestation import PlatformAttestationEvidence
    root = _base(store, lease_id, run_id, config)
    capture_path = root / 'session' / 'receipts.json'
    package_path = _package(store, lease_id, root / 'close-proof' / 'OpeningPackage.json')
    package = json.loads(Path(package_path).read_bytes())
    client = parse_opening_request_v1(bytes.fromhex(package['opening_request_hex'])).client_authorization_public_key
    cell = PlatformAttestationEvidence.from_hex(package['platform_attestation_evidence_hex']).receipt_public_key
    journal = {}
    for row in store.records(lease_id):
        if row['kind'] != 'intent' or row['step'] not in ('receipt0_cosign', 'report_cosign'):
            continue
        e = row['evidence']
        try:
            receipt = ReceiptV2.from_hex(e['receipt'])
            receipt.client_cosig = bytes.fromhex(e['payload']['client_cosig'])
        except (KeyError, ValueError, TypeError) as exc:
            raise StoreError('journalled co-signature evidence is incomplete') from exc
        if len(receipt.client_cosig) != 64:
            raise StoreError('journalled co-signature is malformed')
        previous = journal.get(receipt.sequence)
        if previous is not None and previous.to_hex() != receipt.to_hex():
            raise StoreError('journal has conflicting co-signatures')
        journal[receipt.sequence] = receipt
    if capture_path.exists():
        capture = json.loads(capture_path.read_bytes())
        keys = {'jetson_pubkey_x':cell[:32].hex(), 'jetson_pubkey_y':cell[32:].hex(),
                'client_pubkey_x':client[:32].hex(), 'client_pubkey_y':client[32:].hex()}
        if any(capture.get(name) != value for name, value in keys.items()):
            raise StoreError('receipt capture keys do not match the verified opening')
        receipts = [ReceiptV2.from_hex(row['receipt_hex']) for row in capture['receipts']]
        captured = {r.to_hex() for r in receipts}
        if any(receipt.to_hex() not in captured for receipt in journal.values()):
            raise StoreError('receipt capture omits a journalled co-signature')
    else:
        receipts = [journal[sequence] for sequence in sorted(journal)]
    if not receipts or verify_chain_v2(receipts, cell) or any(r.job_id.hex() != lease_id for r in receipts):
        raise StoreError('saved receipt chain is invalid')
    signed = [r for r in receipts if r.client_cosig != bytes(64)]
    if not signed or any(not verify_client_cosig_v2(r, client) for r in signed):
        raise StoreError('saved receipt co-signature is missing or invalid')
    if not capture_path.exists():
        value = {'jetson_pubkey_x':cell[:32].hex(), 'jetson_pubkey_y':cell[32:].hex(),
                 'client_pubkey_x':client[:32].hex(), 'client_pubkey_y':client[32:].hex(),
                 'receipts':[{'sequence':r.sequence, 'receipt_hex':r.to_hex()} for r in receipts]}
        raw = (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()
        capture_path = root / 'close-proof' / ('journal-receipts-' + hashlib.sha256(raw).hexdigest() + '.json')
        _write_once(capture_path, raw)
    return str(capture_path), max(r.sequence for r in signed)


def build_proof_stage(store, lease_id, run_id, config):
    capture, sequence = settlement_sequence(store, lease_id, run_id, config)
    if sequence == 0:
        return None, sequence
    root = _base(store, lease_id, run_id, config)
    work = root / 'close-proof'
    out = work / 'live_cosig_proof.json'
    circuit = Path(config['repository']).resolve() / 'aztec/circuit/target/receipt_base_cosig_receipt_only.json'
    args = ['--capture',capture,'--sequence',str(sequence),'--out',str(out),'--circuit',str(circuit),
            '--backend','native-unix-socket','--threads','1']
    spec = _stage_spec(work, config, 'apps/client/generate_live_cosig_proof.ts', args, 0, None,
                       [{'path':str(out),'check':'exists'}])
    return spec, sequence

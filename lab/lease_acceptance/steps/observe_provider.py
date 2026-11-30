"""Read-only observations of the autonomous provider's results."""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

from ..model import RunContext, Step, StepFailed, Tier
from ..runner import artifact
from . import read_json, run_id
from .availability import probe_cell_availability
from .opening import _field


def _wait(description, timeout, read):
    deadline = time.monotonic() + timeout
    last = None
    while True:
        try:
            value = read()
            if value is not None:
                return value
        except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
            last = str(exc)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            detail = f': {last}' if last else ''
            raise StepFailed(f'timed out waiting for {description} after {timeout}s{detail}')
        time.sleep(min(2, remaining))


def _lease(ctx):
    lease = str(ctx.get('deal_id')).removeprefix('0x').lower()
    if not re.fullmatch(r'[0-9a-f]{64}', lease):
        raise StepFailed('invalid deal id for provider journal')
    return lease


def _store(ctx):
    from ..site import cell_paths
    return cell_paths(ctx.site)['store_dir']


def _db_path(ctx):
    """The provider's SQLite database (S3-1); the manager never takes this from the site."""
    from ..site import cell_paths
    return cell_paths(ctx.site)['db_path']


def _remote_json(ctx, script, *args):
    result = ctx.boundary('jetson').run(['python3', '-c', script, *args], timeout=20)
    if not result.ok:
        raise RuntimeError((result.stderr or result.stdout).strip()[-300:] or 'provider read failed')
    return json.loads(result.stdout)


# Extract one journal record on the Jetson: do not copy retained inputs or other
# records, which can contain private lease terms. Validate the append sequence
# and digest the same way SqliteStore.records does.
_JOURNAL = '''
import hashlib, json, pathlib, sqlite3, sys
db, lease, step = sys.argv[1:]
conn = sqlite3.connect(pathlib.Path(db).resolve().as_uri() + '?mode=ro', uri=True)
rows = conn.execute('SELECT sequence, record_json, record_sha256 FROM journal WHERE lease_id=? ORDER BY sequence',
                    (lease,)).fetchall()
records = []
for i, (sequence, text, sha) in enumerate(rows, 1):
    if sequence != i or hashlib.sha256(text.encode()).hexdigest() != sha: raise ValueError('invalid journal sequence or digest')
    r = json.loads(text)
    if r.get('sequence') != sequence: raise ValueError('invalid journal record')
    if r.get('step') == step and r.get('kind') in ('result', 'resolved'): records.append(r.get('evidence'))
print(json.dumps(records[-1] if records else None))
'''


def _journal(ctx, step):
    return _remote_json(ctx, _JOURNAL, _db_path(ctx), _lease(ctx), step)


def _message(ctx, kind):
    from .customer_runtime import call_customer_api
    response = call_customer_api(ctx, 'lease', deal_id=_lease(ctx), run_id=run_id(ctx))
    return next((message for message in response['messages'] if message.get('message_type') == kind), None)


def _save(ctx, filename, data):
    path = ctx.step_dir / filename
    path.write_text(json.dumps(data, indent=2) + '\n')
    return artifact(path)


def wait_opening_package(id='wait_opening_package', *, timeout=600):
    def run(ctx):
        request = read_json(ctx.get('opening_request'))
        def read():
            msg = _message(ctx, 'OpeningPackage')
            if msg is None:
                return None
            if msg['opening_request_hash'] != hashlib.sha256(bytes.fromhex(request['opening_request_hex'])).hexdigest() or msg['opening_request_hex'] != request['opening_request_hex']:
                raise StepFailed('provider opening package does not match the customer request')
            return msg
        package = _wait('provider OpeningPackage through the API', timeout, read)
        return {'opening_package': _save(ctx, 'OpeningPackage.json', package)}
    return Step(id, Tier.LOCAL, 'actors', 'Wait for the provider opening package through the customer runtime', run,
                needs=('opening_request', 'deal_id'), provides=('opening_package',))


def wait_lease_admitted(id='wait_lease_admitted', *, timeout=600):
    def run(ctx):
        def read():
            from .customer_runtime import call_customer_api
            evidence = call_customer_api(ctx, 'lease', deal_id=_lease(ctx), run_id=run_id(ctx))
            projection = evidence['projection']
            return {'result': {'status': 'admitted'}, 'projection': projection} if projection.get('admission_state') == 'admitted' else None
        result = _wait('provider admission through the API', timeout, read)
        return {'lease_admitted': result}
    return Step(id, Tier.LOCAL, 'actors', 'Wait for provider admission through the customer runtime', run,
                needs=('deal_id',), provides=('lease_admitted',))


_VERIFY_OPEN_NOTICE = '''
import json, sys
from pathlib import Path
from protocol.opening.open_flow import verify_open_accepted_notice

receipt, notice, run_id, deal_id, sender = sys.argv[1:]
verify_open_accepted_notice(json.loads(Path(receipt).read_text()), json.loads(notice),
                            expected_run_id=run_id, expected_deal_id=deal_id,
                            expected_sender_pubkey=sender)
'''


def wait_open_accepted_notice(id='wait_open_accepted_notice', *, timeout=1800):
    def run(ctx):
        # The active customer session already polls the provider and owns the
        # lease's writer lock. Its notice is written before its chain check.
        path = Path(ctx.get('customer_session')['workdir']) / 'OpenAcceptedNotice.json'
        notice = _wait('provider OpenAcceptedNotice from the customer session', timeout, lambda: read_json(path))
        checked = ctx.boundary('actors').run_customer_python([
            '-c', _VERIFY_OPEN_NOTICE, ctx.get('receipt0_ready')['artifact'], json.dumps(notice),
            run_id(ctx), _lease(ctx), ctx.site.require('cell.comms_public_key'),
        ], timeout=20)
        if not checked.ok:
            detail = (checked.stderr or checked.stdout).strip().splitlines()
            raise StepFailed(f'provider OPEN notice verification failed: {detail[-1][:300] if detail else "no result"}')

        manifest = read_json(ctx.get('deposit_manifest'))
        if (_field(notice['channel_address']) != _field(ctx.get('channel_address')) or
                _field(notice['channel_address']) != _field(manifest['deployed']['channel_address'])):
            raise StepFailed('provider OPEN notice names a different funded channel')

        def receipt_read():
            receipt = ctx.boundary('chain').node('getTxReceipt', notice['tx_hash'])
            if not receipt or receipt.get('blockNumber') is None:
                return None
            result = str(receipt.get('executionResult', receipt.get('status'))).lower()
            if result not in ('success', 'proven', 'finalized'):
                raise StepFailed(f'provider OPEN transaction was not successful: {result}')
            return receipt
        receipt = _wait('provider OPEN transaction on chain', timeout, receipt_read)
        # The customer's deposit manifest supplies its own terms and channel
        # instance; the signed notice supplies the public OPEN transaction.
        manifest['status'] = 'OPEN_ACCEPTED'
        manifest['open'] = {'open_tx_hash': notice['tx_hash'], 'public_inputs_hash': notice['public_inputs_hash']}
        return {'open_accepted_notice': _save(ctx, 'OpenAcceptedNotice.json', notice),
                'open_manifest': _save(ctx, 'manifest.open.json', manifest),
                'cell_open_manifest': f'{_store(ctx)}/leases/{_lease(ctx)}/manifest.open.json',
                'open_tx_hash': notice['tx_hash'], 'open_block': int(receipt['blockNumber'])}
    return Step(id, Tier.LOCAL, 'actors', 'Verify the provider OPEN notice retained by the customer session', run,
                needs=('deal_id', 'channel_address', 'deposit_manifest', 'customer_session', 'receipt0_ready'),
                provides=('open_accepted_notice', 'open_manifest', 'cell_open_manifest', 'open_tx_hash', 'open_block'))


# Raw release manifests contain private ticket randomness. Return exactly the
# public projection previously used by the harness, without writing remotely.
_RELEASE = '''
import hashlib, json, sys
raw = open(sys.argv[1], 'rb').read(); m = json.loads(raw)
a, r = m['availability'], m['release']
p = {'schema': 'lease_acceptance_public_terminal_release/v1', 'status': m['status'], 'run_id': m['run']['run_id'],
     'source_manifest_sha256': hashlib.sha256(raw).hexdigest(), 'parties': {'cell_address': m['parties']['cell_address']},
     'deployed': {'registry_address': m['deployed']['registry_address']},
     'availability': {k: a[k] for k in ('cell_commitment', 'availability_epoch_snapshot', 'final_mode')},
     'release': {k: r[k] for k in ('successor_available_epoch', 'occupied_epoch', 'terminal_release_batch_tx_hash')}}
pre = r.get('onchain_preflight')
if isinstance(pre, dict) and 'status' in pre:
 p['release']['onchain_preflight'] = {k: pre.get(k) for k in ('status', 'final_receipt_hash', 'proof_prev_receipt_hash')}
print(json.dumps(p))
'''


def wait_release_recorded(id='wait_release_recorded', *, timeout=2400):
    def run(ctx):
        evidence = _wait('provider settlement_release_recorded journal result', timeout,
                         lambda: _journal(ctx, 'settlement_release_recorded'))
        expected = f'{_store(ctx)}/leases/{_lease(ctx)}/'
        path = evidence.get('manifest', '')
        if not isinstance(path, str) or not path.startswith(expected) or '/..' in path:
            raise StepFailed('provider release manifest path is outside the lease store')
        public = _remote_json(ctx, _RELEASE, path)
        release = public['release']
        epoch = evidence['next_available_epoch']
        if (public['status'] != 'TERMINAL_RELEASED' or public['availability']['final_mode'] != 'AVAILABLE'
                or _field(epoch) != _field(ctx.get('availability_epoch')) + 2
                or _field(epoch) != _field(release['successor_available_epoch'])
                or _field(epoch) != _field(public['availability']['availability_epoch_snapshot'])
                or _field(evidence['tx_hash']) != _field(release['terminal_release_batch_tx_hash'])):
            raise StepFailed('provider release journal and public release projection disagree')
        return {'available_epoch': epoch, 'cell_release_manifest': _save(ctx, 'public-release.json', public),
                'terminal_release_onchain': release.get('onchain_preflight', {}),
                'terminal_release_tx_hash': evidence['tx_hash']}
    return Step(id, Tier.LOCAL, 'jetson', 'Wait for the manager to record the release and read its public projection', run,
                needs=('deal_id', 'availability_epoch'), provides=('available_epoch', 'cell_release_manifest',
                                                                  'terminal_release_onchain', 'terminal_release_tx_hash'))


def wait_cell_available(id='probe_after_release', *, timeout=1800):
    probe = probe_cell_availability(id, epoch_from='available_epoch')
    def run(ctx):
        def read():
            try:
                return probe.perform(ctx)
            except StepFailed as exc:
                raise RuntimeError(str(exc)) from exc
        return _wait('cell AVAILABLE at successor epoch on chain', timeout, read)
    return Step(id, Tier.LOCAL, 'actors', 'Wait for the cell to be AVAILABLE at the successor epoch', run,
                needs=probe.needs, provides=probe.provides)


_FINALIZED = '''
import json, sys
m = json.load(open(sys.argv[1]))
s = m['settlement']
print(json.dumps({'status': m['status'], 'settled_sequence': s['settled_sequence'], 'tx_hash': s['finalize_tx_hash']}))
'''


def wait_provider_settlement(id='wait_provider_settlement', *, sequence_from='run_operations_accepted_sequence', timeout=2400):
    """Observe the provider's finalization and verify its chain receipt."""
    def run(ctx):
        path = f'{_store(ctx)}/leases/{_lease(ctx)}/settlement/finalized.json'
        def read():
            data = _remote_json(ctx, _FINALIZED, path)
            if not isinstance(data, dict) or data.get('status') != 'FINALIZED':
                return None
            if int(data['settled_sequence']) != int(ctx.get(sequence_from)):
                raise StepFailed('provider finalized at a different sequence than the last co-signed receipt')
            receipt = ctx.boundary('chain').node('getTxReceipt', data['tx_hash'])
            if not receipt or receipt.get('blockNumber') is None:
                return None
            if str(receipt.get('executionResult', receipt.get('status'))).lower() not in ('success', 'proven', 'finalized'):
                raise StepFailed('provider finalization transaction was not successful')
            return {'settled_sequence': int(data['settled_sequence']), 'finalize_channel_block': int(receipt['blockNumber'])}
        return _wait('provider finalization on chain', timeout, read)
    return Step(id, Tier.LOCAL, 'chain', 'Wait for provider finalization at the last co-signed receipt', run,
                needs=('deal_id', sequence_from), provides=('settled_sequence', 'finalize_channel_block'))


_SLOT = '''
import json, pathlib, sqlite3, sys
db = pathlib.Path(sys.argv[1])
conn = sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True)
row = conn.execute('SELECT lease_id FROM slot WHERE id=1').fetchone()
if row is None:
 print(json.dumps({'held': False}))
else:
 if not isinstance(row[0], str) or not row[0]:
  raise ValueError('invalid provider slot record')
 print(json.dumps({'held': True, 'lease_id': row[0]}))
'''


def wait_provider_slot_clear(id='wait_provider_slot_clear', *, timeout=600):
    """Observe manager retirement and an empty slot before another lease."""
    def run(ctx):
        def read():
            slot = _remote_json(ctx, _SLOT, _db_path(ctx))
            if not isinstance(slot, dict) or type(slot.get('held')) is not bool:
                raise ValueError('invalid provider slot observation')
            if not slot['held']:
                return True
            if str(slot.get('lease_id', '')).removeprefix('0x').lower() != _lease(ctx):
                raise StepFailed('a different lease holds the provider slot')
            return None
        _wait('provider slot to clear after release', timeout, read)
        return {'provider_slot_clear': True}
    return Step(id, Tier.LOCAL, 'jetson', 'Wait for the manager to retire the lease and clear its slot', run,
                needs=('deal_id',), provides=('provider_slot_clear',))


_CLOSE = '''
import json, sys
m = json.load(open(sys.argv[1]))
s = m['settlement']
print(json.dumps({'status': m['status'], 'settled_sequence': s['settled_sequence'],
                  'tx_hash': s['close_tx_hash'], 'challenge_window': s['challenge_window_blocks'],
                  'close_actor': s['close_actor']}))
'''

_POLICY_GRACE = '''
import json, sys
p = json.load(open(sys.argv[1]))
print(json.dumps({'customer_grace_blocks': p['customer_grace_blocks']}))
'''


def wait_provider_close(id='wait_provider_close', *, sequence_from='run_operations_accepted_sequence', timeout=2400):
    """Observe the provider's idle close and calculate the remaining lab blocks.

    The manager's first observation of a closed channel is the start of its
    conservative finalization clock. Read the policy that the scenario actually
    started, rather than assuming a grace period or comparing machine clocks.
    """
    def run(ctx):
        config = ctx.get('manager_service')
        if not config.get('short_idle') or config.get('config', {}).get('lab_settlement_gate'):
            raise StepFailed('provider-close scenario requires the short-idle policy and no settlement gate')
        policy_path = config.get('config', {}).get('policy_file')
        if not isinstance(policy_path, str) or not policy_path.startswith('/'):
            raise StepFailed('manager short-idle policy path is missing')
        try:
            policy = _remote_json(ctx, _POLICY_GRACE, policy_path)
        except (OSError, ValueError, RuntimeError) as exc:
            raise StepFailed(f'cannot read manager short-idle policy: {exc}') from exc
        grace = policy.get('customer_grace_blocks') if isinstance(policy, dict) else None
        if type(grace) is not int or grace < 0:
            raise StepFailed('manager policy lacks a valid customer_grace_blocks value')

        def read():
            terminal = _journal(ctx, 'settlement_close')
            actor = _journal(ctx, 'actor:settlement_close_channel')
            observed = _journal(ctx, 'settlement_closed_seen')
            if not terminal or not terminal.get('result', {}).get('terminal_receipt') or not actor or not observed:
                return None
            if actor.get('status') != 'done' or len(actor.get('sent', [])) != 1:
                raise StepFailed('provider close journal has no single successful transaction')
            block = observed.get('block')
            if type(block) is not int or block < 0:
                raise StepFailed('manager close observation has an invalid block')
            data = _remote_json(ctx, _CLOSE, f'{_store(ctx)}/leases/{_lease(ctx)}/settlement/close.json')
            if not isinstance(data, dict) or data.get('status') != 'CLOSE_PENDING':
                return None
            if (int(data['settled_sequence']) != int(ctx.get(sequence_from)) or
                    data['close_actor'].get('protocol_role') != 'cell' or data['tx_hash'] != actor['sent'][0]):
                raise StepFailed('provider close does not match the last co-signed receipt or journal')
            window = int(data['challenge_window'])
            if window != int(ctx.get('challenge_window')) or window < 0:
                raise StepFailed('provider close challenge window differs from the agreed terms')
            receipt = ctx.boundary('chain').node('getTxReceipt', data['tx_hash'])
            if not receipt or receipt.get('blockNumber') is None:
                return None
            if str(receipt.get('executionResult', receipt.get('status'))).lower() not in ('success', 'proven', 'finalized'):
                raise StepFailed('provider close transaction was not successful')
            head = ctx.boundary('chain').tips()['proposed']
            if type(head) is not int or head < block or block < int(receipt['blockNumber']):
                raise StepFailed('manager close observation and chain blocks disagree')
            return {'provider_close_tx_hash': data['tx_hash'], 'provider_close_block': int(receipt['blockNumber']),
                    'provider_close_observed_block': block, 'provider_finalize_target': block + window + grace + 1}
        return _wait('provider idle close and first closed-channel observation', timeout, read)

    return Step(id, Tier.LOCAL, 'jetson', 'Wait for the provider idle close and calculate the challenge and grace blocks', run,
                needs=('deal_id', sequence_from, 'challenge_window', 'manager_service'),
                provides=('provider_close_tx_hash', 'provider_close_block', 'provider_close_observed_block', 'provider_finalize_target'))


def calculate_finalize_blocks(id='calculate_finalize_blocks'):
    """Calculate remaining L2 blocks immediately before lab block advancement."""
    def run(ctx):
        head = ctx.boundary('chain').tips()['proposed']
        target = ctx.get('provider_finalize_target')
        if type(head) is not int or type(target) is not int or head < 0 or target < 0:
            raise StepFailed('invalid chain head or provider finalization target')
        return {'provider_finalize_blocks': max(0, target - head)}
    return Step(id, Tier.LOCAL, 'chain', 'Calculate remaining challenge and grace blocks', run,
                needs=('provider_finalize_target',), provides=('provider_finalize_blocks',))

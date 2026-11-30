"""Settle the paid lease left OPEN by the 14 November R2 restart timeout.

The source run remains stopped. The only live actions here are the ordinary
customer settlement steps. The customer session, controller and manager are
observed in place and no fault injection is part of this scenario.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from .. import services
from ..model import Outcome, RunContext, Scenario, Step, StepFailed, Tier
from ..runner import INDEX_SCHEMA, artifact, release_pins, step_dirs
from ..steps import actor_step, keep_public, lease, read_json
from ..steps.observe_provider import _remote_json
from ..steps.opening import _field
from ..steps.session import _pid_alive
from .common import settle_and_release
from .recover_stranded_escrow import read_channel_args

NAME = 'recover_interrupted_paid_lease'
SOURCE_SCENARIO = 'manager_kill_between_polls'
SOURCE_RUN = f'{SOURCE_SCENARIO}-20261114T192906Z'
# A fixed directory makes the runner's live intents cover every attempt to
# recover this lease. Use --run-id for creation and --resume thereafter.
RECOVERY_RUN = f'{NAME}-20261114T192906Z'
SOURCE_INDEX_SHA = '58d73a1014f6b6efb17b8fdb6bb90a2fbec7fedebbfc77a1c1de94cf7b0c3f36'
FAULT_INTENT_SHA = 'f26c5b775d66aa65bc426693152bc2cf2e4ff678c91e0c0d4ffbe69ef95e3ea5'
FAULT = 'interrupt_manager_between_polls'
NEW_PID = 4029985
NEW_START_TICKS = '35929898'
NEW_BOOT = '251f4e63-f4dc-40c4-bf1b-d6c48f6344ef'
NEW_INSTANCE = '989e9e94-5ce3-4071-99fd-51b8ce252448'
NEW_STARTED = '2026-11-14T19:42:22.989108+00:00'
CAPTURE_SHA = '36eed95c70ac62bb0bee9a690013b0debb440a0eca5349a33888a036c4965bcf'
SESSION_LOG_SHA = '77136ba0b73b547cf9720a4911fdb1e4559d496b2a3eb0b0ca3429343616ec67'
# The same scalar field reduction used by the receipt-only settlement circuit.
BN254_FIELD_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617
PUBLIC_INPUTS = ('open_confirmed', 'receipt0_ready', 'open_manifest', 'registration_input')
REUSED = ('customer_session', 'prc_work_output', 'job_id', 'controller_service', 'coordinator_service',
          'deal_id', 'availability_epoch', 'channel_address', 'escrow_token', 'balance_after_fund',
          'open_tx_hash', 'open_block', 'receipt0_field_hash', 'acceptance_deadline')
TERMS = ('escrow_amount', 'max_transitions', 'challenge_window')


def _require(condition, reason):
    if not condition:
        raise StepFailed(reason)


def _canonical(ctx):
    expected = ctx.site.results_root / NAME / RECOVERY_RUN
    _require(ctx.run_dir == expected and ctx.run_dir.resolve() == expected,
             f'use the bound recovery directory {expected} (--run-id {RECOVERY_RUN})')


def _source(ctx):
    source = ctx.site.results_root / SOURCE_SCENARIO / SOURCE_RUN
    index = artifact(source / 'run-index.json')
    intent = artifact(source / f'{FAULT}-intent.json')
    _require(index['sha256'] == SOURCE_INDEX_SHA and intent['sha256'] == FAULT_INTENT_SHA,
             'source run index or fault intent differs from the reviewed record')
    return source, index, intent


def _check_capture(session, work, job_id, receipt0):
    log = artifact(session['log'])
    capture = artifact(Path(session['workdir']) / 'receipts.json')
    _require(not _pid_alive(session['pid']) and log['sha256'] == SESSION_LOG_SHA
             and capture['sha256'] == CAPTURE_SHA,
             'the original customer session is still active or its retained evidence changed')
    lines = Path(log['artifact']).read_text().splitlines()
    receipts = read_json(capture)
    _require('CLIENT_LIVE_JOB_SESSION_DONE' in lines and f'RUN_ID={SOURCE_RUN}' in lines
             and f'DEAL_ID={job_id}' in lines and receipts['job_id'] == job_id
             and receipts['chain_valid'] is True and receipts['receipt_count'] == 4
             and [r['sequence'] for r in receipts['receipts']] == [0, 1, 2, 3],
             'customer capture does not show the completed two-operation lease')
    hashes = []
    for entry in receipts['receipts']:
        seq = entry['sequence']
        raw = bytes.fromhex(entry['receipt_hex'])
        _require(len(raw) == 334 and raw[:32].hex() == job_id and int.from_bytes(raw[32:36], 'little') == seq
                 and (not hashes or raw[36:68].hex() == hashes[-1])
                 and (any(raw[270:334]) if seq < 3 else not any(raw[270:334])),
                 'customer receipts have a different job, sequence, signature or predecessor')
        if seq == 0:
            _require(raw == receipt0, 'customer capture and authenticated Receipt0 differ')
        elif seq in (1, 2):
            path = Path(work) / f'{seq - 1:02d}' / 'confirmed-receipt.bin'
            _require(path.read_bytes() == raw, 'customer capture and operation receipt differ')
        hashes.append(hashlib.sha256(raw).hexdigest())
    return log, capture, hashes[2], hashes[3]


def load_source(ctx):
    _canonical(ctx)
    source, index_record, intent_record = _source(ctx)
    index = read_json(index_record)
    steps = index['steps']
    fault_offset = next(i for i, step in enumerate(steps) if step['id'] == FAULT)
    fault = steps[fault_offset]
    observed = fault['observed']
    kill = observed['kill']
    old = observed['intent']
    _require(index['schema'] == INDEX_SCHEMA and index['scenario'] == SOURCE_SCENARIO
             and index['run_id'] == SOURCE_RUN and index['status'] == 'stopped'
             and index['approval']['release'] == release_pins(ctx.site)
             and all(step['status'] == 'passed' for step in steps[:fault_offset])
             and all(step['status'] == 'pending' and not step_dirs(source, step['id'])
                     for step in steps[fault_offset + 1:]), 'source run is not the stopped, unsettled lease')
    _require(fault['status'] == 'stopped' and fault['side_effect'] is True
             and fault['error'] == 'restarted manager has not completed a poll'
             and old == read_json(intent_record) and old['point'] == 'between_polls'
             and kill['killed'] is True and kill['gone'] is True and kill['phase']['wait_left_s'] >= 0.25
             and observed['restarted_pid'] == NEW_PID and old['pid'] != NEW_PID
             and kill['phase']['instance_id'] != NEW_INSTANCE,
             'source fault does not show the verified kill, restart and poll timeout')

    passed = {name: value for step in steps[:fault_offset] for name, value in step['outputs'].items()}
    out = {name: passed[name] for name in REUSED}
    out.update({name: index['params'][name] for name in TERMS})
    for name in PUBLIC_INPUTS:
        value = passed[name]
        path = Path(value['artifact']).resolve(strict=True)
        _require(path.is_relative_to(source / 'steps') and artifact(path) == value,
                 f'source {name} artifact moved or changed')
        out[name] = keep_public(ctx, path, f'source-{path.name}')
        _require(out[name]['sha256'] == value['sha256'], f'source {name} changed during copy')
    manifest = read_json(out['open_manifest'])
    terms = manifest['deal_terms']
    confirmation, ready = read_json(out['open_confirmed']), read_json(out['receipt0_ready'])
    customer = ctx.site.require('customer.account')
    deal, channel = out['deal_id'], out['channel_address']
    _require(manifest['status'] == 'OPEN_ACCEPTED' and manifest['run']['run_id'] == SOURCE_RUN
             and manifest['run']['deal_id_hex'] == deal == out['job_id']
             and manifest['parties']['client_wallet_alias'] == customer['alias']
             and _field(manifest['parties']['client_address']) == _field(customer['address'])
             and manifest['deployed']['channel_address'] == channel
             and manifest['deployed']['token_address'] == out['escrow_token']
             and all(_field(terms[name]) == out[name] for name in TERMS)
             and out['balance_after_fund'] == 0
             and manifest['open']['open_tx_hash'] == out['open_tx_hash']
             and confirmation['status'] == 'OPEN_CONFIRMED'
             and all(item['run_id'] == SOURCE_RUN and item['deal_id'] == deal
                     and _field(item['channel_address']) == _field(channel) for item in (confirmation, ready))
             and _field(confirmation['latest_receipt_hash']) == _field(ready['receipt_0_hash'])
             == _field(out['receipt0_field_hash']), 'customer, OPEN, or settlement terms differ from the source lease')

    session, work = out['customer_session'], out['prc_work_output']
    role = Path(ctx.site.require('customer.role_root')).resolve() / 'lease-acceptance' / SOURCE_RUN
    directory = Path(session['workdir'])
    _require(directory.resolve() == role / 'start_customer_session.1'
             and Path(session['log']).resolve() == directory / 'session.log'
             and Path(work).resolve() == role / 'build_prc_work_spec.1' / 'work-evidence',
             'customer evidence is outside the source run role directory')
    log, capture, co_signed, terminal = _check_capture(session, work, deal, bytes.fromhex(ready['receipt_0_hex']))
    return {**out, 'source_run_index': index_record, 'source_fault_intent': intent_record,
            'source_fault_observed': observed, 'source_session_log': log, 'source_receipt_capture': capture,
            'source_settlement_receipt_sha256': co_signed, 'source_terminal_sha256': terminal}


# A read-only snapshot. Export public identities and hashes only, not the
# provider configuration, journal inputs or receipt bytes.
_PROVIDER = r'''
import hashlib, json, os, pathlib, sqlite3, sys, time
pid, ticks, boot, path, release, lease = sys.argv[1:]
def same_process():
    proc = pathlib.Path('/proc') / pid
    fields = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
    argv = (proc / 'cmdline').read_bytes().rstrip(b'\0').decode().split('\0')
    return (fields[0] not in ('T', 't', 'Z', 'X') and fields[19] == ticks
            and pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip() == boot
            and os.readlink(proc / 'cwd') == release
            and argv[1:] == ['-I', '-S', 'runtime/cell/provider/launch.py', 'runtime.cell.provider', '--config', path])
if not same_process(): raise ValueError('restarted process identity changed')
config_bytes = pathlib.Path(path).read_bytes()
cfg = json.loads(config_bytes)
status = json.loads((pathlib.Path(cfg['store_dir']) / 'status.json').read_text())
with sqlite3.connect(pathlib.Path(cfg['db_path']).resolve().as_uri() + '?mode=ro', uri=True) as db:
    db.execute('BEGIN')
    slot = db.execute('SELECT lease_id FROM slot WHERE id=1').fetchone()
    rows = db.execute('SELECT sequence, record_json, record_sha256 FROM journal WHERE lease_id=? ORDER BY sequence', (lease,)).fetchall()
journal = []
for index, (sequence, raw, sha) in enumerate(rows, 1):
    r = json.loads(raw)
    if index != sequence or r['sequence'] != sequence or hashlib.sha256(raw.encode()).hexdigest() != sha:
        raise ValueError('invalid provider journal sequence or digest')
    journal.append(r)
def records(step):
    return [r['evidence'] for r in journal if r['step'] == step and r['kind'] in ('result', 'resolved')]
claims = records('admission_claim')
claim = claims[0] if len(claims) == 1 else {}
context = claim.get('activation', {}).get('authorization_context', {})
resolved = {r['action_id'] for r in journal if r['kind'] in ('result', 'resolved')}
unresolved = [r['step'] for r in journal if r['kind'] == 'intent' and r['action_id'] not in resolved]
settlement_activity = [r['step'] for r in journal if r['step'].startswith(('settlement_', 'actor:settlement_'))
                       and (r['step'], r['kind']) != ('settlement_terminal_seen', 'result')]
open_actions = records('actor:accept_open')
opens = [r.get('sent') for r in open_actions if r.get('status') == 'done']
receipts = (pathlib.Path(cfg['receipt_store_dir']) / (lease + '.jsonl')).read_bytes()
if not receipts.endswith(b'\n'): raise ValueError('incomplete provider receipt store')
events = [json.loads(line) for line in receipts.splitlines()]
terminal = [hashlib.sha256(bytes.fromhex(r['receipt'])).hexdigest() for r in events if r['event'] == 'close_job']
policy = json.loads(pathlib.Path(cfg['policy_file']).read_text())
if not same_process(): raise ValueError('restarted process identity changed during the read')
print(json.dumps({'pid': int(pid), 'start_ticks': ticks, 'boot': boot, 'config_path': path,
  'config_sha256': hashlib.sha256(config_bytes).hexdigest(), 'remote_now': time.time(),
  'status': {k: status[k] for k in ('instance_id', 'started_at', 'last_poll_at', 'last_poll_block')},
  'slot': slot[0] if slot else None, 'generation': claim.get('generation'),
  'run_id': context.get('run_id'), 'deal_id': context.get('deal_id'), 'job_id': context.get('job_id'),
  'channel': context.get('channel_address'), 'unresolved': unresolved,
  'settlement_activity': settlement_activity, 'opens': opens,
  'terminal_seen': records('settlement_terminal_seen'), 'terminal': terminal,
  'customer_grace_blocks': policy['customer_grace_blocks']}))
'''


def _timestamp(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()


def _check_provider(ctx, observed, cfg):
    poll = observed['status']
    source = ctx.get('source_fault_observed')
    config_digest = hashlib.sha256((json.dumps(cfg, sort_keys=True) + '\n').encode()).hexdigest()
    _require((observed['pid'], observed['start_ticks'], observed['boot'], observed['config_path'],
              observed['config_sha256']) == (NEW_PID, NEW_START_TICKS, NEW_BOOT,
                                              source['intent']['config_path'], config_digest)
             and poll['instance_id'] == NEW_INSTANCE and poll['started_at'] == NEW_STARTED
             and _timestamp(poll['last_poll_at']) >= _timestamp(NEW_STARTED) > source['kill']['killed_at']
             and type(poll['last_poll_block']) is int and poll['last_poll_block'] >= ctx.get('open_block'),
             'new completed poll does not belong to the verified restarted manager')
    deal = ctx.get('deal_id')
    _require(observed['slot'] == observed['deal_id'] == observed['job_id'] == deal and observed['run_id'] == SOURCE_RUN
             and _field(observed['channel']) == _field(ctx.get('channel_address'))
             and observed['generation'] == 23
             and len(observed['opens']) == 1 and len(observed['opens'][0]) == 1
             and _field(observed['opens'][0][0]) == _field(ctx.get('open_tx_hash'))
             and observed['terminal'] == [ctx.get('source_terminal_sha256')]
             and not observed['unresolved'] and not observed['settlement_activity'],
             'provider slot, receipts or journal differ from the bound OPEN lease; reconcile before settlement')
    terminal = observed['terminal_seen']
    grace = observed['customer_grace_blocks']
    _require(len(terminal) == 1 and type(terminal[0]['block']) is int and type(grace) is int
             and ctx.get('open_block') <= terminal[0]['block'] <= poll['last_poll_block']
             and grace >= services.LAB_CUSTOMER_GRACE_BLOCKS,
             'the normal customer settlement grace window could not be established')
    return observed['remote_now'] - _timestamp(poll['last_poll_at'])


def _provider_snapshot(ctx, *, timeout=300):
    source = ctx.get('source_fault_observed')
    current = services.load_state(ctx.site)['manager']
    cfg = services.manager_config(ctx.site)
    path = source['intent']['config_path']
    _require(current['pid'] == NEW_PID and current['config_path'] == path and current['config'] == cfg
             and current['short_idle'] is False, 'recorded services no longer identify the expected normal manager')
    deadline = time.monotonic() + timeout
    while True:
        data = _remote_json(ctx, _PROVIDER, str(NEW_PID), NEW_START_TICKS, NEW_BOOT, path,
                            cfg['release_dir'], ctx.get('deal_id'))
        age = _check_provider(ctx, data, cfg)
        if -5 <= age <= max(30, 3 * cfg['poll_seconds']):
            return data
        _require(time.monotonic() < deadline, 'verified restarted manager has no fresh completed poll')
        time.sleep(2)


def _collect_channel(ctx, wd, result):
    path = wd / 'channel.json'
    channel = read_json(path)
    manifest = read_json(ctx.get('open_manifest'))
    _require(_field(channel['status']) == 1 and _field(channel['settled_sequence']) == 0
             and _field(channel['final_receipt_hash']) == 0
             and _field(channel['latest_receipt_hash']) == _field(ctx.get('receipt0_field_hash'))
             and _field(channel['deal_terms_commitment']) == _field(manifest['deal_terms']['deal_terms_commitment'])
             and _field(channel['acceptance_deadline_block']) == ctx.get('acceptance_deadline')
             and _field(channel['challenge_window']) == ctx.get('challenge_window'),
             'channel is no longer the original OPEN at Receipt0; reconcile before settlement')
    return {'recovery_channel': keep_public(ctx, path), 'recovery_channel_block': channel['block']}


def _stage_proof(ctx):
    actors = ctx.boundary('actors')
    key = hashlib.sha256(RECOVERY_RUN.encode()).hexdigest()
    workspace = actors.customer_root.resolve() / 'lease-acceptance' / 'runtime-stages' / key
    expected = workspace / 'settlement_proof' / 'live_cosig_proof.json'
    proof = Path(ctx.get('settlement_proof'))
    _require(proof.resolve(strict=True) == expected, 'settlement proof is outside the recovery role directory')
    raw = proof.read_bytes()
    value = json.loads(raw)
    inputs = value['publicInputs']
    _require(value['schema_version'] == 'live_receipt_only_cosig_proof_v1' and isinstance(inputs, list) and len(inputs) == 6
             and tuple(map(_field, inputs[:4])) == (
                 _field(ctx.get('source_settlement_receipt_sha256')) % BN254_FIELD_MODULUS,
                 _field(ctx.get('deal_id')), 2, _field(ctx.get('receipt0_field_hash'))),
             'settlement proof does not bind the source sequence-2 receipt and Receipt0')
    staged = expected.with_name('recovery-validated-proof.json')
    try:
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, 'wb') as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
    _require(staged.resolve(strict=True) == staged and staged.read_bytes() == raw,
             'retained copy differs from the validated settlement proof')
    invocation = workspace / 'close_channel' / 'customer-actor-stage.json'
    if invocation.exists():
        args = read_json(invocation)['args']
        _require(args.count('--proof') == 1 and args[args.index('--proof') + 1] == str(staged),
                 'existing recovery close invocation does not use the validated proof copy')
    return artifact(staged)


def _preflight(ctx):
    _canonical(ctx)
    _, index, _ = _source(ctx)
    _require(read_json(index)['approval']['release'] == release_pins(ctx.site), 'the source release pin changed')
    _require(ctx.get('run_operations_accepted_sequence') == 2 and ctx.get('live_receipt_count') == 4
             and ctx.get('live_receipts')['sha256'] == CAPTURE_SHA, 'ordinary observers did not validate the source receipts')
    proof = _stage_proof(ctx)
    chain = ctx.boundary('chain')
    receipt = chain.node('getTxReceipt', ctx.get('open_tx_hash'))
    _require(receipt and receipt.get('executionResult') == 'success'
             and int(receipt['blockNumber']) == ctx.get('open_block'), 'original OPEN receipt is no longer mined at its recorded block')

    read = actor_step(id='recovery_channel', role='customer', actor='lease_acceptance:chain_read.mjs', tier=Tier.LOCAL,
                      summary='Read the bound OPEN channel with zero sends', args=read_channel_args, transactions=0,
                      collect=_collect_channel, provides=('recovery_channel', 'recovery_channel_block'))
    preflight_dir = ctx.step_dir / 'preflight'
    preflight_dir.mkdir(exist_ok=True, mode=0o700)
    evidence = read.perform(_source_view(ctx, step_dir=preflight_dir))
    observed = _provider_snapshot(ctx)
    head = chain.tips()['proposed']
    pool = chain.l1('txpool_status')
    horizon = observed['terminal_seen'][0]['block'] + observed['customer_grace_blocks']
    _require(head == evidence['recovery_channel_block'] and observed['status']['last_poll_block'] <= head
             and head + 1 < horizon and chain.node('getPendingTxCount') == 0
             and all(int(pool[key], 16) == 0 for key in ('pending', 'queued')),
             'chain head, pending transactions, or provider grace no longer allow the customer close')
    _require(artifact(proof['artifact']) == proof, 'settlement proof changed during close preflight')
    return {**evidence, 'recovery_provider': observed, 'provider_close_earliest_block': horizon,
            'recovery_settlement_proof': proof}


def _source_view(ctx, *, step_dir=None):
    inner = RunContext(site=ctx.site, params=ctx.params, outputs=ctx._outputs, run_dir=ctx.run_dir,
                       step_dir=step_dir or ctx.step_dir, boundaries=ctx.boundaries, dry_run=ctx.dry_run)
    inner.lease_run_id = SOURCE_RUN
    return inner


def _reuse(step):
    def run(ctx):
        _canonical(ctx)
        preflight = None
        view = _source_view(ctx)
        if step.id == 'close_channel':
            try:
                preflight = _preflight(ctx)
            except Exception as exc:
                raise StepFailed(f'close preflight refused before any settlement send: {exc}') from None
            view._outputs['settlement_proof'] = preflight['recovery_settlement_proof']['artifact']
        evidence = dict(step.run(view))
        if preflight is not None:
            evidence['recovery_preflight'] = preflight
        return evidence

    def check(ctx, evidence):
        _canonical(ctx)
        outputs = dict(step.check(_source_view(ctx), evidence))
        if step.id == 'close_channel':
            outputs.update(evidence['recovery_preflight'])
        return outputs

    extras = ('recovery_channel', 'recovery_channel_block', 'recovery_provider', 'provider_close_earliest_block',
              'recovery_settlement_proof')
    gate_needs = ('run_operations_accepted_sequence', 'live_receipt_count', 'live_receipts',
                  'open_tx_hash', 'open_block', 'channel_address', 'receipt0_field_hash',
                  'acceptance_deadline', 'challenge_window', 'source_fault_observed', 'deal_id',
                  'source_settlement_receipt_sha256', 'source_terminal_sha256')
    return replace(step, run=run, check=check if step.check else None,
                   needs=step.needs + (gate_needs if step.id == 'close_channel' else ()),
                   provides=step.provides + (extras if step.id == 'close_channel' else ()))


SCENARIO = Scenario(
    NAME, f'Settle the paid lease from stopped run {SOURCE_RUN} using its existing customer receipts',
    (Step('load_source', Tier.LOCAL, 'local', 'Bind the stopped run, fault evidence, and retained customer receipts',
          load_source, provides=(*REUSED, *TERMS, *PUBLIC_INPUTS, 'source_run_index', 'source_fault_intent',
                                 'source_fault_observed', 'source_session_log', 'source_receipt_capture',
                                 'source_settlement_receipt_sha256', 'source_terminal_sha256')),
     *map(_reuse, (lease.run_operations(operations=('A', 'B')),
                   *settle_and_release(zero_work=False, sequence_from='run_operations_accepted_sequence')))),
    Outcome({'settled_sequence': 2, 'cell_payout': 20, 'customer_refund': 980}),
)

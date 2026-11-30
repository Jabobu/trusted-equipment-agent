"""Watch opened channels and protect provider settlement.

``config`` supplies ``receipt_store_dir``, ``private_state``, ``vk_whitelist``,
``cell_account``. The open manifest and attestation evidence are read at fixed
paths in each lease store. All actor steps use the runner's own
intent/reconciliation journal.
"""
from __future__ import annotations

from bisect import bisect_right
import hashlib
import json
import os
import secrets
import shutil
from pathlib import Path

from protocol.coordinator_control import CLEANUP_BLOCK_OPERATION_PENDING, validate_reply
from protocol.opening.open_flow import bytes32_to_field_hex
from protocol.receipts.client_protocol import ReceiptV2

from .chain import MAX_TERMINAL_CHANNELS, is_probe_lease
from .interfaces import ActorEffect, check_poll_stop
from .coordinator_evidence import CoordinatorEvidence
from .evidence import finalized_candidate, retired_unopened_candidate
from .store import digest


class _Blocked(Exception):
    pass


class _Gated(Exception):
    pass


def _gate(ctx, lease, step, sequence, description):
    if not ctx.config.get('lab_settlement_gate', False):
        return
    directory = ctx.store.root / 'lab-gate'
    pending = directory / (lease + '.' + step + '.pending.json')
    release = directory / (lease + '.' + step + '.release')
    evidence = {'lease_id': lease, 'step': step, 'sequence': sequence, 'description': description}
    try:
        directory.mkdir(mode=0o700, exist_ok=True)
        if not pending.exists():
            ctx.store._replace(pending, evidence)
        elif json.loads(pending.read_text()) != evidence:
            raise ValueError('pending gate evidence changed')
        if not release.is_file():
            raise _Gated()
    except (OSError, ValueError) as exc:
        raise _Blocked('settlement gate unavailable: ' + str(exc)) from exc


def _record(store, lease, step, evidence):
    store.append(lease, action_id=secrets.token_hex(16), step=step, kind='result',
                 input_digest=digest(evidence), evidence=evidence)


def _step_result(records, step):
    return next((r for r in reversed(records) if r['step'] == step and r['kind'] in ('result', 'resolved')), None)


def _control(ctx, lease, generation, step, payload, *, retry_refusal=False,
             journal_step=None, allow_unresolved=()):
    data = {'op': step, 'lease_id': lease, 'generation': generation, **payload}
    key = digest(data)
    records = ctx.store.records(lease)
    name = journal_step or 'settlement_' + step
    prior = next((r for r in reversed(records) if r['step'] == name and
                  r['input_digest'] == key and r['kind'] in ('result', 'resolved')), None)
    if (prior and prior['evidence']['result'].get('status') != 'pending' and
            not (retry_refusal and prior['evidence']['result'].get('ok') is False)):
        result = prior['evidence']['result']
        if result.get('ok') is False:
            raise _Blocked('coordinator ' + step + ' refused')
        return result
    intents = {r['action_id']: r for r in records if r['kind'] == 'intent'}
    completed = {r['action_id'] for r in records if r['kind'] in ('result', 'resolved')}
    for action, intent in intents.items():
        if action not in completed and not intent['step'].startswith('actor:') and action not in allow_unresolved:
            raise _Blocked('unresolved intent: ' + intent['step'])
    action = secrets.token_hex(16)
    check_poll_stop(ctx)
    ctx.store.append(lease, action_id=action, step=name, kind='intent', input_digest=key, evidence={})
    try:
        reply = ctx.coordinator.request({**data, 'action_id': action, 'input_digest': key})
        validate_reply(reply, step)
        result = reply.get('result') if reply['ok'] else reply
        if not isinstance(result, dict):
            raise ValueError('invalid coordinator result')
    except Exception as exc:
        ctx.store.append(lease, action_id=action, step=name, kind='uncertain', input_digest=key, evidence={})
        raise _Blocked('uncertain coordinator ' + step) from exc
    ctx.store.append(lease, action_id=action, step=name, kind='result', input_digest=key, evidence={'result': result})
    if result.get('ok') is False:
        raise _Blocked('coordinator ' + step + ' refused')
    return result


def _receipts(data, lease):
    """Read confirmed prefix and terminal from coordinator's append-only events."""
    confirmed, pending, terminal = [], None, None
    if data and not data.endswith(b'\n'):
        raise ValueError('incomplete receipt store')
    for line in data.splitlines():
        event = json.loads(line)
        if not isinstance(event, dict):
            raise ValueError('receipt event is not an object')
        name = event.get('event')
        if name == 'begin_job':
            pending = event['receipt']
        elif name in ('confirm_state', 'prc_receipt_confirmed'):
            if terminal is not None:
                raise ValueError('confirmation after terminal receipt')
            raw = event.get('receipt')
            if raw is None:
                if pending is None:
                    raise ValueError('confirmation has no pending receipt')
                b = bytearray.fromhex(pending)
                signature = bytes.fromhex(event['client_cosig'])
                if len(signature) != 64 or len(b) != 334:
                    raise ValueError('invalid receipt signature')
                b[270:334] = signature
                raw = b.hex()
            receipt = ReceiptV2.from_hex(raw)
            if receipt.job_id.hex() != lease.removeprefix('0x') or receipt.client_cosig == bytes(64):
                raise ValueError('invalid confirmed receipt')
            if confirmed and receipt.sequence == confirmed[-1].sequence and receipt.to_bytes() == confirmed[-1].to_bytes():
                continue
            if (not confirmed and receipt.sequence != 0) or (confirmed and
                    (receipt.sequence != confirmed[-1].sequence + 1 or
                     receipt.prev_hash != hashlib.sha256(confirmed[-1].to_bytes()).digest())):
                raise ValueError('confirmed receipt chain is incomplete')
            confirmed.append(receipt)
            pending = None
        elif name in _TERMINAL_EVENTS:
            terminal = ReceiptV2.from_hex(event.get('receipt') or event['terminal_receipt'])
            if (terminal.job_id.hex() != lease.removeprefix('0x') or not confirmed or
                    terminal.client_cosig != bytes(64) or
                    terminal.sequence != confirmed[-1].sequence + 1 or
                    terminal.prev_hash != hashlib.sha256(confirmed[-1].to_bytes()).digest()):
                raise ValueError('terminal receipt does not extend confirmed prefix')
    if not confirmed:
        raise ValueError('no confirmed Receipt0')
    return confirmed[-1], terminal


def _backup(ctx, lease, source, target):
    step = 'settlement_backup'
    records = ctx.store.records(lease)
    prior = _step_result(records, step)
    if prior:
        if not target.is_file() or hashlib.sha256(target.read_bytes()).hexdigest() != prior['evidence']['sha256']:
            raise _Blocked('private state backup is missing or changed')
        return
    done = {r['action_id'] for r in records if r['kind'] in ('result', 'resolved')}
    if any(r['kind'] == 'intent' and r['action_id'] not in done and
           not r['step'].startswith('actor:') for r in records):
        raise _Blocked('unresolved intent before backup')
    action, key = secrets.token_hex(16), digest({'source': str(source), 'target': str(target)})
    check_poll_stop(ctx)
    ctx.store.append(lease, action_id=action, step=step, kind='intent', input_digest=key, evidence={})
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as dst, open(source, 'rb') as src:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
        dirfd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        if sha != hashlib.sha256(Path(source).read_bytes()).hexdigest():
            raise ValueError('backup differs from source')
    except Exception as exc:
        ctx.store.append(lease, action_id=action, step=step, kind='uncertain', input_digest=key, evidence={})
        raise _Blocked('private state backup uncertain') from exc
    ctx.store.append(lease, action_id=action, step=step, kind='result', input_digest=key, evidence={'sha256': sha, 'path': str(target)})


def _actor(ctx, lease, step, actor, args, transactions, effects=(), *, receipt_evidence=None):
    records = ctx.store.records(lease)
    completed = {r['action_id'] for r in records if r['kind'] in ('result', 'resolved')}
    for item in records:
        if (item['kind'] == 'intent' and item['action_id'] not in completed and
                not item['step'].startswith('actor:')):
            raise _Blocked('unresolved intent: ' + item['step'])
    check_poll_stop(ctx)
    if '--receipt-store-jsonl' in args:
        try:
            evidence = CoordinatorEvidence(ctx.coordinator)
            snapshot = receipt_evidence if receipt_evidence is not None else evidence.query(lease)
            verified = str(evidence.verified_receipt_path(lease, evidence=snapshot))
            if args[args.index('--receipt-store-jsonl') + 1] != verified:
                raise ValueError('receipt path changed')
        except (OSError, RuntimeError, ValueError, KeyError, TypeError, IndexError) as exc:
            raise _Blocked('receipt evidence unavailable: ' + str(exc)) from exc
    try:
        result = ctx.actors.run(lease, step, actor=actor, args=args, route='container',
                                transactions=transactions, account=ctx.config['cell_account'] if transactions else None,
                                effects=effects, timeout=2400)
    except Exception as exc:
        raise _Blocked('actor outcome uncertain: ' + step) from exc
    if result.status != 'done':
        if step.startswith('settlement_dispute') and result.status == 'failed_nothing_sent' and not result.sent:
            report = Path(args[args.index('--report-out') + 1])
            try:
                if json.loads(report.read_text())['outcome'] == 'MISSED_DISPUTE':
                    return 'missed_dispute'
            except (OSError, ValueError, KeyError):
                pass
        raise _Blocked(result.reason or ('actor did not complete: ' + step))
    return 'done'


def _reconcile_actors(ctx, lease, current_block):
    """Resume interrupted settlement actors even if their chain state advanced.

    The runner retains the original spec in the lease store. In particular,
    release's before-finalization flag must not change if finalization happens
    while the manager is down. The runner verifies the input digest and effects.
    """
    records = ctx.store.records(lease)
    completed = {r['action_id']: r for r in records if r['kind'] in ('result', 'resolved')}
    release_recorded = _step_result(records, 'settlement_release_recorded') is not None
    release_done = False
    for intent in records:
        if intent['kind'] != 'intent' or not intent['step'].startswith('actor:settlement_'):
            continue
        previous = completed.get(intent['action_id'])
        if previous and not (intent['step'] == 'actor:settlement_release' and not release_recorded and
                             previous['evidence'].get('status') == 'done'):
            continue
        try:
            evidence = intent['evidence']
            work = Path(evidence['work'])
            expected = ctx.store.lease_dir(lease) / 'actors' / intent['action_id']
            if work != expected or evidence['route'] != 'container':
                raise ValueError('invalid actor work directory')
            spec = json.loads((work / 'actor-spec.json').read_text())
            effects = tuple(ActorEffect(effect['path'], effect['check']) for effect in evidence['effects'])
            step = intent['step'].removeprefix('actor:')
            result = _actor(ctx, lease, step, spec['actor'], spec['args'], evidence['transactions'], effects)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise _Blocked('actor replay inputs unavailable') from exc
        if step == 'settlement_release' and result == 'done':
            release_done = True
        if result == 'missed_dispute' and _step_result(ctx.store.records(lease), 'settlement_missed_dispute') is None:
            sequence = int(step.rsplit('_', 1)[1])
            _record(ctx.store, lease, 'settlement_missed_dispute', {'sequence': sequence, 'block': current_block})
    return release_done


def _state(ctx, channel):
    check_poll_stop(ctx)
    try:
        state = ctx.chain.channel_state(channel)
    except Exception as exc:
        raise _Blocked('channel state unavailable') from exc
    if state is None or state.status not in (1, 2, 3, 4):
        raise _Blocked('channel state unavailable')
    return state


def _release_seen(ctx, lease):
    check_poll_stop(ctx)
    try:
        seen = ctx.chain.release_seen(lease)
    except Exception as exc:
        raise _Blocked('release state unavailable') from exc
    if type(seen) is not bool:
        raise _Blocked('release state unavailable')
    return seen


_READBACK_BLOCK = 'terminal receipt missing after coordinator restart'
_TERMINAL_EVENTS = ('close_job', 'provider_end', 'prc_abort_pending_close')


def _terminal_from_evidence(data, lease):
    """Validate the terminal, including the unconfirmed Receipt0 case."""
    rows = [json.loads(line) for line in data.splitlines()]
    ends = [r for r in rows if r.get('event') in _TERMINAL_EVENTS]
    if not ends:
        return None
    if any(r.get('event') in ('confirm_state', 'prc_receipt_confirmed') for r in rows):
        _, terminal = _receipts(data, lease)
        if terminal is None:
            raise ValueError('terminal receipt unavailable')
        return terminal
    begins = [r for r in rows if r.get('event') in ('begin_job', 'begin_result')
              and r.get('result', 'begun') == 'begun' and r.get('receipt')]
    if len(begins) != 1 or len(ends) != 1:
        raise ValueError('unconfirmed terminal history unavailable')
    initial = ReceiptV2.from_hex(begins[0]['receipt'])
    terminal = ReceiptV2.from_hex(ends[0].get('receipt') or ends[0]['terminal_receipt'])
    initial_hash = hashlib.sha256(initial.to_bytes()).digest()
    if (initial.job_id.hex() != lease.removeprefix('0x') or initial.sequence != 0 or
            initial.client_cosig != bytes(64) or terminal.job_id != initial.job_id or
            terminal.sequence != 1 or terminal.prev_hash != initial_hash or
            terminal.origin_hash != initial_hash or terminal.client_cosig != bytes(64)):
        raise ValueError('unconfirmed terminal history mismatch')
    return terminal


def _reconcile_close(ctx, lease, generation, records):
    completed = {r['action_id'] for r in records if r['kind'] in ('result', 'resolved')}
    pending = [r for r in records if r['step'] in ('settlement_close', 'settlement_close_readback', 'close')
               and r['kind'] == 'intent' and r['action_id'] not in completed]
    if sum(r['step'] in ('settlement_close', 'close') for r in pending) > 1:
        raise _Blocked('multiple unresolved close intents')
    readback_recorded = any(r['step'] == 'settlement_close_readback' and r['kind'] in ('result', 'resolved')
                            and r['evidence'].get('result', {}).get('terminal_receipt') for r in records)
    slot = ctx.store.slot()
    if not slot or slot['lease_id'] != lease:
        if pending:
            raise _Blocked('uncertain close does not hold the slot')
        return
    try:
        observation = ctx.coordinator.observe(lease)
        if not isinstance(observation, dict):
            raise ValueError('coordinator observation unavailable')
        reason = observation.get('blocked_reason')
        if reason and reason not in (_READBACK_BLOCK, 'operation pending at coordinator restart'):
            raise ValueError(reason)
        if any(r['step'] == 'settlement_close_readback' and r['kind'] in ('result', 'resolved')
               and r['evidence'].get('result', {}).get('ok') is False for r in records):
            raise ValueError('coordinator close readback refused')
        if not pending and reason != _READBACK_BLOCK and not readback_recorded:
            return
        if (observation.get('generation') != generation or
                observation.get('ta_lease_state') != 'closed' or
                observation.get('in_flight_operation') is not None or
                reason not in (None, _READBACK_BLOCK) or observation.get('cleanup_block') is not None):
            raise ValueError('closed TA job not established')
        key = digest({'op': 'close', 'lease_id': lease, 'generation': generation})
        if any(r['input_digest'] != key for r in pending):
            raise ValueError('uncertain close inputs differ')
        evidence = CoordinatorEvidence(ctx.coordinator)
        snapshot = evidence.query(lease)
        evidence.verified_receipt_path(lease, evidence=snapshot)
        terminal = _terminal_from_evidence(evidence.receipts(lease, evidence=snapshot), lease)
        if terminal is None:
            if not pending and reason != _READBACK_BLOCK:
                raise ValueError('terminal receipt unavailable')
            readback = _control(ctx, lease, generation, 'close', {},
                                journal_step='settlement_close_readback',
                                allow_unresolved={r['action_id'] for r in pending})
            if not readback.get('terminal_receipt'):
                raise ValueError('terminal close readback unavailable')
            snapshot = evidence.query(lease)
            evidence.verified_receipt_path(lease, evidence=snapshot)
            terminal = _terminal_from_evidence(evidence.receipts(lease, evidence=snapshot), lease)
            if terminal is None or terminal.to_hex() != readback['terminal_receipt']:
                raise ValueError('terminal close readback not retained')
        # A durable readback reply is part of the evidence even after a retry.
        # Never resolve an older close against a different retained terminal.
        for record in ctx.store.records(lease):
            if record['step'] == 'settlement_close_readback' and record['kind'] in ('result', 'resolved'):
                result = record['evidence'].get('result', {})
                returned = result.get('terminal_receipt')
                if returned and returned != terminal.to_hex():
                    raise ValueError('terminal close readback differs from retained receipt')
        for intent in pending:
            ctx.store.append(lease, action_id=intent['action_id'], step=intent['step'], kind='resolved',
                             input_digest=intent['input_digest'],
                             evidence={'result': {'terminal_receipt': terminal.to_hex()}})
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
        raise _Blocked('uncertain close not established: ' + str(exc)) from exc


def _watch_one(ctx, lease, claim, current_block):
    records = ctx.store.records(lease)
    activation = claim['evidence']['activation']
    generation = claim['evidence']['generation']
    _reconcile_close(ctx, lease, generation, records)
    release_done = _reconcile_actors(ctx, lease, current_block)
    records = ctx.store.records(lease)
    channel = activation['authorization_context']['channel_address']
    check_poll_stop(ctx)
    try:
        opened = ctx.chain.open_status(lease)
    except Exception as exc:
        raise _Blocked('OPEN state unavailable') from exc
    if opened == 'never_opened':
        slot = ctx.store.slot()
        if slot is None or slot['lease_id'] != lease:
            return None
        try:
            obs = ctx.coordinator.observe(lease)
        except Exception as exc:
            raise _Blocked('coordinator observation unavailable') from exc
        previous_close = (_step_result(records, 'settlement_close') or
                          _step_result(records, 'close') or
                          _step_result(records, 'settlement_close_readback'))
        if (previous_close and previous_close['evidence']['result'].get('terminal_receipt') and
                obs.get('ta_lease_state') == 'closed'):
            from .manager import ProviderManager
            manager = ProviderManager(ctx.store, ctx.coordinator, ctx.chain, ctx.policy, ctx.messages)
            return {'lease_id': lease, **manager.retire(lease, generation)}
        if (obs.get('ta_lease_state') != 'receipt0_pending' or
                type(obs.get('customer_idle_seconds')) is not int or
                obs['customer_idle_seconds'] < ctx.policy.idle_time_seconds):
            return None
        if (obs.get('generation') != generation or obs.get('blocked_reason') or
                obs.get('in_flight_operation') is not None):
            raise _Blocked('TA lease not clear for abandonment')
        try:
            opened = ctx.chain.open_status(lease)
        except Exception as exc:
            raise _Blocked('OPEN state unavailable') from exc
        if opened != 'never_opened':
            raise _Blocked('OPEN state changed or unresolved')
        try:
            obs = ctx.coordinator.observe(lease)
        except Exception as exc:
            raise _Blocked('coordinator observation unavailable') from exc
        if (obs.get('generation') != generation or obs.get('ta_lease_state') != 'receipt0_pending' or
                obs.get('blocked_reason') or obs.get('in_flight_operation') is not None or
                type(obs.get('customer_idle_seconds')) is not int or
                obs['customer_idle_seconds'] < ctx.policy.idle_time_seconds):
            raise _Blocked('idle or TA state changed before close')
        closed = _control(ctx, lease, generation, 'close', {})
        if not closed.get('terminal_receipt'):
            raise _Blocked('terminal receipt unavailable')
        from .manager import ProviderManager
        manager = ProviderManager(ctx.store, ctx.coordinator, ctx.chain, ctx.policy, ctx.messages)
        return {'lease_id': lease, **manager.retire(lease, generation)}
    if opened != 'opened':
        raise _Blocked('OPEN state unresolved')
    state = _state(ctx, channel)
    if state.status == 4 and _step_result(records, 'settlement_finalized') is None:
        _record(ctx.store, lease, 'settlement_finalized', {'block': current_block})
    if state.status == 4 and _step_result(records, 'settlement_release_recorded'):
        return None
    slot = ctx.store.slot()
    current = slot is not None and slot['lease_id'] == lease
    first = _step_result(records, 'settlement_closed_seen')
    if state.status in (2, 3) and first is None:
        _record(ctx.store, lease, 'settlement_closed_seen', {'block': current_block})
        first_block = current_block
    else:
        first_block = first['evidence']['block'] if first else None
    cleanup = False
    if current:
        try:
            observation = ctx.coordinator.observe(lease)
        except Exception as exc:
            raise _Blocked('coordinator observation unavailable') from exc
        cleanup = observation.get('cleanup_block') == CLEANUP_BLOCK_OPERATION_PENDING
        if cleanup and (observation.get('generation') != generation or
                        observation.get('ta_lease_state') != 'active' or
                        not isinstance(observation.get('ta_pending'), dict) or
                        observation['ta_pending'].get('status') not in ('pending', 'awaiting_customer', 'awaiting_abort')):
            raise _Blocked('coordinator cleanup fence or TA job mismatch')
    # Fence confirmations before reading any optional files: a late confirmation
    # after a low close would otherwise move the release anchor.
    if state.status in (2, 3) and current and not cleanup:
        drained = _control(ctx, lease, generation, 'drain', {'refuse_confirm': True})
        if drained.get('status') not in ('drained', 'pending'):
            raise _Blocked('invalid drain result')
        outstanding = drained.get('outstanding')
        if drained.get('status') == 'pending':
            safe = (isinstance(outstanding, dict) and (
                outstanding.get('name') in ('dispatch', 'prc_dispatch') or
                (outstanding.get('status') in (3, 5, 6) and type(outstanding.get('sequence')) is int)))
            safe = safe or outstanding in ('receipt awaits confirmation', 'receipt 0 awaits confirmation')
            if not safe:
                raise _Blocked('confirmation or unknown operation still in flight')
    cfg = ctx.config
    try:
        directory = ctx.store.lease_dir(lease)
        manifest = str(directory / 'manifest.open.json')
        attestation = str(directory / 'opening_attestation_evidence.hex')
        coordinator_evidence = CoordinatorEvidence(ctx.coordinator)
        snapshot = coordinator_evidence.query(lease)
        receipt_store = str(coordinator_evidence.verified_receipt_path(lease, evidence=snapshot))
        private_state, whitelist = str(cfg['private_state']), str(cfg['vk_whitelist'])
        account = cfg['cell_account']
        if (not isinstance(account, dict) or not isinstance(account.get('alias'), str) or
                not account['alias']):
            raise ValueError('cell account alias missing')
    except (OSError, RuntimeError, KeyError, TypeError, ValueError) as exc:
        raise _Blocked('settlement configuration or receipt evidence unavailable: ' + str(exc)) from exc
    try:
        last, terminal = _receipts(coordinator_evidence.receipts(lease, evidence=snapshot), lease)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise _Blocked('receipt evidence unavailable: ' + str(exc)) from exc
    if terminal is not None and _step_result(ctx.store.records(lease), 'settlement_terminal_seen') is None:
        _record(ctx.store, lease, 'settlement_terminal_seen', {'block': current_block})
    work = ctx.store.lease_dir(lease) / 'settlement'
    work.mkdir(mode=0o700, exist_ok=True)
    proof = str(work / ('cosig-%d.json' % last.sequence))
    terminal_proof = str(work / 'terminal-proof.json')
    output = str(work / 'terminal-released.json')
    common = ['--manifest', manifest, '--actor-role', 'cell', '--wallet-alias', account['alias']]
    receipt_args = ['--receipt-store-jsonl', receipt_store, '--attestation-evidence', attestation]
    missed = _step_result(ctx.store.records(lease), 'settlement_missed_dispute') is not None
    if state.status in (2, 3) and last.sequence > state.settled_sequence and not missed:
        _gate(ctx, lease, 'settlement_dispute_%d' % last.sequence, last.sequence, 'Dispute the channel at the latest confirmed receipt')
        _actor(ctx, lease, 'settlement_proof_%d' % last.sequence,
               'apps/client/generate_live_cosig_proof.ts', receipt_args + ['--sequence', str(last.sequence), '--out', proof],
               0, (ActorEffect(proof),), receipt_evidence=snapshot)
        state = _state(ctx, channel)
        if state.status in (2, 3) and last.sequence > state.settled_sequence:
            report, disputed = str(work / 'dispute-report.json'), str(work / 'disputed.json')
            result = _actor(ctx, lease, 'settlement_dispute_%d' % last.sequence,
                'apps/cell/distributed_cell_dispute.ts', common + ['--private-state', private_state, '--proof', proof,
                '--vk-whitelist', whitelist, '--report-out', report, '--manifest-out', disputed], 1, (ActorEffect(report),))
            if result == 'missed_dispute':
                _record(ctx.store, lease, 'settlement_missed_dispute', {'sequence': last.sequence, 'block': current_block})
                missed = True
                if ctx.config.get('lab_settlement_gate', False):
                    return {'lease_id': lease, 'status': 'missed_dispute'}
            else:
                state = _state(ctx, channel)
    if state.status in (1, 2, 3) and current and terminal is None:
        try:
            obs = ctx.coordinator.observe(lease)
        except Exception as exc:
            raise _Blocked('coordinator observation unavailable') from exc
        if cleanup and (obs.get('cleanup_block') != CLEANUP_BLOCK_OPERATION_PENDING or
                        obs.get('generation') != generation or obs.get('ta_lease_state') != 'active' or
                        not isinstance(obs.get('ta_pending'), dict) or
                        obs['ta_pending'].get('status') not in ('pending', 'awaiting_customer', 'awaiting_abort')):
            raise _Blocked('coordinator cleanup fence or TA job changed')
        idle = obs.get('customer_idle_seconds')
        if type(idle) is int and idle >= ctx.policy.idle_time_seconds:
            pending = obs.get('ta_pending', 'unknown')
            if (pending == 'unknown' or (pending is not None and
                    (not isinstance(pending, dict) or pending.get('status') not in
                     ('pending', 'awaiting_customer', 'awaiting_abort')))):
                raise _Blocked('TA operation pending or unknown')
            if (obs.get('ta_lease_state') != 'active' or obs.get('in_flight_operation') is not None or
                    (obs.get('blocked_reason') and not cleanup)):
                raise _Blocked('TA lease not active and clear')
            if cleanup or pending is not None:
                if obs.get('generation') != generation:
                    raise _Blocked('TA lease generation changed')
            else:
                drained = _control(ctx, lease, generation, 'drain', {})
                if drained.get('status') != 'drained':
                    raise _Blocked('drain reports pending work')
                check_poll_stop(ctx)
                try:
                    after_drain = ctx.coordinator.observe(lease)
                except Exception as exc:
                    raise _Blocked('coordinator observation unavailable after drain') from exc
                if (type(after_drain.get('customer_idle_seconds')) is not int or
                        after_drain['customer_idle_seconds'] < ctx.policy.idle_time_seconds or
                        after_drain.get('ta_pending', 'unknown') is not None or
                        after_drain.get('in_flight_operation') is not None or
                        after_drain.get('ta_lease_state') != 'active' or after_drain.get('blocked_reason')):
                    raise _Blocked('idle or TA state changed during drain')
            closed = _control(ctx, lease, generation, 'close', {}, retry_refusal=cleanup)
            if not closed.get('terminal_receipt'):
                raise _Blocked('terminal receipt unavailable')
            if _step_result(ctx.store.records(lease), 'settlement_terminal_seen') is None:
                _record(ctx.store, lease, 'settlement_terminal_seen', {'block': current_block})
            try:
                snapshot = coordinator_evidence.query(lease)
                receipt_store = str(coordinator_evidence.verified_receipt_path(lease, evidence=snapshot))
                receipt_args[1] = receipt_store
                last, terminal = _receipts(coordinator_evidence.receipts(lease, evidence=snapshot), lease)
            except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
                raise _Blocked('terminal receipt not retained') from exc
    if state.status == 1 and terminal is not None and current:
        state = _state(ctx, channel)
    records = ctx.store.records(lease)
    manager_close = _step_result(records, 'settlement_close')
    manager_ended = bool(manager_close and manager_close['evidence']['result'].get('terminal_receipt'))
    terminal_seen = _step_result(records, 'settlement_terminal_seen')
    grace_elapsed = (terminal_seen is not None and
                     current_block >= terminal_seen['evidence']['block'] + ctx.policy.customer_grace_blocks)
    if state.status == 1 and terminal is not None and current and (manager_ended or grace_elapsed):
        if last.sequence:
            _gate(ctx, lease, 'settlement_close_channel', last.sequence, 'Close the channel at the latest confirmed receipt')
            _actor(ctx, lease, 'settlement_proof_%d' % last.sequence, 'apps/client/generate_live_cosig_proof.ts',
                   receipt_args + ['--sequence', str(last.sequence), '--out', proof], 0, (ActorEffect(proof),),
                   receipt_evidence=snapshot)
            _actor(ctx, lease, 'settlement_close_channel', 'apps/client/distributed_client_close_finalize.ts',
                   common + ['--proof', proof, '--out', str(work / 'close.json'), '--vk-whitelist', whitelist, '--close-only'],
                   1, (ActorEffect(str(work / 'close.json')),))
        else:
            _gate(ctx, lease, 'settlement_zero_close', last.sequence, 'Close the channel with no work')
            _actor(ctx, lease, 'settlement_zero_close', 'apps/client/distributed_client_zero_work_close.ts',
                   common + ['--out', str(work / 'close.json')], 1, (ActorEffect(str(work / 'close.json')),))
        state = _state(ctx, channel)
    if terminal is not None:
        anchor = bytes32_to_field_hex(terminal.prev_hash)
        recorded = state.latest_receipt_hash if state.status == 1 else state.final_receipt_hash
        if anchor == recorded.removeprefix('0x').lower():
            seen = _release_seen(ctx, lease)
            if not seen:
                _backup(ctx, lease, private_state, work / 'private-state.before-release.json')
                _actor(ctx, lease, 'settlement_terminal_proof', 'apps/cell/generate_live_terminal_release_proof.ts',
                       receipt_args + ['--out', terminal_proof], 0, (ActorEffect(terminal_proof),),
                       receipt_evidence=snapshot)
                seen = _release_seen(ctx, lease)
                if not seen:
                    args = ['--manifest', manifest, '--private-state', private_state, '--proof', terminal_proof,
                            '--wallet-alias', account['alias'], '--vk-whitelist', whitelist, '--out', output]
                    if state.status != 4:
                        args.append('--before-finalization')
                    _actor(ctx, lease, 'settlement_release', 'apps/cell/distributed_cell_terminal_release.ts', args, 1,
                           (ActorEffect(output), ActorEffect(private_state)))
                    release_done = True
                    seen = _release_seen(ctx, lease)
            if seen and _step_result(ctx.store.records(lease), 'settlement_release_recorded') is None:
                if not release_done:
                    raise _Blocked('release actor completion not recorded')
                journal = ctx.store.records(lease)
                completed = {r['action_id'] for r in journal if r['kind'] in ('result', 'resolved')}
                if any(r['kind'] == 'intent' and r['action_id'] not in completed and
                       not r['step'].startswith('actor:') for r in journal):
                    raise _Blocked('unresolved release or prior actor intent requires reconciliation')
                try:
                    release = json.loads(Path(output).read_text())['release']
                    epoch = release['successor_available_epoch']
                    tx_hash = release['terminal_release_batch_tx_hash']
                    private = json.loads(Path(private_state).read_text())
                    if (private['availability_epoch_snapshot'] != epoch or
                            private['last_terminal_release_batch_tx_hash'] != tx_hash or
                            private['final_mode'] != 'AVAILABLE'):
                        raise ValueError('private state does not reflect release')
                except (OSError, ValueError, KeyError, TypeError) as exc:
                    raise _Blocked('release effects unavailable or inconsistent') from exc
                _record(ctx.store, lease, 'settlement_release_recorded', {'next_available_epoch': epoch, 'manifest': output, 'tx_hash': tx_hash})
    if (state.status in (2, 3) and first_block is not None and
            current_block > first_block + state.challenge_window + ctx.policy.customer_grace_blocks):
        state = _state(ctx, channel)
        if state.status in (2, 3):
            _gate(ctx, lease, 'settlement_finalize', last.sequence, 'Finalize the channel settlement')
            _actor(ctx, lease, 'settlement_finalize', 'apps/client/distributed_client_close_finalize.ts',
                   common + ['--finalize-only', '--out', str(work / 'finalized.json')], 1,
                   (ActorEffect(str(work / 'finalized.json')),))
    return {'lease_id': lease, 'status': 'missed_dispute' if missed else 'watching'}


def _terminal_history(records):
    if not (_step_result(records, 'settlement_finalized') and _step_result(records, 'settlement_release_recorded')):
        return False
    completed = {record['action_id'] for record in records if record['kind'] in ('result', 'resolved')}
    return all(record['action_id'] in completed for record in records if record['kind'] == 'intent')


def _watch_outcome(ctx, lease, claim, current_block):
    check_poll_stop(ctx)
    try:
        return _watch_one(ctx, lease, claim, current_block)
    except _Gated:
        return {'lease_id': lease, 'status': 'gated'}
    except _Blocked as exc:
        return {'lease_id': lease, 'status': 'blocked', 'reason': str(exc)}


def _watch_history(ctx, historical, observe, current_block):
    outcomes = []
    followups = getattr(ctx, 'settlement_history_followups', None)
    if followups is None:
        followups = ctx.settlement_history_followups = set()
    # Read potentially actionable leases before optional history. A hint
    # schedules fresh work; the current journal and _watch_one own all decisions.
    followups.intersection_update(historical)
    watched = followups.copy()
    for lease in sorted(watched):
        outcome = _watch_outcome(ctx, lease, historical[lease][1], current_block)
        if outcome is None:
            followups.discard(lease)
        else:
            outcomes.append(outcome)

    if not historical:
        return outcomes
    lease_ids = list(historical)
    start = bisect_right(lease_ids, getattr(ctx, 'settlement_history_cursor', ''))
    if start == len(lease_ids):
        start = 0
    batch = lease_ids[start:start + MAX_TERMINAL_CHANNELS]
    unsampled = len(historical) - len(watched.union(batch))
    if unsampled:
        outcomes.append({'step': 'settlement_history', 'status': 'deferred',
                         'reason': 'historical observation budget', 'lease_count': unsampled})
    check_poll_stop(ctx)
    result = observe([historical[lease][0] for lease in batch], current_block)
    check_poll_stop(ctx)
    ctx.settlement_history_cursor = batch[-1]
    if result is None:
        outcomes.extend({'lease_id': lease, 'status': 'deferred', 'reason': 'historical batch unavailable'}
                        for lease in batch if lease not in watched)
        return outcomes

    confirmed, nonterminal = result
    followups.difference_update(confirmed)
    followups.update(nonterminal)
    for lease in batch:
        if lease in watched or lease in confirmed:
            continue
        if lease in nonterminal:
            outcome = _watch_outcome(ctx, lease, historical[lease][1], current_block)
            if outcome is None:
                followups.discard(lease)
            else:
                outcomes.append(outcome)
        else:
            outcomes.append({'lease_id': lease, 'status': 'deferred', 'reason': 'historical row inconclusive'})
    return outcomes


def watch(ctx, *, current_block):
    if type(current_block) is not int or current_block < 0:
        raise ValueError('current_block must be a nonnegative integer')
    observe_history = getattr(ctx.chain, 'finalized_batch', None)
    slot = ctx.store.slot() if observe_history is not None else None
    current_lease = slot['lease_id'] if slot is not None else None
    current = []
    ordinary = []
    historical = {}
    for directory in sorted((ctx.store.root / 'leases').iterdir()):
        check_poll_stop(ctx)
        if not directory.is_dir():
            continue
        lease = directory.name
        if is_probe_lease(lease):
            continue
        records = ctx.store.records(lease)
        claim = _step_result(records, 'admission_claim')
        if claim is None:
            continue
        if lease == current_lease:
            current.append((lease, claim))
        elif (observe_history is not None and _terminal_history(records)
              and (candidate := finalized_candidate(lease, records)) is not None):
            historical[lease] = (candidate, claim)
        elif (observe_history is not None and
              (candidate := retired_unopened_candidate(lease, records)) is not None):
            historical[lease] = (candidate, claim)
        else:
            ordinary.append((lease, claim))

    # Give the live slot and other actionable leases their dispute and recovery
    # work before starting optional historical reads.
    outcomes = [_watch_outcome(ctx, lease, claim, current_block)
                for lease, claim in current + ordinary]
    if observe_history is not None:
        outcomes.extend(_watch_history(ctx, historical, observe_history, current_block))
    check_poll_stop(ctx)
    return sorted((outcome for outcome in outcomes if outcome is not None),
                  key=lambda outcome: ('lease_id' not in outcome, outcome.get('lease_id', '')))

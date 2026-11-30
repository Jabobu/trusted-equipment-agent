"""Durably decide customer withdrawals before admission, then publish replies."""
from __future__ import annotations

import json
from pathlib import Path
import secrets

from protocol.setup.messages import make_unsigned_message, message_hash_hex, sign_message

from .store import digest


def package_withdrawn(records):
    return any(r['step'] == 'package_withdrawal' and r['kind'] == 'result' and
               r['evidence']['result']['outcome'] == 'withdrawn' for r in records)


def admission_ended(records):
    return any(r['step'] == 'admission_ended' and r['kind'] == 'result' for r in records)


def _append(store, lease_id, step, kind, input_digest, evidence, action=None):
    return store.append(lease_id, action_id=action or secrets.token_hex(16), step=step,
                        kind=kind, input_digest=input_digest, evidence=evidence)


def _binding(records, message):
    packages = [r for r in records if r['step'] == 'opening_package' and r['kind'] == 'result']
    if not packages:
        return 'opening package unavailable'
    issued = packages[-1]['evidence']['issued']
    expected = {
        'opening_package_hash': message_hash_hex(issued['package']),
        'opening_request_hash': issued['package']['opening_request_hash'],
        'run_id': issued['expected_run_id'], 'deal_id': issued['expected_deal_id'],
        'sender_pubkey': issued['expected_client_comms_pubkey'],
        'cell_comms_pubkey': issued['expected_cell_comms_pubkey'],
    }
    for field, value in expected.items():
        if message[field] != value:
            return field + ' mismatch'
    return None


def _decide(ctx, message, records):
    active = (any(r['step'] == 'admission_claim' and r['kind'] == 'result' for r in records)
              and not admission_ended(records))
    # The configuration names a provider-owned file, never a message path.
    key = Path(ctx.config['cell_comms_private_key']).read_text().strip()
    if key.startswith('{'):
        data = json.loads(key)
        key = data.get('private_key') or data.get('privateKey')
    if not isinstance(key, str):
        raise ValueError('provider comms key file must contain a private key')
    key = key.removeprefix('0x').strip()
    unsigned = make_unsigned_message(
        'PackageWithdrawalResult', run_id=message['run_id'], deal_id=message['deal_id'],
        sender_pubkey=message['cell_comms_pubkey'],
        opening_package_hash=message['opening_package_hash'],
        opening_request_hash=message['opening_request_hash'],
        client_comms_pubkey=message['sender_pubkey'], withdrawal_hash=message_hash_hex(message),
        outcome='refused' if active else 'withdrawn', reason='admitted' if active else '')
    return sign_message(unsigned, key)


def _post(ctx, lease_id, delivery, result):
    """Every delivery is answered with the single recorded signed result."""
    step = 'post_package_withdrawal'
    value = {'delivery_id': delivery['evidence']['delivery_id'], 'result': result}
    input_digest = digest(value)
    records = ctx.store.records(lease_id)
    matching = [r for r in records if r['step'] == step and r['input_digest'] == input_digest]
    if any(r['kind'] == 'result' for r in matching):
        return {'status': result['outcome'], 'reason': result['reason']}
    intents = [r for r in matching if r['kind'] == 'intent']
    if intents:
        action = intents[0]['action_id']
        if not any(r['kind'] == 'uncertain' for r in matching):
            _append(ctx.store, lease_id, step, 'uncertain', input_digest, {}, action)
    else:
        action = secrets.token_hex(16)
        _append(ctx.store, lease_id, step, 'intent', input_digest, {}, action)
    try:
        ctx.messages.post(result)
    except Exception:
        _append(ctx.store, lease_id, step, 'uncertain', input_digest, {}, action)
        return {'status': 'pending', 'reason': 'withdrawal publication outcome uncertain',
                'withdrawal_outcome': result['outcome']}
    _append(ctx.store, lease_id, step, 'result', input_digest, {'result': {'posted': True}}, action)
    return {'status': result['outcome'], 'reason': result['reason']}


def withdraw_packages(ctx, *, current_block):
    """Record one immutable decision, acknowledge, then post its retained bytes.

    The inbox checks message shape and signature before delivery.
    Withdrawal changes provider admission and allowance only.
    """
    from .manager import reconcile_ended_claim

    deliveries = {}
    decisions = {}
    for directory in sorted((ctx.store.root / 'leases').iterdir()):
        if not directory.is_dir():
            continue
        lease_id = directory.name
        reconcile_ended_claim(ctx.store, lease_id)
        for record in ctx.store.records(lease_id):
            if record['kind'] != 'result':
                continue
            if record['step'] in ('package_withdrawal', 'withdrawal_delivery'):
                deliveries[record['evidence']['delivery_id']] = (lease_id, record)
            if record['step'] == 'package_withdrawal':
                decisions[lease_id] = record['evidence']['result']
    outcomes = []
    visited = set()
    for delivery in ctx.messages.fetch('PackageWithdrawal'):
        message = dict(delivery)
        delivery_id = message.pop('delivery_id')
        if not isinstance(delivery_id, str) or not delivery_id:
            raise ValueError('invalid withdrawal delivery_id')
        lease_id = message['deal_id']
        input_digest = digest(message)
        prior = deliveries.get(delivery_id)
        if prior:
            if prior[1]['input_digest'] != input_digest:
                raise ValueError('delivery_id reused for different withdrawal')
            record = prior[1]
        else:
            records = ctx.store.records(lease_id)
            reason = _binding(records, message)
            evidence = {'delivery_id': delivery_id,
                        'message_ref': ctx.store.retain(lease_id, message)}
            if reason is not None:
                evidence['outcome'] = {'status': 'ignored', 'reason': reason}
                step = 'withdrawal_delivery'
            else:
                if lease_id not in decisions:
                    decisions[lease_id] = _decide(ctx, message, records)
                    step = 'package_withdrawal'
                    evidence['result'] = decisions[lease_id]
                else:
                    step = 'withdrawal_delivery'
                result = decisions[lease_id]
                evidence['outcome'] = {'status': result['outcome'], 'reason': result['reason']}
            record = _append(ctx.store, lease_id, step, 'result', input_digest, evidence)
            deliveries[delivery_id] = (lease_id, record)
        ctx.messages.ack('PackageWithdrawal', delivery_id)
        outcome = record['evidence']['outcome']
        if outcome['status'] != 'ignored':
            outcome = _post(ctx, lease_id, record, decisions[lease_id])
        visited.add(delivery_id)
        outcomes.append({'lease_id': lease_id, **outcome})
    # A crash after acknowledgement is driven by the durable delivery, even
    # when the next fetch contains no withdrawal. Uncertain posts are safe to repeat.
    for delivery_id, (lease_id, record) in deliveries.items():
        if delivery_id in visited or record['evidence']['outcome']['status'] == 'ignored':
            continue
        outcome = _post(ctx, lease_id, record, decisions[lease_id])
        outcomes.append({'lease_id': lease_id, **outcome})
    return outcomes

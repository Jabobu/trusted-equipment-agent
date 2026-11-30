"""Pair retained inbox admission messages with provider-issued packages.

OpeningAuthorization and InitDepositNotice are signed setup messages (A).
The issued package and issuance block come from the opening journal (B); the
package lifetime is provider configuration (D). No customer file is read.
"""
from __future__ import annotations

import json
import secrets

from .admission import IssuedPackage
from .manager import ProviderManager, reconcile_ended_claim
from .opening import _package_expired
from .store import digest
from .withdrawal import admission_ended, package_withdrawn


_TYPES = ('OpeningAuthorization', 'InitDepositNotice')


def _record(store, lease_id, step, value, evidence):
    store.append(lease_id, action_id=secrets.token_hex(16), step=step,
                 kind='result', input_digest=digest(value), evidence=evidence)


def _read(store, lease_id, ref):
    return store.read_input_json(lease_id, ref)


def _attempt(ctx, lease_id, current_block):
    reconcile_ended_claim(ctx.store, lease_id)
    records = ctx.store.records(lease_id)
    if admission_ended(records):
        return {'status': 'refused', 'reason': 'admission ended'}
    if package_withdrawn(records):
        return {'status': 'refused', 'reason': 'package withdrawn'}
    if any(r['step'] == 'package_expired' and r['kind'] == 'result' for r in records):
        return {'status': 'refused', 'reason': 'opening package expired'}
    packages = [r for r in records if r['step'] == 'opening_package' and r['kind'] == 'result']
    deliveries = [r for r in records if r['step'] == 'admission_delivery' and r['kind'] == 'result']
    if not packages:
        return {'status': 'pending', 'reason': 'awaiting issued package'}
    lifetime = ctx.config.get('package_lifetime_blocks')
    if type(current_block) is not int or current_block < 0 or type(lifetime) is not int or lifetime <= 0:
        return {'status': 'blocked', 'reason': 'package expiry unavailable'}
    expired = _package_expired(records, current_block, lifetime)
    if expired is None:
        return {'status': 'blocked', 'reason': 'package issuance block unavailable'}
    if expired:
        return {'status': 'refused', 'reason': 'opening package expired'}
    if not all(any(r['evidence']['message_type'] == t for r in deliveries) for t in _TYPES):
        return {'status': 'pending', 'reason': 'awaiting paired message'}
    issued = IssuedPackage(**packages[-1]['evidence']['issued'])
    manager = ProviderManager(ctx.store, ctx.coordinator, ctx.chain, ctx.policy, ctx.messages)
    last = None
    for auth in (r for r in deliveries if r['evidence']['message_type'] == _TYPES[0]):
        for notice in (r for r in deliveries if r['evidence']['message_type'] == _TYPES[1]):
            refs = {'authorization': auth['evidence']['message_ref'],
                    'notice': notice['evidence']['message_ref']}
            pair_digest = digest(refs)
            previous = [r for r in records if r['step'] == 'admission_pair' and
                        r['kind'] == 'result' and r['input_digest'] == pair_digest]
            # Only a decision is final; pending (an unreadable chain value) and
            # blocked outcomes are evaluated again.
            if previous and previous[-1]['evidence']['outcome']['status'] in ('admitted', 'refused'):
                last = previous[-1]['evidence']['outcome']
            else:
                last = manager.admit(issued, _read(ctx.store, lease_id, refs['authorization']),
                                     _read(ctx.store, lease_id, refs['notice']),
                                     current_block=current_block)
                _record(ctx.store, lease_id, 'admission_pair', refs,
                        {'inputs': refs, 'outcome': last})
            if last['status'] in ('admitted', 'blocked'):
                return last
    return last


def admit_from_inbox(ctx, *, current_block):
    """Record deliveries and their pairing outcomes before advancing cursors."""
    outcomes = []
    visited = set()
    for message_type in _TYPES:
        for delivery in ctx.messages.fetch(message_type):
            message = dict(delivery)
            delivery_id = message.pop('delivery_id')
            if not isinstance(delivery_id, str) or not delivery_id:
                raise ValueError('invalid admission delivery_id')
            lease_id = message['deal_id']
            records = ctx.store.records(lease_id)
            prior = [r for r in records if r['step'] == 'admission_delivery' and
                     r['kind'] == 'result' and r['evidence']['message_type'] == message_type and
                     r['evidence']['delivery_id'] == delivery_id]
            if prior:
                if prior[0]['input_digest'] != digest(message):
                    raise ValueError('delivery_id reused for different admission message')
            else:
                ref = ctx.store.retain(lease_id, message)
                _record(ctx.store, lease_id, 'admission_delivery', message,
                        {'message_type': message_type, 'delivery_id': delivery_id,
                         'message_ref': ref, 'outcome': {'status': 'pending'}})
            outcome = _attempt(ctx, lease_id, current_block)
            _record(ctx.store, lease_id, 'admission_delivery_outcome',
                    {'message_type': message_type, 'delivery_id': delivery_id, 'message': message},
                    {'message_type': message_type, 'delivery_id': delivery_id, 'outcome': outcome})
            ctx.messages.ack(message_type, delivery_id)
            visited.add(lease_id)
            outcomes.append({'lease_id': lease_id, **outcome})
    # Acknowledged unmatched deliveries and interrupted admissions must resume.
    for directory in sorted((ctx.store.root / 'leases').iterdir()):
        if not directory.is_dir() or directory.name in visited:
            continue
        records = ctx.store.records(directory.name)
        reconcile_ended_claim(ctx.store, directory.name)
        if not any(r['step'] == 'admission_delivery' for r in records):
            continue
        outcome = _attempt(ctx, directory.name, current_block)
        if outcome['status'] != 'pending':
            outcomes.append({'lease_id': directory.name, **outcome})
    return outcomes

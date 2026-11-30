"""Retire the occupied lease after settlement has recorded its release."""
from __future__ import annotations

from .manager import ProviderManager


def retire_released(ctx, *, current_block):
    if type(current_block) is not int or current_block < 0:
        raise ValueError('current_block must be a nonnegative integer')
    slot = ctx.store.slot()
    if slot is None:
        return []
    lease = slot['lease_id']
    records = ctx.store.records(lease)
    if not any(r['step'] == 'settlement_release_recorded' and r['kind'] == 'result'
               for r in records):
        return []
    claims = [r for r in records if r['step'] == 'admission_claim' and r['kind'] == 'result']
    if len(claims) != 1:
        return [{'lease_id': lease, 'status': 'blocked', 'reason': 'admission claim unavailable'}]
    generation = claims[0]['evidence'].get('generation')
    if type(generation) is not int or generation < 0:
        return [{'lease_id': lease, 'status': 'blocked', 'reason': 'admission generation unavailable'}]
    try:
        released = ctx.chain.release_seen(lease)
    except Exception:
        released = None
    if released is not True:
        return [{'lease_id': lease, 'status': 'waiting_release'}]
    manager = ProviderManager(ctx.store, ctx.coordinator, ctx.chain, ctx.policy, ctx.messages)
    return [{'lease_id': lease, **manager.retire(lease, generation)}]

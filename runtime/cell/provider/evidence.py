"""Lease-specific chain observations backed by provider journal evidence.

An untouched or definitively unsent OPEN is known not to have opened only
when chain state agrees. An interrupted actor stays unresolved until the
actor runner reconciles it. A release is witnessed by its recorded output and
mined transaction; current availability is a separate observation.
"""
from __future__ import annotations

import hashlib
import json

from .chain import _LEASE_ID, _field


def _open_outcomes(records):
    entries = [r for r in records if r['step'] == 'actor:accept_open']
    intents = [r for r in entries if r['kind'] == 'intent']
    completed = {r['action_id']: r for r in entries if r['kind'] in ('result', 'resolved')}
    if any(r['action_id'] not in completed for r in intents):
        return None
    return [completed[r['action_id']]['evidence'] for r in intents]


def _successful_open(outcomes):
    successful = [e for e in outcomes if e.get('status') == 'done']
    if not successful:
        return False, None
    sent = successful[0].get('sent', [])
    return True, sent[0] if len(successful) == 1 and isinstance(sent, list) and len(sent) == 1 else None


def finalized_candidate(lease, records):
    """Bind one historical admission to its unambiguous recorded OPEN hash."""
    if not _LEASE_ID.fullmatch(lease):
        return None
    try:
        claims = [r for r in records if r['step'] == 'admission_claim' and r['kind'] == 'result']
        if len(claims) != 1:
            return None
        outcomes = _open_outcomes(records)
        if outcomes is None:
            return None
        _, tx = _successful_open(outcomes)
        if tx is None:
            return None
        channel = claims[0]['evidence']['activation']['authorization_context']['channel_address']
        return {'lease_id': lease, 'channel': '0x' + _field(channel), 'open_tx': '0x' + _field(tx)}
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


def retired_unopened_candidate(lease, records):
    """Bind a retired lease whose journal conclusively rules out sent OPENs.

    This only qualifies the lease for a fresh observation, not for a durable
    conclusion about its channel. An empty OPEN history is also unsent, as in
    open_status.
    """
    if not isinstance(lease, str) or not _LEASE_ID.fullmatch(lease):
        return None
    try:
        claims = [r for r in records if r['step'] == 'admission_claim' and r['kind'] == 'result']
        if len(claims) != 1:
            return None
        retired = any(r['step'] in ('retire', 'retire_after_begin') and
                      r['kind'] in ('result', 'resolved') and
                      (r['evidence'].get('result', {}).get('retired') is True or
                       r['evidence'].get('result', {}).get('status') == 'retired')
                      for r in records)
        if not retired:
            return None
        completed = {(r['action_id'], r['step']) for r in records if r['kind'] in ('result', 'resolved')}
        if any((r['action_id'], r['step']) not in completed for r in records if r['kind'] == 'intent'):
            return None
        if any((r['action_id'], r['step']) not in completed for r in records
               if r['step'] == 'actor:accept_open' and r['kind'] in ('uncertain', 'blocked')):
            return None
        outcomes = _open_outcomes(records)
        # Also reject any unexpected completed OPEN record, even if it isn't
        # associated with an intent, or is superseded by another result.
        outcomes += [r['evidence'] for r in records if r['step'] == 'actor:accept_open' and
                     r['kind'] in ('result', 'resolved')]
        if not all(e.get('status') == 'failed_nothing_sent' and not e.get('sent') and
                   e.get('reason') == 'no forward record' for e in outcomes):
            return None
        channel = claims[0]['evidence']['activation']['authorization_context']['channel_address']
        return {'kind': 'retired_unopened', 'lease_id': lease, 'channel': '0x' + _field(channel)}
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


class LeaseEvidence:
    def __init__(self, store, chain):
        self.store, self.chain = store, chain

    def __getattr__(self, name):
        return getattr(self.chain, name)

    def open_status(self, lease_id):
        try:
            records = self.store.records(lease_id)
            claims = [r for r in records if r['step'] == 'admission_claim' and r['kind'] == 'result']
            if len(claims) != 1:
                return 'unresolved'
            channel = claims[0]['evidence']['activation']['authorization_context']['channel_address']
            state = self.chain.channel_state(channel)
            if state is None or state.status not in (0, 1, 2, 3, 4):
                return 'unresolved'
            outcomes = _open_outcomes(records)
            if outcomes is None:
                return 'unresolved'
            successful, tx = _successful_open(outcomes)
            if successful:
                if tx is None or self.chain.transaction_status(tx) != 'mined':
                    return 'unresolved'
                return 'opened' if state.status in (1, 2, 3, 4) else 'unresolved'
            if all(e.get('status') == 'failed_nothing_sent' and not e.get('sent') and
                   e.get('reason') == 'no forward record' for e in outcomes):
                if state.status == 0:
                    return 'never_opened'
                # Cancellation/refund finalizes an uninitialized channel without
                # recording Receipt0. A normal finalization retains that anchor.
                # Every OPEN attempt here was definitively not sent (checked above).
                if (state.status == 4 and
                        state.latest_receipt_hash == '00' * 32 and
                        state.final_receipt_hash == '00' * 32 and
                        state.settled_sequence == 0):
                    return 'never_opened'
        except Exception:
            pass
        return 'unresolved'

    def finalized_batch(self, inputs, current_block):
        """Read one guarded batch of historical candidates.

        Return confirmed and known nonterminal lease IDs. A missing batch
        result or a row that belongs to neither set is unknown.
        """
        reader = getattr(self.chain, 'finalized_channels', None)
        observed = reader(inputs, current_block) if reader is not None else None
        if observed is None:
            return None
        _, confirmed, nonterminal = observed
        return confirmed, nonterminal

    def release_seen(self, lease_id):
        try:
            records = self.store.records(lease_id)
            entries = [r for r in records if r['step'] == 'actor:settlement_release']
            intents = [r for r in entries if r['kind'] == 'intent']
            completed = {r['action_id']: r for r in entries if r['kind'] in ('result', 'resolved')}
            if any(r['action_id'] not in completed for r in intents):
                return None
            outcomes = [completed[r['action_id']]['evidence'] for r in intents]
            successful = [e for e in outcomes if e.get('status') == 'done']
            if not successful:
                if all(e.get('status') == 'failed_nothing_sent' and not e.get('sent') and
                       e.get('reason') == 'no forward record' for e in outcomes):
                    return False
                return None
            if len(successful) != 1:
                return None
            result = successful[0]
            output = self.store.lease_dir(lease_id) / 'settlement' / 'terminal-released.json'
            raw = output.read_bytes()
            if result.get('outputs', {}).get(str(output)) != hashlib.sha256(raw).hexdigest():
                return None
            release = json.loads(raw)['release']
            tx = release['terminal_release_batch_tx_hash']
            epoch = release['successor_available_epoch']
            if result.get('sent') != [tx] or self.chain.transaction_status(tx) != 'mined':
                return None
            return True
        except Exception:
            return None

    def available(self, lease_id):
        """Check the original epoch before OPEN, the successor after release."""
        try:
            if self.release_seen(lease_id) is True:
                output = self.store.lease_dir(lease_id) / 'settlement' / 'terminal-released.json'
                release = json.loads(output.read_text())['release']
                records = [r['evidence'] for r in self.store.records(lease_id)
                           if r['step'] == 'settlement_release_recorded' and r['kind'] == 'result']
                if (len(records) != 1 or records[0].get('manifest') != str(output) or
                        records[0].get('next_available_epoch') != release['successor_available_epoch'] or
                        records[0].get('tx_hash') != release['terminal_release_batch_tx_hash']):
                    return None
                return self.chain.available_at_epoch(release['successor_available_epoch'])
            return self.chain.available(lease_id)
        except Exception:
            return None

"""Read-only chain observations through the guarded actor runner."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import json
import logging
import re
import secrets
import threading

from .interfaces import ActorEffect, ChannelState

log = logging.getLogger(__name__)
_HEX = re.compile(r'^(?:0x)?[0-9a-fA-F]{1,64}$')
_HASH = re.compile(r'0x[0-9a-f]{64}')
_LEASE_ID = re.compile(r'[0-9a-f]{64}')
MAX_TERMINAL_CHANNELS = 16
PROBE_ACTIONS_PER_GENERATION = 1000


def is_probe_lease(lease_id):
    return isinstance(lease_id, str) and re.fullmatch(r'00[0-9a-f]{8}', lease_id) is not None


def _finalized_results(data, start, requests, current_block):
    """Separate confirmations and known nonterminal rows at one guarded head."""
    if (not isinstance(data, dict) or data.keys() != {'schema', 'before', 'after', 'rows'}
            or data['schema'] != 'provider_finalized_channels/v1' or not isinstance(start, dict)):
        return None
    head = data['before']
    if (not isinstance(head, dict) or head.keys() != {'number', 'hash'}
            or type(head['number']) is not int or head['number'] < current_block
            or not isinstance(head['hash'], str) or not _HASH.fullmatch(head['hash'])
            or not isinstance(data['after'], dict) or type(data['after'].get('number')) is not int
            or head != data['after'] or start.get('head_number') != str(head['number'])
            or start.get('head_hash') != head['hash']):
        return None
    rows = data['rows']
    if not isinstance(rows, list) or len(rows) != len(requests):
        return None
    confirmed = set()
    nonterminal = set()
    for request, row in zip(requests, rows):
        if request.get('kind') == 'retired_unopened':
            fields = {'status', 'latest_receipt_hash', 'final_receipt_hash', 'settled_sequence'}
            # The reader's exact unreadable shape defers only this lease; any
            # other incomplete or malformed row still rejects the batch.
            if (isinstance(row, dict) and row.keys() == request.keys() | fields
                    and all(row[key] == value for key, value in request.items())
                    and all(row[key] is None for key in fields)):
                continue
            if (not isinstance(row, dict) or row.keys() != request.keys() | fields
                    or any(row[key] != value for key, value in request.items())
                    or type(row['status']) is not int or row['status'] not in range(5)
                    or any(not isinstance(row[key], str) or not _HASH.fullmatch(row[key])
                           for key in ('latest_receipt_hash', 'final_receipt_hash'))
                    or type(row['settled_sequence']) is not int
                    or not 0 <= row['settled_sequence'] <= 2**53 - 1):
                return None
            if (row['status'] == 0 or
                    row['status'] == 4 and row['latest_receipt_hash'] == '0x' + '0' * 64
                    and row['final_receipt_hash'] == '0x' + '0' * 64
                    and row['settled_sequence'] == 0):
                confirmed.add(request['lease_id'])
            else:
                nonterminal.add(request['lease_id'])
            continue
        if not isinstance(row, dict) or row.keys() != request.keys() | {'status', 'open_mined'}:
            return None
        status, mined = row['status'], row['open_mined']
        if (any(row[key] != value for key, value in request.items())
                or status is not None and (type(status) is not int or status not in range(5))
                or type(mined) is not bool or mined and status != 4):
            return None
        if status == 4 and mined:
            confirmed.add(request['lease_id'])
        elif status in (0, 1, 2, 3):
            nonterminal.add(request['lease_id'])
    return (head['number'], head['hash']), confirmed, nonterminal


def _finalized_requests_valid(requests):
    if not isinstance(requests, list) or not 1 <= len(requests) <= MAX_TERMINAL_CHANNELS:
        return False
    for request in requests:
        if not isinstance(request, dict):
            return False
        if request.get('kind') == 'retired_unopened':
            if request.keys() != {'kind', 'lease_id', 'channel'}:
                return False
        elif (request.keys() != {'lease_id', 'channel', 'open_tx'}
              or not isinstance(request['open_tx'], str) or not _HASH.fullmatch(request['open_tx'])):
            return False
        if (not isinstance(request['lease_id'], str) or not _LEASE_ID.fullmatch(request['lease_id'])
                or not isinstance(request['channel'], str) or not _HASH.fullmatch(request['channel'])):
            return False
    return (all(len({request[key] for request in requests}) == len(requests)
                for key in ('lease_id', 'channel'))
            and len({request['open_tx'] for request in requests if 'open_tx' in request})
                == sum('open_tx' in request for request in requests))


def _field(value):
    if not isinstance(value, str) or not _HEX.fullmatch(value):
        raise ValueError('invalid field')
    return value.removeprefix('0x').lower().zfill(64)


def _number(value):
    if type(value) is int:
        number = value
    elif isinstance(value, str) and re.fullmatch(r'(?:0x[0-9a-fA-F]+|[0-9]+)', value):
        number = int(value, 16 if value.startswith('0x') else 10)
    else:
        raise ValueError('invalid integer')
    if number < 0:
        raise ValueError('negative integer')
    return number


class ChainReader:
    def __init__(self, store, actors, *, node_url, account, registry, cell_commitment,
                 probe_lease_id=None):
        self.store, self.actors = store, actors
        self.node_url, self.account = node_url, account
        self.registry, self.cell_commitment = registry, cell_commitment
        if probe_lease_id is not None and not is_probe_lease(probe_lease_id):
            raise ValueError('invalid probe lease id')
        self.probe_lease_id = probe_lease_id
        self._probe_lock = threading.RLock()
        self._availability_cache = ContextVar('provider_availability_cache', default=None)

    def _probe_generation(self):
        directories = [p.name for p in (self.store.root / 'leases').iterdir()
                       if p.is_dir() and is_probe_lease(p.name)]
        lease = max(directories, default='0000000001')
        if self.probe_lease_id is not None:
            lease = max(lease, self.probe_lease_id)
        if self.store.probe_action_count(lease) >= PROBE_ACTIONS_PER_GENERATION:
            generation = int(lease[2:], 16) + 1
            if generation > 0xffffffff:
                raise ValueError('probe generation exhausted')
            lease = f'00{generation:08x}'
        self.store.lease_dir(lease)
        self.probe_lease_id = lease
        return lease

    def _read(self, actor, args, *, wallet, validate=None):
        try:
            with self._probe_lock:
                return self._read_locked(actor, args, wallet=wallet, validate=validate)
        except Exception as exc:
            log.warning('chain read failed: %s', exc)
            return None

    def _read_locked(self, actor, args, *, wallet, validate):
        try:
            lease = self._probe_generation()
            if hasattr(self.actors, 'prune_probe_generations'):
                self.actors.prune_probe_generations(lease)
            name = 'chain-' + secrets.token_hex(16)
            out = self.store.lease_dir(lease) / (name + '.json')
            result = self.actors.run(lease, name, actor=actor,
                args=['--node', '{node}', *args, '--out', str(out)], route='container',
                transactions=0, account=self.account if wallet else None,
                effects=[ActorEffect(str(out))])
            if result.status != 'done':
                return None
            data = json.loads(out.read_text())
            if validate is not None:
                return validate(data, result.record.get('chain_at_start'))
            return data if isinstance(data, dict) else None
        except Exception as exc:
            log.warning('chain read failed: %s', exc)
            return None

    def current_block(self):
        result = self._read('lease_acceptance:chain_read.mjs', ['--mode', 'block'], wallet=False)
        try:
            return _number(result['block'])
        except (TypeError, KeyError, ValueError):
            return None

    @contextmanager
    def availability_poll(self):
        """Reuse validated Registry observations only within this poll."""
        token = self._availability_cache.set({})
        try:
            yield
        finally:
            self._availability_cache.reset(token)

    def available_at_epoch(self, epoch):
        cache = None
        try:
            epoch = _field(epoch)
            key = (_field(self.registry), _field(self.cell_commitment), epoch)
            cache = self._availability_cache.get()
            if cache is not None and key in cache:
                return cache[key]
            result = self._read('lease_acceptance:cell_availability.mjs',
                ['--wallet-alias', self.account['alias'], '--registry', '0x' + key[0],
                 '--cell-commitment', self.cell_commitment, '--epoch', epoch], wallet=True)
            if (result is None or type(result.get('available')) is not bool or
                _field(result['availability_epoch']) != epoch or
                _field(result['registry']) != key[0] or
                _field(result['cell_commitment']) != key[1] or
                _number(result['head_number']) != _number(result['head_after'])):
                value = None
            else:
                value = result['available']
        except (TypeError, KeyError, ValueError):
            value = None
        if cache is not None:
            cache[key] = value
        return value

    def _channel(self, address):
        try:
            address = '0x' + _field(address)
            return self._read('lease_acceptance:chain_read.mjs',
                ['--mode', 'channel', '--channel', address,
                 '--wallet-alias', self.account['alias']], wallet=True)
        except (TypeError, KeyError, ValueError):
            return None

    def acceptance_deadline(self, channel_address):
        try:
            return _number(self._channel(channel_address)['acceptance_deadline_block'])
        except (TypeError, KeyError, ValueError):
            return None

    def channel_state(self, channel_address):
        try:
            data = self._channel(channel_address)
            state = ChannelState(block=_number(data['block']), status=_number(data['status']),
                settled_sequence=_number(data['settled_sequence']),
                latest_receipt_hash=_field(data['latest_receipt_hash']),
                final_receipt_hash=_field(data['final_receipt_hash']),
                challenge_window=_number(data['challenge_window']),
                deal_terms_commitment=_field(data['deal_terms_commitment']))
            return state if state.status in range(5) else None
        except (TypeError, KeyError, ValueError):
            return None

    def finalized_channels(self, requests, current_block):
        """Observe a bounded batch of terminal candidates in one wallet."""
        if (type(current_block) is not int or not 0 <= current_block <= 2**53 - 1
                or not _finalized_requests_valid(requests)):
            return None
        return self._read('lease_acceptance:chain_read.mjs',
            ['--mode', 'finalized-channels', '--wallet-alias', self.account['alias'],
             '--minimum-block', str(current_block), '--requests', json.dumps(requests, separators=(',', ':'))],
            wallet=True,
            validate=lambda response, start: _finalized_results(response, start, requests, current_block))

    def transaction_status(self, tx_hash):
        try:
            tx_hash = '0x' + _field(tx_hash)
            result = self._read('lease_acceptance:chain_read.mjs',
                                ['--mode', 'transaction', '--hash', tx_hash], wallet=False)
            status = result['status']
            return status if status in ('mined', 'reverted', 'not_found') else 'unknown'
        except (TypeError, KeyError, ValueError):
            return 'unknown'

    def open_status(self, lease_id):
        # The channel status alone cannot exclude a concurrent or unresolved
        # OPEN attempt. The fixed interface has no step-specific reconciliation.
        return 'unresolved'

    def available(self, lease_id):
        try:
            claims = [r for r in self.store.records(lease_id)
                      if r['step'] == 'admission_claim' and r['kind'] == 'result']
            epoch = claims[0]['evidence']['activation']['commitment_inputs']['availability_epoch_snapshot']
            return self.available_at_epoch(epoch)
        except (IndexError, KeyError, TypeError, ValueError):
            return None

    def release_seen(self, lease_id):
        # Registry availability is not evidence that this lease's release ran.
        return None

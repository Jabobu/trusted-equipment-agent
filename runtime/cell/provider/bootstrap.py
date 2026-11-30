"""Verify and record the initial availability of a provider store."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .opening import _field
from .store import SqliteStore


def availability_source(store):
    """Return the latest recorded availability source, or None if absent."""
    sources = []
    record = store.availability()
    if record is not None:
        if record.get('schema') != 'bootstrap_availability/v1':
            raise ValueError('invalid bootstrap availability record')
        sources.append((_field(record['epoch']), {'type': 'bootstrap', 'epoch': record['epoch']}))
    for directory in (store.root / 'leases').iterdir():
        if directory.is_dir():
            for record in store.records(directory.name):
                if record['step'] == 'settlement_release_recorded' and record['kind'] == 'result':
                    epoch = record['evidence']['next_available_epoch']
                    sources.append((_field(epoch), {'type': 'settlement_release', 'epoch': epoch,
                                                   'lease_id': directory.name}))
    sources.sort(key=lambda item: item[0])
    if len(sources) > 1 and sources[-1][0] == sources[-2][0]:
        raise ValueError('ambiguous latest availability')
    return sources[-1][1] if sources else None


def bootstrap(store, chain, config):
    """Record the registration as the availability source of a fresh provider store.

    V1 supports fresh installs only: the cell must still be in its initial
    registration state (never released) and its registration transaction mined.
    """
    if availability_source(store) is not None:
        raise ValueError('verified availability source already exists')
    registration = json.loads(Path(config['opening_manifest']).read_text())
    private = json.loads(Path(config['private_state']).read_text())
    availability = registration['availability']
    cell = registration['parties']['cell_address']
    registry = registration['deployed']['registry_address']
    commitment = availability['cell_commitment']
    if (_field(cell) != _field(config['cell_address']) or
            _field(registry) != _field(config['registry_address']) or
            _field(commitment) != _field(config['cell_commitment']) or
            _field(private['cell_address']) != _field(cell) or
            _field(private['registry_address']) != _field(registry) or
            _field(private['cell_commitment']) != _field(commitment)):
        raise ValueError('registration and private state disagree')
    epoch = availability['availability_epoch_snapshot']
    if (availability['initial_mode'] != 'AVAILABLE' or _field(epoch) != 0 or
            _field(private['availability_epoch_snapshot']) != 0 or
            private.get('last_terminal_release_batch_tx_hash') or
            private.get('final_mode', 'AVAILABLE') != 'AVAILABLE'):
        raise ValueError('cell is not in its initial registration state')
    txs = [tx['tx_hash'] for tx in registration['aztec_transactions']
           if tx.get('label') == 'register_live_cell']
    if len(txs) != 1:
        raise ValueError('registration transaction missing or ambiguous')
    tx = txs[0]
    source = 'registration'
    if not isinstance(tx, str) or not tx or chain.transaction_status(tx) != 'mined':
        raise ValueError('availability transaction is not mined')
    if chain.available_at_epoch(epoch) is not True:
        raise ValueError('Registry availability is not verified')
    record = {'schema': 'bootstrap_availability/v1', 'source': source, 'epoch': epoch, 'tx_hash': tx}
    store.set_availability(record)
    return record


def main(argv=None):
    from .__main__ import build_context, validate_config
    parser = argparse.ArgumentParser(description='Verify initial provider availability')
    parser.add_argument('--config', required=True)
    # Required and explicit: the operator states that the registration is the source.
    parser.add_argument('--registration-only', action='store_true', required=True)
    args = parser.parse_args(argv)
    config = validate_config(json.loads(Path(args.config).read_text()))
    with SqliteStore(config['store_dir'], config['db_path']) as store:
        ctx = build_context(config, store)
        print(json.dumps(bootstrap(store, ctx.chain, config)))


if __name__ == '__main__':
    main()

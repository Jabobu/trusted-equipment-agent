import json
from pathlib import Path

import pytest

from runtime.cell.provider.bootstrap import bootstrap, main
from runtime.cell.provider.store import Store


class Chain:
    def __init__(self):
        self.mined = True
        self.available = True

    def transaction_status(self, tx):
        return 'mined' if self.mined else 'unknown'

    def available_at_epoch(self, epoch):
        return self.available


@pytest.fixture
def inputs(tmp_path):
    cell, registry, commitment = ('0x' + c * 64 for c in '123')
    registration = {'parties': {'cell_address': cell}, 'deployed': {'registry_address': registry},
                    'availability': {'cell_commitment': commitment, 'availability_epoch_snapshot': '0x00',
                                     'initial_mode': 'AVAILABLE'},
                    'aztec_transactions': [{'label': 'register_live_cell', 'tx_hash': 'registration-tx'}]}
    private = {'cell_address': cell, 'registry_address': registry, 'cell_commitment': commitment,
               'availability_epoch_snapshot': '0x00'}
    reg_path, private_path = tmp_path / 'registration.json', tmp_path / 'private.json'
    reg_path.write_text(json.dumps(registration))
    private_path.write_text(json.dumps(private))
    config = {'opening_manifest': str(reg_path), 'private_state': str(private_path),
              'cell_address': cell, 'registry_address': registry, 'cell_commitment': commitment}
    return config, private, registration


@pytest.mark.parametrize('key,value', [
    ('cell_address', '0x04'), ('registry_address', '0x04'), ('cell_commitment', '0x04'),
])
def test_private_state_mismatches_refuse(tmp_path, inputs, key, value):
    config, private, _ = inputs
    private[key] = value
    Path(config['private_state']).write_text(json.dumps(private))
    with Store(tmp_path / 'store') as store:
        with pytest.raises(ValueError):
            bootstrap(store, Chain(), config)
        assert store.availability() is None


def test_chain_and_duplicate_refuse(tmp_path, inputs):
    config, _, _ = inputs
    chain = Chain()
    with Store(tmp_path / 'store') as store:
        chain.mined = False
        with pytest.raises(ValueError):
            bootstrap(store, chain, config)
        chain.mined, chain.available = True, False
        with pytest.raises(ValueError):
            bootstrap(store, chain, config)
        chain.available = True
        assert bootstrap(store, chain, config)['epoch'] == '0x00'
        with pytest.raises(ValueError):
            bootstrap(store, chain, config)


def test_registration_only_requires_never_released(tmp_path, inputs):
    config, private, _ = inputs
    with Store(tmp_path / 'store') as store:
        released = dict(private, availability_epoch_snapshot='0x09', final_mode='AVAILABLE',
                        last_terminal_release_batch_tx_hash='0x' + 'a' * 64)
        Path(config['private_state']).write_text(json.dumps(released))
        with pytest.raises(ValueError):
            bootstrap(store, Chain(), config)
        Path(config['private_state']).write_text(json.dumps(private))
        assert bootstrap(store, Chain(), config)['source'] == 'registration'


def test_registration_transaction_must_be_unique(tmp_path, inputs):
    config, _, registration = inputs
    registration['aztec_transactions'].append({'label': 'register_live_cell', 'tx_hash': 'other-tx'})
    Path(config['opening_manifest']).write_text(json.dumps(registration))
    with Store(tmp_path / 'store') as store:
        with pytest.raises(ValueError, match='ambiguous'):
            bootstrap(store, Chain(), config)


def test_cli_wires_chain_and_store(tmp_path, inputs, monkeypatch, capsys):
    from types import SimpleNamespace
    from runtime.cell.provider import __main__ as service
    config, _, _ = inputs
    config['store_dir'] = str(tmp_path / 'store')
    config['db_path'] = str(tmp_path / 'provider.sqlite')
    from runtime.cell.provider import bootstrap as bootstrap_module
    monkeypatch.setattr(bootstrap_module, 'SqliteStore', lambda root, db: Store(root))
    config_file = tmp_path / 'config.json'
    config_file.write_text(json.dumps(config))
    monkeypatch.setattr(service, 'validate_config', lambda config: config)
    monkeypatch.setattr(service, 'build_context', lambda config, store: SimpleNamespace(chain=Chain()))
    with pytest.raises(SystemExit):
        main(['--config', str(config_file)])
    main(['--config', str(config_file), '--registration-only'])
    assert json.loads(capsys.readouterr().out)['source'] == 'registration'

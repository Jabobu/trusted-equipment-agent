import hashlib
import json
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import pytest

from runtime.cell.provider import __main__ as service
from runtime.cell.provider import bootstrap, install
from runtime.cell.provider.store import SqliteStore, StoreError
from runtime.cell.provider.test_main import config


def prepare(config, tmp_path):
    package = Path(config['release_dir']) / '.package'
    package.mkdir()
    (package / 'source-manifest.json').write_text('{"files":[]}\n')
    config.update(activation_dir=str(tmp_path / 'activations'), receipt_store_dir=str(tmp_path / 'receipts'),
                  registration_bundle=str(tmp_path / 'bundle'), vk_whitelist=str(tmp_path / 'vk'),
                  private_state=str(tmp_path / 'private.json'))
    registration = {'parties': {'cell_address': config['cell_address']},
                    'deployed': {'registry_address': config['registry_address']},
                    'availability': {'cell_commitment': config['cell_commitment'],
                                     'availability_epoch_snapshot': '0x00', 'initial_mode': 'AVAILABLE'},
                    'aztec_transactions': [{'label': 'register_live_cell', 'tx_hash': 'registration-tx'}]}
    private = {'cell_address': config['cell_address'], 'registry_address': config['registry_address'],
               'cell_commitment': config['cell_commitment'], 'availability_epoch_snapshot': '0x00'}
    Path(config['opening_manifest']).write_text(json.dumps(registration))
    Path(config['private_state']).write_text(json.dumps(private))
    path = tmp_path / 'config.json'
    path.write_text(json.dumps(config))
    return path


def test_install_reopen_bootstrap_and_manager_start(config, tmp_path, monkeypatch, capsys):
    path = prepare(config, tmp_path)
    install.main(['--config', str(path)])
    record = json.loads(capsys.readouterr().out)
    assert record['phase'] == 'completed' and record['completed_at']
    assert record['release_identity'] == config['release_dir']
    assert record['source_digest'] == hashlib.sha256(
        (Path(config['release_dir']) / '.package' / 'source-manifest.json').read_bytes()).hexdigest()
    assert (Path(config['store_dir']) / 'slot.lock').is_dir()
    with SqliteStore(config['store_dir'], config['db_path']) as store:
        assert store.intake_paused()

    class Chain:
        def transaction_status(self, tx):
            assert tx == 'registration-tx'
            return 'mined'

        def available_at_epoch(self, epoch):
            return int(epoch, 16) == 0

    real_build = service.build_context
    monkeypatch.setattr(service, 'ActorRunner', partial(service.ActorRunner, require_trusted_release=False))
    def build(config, store):
        ctx = real_build(config, store)
        ctx.chain = Chain()
        return ctx
    monkeypatch.setattr(service, 'build_context', build)
    bootstrap.main(['--config', str(path), '--registration-only'])
    assert json.loads(capsys.readouterr().out)['source'] == 'registration'
    seen = []
    monkeypatch.setattr('runtime.cell.provider.api_server.start_api',
                        lambda config: SimpleNamespace(stop=lambda: seen.append('stopped')))
    monkeypatch.setattr(service, 'run_loop', lambda ctx, steps, once: seen.append(
        (ctx.store.intake_paused(), ctx.store.availability()['epoch'], once)))
    service.main(['--config', str(path), '--once'])
    assert seen == [(True, '0x00', True), 'stopped']


@pytest.mark.parametrize('existing', ['root', 'database', 'lock'])
def test_install_refuses_existing_paths(config, tmp_path, existing):
    prepare(config, tmp_path)
    root, db = Path(config['store_dir']), Path(config['db_path'])
    if existing == 'root':
        root.mkdir(parents=True)
    elif existing == 'lock':
        (root / 'slot.lock').mkdir(parents=True)
    else:
        db.parent.mkdir(parents=True)
        db.touch()
    with pytest.raises(ValueError, match='already exists'):
        install.install(config)
    assert not (root / 'install.json').exists()


def test_install_provenance_must_be_complete_and_match_database(config, tmp_path):
    prepare(config, tmp_path)
    record = install.install(config)
    path = Path(config['store_dir']) / 'install.json'
    for change in ({'phase': 'built'}, {'source_digest': 'f' * 64}, {'release_identity': ''}):
        path.write_text(json.dumps({**record, **change}))
        with pytest.raises(StoreError):
            SqliteStore(config['store_dir'], config['db_path'])


def test_endpoint_files_are_required_before_install(config, tmp_path):
    path = prepare(config, tmp_path)
    Path(config['api_endpoint_record']).unlink()
    with pytest.raises(ValueError, match='api_endpoint_record'):
        install.main(['--config', str(path)])
    assert not Path(config['store_dir']).exists()

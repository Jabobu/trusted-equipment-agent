import json
import logging
import os
from functools import partial
from pathlib import Path
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from runtime.cell.provider import __main__ as service
from runtime.cell.provider.store import Store
from runtime.cell.provider.test_admission import policy_data


def test_blocked_database_step_is_published_in_status(tmp_path):
    import sqlite3
    with Store(tmp_path / 'store') as store:
        ctx = SimpleNamespace(store=store, chain=SimpleNamespace(current_block=lambda: 1),
                              config={'poll_seconds': 1})
        def constrained(ctx, *, current_block):
            raise sqlite3.IntegrityError('UNIQUE constraint failed')
        service.run_loop(ctx, [constrained], once=True)
        status = json.loads((store.root / 'status.json').read_text())
        assert status['outcomes']['constrained'] == [
            {'step': 'constrained', 'status': 'blocked', 'reason': 'provider database constraint violation'}]


@pytest.fixture
def config(tmp_path):
    run = tmp_path / 'data/aztec'
    provider = tmp_path / 'data/provider'
    wallet = run / 'wallet'
    wallet.mkdir(parents=True)
    release = tmp_path / 'release'
    release.mkdir()
    crs = tmp_path / 'crs'
    crs.mkdir()
    paths = {}
    for name in ('policy_file', 'opening_manifest', 'cell_comms_private_key', 'coordinator_tls_cert', 'tee_helper',
                 'api_certificate', 'api_private_key', 'api_endpoint_record'):
        path = tmp_path / name
        path.write_text(json.dumps(policy_data()) if name == 'policy_file' else '')
        paths[name] = str(path)
    return {**paths, 'release_dir': str(release), 'cell_run_dir': str(run), 'wallet_state_dir': str(wallet),
            'store_dir': str(provider / 'store'), 'db_path': str(provider / 'state/provider.sqlite'),
            'docker_socket': str(tmp_path / 'docker.sock'),
            'control_socket': str(tmp_path / 'control.sock'), 'crs_dir': str(crs),
            'node_url': 'http://127.0.0.1:8080',
            'cell_account': {'alias': 'cell', 'address': '0x' + '11' * 32},
            'registry_address': '0x' + '22' * 32, 'cell_commitment': '33' * 32,
            'cell_address': '0x' + '11' * 32, 'cell_comms_pubkey': '44' * 64,
            'coordinator_tls_host': 'localhost', 'coordinator_tls_port': 9443,
            'package_lifetime_blocks': 100, 'deployment': 'lab', 'poll_seconds': 5,
            'api_bind_address': '127.0.0.1', 'api_port': 9444}


def test_config_validates_and_constructs_real_adapters(config, monkeypatch):
    assert service.validate_config(config) == config
    assert not Path(config['store_dir']).is_relative_to(config['cell_run_dir'])
    assert not Path(config['db_path']).is_relative_to(config['cell_run_dir'])
    with Store(config['store_dir']) as store:
        with pytest.raises(ValueError, match='must be directly under /opt/manufacturing-cell/releases'):
            service.build_context(config, store)
        monkeypatch.setattr(service, 'ActorRunner', partial(service.ActorRunner, require_trusted_release=False))
        ctx = service.build_context(config, store)
        assert ctx.chain.actors is ctx.actors
        assert str(ctx.actors.wallet_state) == config['wallet_state_dir']
        assert ctx.config['cell_comms_private_key'] == config['cell_comms_private_key']
        from runtime.cell.provider.setup_messages import SetupMessageStore
        assert isinstance(ctx.messages, SetupMessageStore)


@pytest.mark.parametrize('name,value', [
    ('cell_comms_private_key', 'a' * 64), ('coordinator_tls_port', True),
    ('api_port', True), ('api_port', 0), ('api_bind_address', 'bad host'),
    ('node_url', 'http://user:secret@example.test'), ('package_lifetime_blocks', 0),
    ('cell_comms_pubkey', 'bad'), ('poll_seconds', float('nan')),
    ('poll_seconds', True), ('poll_seconds', 1.5), ('poll_seconds', 0),
    ('deployment', 'staging'), ('deployment', None), ('lab_settlement_gate', 1),
    ('cell_account', {'alias': 'cell', 'address': '11' * 32}),
    ('cell_account', {'alias': 'Cell', 'address': '0x' + '11' * 32}),
    ('cell_account', {'alias': 'cell', 'address': '0x' + '22' * 32}),
])
def test_invalid_config_is_rejected(config, name, value):
    config[name] = value
    with pytest.raises(ValueError):
        service.validate_config(config)


def test_unexpected_config_field_rejected(config):
    config['unexpected_key_material'] = 'secret'
    with pytest.raises(ValueError):
        service.validate_config(config)


def test_wallet_outside_actor_mount_rejected(config, tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    with pytest.raises(ValueError, match='wallet_state_dir must be inside cell_run_dir'):
        service.validate_config({**config, 'wallet_state_dir': str(outside)})


@pytest.mark.parametrize('field', ['store_dir', 'db_path', 'db_parent'])
def test_provider_paths_reject_symlinks(config, tmp_path, field):
    actual = tmp_path / 'actual'
    actual.mkdir()
    db = actual / 'provider.sqlite'
    db.touch()
    link = tmp_path / 'link'
    link.symlink_to(db if field == 'db_path' else actual)
    if field == 'db_parent':
        with pytest.raises(ValueError, match='db_path parent must be a canonical absolute path'):
            service.validate_config({**config, 'db_path': str(link / db.name)})
        return
    with pytest.raises(ValueError, match=f'{field} must be a canonical absolute path'):
        service.validate_config({**config, field: str(link)})


@pytest.mark.parametrize('name', ['deployment', 'poll_seconds'])
def test_required_loop_configuration(config, name):
    del config[name]
    with pytest.raises(ValueError):
        service.validate_config(config)


def test_gate_requires_lab_deployment(config):
    config.update(deployment='production', lab_settlement_gate=True)
    with pytest.raises(ValueError):
        service.validate_config(config)
    config['lab_settlement_gate'] = False
    service.validate_config(config)
    config.update(deployment='lab', lab_settlement_gate=True)
    service.validate_config(config)


def test_one_poll_writes_step_outcomes(config):
    def opening(ctx, *, current_block):
        return [{'lease_id': 'ab', 'status': 'opened', 'block': current_block}]

    def settlement(ctx, *, current_block):
        return [{'lease_id': 'cd', 'status': 'gated'}]

    with Store(config['store_dir']) as store:
        ctx = SimpleNamespace(store=store, config=config,
                              chain=SimpleNamespace(current_block=lambda: 42))
        service.run_loop(ctx, [opening, settlement], once=True)
        status = json.loads((store.root / 'status.json').read_text())
    assert status['instance_id']
    assert status['started_at'] and status['last_poll_at']
    assert status['last_poll_block'] == 42
    assert status['outcomes'] == {
        'opening': [{'lease_id': 'ab', 'status': 'opened', 'block': 42}],
        'settlement': [{'lease_id': 'cd', 'status': 'gated'}],
    }


def test_sigterm_during_step_finishes_step_without_completing_poll(config, monkeypatch):
    calls = []

    def step(ctx, *, current_block):
        calls.append('started')
        os.kill(os.getpid(), signal.SIGTERM)
        ctx.store.append('aa', action_id='step', step='test_step', kind='result',
                         input_digest='test', evidence={'block': current_block})
        calls.append('finished')
        return [{'status': 'done'}]

    def next_step(ctx, *, current_block):
        calls.append('another step')
        return []

    with Store(config['store_dir']) as store:
        ctx = SimpleNamespace(store=store, config=config,
                              chain=SimpleNamespace(current_block=lambda: 42))
        status_path = store.root / 'status.json'
        original = {'last_poll_at': 'earlier', 'last_poll_block': 41}
        store._replace(status_path, original)
        monkeypatch.setattr('runtime.cell.provider.bootstrap.availability_source',
                            lambda store: calls.append('read availability'))
        service.run_loop(ctx, [step, next_step])
        assert calls == ['started', 'finished']
        assert [r['evidence'] for r in store.records('aa')] == [{'block': 42}]
        assert json.loads(status_path.read_text()) == original


def test_sigterm_during_availability_read_does_not_publish_poll(config, monkeypatch):
    calls = []

    def availability(ctx):
        calls.append('started')
        os.kill(os.getpid(), signal.SIGTERM)
        calls.append('finished')

    with Store(config['store_dir']) as store:
        ctx = SimpleNamespace(store=store, config=config,
                              chain=SimpleNamespace(current_block=lambda: 42))
        monkeypatch.setattr('runtime.cell.provider.bootstrap.availability_source',
                            lambda store: {'status': 'present'})
        monkeypatch.setattr('runtime.cell.provider.opening._availability_manifest', availability)
        service.run_loop(ctx, [])
        assert calls == ['started', 'finished']
        assert not (store.root / 'status.json').exists()


def test_sigterm_during_history_batch_stops_before_fresh_ordinary_fallback(config, monkeypatch):
    from runtime.cell.provider import settlement
    from runtime.cell.provider.evidence import LeaseEvidence
    from runtime.cell.provider.test_settlement import historical_lease

    calls = []

    def observe(requests, block):
        calls.append('batch started')
        os.kill(os.getpid(), signal.SIGTERM)
        calls.append('batch finished')
        return (block, 'head'), set(), {row['lease_id'] for row in requests}

    with Store(config['store_dir']) as store:
        historical_lease(store, 1)
        ctx = SimpleNamespace(store=store, config=config, chain=LeaseEvidence(
            store, SimpleNamespace(current_block=lambda: 42, finalized_channels=observe)))
        monkeypatch.setattr(settlement, '_watch_one', lambda *args: calls.append('ordinary watch'))
        service.run_loop(ctx, [settlement.watch])
        assert calls == ['batch started', 'batch finished']
        assert not (store.root / 'status.json').exists()


def test_sigterm_during_sleep_exits_without_another_poll(config, tmp_path):
    config['poll_seconds'] = 30
    count_file = tmp_path / 'polls'
    script = '''
import sys
from pathlib import Path
from types import SimpleNamespace
from runtime.cell.provider import __main__ as service

def build_context(config, store):
    def current_block():
        with Path(sys.argv[2]).open('a') as out:
            out.write('poll\\n')
        return None
    return SimpleNamespace(store=store, config=config,
                           chain=SimpleNamespace(current_block=current_block))

service.run_loop(build_context({'poll_seconds': 30}, service.Store(sys.argv[1], Path(sys.argv[1]) / 'state' / 'provider.sqlite', create=True, require_guard=False)), [], once=False)
'''
    env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'}
    proc = subprocess.Popen([sys.executable, '-c', script, config['store_dir'], str(count_file)], env=env)
    try:
        status_file = Path(config['store_dir']) / 'status.json'
        deadline = time.monotonic() + 10
        while not status_file.exists() and time.monotonic() < deadline and proc.poll() is None:
            time.sleep(0.01)
        assert status_file.exists()
        assert json.loads(status_file.read_text())['last_poll_block'] is None
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=5) == 0
        assert count_file.read_text() == 'poll\n'
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_optional_steps_are_ordered_and_absence_is_logged(monkeypatch, caplog):
    def admission(ctx, *, current_block): return []
    def opening(ctx, *, current_block): return []
    modules = {'runtime.cell.provider.admission': SimpleNamespace(admit=admission),
               'runtime.cell.provider.opening': SimpleNamespace(issue_packages=opening)}
    monkeypatch.setattr(service.importlib.util, 'find_spec', lambda name: object() if name in modules else None)
    monkeypatch.setattr(service.importlib, 'import_module', lambda name: modules[name])
    with caplog.at_level(logging.INFO):
        assert service.optional_steps() == [admission, opening]
    assert 'settlement is unavailable' in caplog.text

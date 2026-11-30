import hashlib
import json
from pathlib import Path

import pytest

from . import actor, lifecycle, setup
from .store import CustomerStore, StoreError


def _actor_config(tmp_path):
    return {'repository': str(tmp_path), 'role_root': str(tmp_path / 'workstation/data/customer'),
            'node_url': 'http://node', 'l1_url': 'http://chain',
            'toolchain': {'node': '/bin/node', 'noir_execute': '/bin/noir', 'bb': '/bin/bb', 'crs_dir': '/crs'}}


def _write_spec(spec):
    path = Path(spec['spec_path'])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(spec))
    return path


def test_prepare_binds_provisional_journal_to_deal(tmp_path, monkeypatch):
    deal = 'ab' * 32
    run = 'run-1'
    provisional = hashlib.sha256(('request:' + run).encode()).hexdigest()
    config = _actor_config(tmp_path)
    root = Path(config['role_root'])
    manifest = root / 'prepared.json'
    spec = {'actor':'apps/client/distributed_client_prepare.ts', 'aztec_dir': str(tmp_path / 'aztec'),
            'spec_path':str(root / 'actor.json'), 'args':['--out', str(manifest)], 'account':{'alias':'alice'}}
    _write_spec(spec)
    manifest.write_text(json.dumps({'run': {'deal_id_hex': deal}}))
    seen = {}
    def fake(store, lease_id, step, spec, **kwargs):
        seen.update(kwargs)
        store.append(lease_id, action_id='a', step=step, kind='intent', input_digest='d', evidence={})
        store.append(lease_id, action_id='a', step=step, kind='result', input_digest='d', evidence={'status':'done'})
        return {'status':'done', 'outputs':{str(manifest):hashlib.sha256(manifest.read_bytes()).hexdigest()}}
    monkeypatch.setattr(lifecycle, 'run_actor', fake)
    with CustomerStore(tmp_path / 'state') as store:
        result = lifecycle.actor_stage(store, 'request', provisional, run,
                                       {'spec':spec, 'config':config, 'timeout_seconds':600})
        assert result['lease_id'] == deal
        assert store.records(deal) == store.records(provisional)
        assert store.lease_status(deal)['deal_id'] == deal
        assert '--wallet-lock' in seen['command']
        assert seen['timeout_seconds'] == 960
        with store.lease_lock(deal):
            with pytest.raises(StoreError, match='already has a writer'):
                with store.lease_lock(provisional):
                    pass


@pytest.mark.parametrize('action,expected', [('cancel','CANCELLED_UNOPENED'), ('refund','REFUNDED_UNOPENED')])
def test_contract_recovery_records_chain_without_provider(tmp_path, monkeypatch, action, expected):
    manifest = tmp_path / 'recovery.json'
    manifest.write_text(json.dumps({'status':expected, 'unopened_recovery':{'action':action}}))
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    spec = {'actor':'apps/client/distributed_client_unopened_recovery.ts',
            'args':['--action', action, '--out', str(manifest)]}
    result = {'status':'done', 'outputs':{str(manifest):digest}, 'sent':['0x'+'11'*32]}
    calls = []
    def rpc(url, method, params):
        calls.append((method, params))
        assert method == 'node_getTxReceipt'
        return {'executionResult':'success', 'blockNumber':42, 'blockHash':'0x'+'22'*32, 'status':'proven'}
    monkeypatch.setattr(lifecycle, '_rpc', rpc)
    with CustomerStore(tmp_path / 'db') as store:
        store.create_lease('ab', 'run')
        answer = lifecycle.complete_contract(store, 'recover', 'ab', spec, {'node_url':'fake'}, result)
        assert answer['status'] == expected
        assert store.lease_status('ab')['state'] == expected
        assert store.db.execute('SELECT block_number,block_hash,finality FROM chain_observations').fetchone() == (42,'0x'+'22'*32,'proven')
        assert len(calls) == 1


def test_complete_finalize_rejects_lab_block_advancement_before_actor():
    spec = {'actor':'apps/client/distributed_client_zero_work_finalize.ts', 'args':[]}
    with pytest.raises(StoreError, match='finalize-only'):
        lifecycle.validate_complete_contract('finalize', spec)


@pytest.mark.parametrize('command,lease_env', [('request', None), ('fund', 'ab' * 32)])
def test_measured_stage_labels_the_attempt_and_records_the_lease(tmp_path, monkeypatch, command, lease_env):
    """B3: the work directory is only a label; the lease is passed separately (a request
    has only its provisional ID, so the actor falls back to RUN_ID)."""
    run = 'run-1'
    lease = hashlib.sha256(('request:' + run).encode()).hexdigest() if command == 'request' else 'ab' * 32
    actor = {'request': 'apps/client/distributed_client_prepare.ts',
             'fund': 'apps/client/distributed_client_init_deposit.ts'}[command]
    config = _actor_config(tmp_path)
    path = Path(config['role_root']) / 'stage.3/actor.json'
    spec = {'actor': actor, 'aztec_dir': str(tmp_path / 'aztec'), 'spec_path': str(path),
            'args': [], 'account': {'alias': 'alice'}}
    _write_spec(spec)
    monkeypatch.setenv('TX_MEASUREMENT', '1')
    monkeypatch.delenv('TX_MEASUREMENT_ATTEMPT_ID', raising=False)
    monkeypatch.delenv('TX_MEASUREMENT_LEASE_ID', raising=False)
    seen = {}

    def fake(store, lease_id, step, spec, **kwargs):
        seen.update(kwargs['env'])
        raise StoreError('stop after the environment is built')

    monkeypatch.setattr(lifecycle, 'run_actor', fake)
    with CustomerStore(tmp_path / 'state') as store:
        if command != 'request':
            store.create_lease(lease, run)
        with pytest.raises(StoreError, match='stop after'):
            lifecycle.actor_stage(store, command, lease, run, {'spec': spec, 'config': config, 'timeout_seconds': 1})
    assert seen['TX_MEASUREMENT_ATTEMPT_ID'] == 'run-1/stage.3'
    assert seen.get('TX_MEASUREMENT_LEASE_ID') == lease_env
    assert seen['RUN_ID'] == run


@pytest.fixture
def authorization(tmp_path):
    config = _actor_config(tmp_path)
    root = Path(config['role_root'])
    key = tmp_path / 'workstation/keys/customer/comms-key.json'
    key.parent.mkdir(parents=True)
    key.write_text('{}')
    config['customer_comms_private_key'] = str(key)
    spec = {'actor': 'apps/client/distributed_client_authorize_open.ts', 'aztec_dir': str(tmp_path / 'aztec'),
            'spec_path': str(root / 'authorize.1/actor.json'), 'account': None,
            'args': ['--comms-private-key', str(key), '--prc-signed-agreement', str(root / 'agreement.bin'),
                     '--private-state', str(root / 'aztec_runtime_state/client-private-state.json')]}
    return {'spec': spec, 'config': config, 'timeout_seconds': 1}


@pytest.mark.parametrize('attempt_id', [None, 'measured-attempt'])
def test_staged_authorization_mounts_the_v1_sibling_key(tmp_path, monkeypatch, authorization, attempt_id):
    path = _write_spec(authorization['spec'])
    monkeypatch.setenv('AZTEC_TSX_ACTION_DIR', str(tmp_path))
    monkeypatch.setenv('AZTEC_VK_WHITELIST_PATH', str(tmp_path / 'unvetted-vks.json'))
    monkeypatch.setenv('TX_MEASUREMENT', '1')
    if attempt_id is None:
        monkeypatch.delenv('TX_MEASUREMENT_ATTEMPT_ID', raising=False)
    else:
        monkeypatch.setenv('TX_MEASUREMENT_ATTEMPT_ID', attempt_id)
    agreement_args = []

    def ensure(spec, lease_id):
        agreement_args.extend(spec['args'])

    monkeypatch.setattr(setup, 'ensure_prc_agreement', ensure)

    def launch(store, lease_id, step, spec, **kwargs):
        assert kwargs['env']['AZTEC_TSX_ACTION_DIR'] == str(path.parent.resolve())
        assert 'AZTEC_VK_WHITELIST_PATH' not in kwargs['env']
        assert kwargs['env']['TX_MEASUREMENT_ATTEMPT_ID'] == (attempt_id or 'r/authorize.1')
        assert spec['args'] == agreement_args == json.loads(path.read_bytes())['args']
        assert kwargs['expected_spec_hash'] == hashlib.sha256(path.read_bytes()).hexdigest()
        return {'status': 'done'}

    monkeypatch.setattr(lifecycle, 'run_actor', launch)
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease('ab', 'r')
        assert lifecycle.actor_stage(store, 'authorize', 'ab', 'r', authorization)['status'] == 'done'


@pytest.mark.parametrize('command,actor', [
    ('run', 'apps/client/distributed_client_confirm_open.ts'),
    ('fund', 'apps/client/distributed_client_init_deposit.ts'),
    ('authorize', 'apps/client/distributed_client_authorize_open.ts'),
])
def test_ordinary_customer_stage_scrubs_inherited_mounts(tmp_path, monkeypatch, authorization, command, actor):
    spec = authorization['spec']
    root = Path(authorization['config']['role_root'])
    spec.update(actor=actor, args=['--manifest', str(root / 'manifest.json')], account={'alias': 'alice'})
    if command == 'authorize':
        key = root / 'local-comms-key.json'
        spec.update(args=['--comms-private-key', str(key)], account=None)
        authorization['config']['customer_comms_private_key'] = str(key)
    _write_spec(spec)
    if command == 'authorize':
        key.write_text('{}')
    monkeypatch.setenv('AZTEC_TSX_ACTION_DIR', str(tmp_path))
    monkeypatch.setenv('AZTEC_VK_WHITELIST_PATH', str(tmp_path / 'unvetted-vks.json'))

    def launch(*args, **kwargs):
        assert 'AZTEC_TSX_ACTION_DIR' not in kwargs['env']
        assert 'AZTEC_VK_WHITELIST_PATH' not in kwargs['env']
        return {'status': 'done'}

    monkeypatch.setattr(lifecycle, 'run_actor', launch)
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease('ab', 'r')
        assert lifecycle.actor_stage(store, command, 'ab', 'r', authorization)['status'] == 'done'


@pytest.mark.parametrize('change,error', [
    ('outside-parent', 'spec parent must be a canonical directory'),
    ('symlink-parent', 'spec parent must be a canonical directory'),
    ('symlink-spec', 'regular non-symlink file'),
    ('missing-spec', 'cannot read staged customer actor spec'),
    ('staged-outputs', 'cannot override staged_outputs'),
    ('args-mismatch', 'staged actor spec differs from invocation'),
    ('actor-mismatch', 'staged actor spec differs from invocation'),
    ('external-manifest', 'outside the container mounts'),
])
def test_invalid_staged_authorization_fails_before_agreement_or_launch(tmp_path, monkeypatch, authorization, change, error):
    spec = authorization['spec']
    if change == 'outside-parent':
        spec['spec_path'] = str(tmp_path / 'actor.json')
    elif change == 'external-manifest':
        spec['args'] += ['--manifest', authorization['config']['customer_comms_private_key']]
    path = _write_spec(spec)
    if change == 'symlink-parent':
        alias = path.parent.with_name('alias')
        alias.symlink_to(path.parent, target_is_directory=True)
        spec['spec_path'] = str(alias / path.name)
    elif change == 'symlink-spec':
        path.symlink_to(path.rename(path.with_name('real-actor.json')))
    elif change == 'missing-spec':
        path.unlink()
    elif change == 'staged-outputs':
        path.write_text(json.dumps({**spec, 'staged_outputs': {'--out': str(tmp_path / 'output.json')}}))
    elif change == 'args-mismatch':
        path.write_text(json.dumps({**spec, 'args': []}))
    elif change == 'actor-mismatch':
        path.write_text(json.dumps({**spec, 'actor': 'apps/client/distributed_client_confirm_open.ts'}))

    _assert_authorization_rejected(tmp_path, monkeypatch, authorization, error)


def _assert_authorization_rejected(tmp_path, monkeypatch, authorization, error):
    def unexpected(*args, **kwargs):
        pytest.fail('invalid staged authorization reached agreement preparation or launch')

    monkeypatch.setattr(setup, 'ensure_prc_agreement', unexpected)
    monkeypatch.setattr(lifecycle, 'run_actor', unexpected)
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease('ab', 'r')
        with pytest.raises(StoreError, match=error):
            lifecycle.actor_stage(store, 'authorize', 'ab', 'r', authorization)


@pytest.mark.parametrize('staged_account', [None, {'alias': 'bob'}], ids=['null', 'different'])
def test_wallet_stage_rejects_mismatched_staged_account(tmp_path, monkeypatch, staged_account):
    config = _actor_config(tmp_path)
    spec = {'actor': 'apps/client/distributed_client_init_deposit.ts', 'aztec_dir': str(tmp_path / 'aztec'),
            'spec_path': str(Path(config['role_root']) / 'fund/actor.json'), 'args': [], 'account': {'alias': 'alice'}}
    _write_spec({**spec, 'account': staged_account})

    def unexpected(*args, **kwargs):
        pytest.fail('mismatched staged account reached run_actor')

    monkeypatch.setattr(lifecycle, 'run_actor', unexpected)
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease('ab', 'r')
        with pytest.raises(StoreError, match='staged actor spec differs from invocation'):
            lifecycle.actor_stage(store, 'fund', 'ab', 'r', {'spec': spec, 'config': config, 'timeout_seconds': 1})
        assert not store.lease_status('ab')['commands']


@pytest.mark.parametrize('outputs', [{}, None], ids=['empty', 'null'])
@pytest.mark.parametrize('source', ['staged', 'invocation'])
def test_authorization_rejects_present_empty_staged_outputs(tmp_path, monkeypatch, authorization, outputs, source):
    spec = authorization['spec']
    if source == 'staged':
        _write_spec({**spec, 'staged_outputs': outputs})
    else:
        _write_spec(spec)
        spec['staged_outputs'] = outputs

    _assert_authorization_rejected(tmp_path, monkeypatch, authorization, 'cannot override staged_outputs')


@pytest.mark.parametrize('aztec_dir', [None, 42, 'different', 'noncanonical', 'symlink'])
def test_staged_authorization_requires_canonical_aztec_directory(tmp_path, monkeypatch, authorization, aztec_dir):
    spec = authorization['spec']
    path = _write_spec(spec)
    staged = spec.copy()
    aztec = Path(spec['aztec_dir'])
    aztec.mkdir()
    if aztec_dir is None:
        del staged['aztec_dir']
    elif aztec_dir == 'different':
        other = tmp_path / 'different-aztec'
        other.mkdir()
        staged['aztec_dir'] = str(other)
    elif aztec_dir == 'noncanonical':
        staged['aztec_dir'] = f'{aztec}/../aztec'
    elif aztec_dir == 'symlink':
        alias = tmp_path / 'aztec-alias'
        alias.symlink_to(aztec, target_is_directory=True)
        staged['aztec_dir'] = str(alias)
    else:
        staged['aztec_dir'] = aztec_dir
    path.write_text(json.dumps(staged))
    _assert_authorization_rejected(tmp_path, monkeypatch, authorization,
                                   'staged actor Aztec directory differs from canonical installation')


@pytest.mark.parametrize('change,error', [
    ('aztec_dir', 'staged actor Aztec directory differs from canonical installation'),
    ('staged_outputs', 'cannot override staged_outputs'),
    ('format', 'staged actor spec changed after validation'),
])
def test_authorization_rechecks_spec_after_agreement(tmp_path, monkeypatch, authorization, change, error):
    spec = authorization['spec']
    path = _write_spec(spec)

    def mutate(spec, lease_id):
        if change == 'aztec_dir':
            staged = {**spec, 'aztec_dir': str(tmp_path / 'other-aztec')}
        elif change == 'staged_outputs':
            staged = {**spec, 'staged_outputs': {'--out': str(path.parent / 'other-output.json')}}
        else:
            staged = spec
        path.write_text(json.dumps(staged, indent=2))

    def unexpected(*args, **kwargs):
        pytest.fail('changed staged authorization reached run_actor')

    monkeypatch.setattr(setup, 'ensure_prc_agreement', mutate)
    monkeypatch.setattr(lifecycle, 'run_actor', unexpected)
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease('ab', 'r')
        with pytest.raises(StoreError, match=error):
            lifecycle.actor_stage(store, 'authorize', 'ab', 'r', authorization)
        assert not store.lease_status('ab')['commands']


def test_authorization_binds_exact_spec_bytes_at_run_actor(tmp_path, monkeypatch, authorization):
    spec = authorization['spec']
    directory = Path(spec['spec_path']).parent
    capture = directory / 'capture'
    capture.mkdir(parents=True)
    spec.update(capture_dir=str(capture), result_out=str(directory / 'actor-result.json'),
                transactions=0, expected_outputs=[])
    path = _write_spec(spec)

    def mutate_then_launch(*args, **kwargs):
        path.write_bytes(path.read_bytes() + b'\n')
        return actor.run_actor(*args, **kwargs)

    def unexpected(*args, **kwargs):
        pytest.fail('changed staged bytes reached subprocess launch')

    monkeypatch.setattr(setup, 'ensure_prc_agreement', lambda spec, lease_id: None)
    monkeypatch.setattr(lifecycle, 'run_actor', mutate_then_launch)
    monkeypatch.setattr(actor.subprocess, 'Popen', unexpected)
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease('ab', 'r')
        with pytest.raises(ValueError, match='staged actor spec changed after validation'):
            lifecycle.actor_stage(store, 'authorize', 'ab', 'r', authorization)
        assert not store.records('ab')


@pytest.mark.parametrize('case', ['relative', 'duplicate'])
@pytest.mark.parametrize('flag', [
    '--private-state', '--prc-signed-agreement', '--out', '--manifest-out', '--opening-authorization',
    '--opening-package', '--manifest', '--comms-private-key', '--private-state-out', '--opening-request-out',
])
def test_customer_actor_rejects_invalid_host_paths_before_authorization(tmp_path, monkeypatch, authorization, flag, case):
    spec = authorization['spec']
    if case == 'duplicate':
        root = Path(authorization['config']['role_root'])
        if flag not in spec['args']:
            spec['args'] += [flag, str(root / 'original.json')]
        spec['args'] += [flag, str(root / 'duplicate.json')]
        invalid = flag
    else:
        invalid = 'relative.json'
        if flag in spec['args']:
            spec['args'][spec['args'].index(flag) + 1] = invalid
        else:
            spec['args'] += [flag, invalid]
    _write_spec(spec)
    _assert_authorization_rejected(tmp_path, monkeypatch, authorization, f'outside the container mounts: {invalid}')


def test_authorization_rejects_private_state_with_two_resolutions(tmp_path, monkeypatch, authorization):
    root = Path(authorization['config']['role_root'])
    nested = root / 'other/nested'
    nested.mkdir(parents=True)
    (root / 'directory-link').symlink_to(nested, target_is_directory=True)
    (root / 'private.json').write_text('{}')
    (nested.parent / 'private.json').write_text('{}')
    spec = authorization['spec']
    path = root / 'directory-link/../private.json'
    spec['args'][spec['args'].index('--private-state') + 1] = str(path)
    _write_spec(spec)
    _assert_authorization_rejected(tmp_path, monkeypatch, authorization, 'outside the container mounts')


@pytest.mark.parametrize('root_name,ancestor', [
    ('role_root', False), ('role_root', True), ('aztec_dir', False), ('aztec_dir', True),
])
def test_customer_actor_rejects_symlinks_in_configured_roots(tmp_path, monkeypatch, authorization, root_name, ancestor):
    spec = authorization['spec']
    _write_spec(spec)
    if root_name == 'role_root':
        root = Path(authorization['config']['role_root'])
        link = root.parent if ancestor else root
        target = link.rename(link.with_name('real-' + link.name))
    elif ancestor:
        target = tmp_path / 'repository'
        target.mkdir()
        link = tmp_path / 'repository-alias'
        authorization['config']['repository'] = str(link)
        spec['aztec_dir'] = str(link / 'aztec')
        _write_spec(spec)
    else:
        target = tmp_path / 'real-aztec'
        target.mkdir()
        link = Path(spec['aztec_dir'])
    link.symlink_to(target, target_is_directory=True)
    _assert_authorization_rejected(tmp_path, monkeypatch, authorization, f'{root_name} must be a canonical absolute path')

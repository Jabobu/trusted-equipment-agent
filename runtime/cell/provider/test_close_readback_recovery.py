"""Mined close recovery keeps the original action and never sends again."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from runtime.cell.provider.actors import ActorRunner
from runtime.cell.provider.paid_close_evidence import prepare_paid_close
from runtime.cell.provider.interfaces import ActorEffect, ActorResult
from runtime.cell.provider.store import Store, digest

LEASE = 'ab' * 32
CHANNEL = '0x' + 'cd' * 32
TERMS = '56' * 32
TX = '0x' + 'ef' * 32


class Chain:
    def __init__(self):
        self.status = 'mined'

    def channel_state(self, channel):
        assert channel == CHANNEL
        return SimpleNamespace(status=1, challenge_window=7, block=100, deal_terms_commitment=TERMS)

    def transaction_status(self, tx):
        assert tx == TX
        return self.status


@pytest.fixture(params=['release-', 'stage-e-v6-'])
def release_prefix(request):
    """Both supported release names: the neutral one and the exact legacy one."""
    return request.param


@pytest.fixture
def lab(tmp_path, monkeypatch, release_prefix):
    cell = tmp_path / 'cell'
    (cell / 'work/aztec_runtime_state').mkdir(parents=True)
    store = Store(cell / 'provider')
    chain = Chain()
    source = json.dumps({'files': [{'path': 'aztec/data/vk_whitelist.json',
                                  'sha256': hashlib.sha256(b'public vk whitelist').hexdigest()}]}).encode()
    dependency = b'{}'
    identity = hashlib.sha256((hashlib.sha256(source).hexdigest() + hashlib.sha256(dependency).hexdigest()).encode()).hexdigest()
    release = tmp_path / (release_prefix + identity)
    (release / '.package').mkdir(parents=True)
    (release / '.package/source-manifest.json').write_bytes(source)
    (release / '.package/dependency-manifest.json').write_bytes(dependency)
    vk = release / 'aztec/data/vk_whitelist.json'
    vk.parent.mkdir(parents=True)
    vk.write_bytes(b'public vk whitelist')
    runner = ActorRunner(store, chain, require_trusted_release=False, release_dir=release, cell_run_dir=cell,
                         node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker')
    monkeypatch.setattr(runner, '_stop_group', lambda *a: [])
    monkeypatch.setattr(runner, '_stop_containers', lambda *a: [])
    lease = LEASE
    root = store.lease_dir(lease)
    (root / 'settlement').mkdir()
    output = root / 'settlement/close.json'
    proof = root / 'settlement/cosig-2.json'
    proof.write_text('{"proof":"test"}')
    proof_hash = hashlib.sha256(proof.read_bytes()).hexdigest()
    store.append(lease, action_id='proof', step='actor:settlement_proof_2', kind='intent',
                 input_digest='1' * 64, evidence={})
    store.append(lease, action_id='proof', step='actor:settlement_proof_2', kind='result',
                 input_digest='1' * 64,
                 evidence={'status': 'done', 'outputs': {str(proof): proof_hash}})
    manifest = root / 'manifest.open.json'
    manifest.write_text(json.dumps({'schema_version': 'distributed_deployment_manifest_v1',
        'status': 'OPEN_ACCEPTED', 'run': {'deal_id_hex': lease},
        'deployed': {'channel_address': CHANNEL[2:]},
        'parties': {'cell_address': '0x' + 'ab' * 32},
        'deal_terms': {'rules_cid': '01', 'escrow_amount': '02', 'max_transitions': '64', 'deal_terms_commitment': TERMS}}))
    store.append(lease, action_id='open', step='actor:accept_open', kind='result', input_digest='2' * 64,
                 evidence={'status': 'done', 'outputs': {str(manifest): hashlib.sha256(manifest.read_bytes()).hexdigest()}})
    work = root / 'actors/0123'
    (work / 'capture').mkdir(parents=True)
    (work / 'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash': TX}))
    actor = 'apps/client/distributed_client_close_finalize.ts'
    args = ['--manifest', str(manifest), '--actor-role', 'cell', '--wallet-alias', 'cell',
            '--proof', str(proof), '--out', str(output), '--vk-whitelist', str(vk), '--close-only']
    account = {'alias': 'cell'}
    effects = [{'path': str(output), 'check': 'exists'}]
    key = digest({'actor': actor, 'args': args, 'route': 'container', 'transactions': 1,
                  'account': account, 'effects': effects, 'anchor': None})
    (work / 'actor-spec.json').write_text(json.dumps({'actor': actor, 'args': args,
                                                       'transactions': 1, 'account': account, 'anchor': None}))
    assert prepare_paid_close(runner, lease, '0123', key, args) is None
    store.append(lease, action_id='0123', step='actor:settlement_close_channel', kind='intent',
                 input_digest=key, evidence={'work': str(work), 'route': 'container', 'transactions': 1,
                                             'effects': effects, 'effects_before': {str(output): None}})
    for _ in range(70):
        store.append(lease, action_id='0123', step='actor:settlement_close_channel', kind='blocked',
                     input_digest=key, evidence={'status': 'blocked', 'sent': [TX], 'outputs': {},
                                                 'record': {}, 'reason': 'required actor effects missing or invalid'})
    kwargs = {'actor': actor, 'args': args, 'route': 'container', 'transactions': 1,
              'account': account, 'effects': [ActorEffect(str(output))]}
    yield runner, chain, lease, output, kwargs
    store.close()


def install_probe(runner, monkeypatch, *, fail=False):
    real_run = runner.run
    calls = []

    def run(lease, step, **kwargs):
        if not step.startswith('close_readback_'):
            return real_run(lease, step, **kwargs)
        calls.append(kwargs)
        assert kwargs['transactions'] == 0
        assert kwargs['args'][-5:] == ['--continue-close-pending', '--expected-close-tx-hash', TX, '--challenge-window', '7']
        assert kwargs['args'][kwargs['args'].index('--vk-whitelist') + 1] == str(runner.release / 'aztec/data/vk_whitelist.json')
        if fail:
            return ActorResult('failed_nothing_sent', reason='wrong channel state')
        path = Path(kwargs['effects'][0].path)
        value = {'status': 'CLOSE_PENDING', 'settlement': {'close_tx_hash': TX, 'settled_sequence': '2',
                 'challenge_window_blocks': '7', 'readback': {'close_tx_hash': TX, 'status': '2',
                 'settled_sequence': '2', 'challenge_window': '7', 'final_receipt_hash': '0x01'}}}
        path.write_text(json.dumps(value))
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        records = runner.store.records(lease)
        if not any(r['step'] == 'actor:' + step and r['kind'] == 'result' for r in records):
            runner.store.append(lease, action_id='readback', step='actor:' + step, kind='intent',
                                input_digest='f' * 64, evidence={})
            runner.store.append(lease, action_id='readback', step='actor:' + step, kind='result',
                                input_digest='f' * 64, evidence={'status': 'done', 'outputs': {str(path): sha}})
        return ActorResult('done', outputs={str(path): sha})

    monkeypatch.setattr(runner, 'run', run)
    return calls


def test_repeated_blocked_records_resolve_once(lab, monkeypatch):
    runner, _, lease, output, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    result = runner.run(lease, 'settlement_close_channel', **kwargs)
    assert result.status == 'done' and result.sent == [TX]
    resolved = runner.store.records(lease)[-1]
    assert resolved['kind'] == 'resolved' and resolved['action_id'] == '0123'
    assert resolved['evidence']['record']['readback']['tx_hash'] == TX
    assert json.loads(output.read_text())['settlement']['settled_sequence'] == '2'
    assert runner.run(lease, 'settlement_close_channel', **kwargs).status == 'done'
    assert len(calls) == 1


@pytest.mark.parametrize('boundary', ['publish', 'resolve'])
def test_crash_during_recovery_reuses_readback(lab, monkeypatch, boundary):
    runner, _, lease, output, kwargs = lab
    install_probe(runner, monkeypatch)
    original_replace = runner.store._replace
    original_append = runner.store.append
    crashed = False
    def replace(path, value):
        nonlocal crashed
        original_replace(path, value)
        if boundary == 'publish' and not crashed:
            crashed = True
            raise OSError('crash after publish')
    def append(*args, **kw):
        nonlocal crashed
        if boundary == 'resolve' and kw.get('kind') == 'resolved' and not crashed:
            crashed = True
            raise RuntimeError('crash before resolve')
        return original_append(*args, **kw)
    monkeypatch.setattr(runner.store, '_replace', replace)
    monkeypatch.setattr(runner.store, 'append', append)
    try:
        runner.run(lease, 'settlement_close_channel', **kwargs)
    except RuntimeError:
        pass
    assert output.exists()
    assert runner.run(lease, 'settlement_close_channel', **kwargs).status == 'done'
    assert runner.store.records(lease)[-1]['kind'] == 'resolved'


def test_non_mined_or_readback_refusal_stays_blocked(lab, monkeypatch):
    runner, chain, lease, output, kwargs = lab
    calls = install_probe(runner, monkeypatch, fail=True)
    chain.status = 'reverted'
    assert runner.run(lease, 'settlement_close_channel', **kwargs).status == 'blocked'
    assert calls == []
    chain.status = 'mined'
    result = runner.run(lease, 'settlement_close_channel', **kwargs)
    assert result.status == 'blocked' and 'wrong channel state' in result.reason
    assert not output.exists()
    assert not any(r['kind'] == 'resolved' for r in runner.store.records(lease))


def test_changed_recorded_cosigned_proof_cannot_recover(lab, monkeypatch):
    runner, _, lease, output, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    proof = Path(kwargs['args'][kwargs['args'].index('--proof') + 1])
    proof.write_text('{"proof":"changed"}')
    result = runner.run(lease, 'settlement_close_channel', **kwargs)
    assert result.status == 'blocked' and 'recorded settlement proof' in result.reason
    assert not calls and not output.exists()


def test_later_proof_result_cannot_retroactively_authorize_close(lab, monkeypatch):
    runner, _, lease, output, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    proof = Path(kwargs['args'][kwargs['args'].index('--proof') + 1])
    proof.write_text('{"proof":"later"}')
    proof_hash = hashlib.sha256(proof.read_bytes()).hexdigest()
    runner.store.append(lease, action_id='later-proof', step='actor:settlement_proof_2', kind='intent',
                        input_digest='2' * 64, evidence={})
    runner.store.append(lease, action_id='later-proof', step='actor:settlement_proof_2', kind='result',
                        input_digest='2' * 64,
                        evidence={'status': 'done', 'outputs': {str(proof): proof_hash}})
    result = runner.run(lease, 'settlement_close_channel', **kwargs)
    assert result.status == 'blocked' and 'recorded settlement proof' in result.reason
    assert not calls and not output.exists()


@pytest.mark.parametrize('tamper', ['open', 'source_manifest', 'dependency_manifest', 'whitelist', 'channel'])
def test_wrong_retained_input_blocks_readback(lab, monkeypatch, tamper):
    runner, _, lease, output, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    manifest = Path(kwargs['args'][kwargs['args'].index('--manifest') + 1])
    vk = Path(kwargs['args'][kwargs['args'].index('--vk-whitelist') + 1])
    if tamper == 'open':
        value = json.loads(manifest.read_text()); value['deal_terms']['escrow_amount'] = 'ff'
        manifest.write_text(json.dumps(value))
    elif tamper == 'channel':
        value = json.loads(manifest.read_text()); value['deployed']['channel_address'] = '0x01'
        manifest.write_text(json.dumps(value))
    elif tamper == 'source_manifest':
        (runner.release / '.package/source-manifest.json').write_text('{}')
    elif tamper == 'dependency_manifest':
        (runner.release / '.package/dependency-manifest.json').write_text('{"changed":true}')
    elif tamper == 'whitelist':
        vk.write_bytes(b'wrong')
    result = runner.run(lease, 'settlement_close_channel', **kwargs)
    assert result.status == 'blocked' and not calls and not output.exists()


def test_close_readback_refuses_a_different_active_release(lab, monkeypatch, tmp_path):
    runner, _, lease, output, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    runner.release = tmp_path / 'different-release'
    result = runner.run(lease, 'settlement_close_channel', **kwargs)
    assert result.status == 'blocked' and 'active release' in result.reason
    assert not calls and not output.exists()


def _break_release(runner, how, monkeypatch, args=None):
    """Make the active release refusable: a name with another digest, a malformed
    name, or (in the publication directory) a release not owned by root."""
    from runtime.cell.provider import release_identity
    if how == 'owner':
        runner.require_trusted_release = True
        monkeypatch.setattr(release_identity, 'PUBLICATION_PARENT', runner.release.parent)
        runner.release.chmod(0o775)
        return
    identity = release_identity.name_identity(runner.release.name)
    name = {'digest': 'release-' + '0' * 64, 'malformed': 'release-' + identity.upper(),
            'prefix': 'stage-e-v7-' + identity}[how]
    moved = runner.release.parent / name
    runner.release.rename(moved)
    if args is not None:
        args[:] = [a.replace(str(runner.release), str(moved)) for a in args]
    runner.release = moved


@pytest.mark.parametrize('how', ['digest', 'malformed', 'prefix', 'owner'])
def test_close_readback_refuses_a_release_with_the_wrong_name_or_owner(lab, monkeypatch, how):
    runner, _, lease, output, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    _break_release(runner, how, monkeypatch, kwargs['args'])
    result = runner.run(lease, 'settlement_close_channel', **kwargs)
    assert result.status == 'blocked', result
    if how == 'owner':   # the same paths: only the publication's ownership differs
        assert 'release inputs differ from pre-send binding' in result.reason
    assert not calls and not output.exists()


def test_readback_window_must_equal_pre_send_binding(lab, monkeypatch):
    runner, _, lease, output, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    original = runner.run

    def mismatched(lease_id, step, **args):
        result = original(lease_id, step, **args)
        if step.startswith('close_readback_'):
            path = Path(args['effects'][0].path)
            value = json.loads(path.read_text())
            value['settlement']['challenge_window_blocks'] = '8'
            value['settlement']['readback']['challenge_window'] = '8'
            path.write_text(json.dumps(value))
            return ActorResult('done', outputs={str(path): hashlib.sha256(path.read_bytes()).hexdigest()})
        return result

    monkeypatch.setattr(runner, 'run', mismatched)
    result = runner.run(lease, 'settlement_close_channel', **kwargs)
    assert result.status == 'blocked' and 'inconsistent' in result.reason
    assert len(calls) == 1 and not output.exists()


@pytest.mark.parametrize('contents', ['{', json.dumps({'status': 'CLOSE_PENDING', 'settlement': {
    'close_tx_hash': '0x' + '00' * 32, 'close_only': True, 'settled_sequence': '2'}})])
def test_existing_partial_or_wrong_close_never_resolves(lab, monkeypatch, contents):
    runner, _, lease, output, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    output.write_text(contents)
    result = runner.run(lease, 'settlement_close_channel', **kwargs)
    assert result.status == 'blocked' and not calls
    assert output.read_text() == contents


def test_valid_existing_original_close_keeps_normal_path(lab, monkeypatch):
    runner, _, lease, output, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    manifest = json.loads(Path(kwargs['args'][kwargs['args'].index('--manifest') + 1]).read_text())
    anchor = '0x' + '11' * 32
    manifest.update(status='CLOSE_PENDING', settlement={'close_tx_hash': TX, 'close_only': True,
        'close_continuation': False, 'settled_sequence': '2', 'live_cosig_proof_path':
        kwargs['args'][kwargs['args'].index('--proof') + 1], 'challenge_window_blocks': '7',
        'close_actor': {'protocol_role': 'cell', 'wallet_alias': 'cell', 'caller_address': '0x' + 'ab' * 32},
        'onchain_preflight': {'status': '1', 'challenge_window': '7', 'latest_receipt_hash': anchor,
            'proof_receipt0_baseline': anchor, 'class_instance_verification': {'channel': {}, 'registry': {}, 'token': {}}},
        'premature_finalize_rejection': {'expected_pattern': 'Challenge window not expired',
            'observed': 'Challenge window not expired', 'post_status': '2', 'post_settled_sequence': '2'}},
        aztec_transactions=[{'label': 'close_channel_live', 'tx_hash': TX, 'execution_result': 'success', 'block_number': '41'}])
    output.write_text(json.dumps(manifest))
    assert runner.run(lease, 'settlement_close_channel', **kwargs).status == 'done'
    assert runner.store.records(lease)[-1]['kind'] == 'result' and not calls

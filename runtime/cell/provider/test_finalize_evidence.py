"""Pre-send finalized-state evidence binds later no-send readback."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from runtime.cell.provider.actors import ActorRunner
from runtime.cell.provider.finalize_evidence import prepare_finalize
from runtime.cell.provider.interfaces import ActorEffect, ActorResult
from runtime.cell.provider.store import Store, digest

LEASE = 'ab' * 32
CHANNEL = '0x' + '12' * 32
TX = '0x' + '34' * 32
TERMS = '56' * 32
FINAL = 'ab' * 32
ANCHOR = 'cd' * 32


@pytest.fixture(params=['release-', 'stage-e-v6-'])
def release_prefix(request):
    """Both supported release names: the neutral one and the exact legacy one."""
    return request.param


@pytest.fixture
def lab(tmp_path, monkeypatch, request, release_prefix):
    status, sequence = getattr(request, 'param', (2, 2))
    cell = tmp_path / 'cell'
    (cell / 'work/aztec_runtime_state').mkdir(parents=True)
    store = Store(cell / 'provider')
    source, dependency = b'{"files":[]}', b'{}'
    identity = hashlib.sha256((hashlib.sha256(source).hexdigest() + hashlib.sha256(dependency).hexdigest()).encode()).hexdigest()
    release = tmp_path / (release_prefix + identity)
    (release / '.package').mkdir(parents=True)
    (release / '.package/source-manifest.json').write_bytes(source)
    (release / '.package/dependency-manifest.json').write_bytes(dependency)
    class Chain:
        def channel_state(self, channel):
            assert channel == CHANNEL
            return SimpleNamespace(status=status, settled_sequence=sequence, challenge_window=7, block=100,
                final_receipt_hash=FINAL, latest_receipt_hash=ANCHOR, deal_terms_commitment=TERMS)
        def transaction_status(self, tx):
            assert tx == TX
            return 'mined'
    runner = ActorRunner(store, Chain(), require_trusted_release=False, release_dir=release, cell_run_dir=cell,
                         node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker')
    monkeypatch.setattr(runner, '_stop_group', lambda *args: [])
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])
    root = store.lease_dir(LEASE)
    (root / 'settlement').mkdir()
    manifest = root / 'manifest.open.json'
    manifest.write_text(json.dumps({'status': 'OPEN_ACCEPTED', 'run': {'deal_id_hex': LEASE},
        'deployed': {'channel_address': CHANNEL[2:]}, 'deal_terms': {'deal_terms_commitment': TERMS}}))
    store.append(LEASE, action_id='open', step='actor:accept_open', kind='result', input_digest='1' * 64,
                 evidence={'status': 'done', 'outputs': {str(manifest): hashlib.sha256(manifest.read_bytes()).hexdigest()}})
    output = root / 'settlement/finalized.json'
    args = ['--manifest', str(manifest), '--actor-role', 'cell', '--wallet-alias', 'cell', '--finalize-only', '--out', str(output)]
    actor, account = 'apps/client/distributed_client_close_finalize.ts', {'alias': 'cell'}
    effects = [{'path': str(output), 'check': 'exists'}]
    key = digest({'actor': actor, 'args': args, 'route': 'container', 'transactions': 1,
                  'account': account, 'effects': effects, 'anchor': None})
    yield runner, root, actor, account, effects, key, args, output, sequence
    store.close()


def intent(lab, action='finalize'):
    runner, root, actor, account, effects, key, args, output, _ = lab
    work = root / 'actors' / action
    (work / 'capture').mkdir(parents=True)
    (work / 'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash': TX}))
    (work / 'actor-spec.json').write_text(json.dumps({'actor': actor, 'args': args, 'transactions': 1,
                                                       'account': account, 'anchor': None}))
    runner.store.append(LEASE, action_id=action, step='actor:settlement_finalize', kind='intent', input_digest=key,
        evidence={'work': str(work), 'route': 'container', 'transactions': 1, 'effects': effects,
                  'effects_before': {str(output): None}})
    return {'actor': actor, 'args': args, 'route': 'container', 'transactions': 1,
            'account': account, 'effects': [ActorEffect(str(output))]}


def probe(runner, monkeypatch):
    real = runner.run
    calls = []
    def run(lease, step, **kwargs):
        if not step.startswith('finalize_readback_'):
            return real(lease, step, **kwargs)
        calls.append(kwargs)
        args = kwargs['args']
        get = lambda flag: args[args.index(flag) + 1]
        assert kwargs['transactions'] == 0 and get('--expected-finalize-tx-hash') == TX
        read = {'status': '4', 'settled_sequence': get('--expected-finalize-sequence'),
                'challenge_window': get('--expected-finalize-window'), 'final_receipt_hash': get('--expected-finalize-hash'),
                'latest_receipt_hash': get('--expected-finalize-anchor'), 'finalize_tx_hash': TX}
        value = {'schema_version': 'distributed_deployment_manifest_v1', 'status': 'FINALIZED',
            'aztec_transactions': [{'label': 'finalize_live', 'tx_hash': TX,
                                    'execution_result': 'success', 'block_number': '41'}], 'settlement': {
            'finalize_tx_hash': TX, 'settled_sequence': read['settled_sequence'], 'readback': read,
            'finalize_actor': {'protocol_role': 'cell', 'wallet_alias': 'cell', 'caller_address': 'cell'}}}
        path = Path(kwargs['effects'][0].path)
        path.write_text(json.dumps(value))
        if not any(r['step'] == 'actor:' + step and r['kind'] == 'result' for r in runner.store.records(lease)):
            runner.store.append(lease, action_id='probe', step='actor:' + step, kind='result', input_digest='f' * 64,
                                evidence={'status': 'done'})
        return ActorResult('done', outputs={str(path): hashlib.sha256(path.read_bytes()).hexdigest()})
    monkeypatch.setattr(runner, 'run', run)
    return calls


@pytest.mark.parametrize('lab', [(2, 0), (2, 2), (3, 5)], indirect=True)
def test_finalize_reads_back_zero_paid_or_disputed_prestate(lab, monkeypatch):
    runner, root, actor, account, effects, key, args, output, sequence = lab
    assert prepare_finalize(runner, LEASE, 'finalize', key, args) is None
    kwargs = intent(lab)
    calls = probe(runner, monkeypatch)
    result = runner.run(LEASE, 'settlement_finalize', **kwargs)
    assert result.status == 'done', result.reason
    assert json.loads(output.read_text())['settlement']['settled_sequence'] == str(sequence)
    assert len(calls) == 1 and runner.store.records(LEASE)[-1]['kind'] == 'resolved'


def test_later_prestate_cannot_authorize_earlier_intent(lab, monkeypatch):
    runner, root, actor, account, effects, key, args, output, _ = lab
    kwargs = intent(lab)
    assert prepare_finalize(runner, LEASE, 'finalize', key, args) is None
    calls = probe(runner, monkeypatch)
    result = runner.run(LEASE, 'settlement_finalize', **kwargs)
    assert result.status == 'blocked' and 'no unique pre-finalize evidence' in result.reason
    assert not output.exists() and not calls


def test_crash_after_prestate_can_use_new_action(lab, monkeypatch):
    runner, root, actor, account, effects, key, args, output, _ = lab
    assert prepare_finalize(runner, LEASE, 'abandoned', key, args) is None
    assert prepare_finalize(runner, LEASE, 'finalize', key, args) is None
    kwargs = intent(lab)
    calls = probe(runner, monkeypatch)
    assert runner.run(LEASE, 'settlement_finalize', **kwargs).status == 'done'
    assert len(calls) == 1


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
def test_finalize_refuses_a_release_with_the_wrong_name_or_owner(lab, monkeypatch, how):
    runner, root, actor, account, effects, key, args, output, _ = lab
    _break_release(runner, how, monkeypatch)
    assert prepare_finalize(runner, LEASE, 'finalize', key, args) == \
        'pre-finalize evidence unavailable: finalize release manifests do not match identity'


def test_missing_prestate_blocks_before_actor_launch(lab, monkeypatch):
    runner, root, actor, account, effects, key, args, output, _ = lab
    (root / 'manifest.open.json').unlink()
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command',
                        lambda **kwargs: pytest.fail('actor must not launch'))
    result = runner.run(LEASE, 'settlement_finalize', actor=actor, args=args, route='container',
                        transactions=1, account=account, effects=[ActorEffect(str(output))])
    assert result.status == 'blocked' and 'pre-finalize evidence unavailable' in result.reason
    assert not any(r['step'] == 'actor:settlement_finalize' for r in runner.store.records(LEASE))


@pytest.mark.parametrize('boundary', ['publish', 'resolve'])
def test_generic_finalize_recovers_after_crash(lab, monkeypatch, boundary):
    runner, root, actor, account, effects, key, args, output, _ = lab
    assert prepare_finalize(runner, LEASE, 'finalize', key, args) is None
    kwargs = intent(lab)
    calls = probe(runner, monkeypatch)
    replace, append = runner.store._replace, runner.store.append
    hit = False
    def crash_replace(path, value):
        nonlocal hit
        replace(path, value)
        if boundary == 'publish' and not hit:
            hit = True
            raise OSError('crash after publication')
    def crash_append(*args, **kwargs):
        nonlocal hit
        if boundary == 'resolve' and kwargs.get('kind') == 'resolved' and not hit:
            hit = True
            raise RuntimeError('crash before resolution')
        return append(*args, **kwargs)
    monkeypatch.setattr(runner.store, '_replace', crash_replace)
    monkeypatch.setattr(runner.store, 'append', crash_append)
    try:
        runner.run(LEASE, 'settlement_finalize', **kwargs)
    except RuntimeError:
        pass
    assert output.exists()
    assert runner.run(LEASE, 'settlement_finalize', **kwargs).status == 'done'
    assert len(calls) == 2 and runner.store.records(LEASE)[-1]['kind'] == 'resolved'

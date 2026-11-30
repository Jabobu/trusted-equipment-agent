"""Paid closes retain a journal-bound chain window before they can send."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from runtime.cell.provider.actors import ActorRunner
from runtime.cell.provider.interfaces import ActorEffect, ActorResult
from runtime.cell.provider.paid_close_evidence import prepare_paid_close
from runtime.cell.provider.store import Store, digest

LEASE = 'ab' * 32
CHANNEL = '0x' + '12' * 32
TX = '0x' + '34' * 32
TERMS = '56' * 32


class Chain:
    def channel_state(self, channel):
        assert channel == CHANNEL
        return SimpleNamespace(status=1, challenge_window=7, block=100, deal_terms_commitment=TERMS)
    def transaction_status(self, tx):
        assert tx == TX
        return 'mined'


@pytest.fixture(params=['release-', 'stage-e-v6-'])
def release_prefix(request):
    """Both supported release names: the neutral one and the exact legacy one."""
    return request.param


@pytest.fixture
def lab(tmp_path, monkeypatch, release_prefix):
    cell = tmp_path / 'cell'
    (cell / 'work/aztec_runtime_state').mkdir(parents=True)
    store = Store(cell / 'provider')
    source = json.dumps({'files': [{'path': 'aztec/data/vk_whitelist.json',
                        'sha256': hashlib.sha256(b'vk').hexdigest()}]}).encode()
    dependency = b'{}'
    source_sha = hashlib.sha256(source).hexdigest()
    dep_sha = hashlib.sha256(dependency).hexdigest()
    identity = hashlib.sha256((source_sha + dep_sha).encode()).hexdigest()
    release = tmp_path / (release_prefix + identity)
    (release / '.package').mkdir(parents=True)
    (release / '.package/source-manifest.json').write_bytes(source)
    (release / '.package/dependency-manifest.json').write_bytes(dependency)
    vk = release / 'aztec/data/vk_whitelist.json'
    vk.parent.mkdir(parents=True)
    vk.write_bytes(b'vk')
    runner = ActorRunner(store, Chain(), require_trusted_release=False, release_dir=release, cell_run_dir=cell,
                         node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker')
    monkeypatch.setattr(runner, '_stop_group', lambda *a: [])
    monkeypatch.setattr(runner, '_stop_containers', lambda *a: [])
    root = store.lease_dir(LEASE)
    (root / 'settlement').mkdir()
    manifest = root / 'manifest.open.json'
    manifest.write_text(json.dumps({'status': 'OPEN_ACCEPTED', 'run': {'deal_id_hex': LEASE},
        'deployed': {'channel_address': CHANNEL[2:]}, 'deal_terms': {'deal_terms_commitment': TERMS}}))
    proof = root / 'settlement/cosig-2.json'
    proof.write_text('{}')
    for action, step, path in [('open', 'actor:accept_open', manifest),
                               ('proof', 'actor:settlement_proof_2', proof)]:
        store.append(LEASE, action_id=action, step=step, kind='result', input_digest='1' * 64,
                     evidence={'status': 'done', 'outputs': {str(path): hashlib.sha256(path.read_bytes()).hexdigest()}})
    out = root / 'settlement/close.json'
    args = ['--manifest', str(manifest), '--actor-role', 'cell', '--wallet-alias', 'cell', '--proof', str(proof),
            '--out', str(out), '--vk-whitelist', str(vk), '--close-only']
    actor = 'apps/client/distributed_client_close_finalize.ts'
    account = {'alias': 'cell'}
    effects = [{'path': str(out), 'check': 'exists'}]
    key = digest({'actor': actor, 'args': args, 'route': 'container', 'transactions': 1,
                  'account': account, 'effects': effects, 'anchor': None})
    yield runner, root, actor, account, effects, key, args, out
    store.close()


def add_intent(runner, root, actor, account, effects, key, args, action='0123'):
    work = root / 'actors' / action
    (work / 'capture').mkdir(parents=True)
    (work / 'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash': TX}))
    (work / 'actor-spec.json').write_text(json.dumps({'actor': actor, 'args': args,
                                                       'transactions': 1, 'account': account, 'anchor': None}))
    runner.store.append(LEASE, action_id=action, step='actor:settlement_close_channel', kind='intent', input_digest=key,
                        evidence={'work': str(work), 'route': 'container', 'transactions': 1,
                                  'effects': effects, 'effects_before': {effects[0]['path']: None}})
    return {'actor': actor, 'args': args, 'route': 'container', 'transactions': 1,
            'account': account, 'effects': [ActorEffect(effects[0]['path'])]}


def install_probe(runner, monkeypatch):
    run = runner.run
    calls = []
    def wrapper(lease, step, **kwargs):
        if not step.startswith('close_readback_'):
            return run(lease, step, **kwargs)
        calls.append(kwargs)
        assert kwargs['transactions'] == 0 and kwargs['args'][-2:] == ['--challenge-window', '7']
        path = Path(kwargs['effects'][0].path)
        path.write_text(json.dumps({'status': 'CLOSE_PENDING', 'settlement': {'close_tx_hash': TX,
            'settled_sequence': '2', 'challenge_window_blocks': '7', 'readback': {'close_tx_hash': TX,
            'status': '2', 'settled_sequence': '2', 'challenge_window': '7'}}}))
        runner.store.append(lease, action_id='probe', step='actor:' + step, kind='result', input_digest='f' * 64,
                            evidence={'status': 'done'})
        return ActorResult('done', outputs={str(path): hashlib.sha256(path.read_bytes()).hexdigest()})
    monkeypatch.setattr(runner, 'run', wrapper)
    return calls


def test_recorded_pre_send_window_recovers_generic_close(lab, monkeypatch):
    runner, root, actor, account, effects, key, args, out = lab
    assert 'challenge_window' not in json.loads((root / 'manifest.open.json').read_text())['deal_terms']
    assert prepare_paid_close(runner, LEASE, '0123', key, args) is None
    kwargs = add_intent(runner, root, actor, account, effects, key, args)
    calls = install_probe(runner, monkeypatch)
    assert runner.run(LEASE, 'settlement_close_channel', **kwargs).status == 'done'
    assert len(calls) == 1 and out.exists()
    assert runner.store.records(LEASE)[-1]['evidence']['record']['readback']['challenge_window'] == 7


@pytest.mark.parametrize('tamper', ['proof', 'manifest', 'whitelist', 'source', 'identity', 'state'])
def test_pre_send_rejects_changed_evidence(lab, tamper):
    runner, root, actor, account, effects, key, args, out = lab
    if tamper == 'proof': (root / 'settlement/cosig-2.json').write_text('changed')
    if tamper == 'manifest': (root / 'manifest.open.json').write_text('{}')
    if tamper == 'whitelist': (runner.release / 'aztec/data/vk_whitelist.json').write_bytes(b'bad')
    if tamper == 'source': (runner.release / '.package/source-manifest.json').write_text('{}')
    if tamper == 'identity': (runner.release / '.package/dependency-manifest.json').write_text('changed')
    if tamper == 'state': runner.chain.channel_state = lambda _channel: None
    assert prepare_paid_close(runner, LEASE, '0123', key, args) is not None
    assert not any(r['step'] == 'settlement_close_inputs' for r in runner.store.records(LEASE))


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
def test_pre_send_refuses_a_release_with_the_wrong_name_or_owner(lab, monkeypatch, how):
    runner, root, actor, account, effects, key, args, out = lab
    _break_release(runner, how, monkeypatch, args)
    problem = prepare_paid_close(runner, LEASE, '0123', key, args)
    assert problem == 'paid-close evidence unavailable: release manifests do not match the release identity'
    assert not any(r['step'] == 'settlement_close_inputs' for r in runner.store.records(LEASE))


def test_crash_after_pre_send_record_allows_new_intent(lab, monkeypatch):
    runner, root, actor, account, effects, key, args, out = lab
    assert prepare_paid_close(runner, LEASE, 'crashed', key, args) is None
    assert prepare_paid_close(runner, LEASE, '0123', key, args) is None
    kwargs = add_intent(runner, root, actor, account, effects, key, args)
    calls = install_probe(runner, monkeypatch)
    assert runner.run(LEASE, 'settlement_close_channel', **kwargs).status == 'done'
    assert len(calls) == 1


def test_later_record_cannot_authorize_close(lab, monkeypatch):
    runner, root, actor, account, effects, key, args, out = lab
    kwargs = add_intent(runner, root, actor, account, effects, key, args)
    assert prepare_paid_close(runner, LEASE, '0123', key, args) is None
    calls = install_probe(runner, monkeypatch)
    assert runner.run(LEASE, 'settlement_close_channel', **kwargs).status == 'blocked'
    assert not calls and not out.exists()


def test_runner_journals_window_before_launch_then_recovers(lab, monkeypatch):
    runner, root, actor, account, effects, key, args, out = lab
    monkeypatch.setattr(runner, '_other_actors_gone', lambda *a: [])
    seen = []
    class Process:
        returncode = 1
        pid = 12345
        def __init__(self, command, **_kwargs):
            records = runner.store.records(LEASE)
            intent = next(r for r in records if r['step'] == 'actor:settlement_close_channel' and r['kind'] == 'intent')
            binding = next(r for r in records if r['step'] == 'settlement_close_inputs')
            assert binding['sequence'] < intent['sequence']
            assert binding['evidence']['close_action_id'] == intent['action_id']
            work = Path(intent['evidence']['work'])
            (work / 'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash': TX}))
            (work / 'result.json').write_text(json.dumps({'ok': False, 'sent': [TX]}))
            seen.append(command)
        def wait(self, timeout=None): return self.returncode
    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen', Process)
    calls = install_probe(runner, monkeypatch)
    kwargs = {'actor': actor, 'args': args, 'route': 'container', 'transactions': 1,
              'account': account, 'effects': [ActorEffect(str(out))]}
    first = runner.run(LEASE, 'settlement_close_channel', **kwargs)
    assert first.status == 'blocked' and first.sent == [TX]
    assert runner.run(LEASE, 'settlement_close_channel', **kwargs).status == 'done'
    assert len(seen) == 1 and len(calls) == 1

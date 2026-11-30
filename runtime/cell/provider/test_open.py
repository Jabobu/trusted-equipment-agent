import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from protocol.setup.signing import private_key_to_public_key_hex
from protocol.receipts.client_protocol import ReceiptV2
from runtime.cell.provider.interfaces import ActorResult, ChannelState, ProviderContext
from runtime.cell.provider.open import open_leases
from runtime.cell.provider.store import Store, digest

LEASE = '12' * 32
KEY = '01' * 32
TX = '0x' + 'ab' * 32


def put(store, lease, step, evidence):
    store.append(lease, action_id=step, step=step, kind='result', input_digest=digest(evidence), evidence=evidence)


class Chain:
    def __init__(self):
        self.deadline = 100
        self.block = 10
        self.tx_status = 'unknown'

    def acceptance_deadline(self, channel): return self.deadline
    def current_block(self): return self.block
    def transaction_status(self, tx): return self.tx_status
    def channel_state(self, channel): return ChannelState(self.block, 0, 0, '00' * 32, '00' * 32, 5, '55' * 32)


class Actors:
    def __init__(self):
        self.calls = []
    def run(self, lease, step, **kw):
        self.calls.append(step)
        for effect in kw['effects']:
            path = Path(effect.path)
            if step == 'accept_open':
                manifest = json.loads((path.parent / 'manifest.json').read_text())
                manifest.update(status='OPEN_ACCEPTED', open={'open_tx_hash': TX, 'public_inputs_hash': '66' * 32})
                path.write_text(json.dumps(manifest))
            else:
                path.write_text('{}')
        return ActorResult('done', sent=[TX] if step == 'accept_open' else [])


class Mail:
    def __init__(self): self.posts = []
    def post(self, message): self.posts.append(message)


@pytest.fixture
def setup(tmp_path):
    store = Store(tmp_path / 'store')
    store.reserve(LEASE)
    act_dir = tmp_path / 'activations'
    act_dir.mkdir()
    receipts = tmp_path / 'receipts'
    receipts.mkdir()
    terms = {'rules_cid': '1', 'escrow_amount': '2', 'max_transitions': '3', 'client_address': '44' * 32,
             'token_address': '33' * 32, 'prc': {'schema_version': 'v1', 'signed_agreement_hex': 'ab',
             'policy_fingerprint_hex': 'cd', 'scope_mask': 1, 'original_rules_cid': '1', 'rules_cid': '1'}}
    auth = {'run_id': 'run', 'deal_id': LEASE, 'deal_terms_commitment': '55' * 32, 'execution_profile': 'prc_lease_v1'}
    notice = {'channel_address': '22' * 32}
    package = {'cell_commitment': '77' * 32, 'availability_epoch_snapshot': '1'}
    issued = {'package': package}
    activation = {'authorization_context': {'job_id': LEASE, 'channel_address': notice['channel_address']}}
    claim = {'activation': activation, 'generation': 1,
             'inputs': {name: store.retain(LEASE, value) for name, value in
                        (('issued', issued), ('authorization', auth), ('notice', notice))}}
    put(store, LEASE, 'admission_claim', claim)
    put(store, LEASE, 'admission', {'result': {'status': 'admitted'}})
    (act_dir / 'activations.json').write_text(json.dumps({'leases': {LEASE: {'activation': activation, 'generation': 1,
                                                    'lease_terms': terms, 'channel_instance_hex': '88'}}}))
    receipt = ReceiptV2(bytes.fromhex(LEASE), 0, bytes(32), bytes(32), 0, bytes(32), False, 1,
                        bytes(32), b's' * 64, b'c' * 64)
    rh = hashlib.sha256(receipt.to_bytes()).hexdigest()
    (receipts / (LEASE + '.jsonl')).write_text(json.dumps({'event': 'confirm_state', 'receipt': receipt.to_hex(),
                                      'client_cosig': receipt.client_cosig.hex(), 'receipt0_hash': rh}) + '\n')
    key = tmp_path / 'key.json'
    key.write_text(json.dumps({'private_key': KEY}))
    root = Path(__file__).resolve().parents[3]
    registration = tmp_path / 'registration.json'
    registration.write_text(json.dumps({'admission_authority_key_hash': 'cc' * 32}))
    config = {'activation_dir': str(act_dir), 'receipt_store_dir': str(receipts), 'cell_address': 'aa' * 32,
              'registry_address': 'bb' * 32, 'private_state': '/cell/private', 'registration_bundle': str(registration),
              'release_dir': str(root), 'node_url': 'http://node', 'cell_account': {'alias': 'cell', 'address': 'aa'},
              'vk_whitelist': '/release/vk', 'cell_comms_private_key': str(key), 'cell_comms_pubkey': private_key_to_public_key_hex(KEY)}
    class Coordinator:
        def observe(self, lease):
            return {'ta_lease_state': 'none', 'ta_pending': None, 'cleanup_block': None}

        def request(self, request):
            assert request == {'op': 'evidence', 'lease_id': LEASE}
            path = receipts / (LEASE + '.jsonl')
            raw = path.read_bytes()
            return {'ok': True, 'result': {
                'activation': json.loads((act_dir / 'activations.json').read_text())['leases'][LEASE],
                'receipt_events': [json.loads(line) for line in raw.splitlines()],
                'receipt_path': str(path), 'receipt_sha256': hashlib.sha256(raw).hexdigest()}}
    ctx = ProviderContext(store, Coordinator(), Chain(), Mail(), Actors(), SimpleNamespace(deadline_margin_blocks=5), config)
    yield ctx, terms, auth, package
    store.close()


def test_builds_inputs_signs_and_posts_once(setup):
    ctx, terms, auth, package = setup
    assert open_leases(ctx, current_block=10) == [{'lease_id': LEASE, 'status': 'opened'}]
    d = ctx.store.lease_dir(LEASE)
    manifest = json.loads((d / 'manifest.json').read_text())
    assert manifest == {'schema_version': 'distributed_deployment_manifest_v1', 'run': {'run_id': 'run', 'deal_id_hex': LEASE},
        'parties': {'cell_address': 'aa' * 32, 'client_address': terms['client_address']},
        'deployed': {'registry_address': 'bb' * 32, 'channel_address': '22' * 32, 'channel_instance_hex': '88', 'token_address': terms['token_address']},
        'deal_terms': {'rules_cid': '1', 'escrow_amount': '2', 'max_transitions': '3', 'deal_terms_commitment': '55' * 32},
        'execution_profile': auth['execution_profile'], 'availability': {'cell_commitment': package['cell_commitment'], 'availability_epoch_snapshot': '1'}}
    assert json.loads((d / 'prc-terms.json').read_text()) == terms['prc']
    assert set(json.loads((d / 'receipt0-ready.json').read_text())) == {'receipt_0_hex', 'receipt_0_hash', 'client_cosig'}
    assert ctx.actors.calls == ['open_proof', 'accept_open']
    assert len(ctx.messages.posts) == 1
    assert open_leases(ctx, current_block=10) == []
    assert len(ctx.messages.posts) == 1


def test_refuses_near_deadline_before_receipt_and_hands_to_retirement(setup, monkeypatch):
    ctx, *_ = setup
    ctx.chain.deadline = 15
    called = []
    monkeypatch.setattr('runtime.cell.provider.open.ProviderManager.retire', lambda self, lease, generation: called.append((lease, generation)) or {'status': 'retired'})
    Path(ctx.config['receipt_store_dir'], LEASE + '.jsonl').unlink()
    assert open_leases(ctx, current_block=10)[0]['status'] == 'retired'
    assert called == [(LEASE, 1)] and not ctx.actors.calls
    assert any(r['step'] == 'open_refused' for r in ctx.store.records(LEASE))


def test_missing_or_mismatched_chain_evidence_blocks(setup):
    ctx, *_ = setup
    ctx.chain.channel_state = lambda channel: None
    assert open_leases(ctx, current_block=10)[0]['status'] == 'blocked'
    assert not ctx.actors.calls


def test_registration_authority_falls_back_to_provider_record(setup, tmp_path):
    ctx, *_ = setup
    Path(ctx.config['registration_bundle']).write_text('{}')
    record = tmp_path / 'provider-opening.json'
    record.write_text(json.dumps({'registry': {'admission_authority_key_hash': 'dd' * 32}}))
    ctx.config['opening_manifest'] = str(record)
    assert open_leases(ctx, current_block=10)[0]['status'] == 'opened'
    manifest = json.loads((ctx.store.lease_dir(LEASE) / 'manifest.json').read_text())
    assert manifest['registry'] == {'admission_authority_key_hash': 'dd' * 32}


def test_real_runner_reconciles_captured_open_without_resending(setup, tmp_path, monkeypatch):
    import sys
    from runtime.cell.provider.actors import ActorRunner

    ctx, *_ = setup
    (tmp_path / 'work/aztec_runtime_state').mkdir(parents=True)
    runner = ActorRunner(ctx.store, ctx.chain, require_trusted_release=False, release_dir=ctx.config['release_dir'], cell_run_dir=tmp_path,
                         node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker')
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])
    script = '''import json,sys
s=json.load(open(sys.argv[1])); args=s['args']; out=args[args.index('--out')+1]
if s['transactions']:
 m=json.load(open(args[args.index('--manifest')+1])); m.update(status='OPEN_ACCEPTED',open={'open_tx_hash':'0x'+'ab'*32,'public_inputs_hash':'66'*32})
 json.dump(m,open(out,'w')); json.dump({'tx_hash':'0x'+'ab'*32},open(s['capture_dir']+'/tx-01-forward-1.json','w'))
else: json.dump({},open(out,'w'))
json.dump({'ok':True,'sent':(['0x'+'ab'*32] if s['transactions'] else [])},open(s['result_out'],'w'))
'''
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command',
                        lambda **kw: [sys.executable, '-c', script, str(kw['spec_path'])])
    ctx.actors = runner
    class LostReply(Mail):
        def post(self, message):
            self.posts.append(message)
            if len(self.posts) == 1:
                raise OSError('post reply lost')
    ctx.messages = LostReply()
    assert open_leases(ctx, current_block=10)[0]['status'] == 'blocked'
    assert len([r for r in ctx.store.records(LEASE) if r['step'] == 'actor:accept_open' and r['kind'] == 'intent']) == 1
    ctx.chain.deadline = 10
    ctx.chain.tx_status = 'mined'
    assert open_leases(ctx, current_block=10)[0]['status'] == 'blocked'
    assert open_leases(ctx, current_block=10)[0]['status'] == 'opened'
    assert len([r for r in ctx.store.records(LEASE) if r['step'] == 'actor:accept_open' and r['kind'] == 'intent']) == 1
    assert len(ctx.messages.posts) == 2 and ctx.messages.posts[0] == ctx.messages.posts[1]


def test_captured_not_found_is_never_resent(setup, tmp_path, monkeypatch):
    import sys
    from runtime.cell.provider.actors import ActorRunner

    ctx, *_ = setup
    (tmp_path / 'work/aztec_runtime_state').mkdir(parents=True)
    runner = ActorRunner(ctx.store, ctx.chain, require_trusted_release=False, release_dir=ctx.config['release_dir'], cell_run_dir=tmp_path,
                         node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker')
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])
    script = '''import json,sys
s=json.load(open(sys.argv[1])); a=s['args']; out=a[a.index('--out')+1]
if s['transactions']:
 json.dump({'tx_hash':'0x'+'ab'*32},open(s['capture_dir']+'/tx-01-forward-1.json','w'))
else: json.dump({},open(out,'w'))
json.dump({'ok':True,'sent':(['0x'+'ab'*32] if s['transactions'] else [])},open(s['result_out'],'w'))
'''
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command',
                        lambda **kw: [sys.executable, '-c', script, str(kw['spec_path'])])
    ctx.actors = runner
    ctx.chain.tx_status = 'not_found'
    assert open_leases(ctx, current_block=10)[0]['status'] == 'blocked'
    assert open_leases(ctx, current_block=10)[0]['status'] == 'blocked'
    assert len([r for r in ctx.store.records(LEASE) if r['step'] == 'actor:accept_open' and r['kind'] == 'intent']) == 1


def test_accept_open_reaches_the_node_through_the_container_proxy_placeholder(tmp_path):
    """Live B0, 13 Nov (normal_paid_lifecycle-20261113T153532Z): accept_open received the
    configured node URL in its spec, which the network-less actor container cannot reach
    (ENETUNREACH on every attempt). Spec arguments must carry '{node}', as chain reads do."""
    from runtime.cell.provider import open as open_module
    source = Path(open_module.__file__).read_text()
    assert "accept_args = ['--node', '{node}'," in source
    assert "c['node_url']" not in source


def test_container_actors_refuse_literal_network_urls(tmp_path):
    from runtime.cell.provider.actors import ActorRunner
    from runtime.cell.provider.store import Store
    cell = tmp_path / 'cell'
    (cell / 'work/aztec_runtime_state').mkdir(parents=True)
    with Store(cell / 'provider') as store:
        runner = ActorRunner(store, None, require_trusted_release=False, release_dir=tmp_path / 'release', cell_run_dir=cell,
                             node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker')
        with pytest.raises(ValueError, match='must not contain network URLs'):
            runner.run('ab', 'accept_open', actor='apps/cell/distributed_cell_accept_open.ts',
                       args=['--node', 'http://192.0.2.1:18080'], route='container', transactions=1,
                       account={'alias': 'cell', 'address': 'aa'})
        assert not store.records('ab')        # refused before any intent is recorded

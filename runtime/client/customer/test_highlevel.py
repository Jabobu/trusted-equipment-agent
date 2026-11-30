import hashlib
import json

import pytest

from . import highlevel
from .store import CustomerStore, StoreError


def config(tmp_path):
    return {'repository':str(tmp_path), 'role_root':str(tmp_path/'role'), 'node_url':'http://node',
            'customer_account':{'alias':'customer', 'address':'0x1234'},
            'channel_class_id':'0x1234', 'max_transitions':2, 'acceptance_window':10,
            'challenge_window':5, 'rules_cid':'123', 'prc_policy_fingerprint':'11'*32,
            'prc_scope_mask':3, 'customer_comms_private_key':'key.json', 'cell_comms_public_key':'11'*64}


def test_request_creates_fixed_stable_spec(tmp_path):
    registration = tmp_path/'registration.json'
    registration.write_text('{"schema_version":"distributed_deployment_manifest_v1"}')
    run = 'run-1'
    provisional = hashlib.sha256(('request:'+run).encode()).hexdigest()
    with CustomerStore(tmp_path/'state') as store:
        stage = highlevel.build_stage(store, 'request', provisional, run, config(tmp_path),
                                      registration=registration, escrow='42')
        assert stage['actor'] == 'apps/client/distributed_client_prepare.ts'
        assert stage['transactions'] == 2 and stage['account']['alias'] == 'customer'
        assert highlevel.build_stage(store, 'request', provisional, run, config(tmp_path),
                                     registration=registration, escrow='42') == stage
        with pytest.raises(StoreError, match='retained input changed'):
            highlevel.build_stage(store, 'request', provisional, run, config(tmp_path),
                                  registration=registration, escrow='43')


@pytest.mark.parametrize('height,want', [(109,'cancel'),(110,'cancel'),(111,'refund')])
def test_recovery_selects_onchain_deadline_without_provider(tmp_path, monkeypatch, height, want):
    run, lease = 'run-1', 'ab'*32
    conf = config(tmp_path)
    manifest = tmp_path/'deposit.json'
    manifest.write_text(json.dumps({'aztec_transactions':[{'label':'manufacturing_channel_deploy','block_number':100}],
                                    'deal_terms':{'acceptance_window':'10'}}))
    calls = []
    def rpc(url, method, params):
        calls.append((url,method,params))
        return height
    monkeypatch.setattr(highlevel, '_rpc', rpc)
    with CustomerStore(tmp_path/'state') as store:
        store.create_lease(lease, run)
        store.db.execute('INSERT INTO artifacts VALUES(?,?,?,?)',
                         (lease,str(manifest),hashlib.sha256(manifest.read_bytes()).hexdigest(),'deposit_manifest'))
        store.db.commit()
        spec = highlevel.build_stage(store, 'recover', lease, run, conf)
        assert spec['args'][spec['args'].index('--action')+1] == want
        assert spec['transactions'] == 1
        assert calls == [('http://node','node_getBlockNumber',['proposed'])]


def test_request_cli_builds_stage_and_returns_actor_result(tmp_path, monkeypatch, capsys):
    from . import __main__, lifecycle, setup
    registration = tmp_path/'registration.json'
    registration.write_text('{}')
    cfg = config(tmp_path)
    cfg['timeout_seconds'] = 30
    config_file = tmp_path/'config.json'
    config_file.write_text(json.dumps(cfg))
    deal = 'ab'*32
    def fake_actor(store, command, lease_id, run_id, invocation, *, acquire_lock=True):
        spec = invocation['spec']
        store.create_lease(lease_id, run_id)
        store.bind_deal(lease_id, deal)
        outputs = {}
        for row in spec['expected_outputs']:
            path = row['path']
            if path.endswith('prepared-manifest.json'):
                raw = json.dumps({'run':{'deal_id_hex':deal}}).encode()
            else:
                raw = b'{}'
            from pathlib import Path
            Path(path).write_bytes(raw)
            outputs[path] = hashlib.sha256(raw).hexdigest()
        return {'status':'done', 'lease_id':deal, 'outputs':outputs, 'sent':['a','b']}
    def fake_complete(store, command, lease_id, spec, cfg, result):
        assert lease_id == deal
        assert highlevel._artifact(store, deal, 'prepared_manifest')
        return {'status':'package_issued','request_id':'api-1'}
    monkeypatch.setattr(lifecycle, 'actor_stage', fake_actor)
    monkeypatch.setattr(setup, 'complete_setup', fake_complete)
    assert __main__.main(['--state-dir',str(tmp_path/'state'),'lease','request','--run-id','run-1',
                         '--config',str(config_file),'--registration',str(registration),'--escrow','42']) == 0
    value = json.loads(capsys.readouterr().out)
    assert value['status'] == 'package_issued' and value['actor_result']['lease_id'] == deal


def test_authorize_and_fund_use_retained_artifacts(tmp_path):
    conf = config(tmp_path)
    lease, run = 'ab'*32, 'run-1'
    root = tmp_path/'inputs'
    root.mkdir()
    with CustomerStore(tmp_path/'state') as store:
        store.create_lease(lease, run)
        for name in ('prepared_manifest','customer_private_state','authorized_manifest','opening_authorization'):
            path = root/(name+'.json')
            path.write_text('{}')
            store.db.execute('INSERT INTO artifacts VALUES(?,?,?,?)',
                             (lease,str(path),hashlib.sha256(path.read_bytes()).hexdigest(),name))
        store.db.execute('INSERT INTO provider_messages VALUES(?,?,?,?)',
                         ('digest',lease,'OpeningPackage',b'{"package":true}\n'))
        store.db.commit()
        authorization = highlevel.build_stage(store, 'authorize', lease, run, conf)
        assert authorization['account'] is None and '--prc-signed-agreement' in authorization['args']
        fund = highlevel.build_stage(store, 'fund', lease, run, conf)
        assert fund['transactions'] == 2 and fund['seed_capture'] == {'channel_class_id':'0x1234'}
        assert fund['args'][fund['args'].index('--opening-authorization')+1].endswith('opening_authorization.json')
        assert fund['args'][fund['args'].index('--vk-whitelist')+1] == str((tmp_path / 'aztec/data/vk_whitelist.json').resolve())


def test_private_state_copies_preserve_earlier_phase_and_retry(tmp_path):
    from pathlib import Path
    cfg = config(tmp_path)
    run, deal = 'run-1', 'ab'*32
    provisional = hashlib.sha256(('request:'+run).encode()).hexdigest()
    registration = tmp_path/'registration.json'
    registration.write_text('{}')
    def write_outputs(spec, private_content=None):
        outputs = {}
        for row in spec['expected_outputs']:
            path = Path(row['path'])
            if private_content is not None and path.name == 'client-private-state.json':
                path.write_bytes(private_content)
            elif not path.exists():
                path.write_text('{}')
            outputs[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        return {'status':'done','outputs':outputs}
    with CustomerStore(tmp_path/'state') as store:
        request = highlevel.build_stage(store, 'request', provisional, run, cfg, registration=registration, escrow='1')
        request_result = write_outputs(request, b'{"phase":"prepared"}')
        store.create_lease(provisional, run)
        store.bind_deal(provisional, deal)
        highlevel.retain_stage_outputs(store, deal, 'request', request, request_result)
        store.db.execute('INSERT INTO provider_messages VALUES(?,?,?,?)',
                         ('package',provisional,'OpeningPackage',b'{}\n'))
        store.db.commit()
        auth = highlevel.build_stage(store, 'authorize', deal, run, cfg)
        agreement = Path(auth['args'][auth['args'].index('--prc-signed-agreement')+1])
        agreement.write_bytes(b'agreement')
        auth_result = write_outputs(auth, b'{"phase":"authorized"}')
        highlevel.retain_stage_outputs(store, deal, 'authorize', auth, auth_result)
        fund = highlevel.build_stage(store, 'fund', deal, run, cfg)
        fund_result = write_outputs(fund, b'{"phase":"funded"}')
        highlevel.retain_stage_outputs(store, deal, 'fund', fund, fund_result)
        highlevel.retain_stage_outputs(store, deal, 'request', request, request_result)
        highlevel.retain_stage_outputs(store, deal, 'authorize', auth, auth_result)
        assert Path(highlevel._artifact(store, deal, 'customer_private_state')).read_bytes() == b'{"phase":"funded"}'
        assert Path(highlevel._artifact(store, deal, 'request_private_state')).read_bytes() == b'{"phase":"prepared"}'
        assert highlevel.build_stage(store, 'authorize', deal, run, cfg) == auth
        assert highlevel.build_stage(store, 'fund', deal, run, cfg) == fund


def test_run_args_come_from_retained_files_without_harness(tmp_path):
    from protocol.opening import test_open_flow as sample
    from protocol.setup.signing import private_key_to_public_key_hex
    cfg = config(tmp_path)
    cfg['customer_comms_private_key'] = sample.COMMS_CLIENT_KEY
    cfg['cell_comms_public_key'] = private_key_to_public_key_hex(sample.COMMS_CELL_KEY)
    package = sample.package()
    lease, run = package['deal_id'], sample.RUN_ID
    with CustomerStore(tmp_path/'state') as store:
        store.create_lease(lease,run)
        for name in ('customer_private_state','prc_agreement','deposit_manifest','opening_authorization'):
            path = tmp_path/(name+'.json')
            path.write_text('{}')
            store.db.execute('INSERT INTO artifacts VALUES(?,?,?,?)',
                             (lease,str(path),hashlib.sha256(path.read_bytes()).hexdigest(),name))
        store.db.execute('INSERT INTO provider_messages VALUES(?,?,?,?)',
                         ('package',lease,'OpeningPackage',(json.dumps(package)+'\n').encode()))
        store.db.execute('INSERT INTO requests(message_hash,lease_id,envelope,delivery_state) VALUES(?,?,?,?)',
                         ('notice',lease,b'{"message_type":"InitDepositNotice"}\n','received'))
        store.db.commit()
        args = highlevel.build_session_args(store, lease, run, cfg)
        assert '--close-job' in args and '--wait-open-accepted' in args
        assert '--prc-work-spec' not in args
        assert args[args.index('--host')+1] == package['coordinator_tls_host']
        assert args[args.index('--expected-client-comms-pubkey')+1] == private_key_to_public_key_hex(sample.COMMS_CLIENT_KEY)


def test_paid_close_rejects_capture_omitting_journalled_cosignature(tmp_path):
    from pathlib import Path
    from ecdsa import NIST256p, SigningKey
    from protocol.opening import test_open_flow as sample
    from protocol.receipts.client_protocol import cosign_receipt_v2, receipt_v2_full_hash
    from runtime.client.test_protocol import _make_receipt_v2
    cfg = config(tmp_path)
    package = sample.package()
    lease, run = package['deal_id'], sample.RUN_ID
    cell = SigningKey.from_string(bytes.fromhex(sample.RECEIPT_KEY), curve=NIST256p)
    customer = SigningKey.from_string(bytes.fromhex(sample.AUTH_CLIENT_KEY), curve=NIST256p)
    zero = _make_receipt_v2(cell, job_id=bytes.fromhex(lease), sequence=0)
    zero.client_cosig = cosign_receipt_v2(zero, customer)
    origin = receipt_v2_full_hash(zero)
    one = _make_receipt_v2(cell, job_id=bytes.fromhex(lease), sequence=1, prev_hash=origin, origin_hash=origin)
    one.client_cosig = cosign_receipt_v2(one, customer)
    with CustomerStore(tmp_path/'state') as store:
        store.create_lease(lease,run)
        store.db.execute('INSERT INTO provider_messages VALUES(?,?,?,?)',
                         ('package',lease,'OpeningPackage',(json.dumps(package)+'\n').encode()))
        store.db.commit()
        root = Path(cfg['role_root'])/'customer-runtime'/hashlib.sha256(run.encode()).hexdigest()
        (root/'session').mkdir(parents=True)
        capture = root/'session/receipts.json'
        keys = {'jetson_pubkey_x':cell.verifying_key.to_string()[:32].hex(),
                'jetson_pubkey_y':cell.verifying_key.to_string()[32:].hex(),
                'client_pubkey_x':customer.verifying_key.to_string()[:32].hex(),
                'client_pubkey_y':customer.verifying_key.to_string()[32:].hex()}
        capture.write_text(json.dumps({**keys, 'receipts':[{'receipt_hex':zero.to_hex()}, {'receipt_hex':one.to_hex()}]}))
        assert highlevel.settlement_sequence(store, lease, run, cfg)[1] == 1
        proof, seq = highlevel.build_proof_stage(store, lease, run, cfg)
        assert seq == 1 and proof['actor'].endswith('generate_live_cosig_proof.ts')
        forged = {**keys, 'client_pubkey_x':'00'*32, 'receipts':[{'receipt_hex':zero.to_hex()}, {'receipt_hex':one.to_hex()}]}
        capture.write_text(json.dumps(forged))
        with pytest.raises(StoreError, match='keys do not match'):
            highlevel.settlement_sequence(store, lease, run, cfg)
        capture.write_text(json.dumps({**keys, 'receipts':[{'receipt_hex':zero.to_hex()}, {'receipt_hex':one.to_hex()}]}))
        unsigned = one.to_hex()
        store.append(lease, action_id='coordinator-1', step='report_cosign', kind='intent', input_digest='d',
                     evidence={'receipt':unsigned, 'payload':{'client_cosig':one.client_cosig.hex()}})
        capture.write_text(json.dumps({**keys, 'receipts':[{'receipt_hex':zero.to_hex()}]}))
        with pytest.raises(StoreError, match='omits a journalled'):
            highlevel.settlement_sequence(store, lease, run, cfg)


def test_blocked_session_reconstructs_close_proof_input_offline(tmp_path):
    from pathlib import Path
    from ecdsa import NIST256p, SigningKey
    from protocol.opening import test_open_flow as sample
    from protocol.receipts.client_protocol import cosign_receipt_v2, receipt_v2_full_hash
    from runtime.client.test_protocol import _make_receipt_v2
    cfg = config(tmp_path)
    package = sample.package()
    lease, run = package['deal_id'], sample.RUN_ID
    cell = SigningKey.from_string(bytes.fromhex(sample.RECEIPT_KEY), curve=NIST256p)
    customer = SigningKey.from_string(bytes.fromhex(sample.AUTH_CLIENT_KEY), curve=NIST256p)
    zero = _make_receipt_v2(cell, job_id=bytes.fromhex(lease), sequence=0)
    zero.client_cosig = cosign_receipt_v2(zero, customer)
    origin = receipt_v2_full_hash(zero)
    one = _make_receipt_v2(cell, job_id=bytes.fromhex(lease), sequence=1, prev_hash=origin, origin_hash=origin)
    one.client_cosig = cosign_receipt_v2(one, customer)
    with CustomerStore(tmp_path/'state') as store:
        store.create_lease(lease, run)
        store.db.execute('INSERT INTO provider_messages VALUES(?,?,?,?)',
                         ('package',lease,'OpeningPackage',(json.dumps(package)+'\n').encode()))
        store.db.commit()
        for sequence, receipt in enumerate((zero, one)):
            store.append(lease, action_id='c'+str(sequence), step=('receipt0_cosign' if sequence == 0 else 'report_cosign'),
                         kind='intent', input_digest='d', evidence={
                             'receipt':receipt.to_hex(), 'payload':{'client_cosig':receipt.client_cosig.hex()}})
        store.append(lease, action_id='work', step='work', kind='intent', input_digest='d',
                     evidence={'coordinator_command':True})
        store.append(lease, action_id='work', step='work', kind='blocked', input_digest='d',
                     evidence={'reason':'operation_outcome_unknown'})
        capture, sequence = highlevel.settlement_sequence(store, lease, run, cfg)
        assert sequence == 1
        data = json.loads(Path(capture).read_text())
        assert [r['sequence'] for r in data['receipts']] == [0,1]
        spec, sequence = highlevel.build_proof_stage(store, lease, run, cfg)
        assert sequence == 1 and spec['transactions'] == 0

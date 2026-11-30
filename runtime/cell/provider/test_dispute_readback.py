"""Dispute recovery binds recorded inputs and never sends."""
import hashlib
import json
from pathlib import Path
import pytest
from runtime.cell.provider.actors import ActorRunner
from runtime.cell.provider.dispute_readback import _field_number
from runtime.cell.provider.interfaces import ActorEffect, ActorResult
from runtime.cell.provider.store import Store, digest

LEASE='12'*32
TX='0x'+'01'*32
H='0x'+'02'*32

@pytest.fixture
def lab(tmp_path, monkeypatch, request):
    cell=tmp_path/'cell'; (cell/'work/aztec_runtime_state').mkdir(parents=True)
    store=Store(cell/'provider')
    class Chain:
        status='mined'
        def transaction_status(self, tx):
            assert tx == TX
            return self.status
    chain=Chain()
    runner=ActorRunner(store,chain,require_trusted_release=False, release_dir=tmp_path/'release',cell_run_dir=cell,
                       node_url='http://node',crs_dir=tmp_path/'crs',docker_socket=tmp_path/'docker')
    monkeypatch.setattr(runner,'_stop_group',lambda *a: [])
    monkeypatch.setattr(runner,'_stop_containers',lambda *a: [])
    root=store.lease_dir(LEASE); (root/'settlement').mkdir()
    output=root/'settlement/dispute-report.json'
    manifest=root/'manifest.open.json'
    manifest.write_text(json.dumps({'status':'OPEN_ACCEPTED','run':{'deal_id_hex':LEASE}}))
    store.append(LEASE,action_id='open',step='actor:accept_open',kind='result',input_digest='a'*64,
                 evidence={'status':'done','outputs':{str(manifest):hashlib.sha256(manifest.read_bytes()).hexdigest()}})
    proof=root/'settlement/cosig-2.json'
    proof.write_text(json.dumps({'publicInputs':['0x'+'00'*31+'02','0x01','0x02','0x01','0x01','0x01']}))
    store.append(LEASE,action_id='proof',step='actor:settlement_proof_2',kind='result',input_digest='b'*64,
                 evidence={'status':'done','outputs':{str(proof):hashlib.sha256(proof.read_bytes()).hexdigest()}})
    vk=runner.release/'aztec/data/vk_whitelist.json'; vk.parent.mkdir(parents=True); vk.write_text('public')
    previous = None
    if getattr(request, 'param', False):
        output.write_text(json.dumps({'outcome':'DISPUTED','previous_sequence':'1'}))
        previous = hashlib.sha256(output.read_bytes()).hexdigest()
    work=root/'actors/action'; (work/'capture').mkdir(parents=True)
    (work/'capture/tx-01-forward-1.json').write_text(json.dumps({'tx_hash':TX}))
    actor='apps/cell/distributed_cell_dispute.ts'; account={'alias':'cell'}
    args=['--manifest',str(manifest),'--proof',str(proof),'--vk-whitelist',str(vk),
          '--report-out',str(output),'--manifest-out',str(root/'settlement/disputed.json')]
    effects=[ActorEffect(str(output))]; fx=[{'path':str(output),'check':'exists'}]
    key=digest({'actor':actor,'args':args,'route':'container','transactions':1,'account':account,'effects':fx,'anchor':None})
    (work/'actor-spec.json').write_text(json.dumps({'actor':actor,'args':args,'transactions':1,'account':account,'anchor':None}))
    store.append(LEASE,action_id='action',step='actor:settlement_dispute_2',kind='intent',input_digest=key,
                 evidence={'work':str(work),'route':'container','transactions':1,'effects':fx,'effects_before':{str(output):previous}})
    kwargs={'actor':actor,'args':args,'route':'container','transactions':1,'account':account,'effects':effects}
    yield runner, chain, output, proof, kwargs
    store.close()


def install_probe(runner, monkeypatch, fail=False):
    real=runner.run; calls=[]
    def run(lease,step,**kwargs):
        if not step.startswith('dispute_readback_'): return real(lease,step,**kwargs)
        calls.append(kwargs)
        assert kwargs['transactions'] == 0 and kwargs['args'][-2:] == ['--readback-dispute-tx',TX]
        if fail: return ActorResult('failed_nothing_sent',reason='wrong disputed state')
        path=Path(kwargs['effects'][0].path)
        args=kwargs['args']
        report={'schema_version':'distributed_dispute_action_report/v1','outcome':'DISPUTED','before':None,
                'dispute_tx_hash':TX,'proof_path':args[args.index('--proof')+1],
                'manifest_path':args[args.index('--manifest')+1],
                'after':{'status':'3','settled_sequence':'2','final_receipt_hash':'0x'+'00'*31+'02',
                         'latest_receipt_hash':'0x'+'00'*31+'01'},
                'readback':{'block_hash':H,'block_number':'41'}}
        path.write_text(json.dumps(report))
        sha=hashlib.sha256(path.read_bytes()).hexdigest()
        if not any(r['step']=='actor:'+step and r['kind']=='result' for r in runner.store.records(lease)):
            runner.store.append(lease,action_id='readback',step='actor:'+step,kind='intent',input_digest='f'*64,evidence={})
            runner.store.append(lease,action_id='readback',step='actor:'+step,kind='result',input_digest='f'*64,evidence={'status':'done','outputs':{str(path):sha}})
        return ActorResult('done',outputs={str(path):sha})
    monkeypatch.setattr(runner,'run',run)
    return calls


def test_dispute_readback_resolves_once(lab,monkeypatch):
    runner,_,output,_,kwargs=lab; calls=install_probe(runner,monkeypatch)
    result = runner.run(LEASE,'settlement_dispute_2',**kwargs)
    assert result.status=='done', result.reason
    assert json.loads(output.read_text())['before'] is None
    assert runner.store.records(LEASE)[-1]['kind']=='resolved'
    assert runner.run(LEASE,'settlement_dispute_2',**kwargs).status=='done'
    assert len(calls)==1


@pytest.mark.parametrize('boundary',['publish','resolve'])
def test_dispute_recovery_resumes_after_crash(lab,monkeypatch,boundary):
    runner,_,output,_,kwargs=lab; install_probe(runner,monkeypatch)
    replace=runner.store._replace; append=runner.store.append; hit=False
    def crash_replace(path,value):
        nonlocal hit
        replace(path,value)
        if boundary=='publish' and not hit: hit=True; raise OSError('interrupted')
    def crash_append(*args,**kw):
        nonlocal hit
        if boundary=='resolve' and kw.get('kind')=='resolved' and not hit: hit=True; raise RuntimeError('interrupted')
        return append(*args,**kw)
    monkeypatch.setattr(runner.store,'_replace',crash_replace); monkeypatch.setattr(runner.store,'append',crash_append)
    try: runner.run(LEASE,'settlement_dispute_2',**kwargs)
    except RuntimeError: pass
    assert output.exists()
    assert runner.run(LEASE,'settlement_dispute_2',**kwargs).status=='done'


def test_unmined_and_mismatched_proof_stay_blocked(lab,monkeypatch):
    runner,chain,output,proof,kwargs=lab; calls=install_probe(runner,monkeypatch)
    chain.status='reverted'
    assert runner.run(LEASE,'settlement_dispute_2',**kwargs).status=='blocked' and not calls
    chain.status='mined'; proof.write_text('{}')
    result=runner.run(LEASE,'settlement_dispute_2',**kwargs)
    assert result.status=='blocked' and 'recorded co-signed proof' in result.reason and not output.exists()


def test_invalid_dispute_readback_stays_blocked(lab,monkeypatch):
    runner,_,output,_,kwargs=lab; install_probe(runner,monkeypatch,fail=True)
    result=runner.run(LEASE,'settlement_dispute_2',**kwargs)
    assert result.status=='blocked' and 'wrong disputed state' in result.reason and not output.exists()


def test_dispute_readback_refuses_a_different_active_release(lab, monkeypatch, tmp_path):
    runner, _, output, _, kwargs = lab
    calls = install_probe(runner, monkeypatch)
    runner.release = tmp_path / 'different-release'
    result = runner.run(LEASE, 'settlement_dispute_2', **kwargs)
    assert result.status == 'blocked' and 'active release' in result.reason
    assert not calls and not output.exists()


@pytest.mark.parametrize('value,number', [('0x02',2),('0'*63+'2',2),('0002',2),('0'*63+'a',10)])
def test_proof_field_formats(value,number):
    assert _field_number(value)==number


@pytest.mark.parametrize('lab',[True],indirect=True)
def test_second_dispute_replaces_only_unchanged_previous_report(lab,monkeypatch):
    runner,_,output,_,kwargs=lab; install_probe(runner,monkeypatch)
    assert json.loads(output.read_text())['previous_sequence']=='1'
    assert runner.run(LEASE,'settlement_dispute_2',**kwargs).status=='done'
    assert json.loads(output.read_text())['after']['settled_sequence']=='2'


@pytest.mark.parametrize('lab',[True],indirect=True)
def test_second_dispute_refuses_report_changed_during_probe(lab,monkeypatch):
    runner,_,output,_,kwargs=lab; install_probe(runner,monkeypatch)
    real=runner.run
    def change(lease,step,**kw):
        result=real(lease,step,**kw)
        if step.startswith('dispute_readback_'): output.write_text('{"unexpected":true}')
        return result
    monkeypatch.setattr(runner,'run',change)
    result=runner.run(LEASE,'settlement_dispute_2',**kwargs)
    assert result.status=='blocked' and 'differs from readback' in result.reason
    assert json.loads(output.read_text())=={'unexpected':True}


@pytest.mark.parametrize('content', ['{', '{"schema_version":"distributed_dispute_action_report/v1","outcome":"DISPUTED"}'])
def test_partial_existing_report_stays_blocked(lab,monkeypatch,content):
    runner,_,output,_,kwargs=lab; calls=install_probe(runner,monkeypatch)
    output.write_text(content)
    result=runner.run(LEASE,'settlement_dispute_2',**kwargs)
    assert result.status=='blocked' and 'invalid existing settlement effect' in result.reason
    assert output.read_text()==content and not calls


def test_valid_original_report_keeps_normal_reconciliation(lab,monkeypatch):
    runner,_,output,proof,kwargs=lab; calls=install_probe(runner,monkeypatch)
    manifest=kwargs['args'][kwargs['args'].index('--manifest')+1]
    report={'schema_version':'distributed_dispute_action_report/v1','outcome':'DISPUTED',
            'dispute_tx_hash':TX,'manifest_path':manifest,'proof_path':str(proof),
            'before':{'status':'2','settled_sequence':'1'},'after':{'status':'3','settled_sequence':'2',
                  'latest_receipt_hash':'0x'+'00'*31+'01','final_receipt_hash':'0x'+'00'*31+'02'}}
    output.write_text(json.dumps(report))
    assert runner.run(LEASE,'settlement_dispute_2',**kwargs).status=='done'
    assert runner.store.records(LEASE)[-1]['kind']=='result' and not calls


@pytest.mark.parametrize('contents', ['{', '{"schema_version":"distributed_dispute_action_report/v1","outcome":"DISPUTED"}'])
def test_failed_actor_cannot_complete_from_partial_report(lab, contents):
    runner,_,output,_,_=lab
    output.write_text(contents)
    intent=next(r for r in runner.store.records(LEASE) if r['step']=='actor:settlement_dispute_2' and r['kind']=='intent')
    work=Path(intent['evidence']['work'])
    (work/'result.json').write_text(json.dumps({'ok':False,'sent':[TX]}))
    result=runner._reconcile(intent,{},actor_exited=True,load_record=True)
    assert result.status=='blocked'


def test_failed_actor_with_complete_original_report_reconciles(lab):
    runner,_,output,proof,kwargs=lab
    manifest=kwargs['args'][kwargs['args'].index('--manifest')+1]
    report={'schema_version':'distributed_dispute_action_report/v1','outcome':'DISPUTED',
            'dispute_tx_hash':TX,'manifest_path':manifest,'proof_path':str(proof),
            'before':{'status':'2','settled_sequence':'1'},'after':{'status':'3','settled_sequence':'2',
              'latest_receipt_hash':'0x'+'00'*31+'01','final_receipt_hash':'0x'+'00'*31+'02'}}
    output.write_text(json.dumps(report))
    intent=next(r for r in runner.store.records(LEASE) if r['step']=='actor:settlement_dispute_2' and r['kind']=='intent')
    work=Path(intent['evidence']['work'])
    (work/'result.json').write_text(json.dumps({'ok':False,'sent':[TX]}))
    result=runner._reconcile(intent,{},actor_exited=True,load_record=True)
    assert result.status=='done'

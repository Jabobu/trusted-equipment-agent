"""Real signed test vectors; no TA, controller, report or device access."""
import hashlib
from copy import deepcopy

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from runtime.client.test_prc_fault_real_verifier import scene_setup
from runtime.cell.tee.ta.prc.tests.lab_withhold_response import verify_command_handoff, FreshLossCustomer
from runtime.prc.lease_policy import command_template
from protocol.prc.lease import encode_agreement, encode_intent, derive_execution_id, derive_operation_id, sign
from protocol.receipts.client_protocol import ReceiptV2, receipt_v2_full_hash


def initial_receipt():
    return ReceiptV2(job_id=b'j'*32,sequence=0,prev_hash=bytes(32),command_digest=b'd'*32,
        policy_verdict=0,sensor_digest=bytes(32),post_fk_ok=False,timestamp_ms=0,origin_hash=bytes(32),
        jetson_sig=bytes(64),client_cosig=bytes(64))


@pytest.fixture
def handoff(scene_setup):
    (_, _, protocol, limits, fixture, scene, _, authority, evidence, descriptor, fingerprint, program) = scene_setup
    customer=ec.derive_private_key(1,ec.SECP256R1())
    xy=customer.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]
    job=b'j'*32; origin=receipt_v2_full_hash(initial_receipt()); runtime=b'{"runtime_identity": {}}'; nonce=b'n'*16
    binding=dict(descriptor['static_bindings'][0][0],run_id='normal-'+nonce.hex(),
                 runtime_metadata_sha256=hashlib.sha256(runtime).hexdigest())
    binding_raw=protocol.encode(binding)
    agreement=encode_agreement(job_id=job,customer_xy=xy,policy_fingerprint=bytes.fromhex(fingerprint),scope_mask=3)
    static_hash=hashlib.sha256(descriptor['static_commands'][0]).digest()
    intent=encode_intent(job_id=job,receipt0_hash=origin,customer_xy=xy,policy_fingerprint=bytes.fromhex(fingerprint),
        agreement_hash=hashlib.sha256(agreement).digest(),receipt_sequence=1,
        operation_id=derive_operation_id(job,origin,1),run_nonce=nonce,scenario=0,operation_index=0,
        static_command_sha256=static_hash,binding_sha256=hashlib.sha256(binding_raw).digest(),
        controller_seq_min=1,controller_seq_max=2,max_expiry_ns=100_000_000_000)
    hello={'version':1,'type':'HELLO','profile':protocol.PROFILE,'robot_id':limits.ROBOT_ID,
        'controller_id':limits.CONTROLLER_ID,'config_digest':limits.CONFIG_DIGEST,'boot_id':b'b'*32,
        'challenge':b'c'*32,'sequence_floor':0,'expires_ns':100_000_000_000,
        'evidence_key_id':protocol.key_id(evidence.public_key())}
    command=command_template(program,0,hello,fixture,scene)
    command['authorization_context_digest']=hashlib.sha256(binding_raw).digest()
    command['execution_id']=derive_execution_id(intent)
    command_raw=fixture.sign_command(command,authority)
    request_raw=protocol.encode({'version':1,'type':'EXECUTE','command':command_raw})
    authority_der=authority.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    return dict(signed_agreement=agreement+sign(agreement,customer),signed_intent=intent+sign(intent,customer),
        job_id=job,origin=origin,customer_xy=xy,policy_fingerprint=bytes.fromhex(fingerprint),receipt_sequence=1,
        operation_index=0,expected_binding=binding,runtime_json=runtime,hello_raw=protocol.encode(hello),
        binding_raw=binding_raw,command_raw=command_raw,authority_key=authority.public_key(),
        protocol=protocol,expected_static_sha256=static_hash,expected_authority_key_sha256=hashlib.sha256(authority_der).digest(),
        request_raw=request_raw,expected_request_sha256=hashlib.sha256(request_raw).digest())


def test_real_signed_dynamic_command(handoff):
    assert verify_command_handoff(**handoff) == hashlib.sha256(handoff['command_raw']).hexdigest()


def test_real_handoff_is_bound_after_completed_loss(handoff,tmp_path):
    class Connection:
        _sock,_rfile,_wfile,_auth_context_hash=object(),object(),object(),'authenticated'
        def request(self,request):
            assert request['command']=='prc_dispatch'
            return {'ok':False,'error':'LAB: response withheld after possible dispatch; no retry'}
    expected={'status':3,'sequence':1,'job_id':handoff['job_id'].hex(),'origin_hash':handoff['origin'].hex(),
              'previous_confirmed_receipt_hash':'77'*32,'report_digest':'00'*32,'pending_receipt_hash':'00'*32}
    customer=FreshLossCustomer(Connection(),expected,tmp_path/'customer',handoff['customer_xy'])
    customer.dispatch_once({'command':'prc_dispatch','signed_intent':handoff['signed_intent'].hex(),
                            'binding':handoff['binding_raw'].hex(),'runtime':handoff['runtime_json'].hex(),
                            'operation_index':0})
    customer.bind_command(**handoff)
    assert customer.expected['command_digest']==hashlib.sha256(handoff['command_raw']).hexdigest()
    assert (tmp_path/'customer'/'command.cbor').read_bytes()==handoff['command_raw']
    assert (tmp_path/'customer'/'hello.cbor').read_bytes()==handoff['hello_raw']


def test_real_handoff_and_customer_terminal_verification(handoff,tmp_path):
    from dataclasses import replace
    from ecdsa import SigningKey, NIST256p
    from ecdsa.util import sigencode_string, sigdecode_string
    from protocol.abort.pending_abort import Q9AbortPendingAuthorizationV1, Q9AbortPendingAckV1, Q9_ABORT_REASON_EVIDENCE_UNAVAILABLE
    from protocol.receipts.client_protocol import normalize_low_s, receipt_v2_signable_hash
    from runtime.client.coordinator_client import ManufacturingClient
    device=SigningKey.from_secret_exponent(73,curve=NIST256p)
    customer_key=SigningKey.from_secret_exponent(1,curve=NIST256p)
    pending={'status':3,'sequence':1,'job_id':handoff['job_id'].hex(),'origin_hash':handoff['origin'].hex(),
        'previous_confirmed_receipt_hash':handoff['origin'].hex(),
        'command_digest':hashlib.sha256(handoff['command_raw']).hexdigest(),
        'report_digest':'00'*32,'pending_receipt_hash':'00'*32}
    class FakeProtectedService:
        _sock,_rfile,_wfile,_auth_context_hash=object(),object(),object(),'authenticated'
        def __init__(self): self.calls=[]
        def request(self,request,**kwargs):
            name=request['command'];self.calls.append(name)
            if name=='prc_dispatch': return {'ok':False,'error':'LAB: response withheld after possible dispatch; no retry'}
            if name=='get_prc_pending': return {'ok':True,'pending':pending}
            assert name=='abort_pending_prc_receipt'
            auth=Q9AbortPendingAuthorizationV1.from_bytes(bytes.fromhex(request['abort_authorization_v1']))
            assert auth.reason_code==Q9_ABORT_REASON_EVIDENCE_UNAVAILABLE
            assert customer_key.verifying_key.verify_digest(auth.client_signature,auth.prehash(),sigdecode=sigdecode_string)
            terminal=ReceiptV2(job_id=handoff['job_id'],sequence=1,prev_hash=handoff['origin'],command_digest=bytes(32),
                policy_verdict=0,sensor_digest=bytes(32),post_fk_ok=False,timestamp_ms=1,origin_hash=handoff['origin'],
                jetson_sig=bytes(64),client_cosig=bytes(64))
            terminal.jetson_sig=normalize_low_s(device.sign_digest(receipt_v2_signable_hash(terminal),sigencode=sigencode_string))
            ack=Q9AbortPendingAckV1(job_id=auth.job_id,origin_hash=auth.origin_hash,abandoned_sequence=1,
                reason_code=auth.reason_code,pending_receipt_hash=auth.pending_receipt_hash,
                terminal_receipt_hash=receipt_v2_full_hash(terminal),previous_confirmed_receipt_hash=handoff['origin'],
                abort_authorization_hash=auth.hash(),verifier_diagnostic_hash=auth.verifier_diagnostic_hash,
                elapsed_ms_since_job_start=1,ta_signature=bytes(64))
            ack=replace(ack,ta_signature=normalize_low_s(device.sign_digest(ack.prehash(),sigencode=sigencode_string)))
            return {'ok':True,'terminal_receipt':terminal.to_hex(),'q9_abort_ack_v1':ack.to_bytes().hex()}
    conn=FakeProtectedService();client=ManufacturingClient(conn,client_sk=customer_key)
    client._job_id=handoff['job_id'];client._sequence=1;client._receipts=[initial_receipt()]
    client._jetson_pubkey=device.verifying_key.to_string()
    customer=FreshLossCustomer(conn,{k:v for k,v in pending.items() if k!='command_digest'},tmp_path/'customer',handoff['customer_xy'])
    customer.dispatch_once({'command':'prc_dispatch','signed_intent':handoff['signed_intent'].hex(),
        'binding':handoff['binding_raw'].hex(),'runtime':handoff['runtime_json'].hex(),'operation_index':0})
    customer.bind_command(**handoff)
    terminal=customer.abort_with_explicit_customer(client)
    assert terminal.to_bytes()==(tmp_path/'customer'/'verified-terminal.bin').read_bytes()
    assert client._job_done and conn.calls==['prc_dispatch','get_prc_pending','abort_pending_prc_receipt']


@pytest.mark.parametrize('variant',['command','hello','lease','intent','binding','profile','authority','operation','request'])
def test_wrong_dynamic_handoff_is_rejected(handoff,variant):
    candidate=dict(handoff)
    if variant == 'command':
        candidate['command_raw']=candidate['command_raw'][:-1]+bytes([candidate['command_raw'][-1]^1])
        candidate['request_raw']=candidate['protocol'].encode({'version':1,'type':'EXECUTE','command':candidate['command_raw']})
        candidate['expected_request_sha256']=hashlib.sha256(candidate['request_raw']).digest()
    elif variant == 'hello':
        hello=deepcopy(candidate['protocol'].strict_decode(candidate['hello_raw'],4096)); hello['challenge']=b'x'*32
        candidate['hello_raw']=candidate['protocol'].encode(hello)
    elif variant == 'lease': candidate['origin']=b'x'*32
    elif variant == 'intent': candidate['signed_intent']=candidate['signed_intent'][:-1]+bytes([candidate['signed_intent'][-1]^1])
    elif variant == 'binding': candidate['expected_binding']=dict(candidate['expected_binding'],run_id='normal-wrong')
    elif variant == 'profile': candidate['expected_static_sha256']=b'x'*32
    elif variant == 'authority': candidate['authority_key']=ec.derive_private_key(73,ec.SECP256R1()).public_key()
    elif variant == 'operation': candidate['operation_index']=1
    elif variant == 'request': candidate['expected_request_sha256']=b'x'*32
    with pytest.raises(ValueError): verify_command_handoff(**candidate)

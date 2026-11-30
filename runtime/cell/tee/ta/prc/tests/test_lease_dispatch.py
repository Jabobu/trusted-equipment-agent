"""Actual Lease Execution TA dispatcher + published controller, emulated GP API.

Test-only deterministic keys and target-following backend; this exercises signed
bytes/state transitions, not real OP-TEE, physics, chain state, or production.
"""
import cbor2
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

ROOT=Path(__file__).resolve().parents[6]
sys.path.insert(0,str(ROOT))
from runtime.prc.common import pinned_scene, modules
from runtime.prc.lease_policy import command_template, static_command
from protocol.prc import lease

SCENE=os.environ['PRC_SCENE_DIR']
POLICY=Path(os.environ['PRC_POLICY_DIR'])
pinned_scene(SCENE)
protocol, limits, fixture, scene, records, _=modules()
from protected_robot_controller.backend import Observation
from protected_robot_controller.controller import Controller

class Mem(C.Structure): _fields_=[('buffer',C.c_void_p),('size',C.c_size_t)]
class Value(C.Structure): _fields_=[('a',C.c_uint32),('b',C.c_uint32)]
class Param(C.Union): _fields_=[('memref',Mem),('value',Value)]
lib=C.CDLL(os.environ['PRC_EMULATOR_SO'],mode=os.RTLD_LAZY)
invoke=lib.TA_InvokeCommandEntryPoint
invoke.argtypes=[C.c_void_p,C.c_uint32,C.c_uint32,C.POINTER(Param)]
invoke.restype=C.c_uint32

class Clock:
    now=1_000_000_000
    def __call__(self):return self.now
class TargetBackend:
    """Synthetic target-following observations, not independent motion proof."""
    def __init__(self,clock,initial):self.clock=clock;self.pos=tuple(initial);self.step=0
    def read_initial(self):return self.sample_outputs()
    def drive(self,targets,**kwargs):self.pos=tuple(targets)+(targets[-1],)
    def step_physics(self,**kwargs):self.step+=1;self.clock.now+=8_333_333
    def sample_outputs(self):return Observation(self.step,self.step,round(self.step*1_000_000_000/120),self.clock(),self.pos,(True,)*8)
    def stop_or_hold(self,reason):pass

def command(cmd,data,output_size=65536):
    inp=C.create_string_buffer(data);out=C.create_string_buffer(output_size);p=(Param*4)()
    p[0].memref=Mem(C.addressof(inp),len(data));p[1].memref=Mem(C.addressof(out),output_size)
    status=invoke(None,cmd,5|(6<<4),p)
    return status,out.raw[:p[1].memref.size]
def begin_run():
    out=C.create_string_buffer(16);p=(Param*4)();p[0].value=Value(1,0);p[1].memref=Mem(C.addressof(out),16)
    status=invoke(None,31,1|(6<<4),p);assert status==0,hex(status)
    return out.raw
def confirm(signature):
    inp=C.create_string_buffer(signature);p=(Param*4)();p[0].memref=Mem(C.addressof(inp),64)
    return invoke(None,4,5|(2<<4),p)
def low_s_digest_sign(key,digest):
    r,s=utils.decode_dss_signature(key.sign(digest,ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
    return r.to_bytes(32,'big')+min(s,lease.P256_ORDER-s).to_bytes(32,'big')
def cosign(key,receipt):return low_s_digest_sign(key,hashlib.sha256(receipt).digest())
def pubxy(key):return key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]
def frame(parts):return b''.join(struct.pack('>I',len(p)) for p in parts)+b''.join(parts)
def hashbytes(data):return hashlib.sha256(data).digest()
def receipt_command(cmd):
    out=C.create_string_buffer(b'\xa5'*334,334);p=(Param*4)();p[0].memref=Mem(C.addressof(out),334)
    return invoke(None,cmd,6,p),out.raw
def state_bytes():
    out=C.create_string_buffer(lib.lease_test_state_size());lib.lease_test_state_bytes(out)
    return out.raw
def state_details():
    numbers=(C.c_uint32*5)();hashes=C.create_string_buffer(64);freshness=C.create_string_buffer(56)
    assert lib.lease_test_details(numbers,hashes,freshness)==0, 'protected state must reload'
    return tuple(numbers),hashes.raw,freshness.raw
def refused_provider_end():
    before=state_bytes();rc,out=receipt_command(33)
    assert rc==0xffff0007 and out==b'\xa5'*334,hex(rc) # TEE_ERROR_BAD_STATE, no output
    assert state_bytes()==before, 'refused transition must not write state'

authority=ec.derive_private_key(72,ec.SECP256R1())
evidence=ec.derive_private_key(71,ec.SECP256R1())
issuer=ec.derive_private_key(73,ec.SECP256R1())
descriptor=cbor2.loads(bytes.fromhex(json.loads((POLICY/'policy.json').read_text())['descriptor_cbor_hex']))
fingerprint=bytes.fromhex(json.loads((POLICY/'policy.json').read_text())['policy_fingerprint_sha256'])
_,program=scene.read_configuration()
runtime=b'{"runtime_identity":{"synthetic":true}}\n'

# Integrated adoption must never silently replace a missing receipt identity.
assert lib.lease_test_receipt_present() == 0
missing_pubkey = C.create_string_buffer(64)
lib.crypto_get_pubkey.argtypes = [C.c_void_p]
lib.crypto_get_pubkey.restype = C.c_uint32
lib.lease_test_receipt_open_error.argtypes = [C.c_uint32]
for failure in (0xffff0008, 0xf0100001, 0xf0100003):
    lib.lease_test_receipt_open_error(failure)
    assert lib.crypto_get_pubkey(missing_pubkey) == failure
    assert lib.lease_test_receipt_present() == 0
    assert (lib.lease_test_receipt_generates(), lib.lease_test_receipt_creates(),
            lib.lease_test_receipt_writes()) == (0, 0, 0)
lib.lease_test_receipt_open_error(0)
assert lib.crypto_get_pubkey(missing_pubkey) == 0xffff0008
assert lib.lease_test_receipt_present() == 0
assert (lib.lease_test_receipt_generates(), lib.lease_test_receipt_creates(),
        lib.lease_test_receipt_writes()) == (0, 0, 0)
print('PASS missing, corrupt and unavailable receipt key fail without writes')
lib.lease_test_reset()  # Pre-existing synthetic receipt identity, not generated by TA.
assert lib.crypto_get_pubkey(missing_pubkey) == 0
assert missing_pubkey.raw == pubxy(issuer)
assert (lib.lease_test_receipt_generates(), lib.lease_test_receipt_creates(),
        lib.lease_test_receipt_writes()) == (0, 0, 0)
print('PASS existing receipt identity loads without writes')

# Pre-confirmation provider close preserves the unconfirmed Receipt0 as both
# chain origin and predecessor, and remains a valid persistent v2 object.
lib.lease_test_reset()
assert lib.lease_test_state_size()==1256
assert state_details()[0][0]==2
refused_provider_end() # NONE
customer=ec.derive_private_key(74,ec.SECP256R1());job=b'P'*32
agreement=lease.encode_agreement(job_id=job,customer_xy=pubxy(customer),policy_fingerprint=fingerprint,scope_mask=3)
rc,unconfirmed=command(28,agreement+lease.sign(agreement,customer),334);assert rc==0
before_details=state_details();unconfirmed_hash=hashbytes(unconfirmed)
lib.lease_test_fail_next_store(1)
before=state_bytes();rc,out=receipt_command(33)
assert rc!=0 and out==b'\xa5'*334 and state_bytes()==before
rc,term=receipt_command(33);assert rc==0
details,chain,freshness=state_details()
assert details==(2,1,3,1,0) and chain==unconfirmed_hash*2
assert freshness==before_details[2] and lib.lease_test_state_size()==1256
assert term[:32]==job and int.from_bytes(term[32:36],'little')==1 and term[36:68]==unconfirmed_hash
assert term[174:206]==unconfirmed_hash
assert receipt_command(5)==(0,term)
refused_provider_end() # CLOSED
new_job=b'N'*32
new_agreement=lease.encode_agreement(job_id=new_job,customer_xy=pubxy(customer),policy_fingerprint=fingerprint,scope_mask=3)
assert command(28,new_agreement+lease.sign(new_agreement,customer),334)[0]==0
print('PASS provider end before confirmation reload, close replay and next job')

for scope,reboot_case,abort_case in ((3,False,None),(1,False,None),(3,True,None),(3,False,'unknown'),(3,False,'complete'),(3,False,'aborted'),(3,False,'prefix'),(3,False,'zero_close'),(3,False,'accepted_close'),(3,False,'provider_pending'),(3,False,'provider_customer'),(3,False,'provider_abort'),(3,False,'deadline_before'),(3,False,'deadline_equal'),(3,False,'deadline_expired'),(3,False,'deadline_restart'),(3,False,'deadline_backwards'),(3,False,'deadline_invalid_clock')):
    lib.lease_test_reset()
    customer=ec.derive_private_key(76 if reboot_case else 74 if scope==3 else 75,ec.SECP256R1())
    job=bytes([scope+16 if reboot_case else scope])*32
    agreement=lease.encode_agreement(job_id=job,customer_xy=pubxy(customer),policy_fingerprint=fingerprint,scope_mask=scope)
    agreement_sig=lease.sign(agreement,customer)
    bad_signature=bytearray(agreement_sig);bad_signature[-1]^=1
    rc,_=command(28,agreement+bad_signature,334)
    assert rc!=0, 'invalid customer agreement signature'
    rc,receipt0=command(28,agreement+agreement_sig,334);assert rc==0,('begin',hex(rc))
    assert lib.prc_lease_require_statement_ready()!=0 and lib.prc_lease_require_idle()!=0
    assert receipt0[:32]==job and receipt0[68:100]==hashbytes(job+pubxy(customer)) and receipt0[101:133]==hashbytes(agreement)
    issuer.public_key().verify(utils.encode_dss_signature(int.from_bytes(receipt0[206:238],'big'),int.from_bytes(receipt0[238:270],'big')),hashbytes(receipt0[:206]),ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r0sig=cosign(customer,receipt0);assert confirm(r0sig)==0
    receipt0=receipt0[:270]+r0sig;origin=hashbytes(receipt0)
    refused_provider_end() # ACTIVE, no operation pending
    if scope==3 and not reboot_case and os.environ.get('PRC_FIXTURE_OUTPUT'):
        Path(os.environ['PRC_FIXTURE_OUTPUT']).write_text(json.dumps({'job_id':job.hex(),'agreement_hex':agreement.hex(),'agreement_signature_hex':agreement_sig.hex(),'receipt0_hex':receipt0.hex(),'customer_private_scalar':74,'issuer_private_scalar':73,'policy_fingerprint':fingerprint.hex()},indent=2)+'\n')
    def close():
        out=C.create_string_buffer(334);p=(Param*4)();p[0].memref=Mem(C.addressof(out),334)
        return invoke(None,5,6,p),out.raw
    if abort_case=='zero_close':
        lib.lease_test_fail_next_store(1);assert close()[0]!=0
        rc,term=close();assert rc==0 and term[36:68]==origin and int.from_bytes(term[32:36],'little')==1
        if os.environ.get('PRC_TERMINAL_FIXTURE_OUTPUT'):
            terminal_sig=cosign(customer,term)
            Path(os.environ['PRC_TERMINAL_FIXTURE_OUTPUT']).write_text(json.dumps({
                'receipt0_hex':receipt0.hex(),'terminal_hex':term.hex(),
                'cosigned_terminal_hex':(term[:270]+terminal_sig).hex(),
                'customer_xy':pubxy(customer).hex(),'issuer_xy':pubxy(issuer).hex(),
                'customer_private_scalar':74,'issuer_private_scalar':73},indent=2)+'\n')
        assert close()==(0,term)
        print('PASS zero-work close replay')
        continue
    nonce=begin_run();clock=Clock();backend=TargetBackend(clock,tuple(v/1_000_000 for v in program['initial_target']+[program['initial_target'][-1]]))
    controller=Controller(authority.public_key(),evidence,backend,monotonic_ns=clock)
    def operation(index):
        binding=dict(descriptor['static_bindings'][0][index],run_id='normal-'+nonce.hex(),runtime_metadata_sha256=hashbytes(runtime).hex())
        binding_raw=protocol.encode(binding)
        intent=lease.encode_intent(job_id=job,receipt0_hash=origin,customer_xy=pubxy(customer),policy_fingerprint=fingerprint,
            agreement_hash=hashbytes(agreement),receipt_sequence=index+1,operation_id=lease.derive_operation_id(job,origin,index+1),run_nonce=nonce,
            scenario=0,operation_index=index,static_command_sha256=hashbytes(descriptor['static_commands'][index]),
            binding_sha256=hashbytes(binding_raw),controller_seq_min=1,controller_seq_max=100,max_expiry_ns=2**63-1)
        signature=lease.sign(intent,customer)
        hello=controller.hello();payload=command_template(program,index,hello,fixture,scene)
        payload['authorization_context_digest']=hashbytes(binding_raw)
        payload['execution_id']=hashbytes(b'PRC-LEASE-EXECUTION-ID-V1\0'+hashbytes(intent))[:16]
        bundle=frame([intent+signature,protocol.encode(hello),binding_raw,protocol.encode(payload),runtime])
        return bundle,payload
    def abort(sequence,prev,wire,report=b'',pending=None):
        body=bytearray(356);body[:8]=b'MFGQ9AB1';body[8:10]=(1).to_bytes(2,'little');body[12:16]=(356).to_bytes(4,'little')
        body[16:48]=job;body[48:80]=origin;body[80:84]=sequence.to_bytes(4,'little');body[84]=0
        body[88:120]=prev;body[120:152]=hashbytes(wire)
        body[152:184]=hashbytes(report) if report else bytes(32)
        body[184:216]=hashbytes(pending) if pending else bytes(32)
        body[320:324]=(2).to_bytes(4,'little');body[324:356]=hashbytes(pubxy(customer))
        def signed_auth():
            return bytes(body)+low_s_digest_sign(customer,hashbytes(b'DOMAIN_Q9_PENDING_ABORT_V1_CLIENT_SIG'+body))
        deadline_case=abort_case and abort_case.startswith('deadline_')
        if deadline_case:
            body[312:320]=(50).to_bytes(8,'little')
            if abort_case=='deadline_restart':lib.lease_test_time_restart()
            elif abort_case=='deadline_backwards':lib.lease_test_set_time(0,999)
            elif abort_case=='deadline_invalid_clock':lib.lease_test_set_time(1,1000)
            else:lib.lease_test_set_time(1,49 if abort_case=='deadline_before' else 50 if abort_case=='deadline_equal' else 51)
        auth=signed_auth()
        info=C.create_string_buffer(200);params=(Param*4)();params[0].memref=Mem(C.addressof(info),200)
        assert invoke(None,32,6,params)==0
        data=info.raw
        assert int.from_bytes(data[4:8],'little')==sequence
        assert data[8:40]==job and data[40:72]==origin and data[72:104]==prev
        assert data[104:136]==hashbytes(wire) and data[136:168]==body[152:184] and data[168:200]==body[184:216]
        def invoke_abort(a):
            inp=C.create_string_buffer(a);term=C.create_string_buffer(334);ack=C.create_string_buffer(320);p=(Param*4)()
            p[0].memref=Mem(C.addressof(inp),len(a));p[1].memref=Mem(C.addressof(term),334);p[2].memref=Mem(C.addressof(ack),320)
            rc=invoke(None,12,5|(6<<4)|(6<<8),p)
            return rc,term.raw,ack.raw
        if deadline_case and abort_case not in ('deadline_before','deadline_equal'):
            assert invoke_abort(auth)[0]!=0, 'expired or discontinuous bounded auth must fail'
            body[312:320]=bytes(8);auth=signed_auth()
        bad=bytearray(auth);bad[-1]^=1;assert invoke_abort(bytes(bad))[0]!=0
        lib.lease_test_fail_next_store(1);assert invoke_abort(auth)[0]!=0
        rc,term,ack=invoke_abort(auth);assert rc==0,hex(rc)
        assert term[36:68]==prev and int.from_bytes(term[32:36],'little')==sequence
        assert term[68:100]==bytes(32) and term[101:133]==bytes(32)
        assert ack[:8]==b'MFGQ9AK1' and ack[88:120]==body[184:216] and ack[120:152]==hashbytes(term) and ack[152:184]==prev
        if abort_case in ('deadline_before','deadline_equal'):
            elapsed=49 if abort_case=='deadline_before' else 50
            assert int.from_bytes(term[134:142],'little')==elapsed and int.from_bytes(ack[248:256],'little')==elapsed
        issuer.public_key().verify(utils.encode_dss_signature(int.from_bytes(ack[256:288],'big'),int.from_bytes(ack[288:320],'big')),hashbytes(b'DOMAIN_Q9_PENDING_ABORT_ACK_V1_TA_SIG'+ack[:256]),ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        assert invoke_abort(auth)==(0,term,ack)
        assert invoke_abort(bytes(bad))[0]!=0
        print('PASS pending abort',abort_case,'confirmed prefix',sequence-1)

    bundle_a,payload_a=operation(0)
    def reopen_after_close(require_new_boot):
        """Fresh lease chain, but controller replay history survives closure."""
        assert lib.prc_lease_require_statement_ready()==0, 'closed lease must allow a new commitment statement'
        assert lib.prc_lease_require_idle()!=0, 'closed lease must not allow first-time issuer generation'
        new_customer=ec.derive_private_key(79,ec.SECP256R1());new_job=b'Q'*32
        new_agreement=lease.encode_agreement(job_id=new_job,customer_xy=pubxy(new_customer),policy_fingerprint=fingerprint,scope_mask=3)
        rc,r0=command(28,new_agreement+lease.sign(new_agreement,new_customer),334)
        assert rc==0 and int.from_bytes(r0[32:36],'little')==0
        assert lib.prc_lease_require_statement_ready()!=0
        assert confirm(cosign(new_customer,r0))==0
        # Read the exact confirmed Receipt0 rather than signing it twice.
        out=C.create_string_buffer(334);p=(Param*4)();p[0].memref=Mem(C.addressof(out),334)
        assert invoke(None,3,6,p)==0
        new_origin=hashbytes(out.raw)
        new_nonce=begin_run()
        assert command(29,bundle_a)[0]!=0, 'old lease authorization must not cross leases'
        def new_bundle(target, old_sequence=False):
            hello=target.hello()
            if old_sequence: hello['sequence_floor']=0
            binding=dict(descriptor['static_bindings'][0][0],run_id='normal-'+new_nonce.hex(),runtime_metadata_sha256=hashbytes(runtime).hex())
            binding_raw=protocol.encode(binding)
            intent=lease.encode_intent(job_id=new_job,receipt0_hash=new_origin,customer_xy=pubxy(new_customer),policy_fingerprint=fingerprint,
                agreement_hash=hashbytes(new_agreement),receipt_sequence=1,operation_id=lease.derive_operation_id(new_job,new_origin,1),run_nonce=new_nonce,
                scenario=0,operation_index=0,static_command_sha256=hashbytes(descriptor['static_commands'][0]),binding_sha256=hashbytes(binding_raw),
                controller_seq_min=1,controller_seq_max=100,max_expiry_ns=2**63-1)
            payload=command_template(program,0,hello,fixture,scene)
            payload['authorization_context_digest']=hashbytes(binding_raw);payload['execution_id']=lease.derive_execution_id(intent)
            return frame([intent+lease.sign(intent,new_customer),protocol.encode(hello),binding_raw,protocol.encode(payload),runtime])
        signs=lib.lease_test_command_sign_count()
        assert command(29,new_bundle(controller,old_sequence=True))[0]!=0
        assert lib.lease_test_command_sign_count()==signs, 'stale controller freshness reached signing'
        target=Controller(authority.public_key(),evidence,backend,monotonic_ns=clock) if require_new_boot else controller
        assert command(29,new_bundle(target))[0]==0, 'new lease did not admit valid fresh controller request'
        print('PASS next lease after', 'abort' if require_new_boot else 'normal close', 'with old authorization and controller replay rejected')
    def split_bundle(bundle):
        lengths=struct.unpack('>5I',bundle[:20]);parts=[];position=20
        for length in lengths:
            parts.append(bundle[position:position+length]);position+=length
        assert position==len(bundle)
        return parts
    def invalid_intent(**changes):
        parts=split_bundle(bundle_a);fields=lease.parse_intent(parts[0][:338]);fields.update(changes)
        fields['operation_id']=lease.derive_operation_id(fields['job_id'],fields['receipt0_hash'],fields['receipt_sequence'])
        body=lease.encode_intent(**fields);parts[0]=body+lease.sign(body,customer)
        return frame(parts)
    before=lib.lease_test_command_sign_count()
    for changes in (
        {'job_id':b'Z'*32}, {'receipt0_hash':b'Z'*32},
        {'agreement_hash':b'Z'*32}, {'policy_fingerprint':b'Z'*32},
        {'receipt_sequence':2}, {'run_nonce':b'Z'*16},
        {'binding_sha256':b'Z'*32}, {'static_command_sha256':b'Z'*32},
        {'controller_seq_min':2}, {'max_expiry_ns':1},
    ):
        assert command(29,invalid_intent(**changes))[0]!=0,changes
        assert lib.lease_test_command_sign_count()==before,changes
    parts=split_bundle(bundle_a); payload=protocol.strict_decode(parts[3],65536)
    payload['execution_id']=b'Z'*16;parts[3]=protocol.encode(payload)
    assert command(29,frame(parts))[0]!=0 and lib.lease_test_command_sign_count()==before
    parts=split_bundle(bundle_a);parts[4]+=b' ';assert command(29,frame(parts))[0]!=0
    assert lib.lease_test_command_sign_count()==before
    lib.lease_test_fail_next_store(1)
    failed,unreleased=command(29,bundle_a)
    assert failed!=0 and not any(unreleased), 'storage failure must not release signed wire'
    rc,wire_a=command(29,bundle_a);assert rc==0,('authorize A',hex(rc))
    assert protocol.verify_sign1(wire_a,authority.public_key())==payload_a
    if abort_case=='unknown':
        assert command(29,bundle_a)[0]!=0
        abort(1,origin,wire_a);reopen_after_close(True);continue
    if abort_case and abort_case.startswith('deadline_'):
        abort(1,origin,wire_a);continue
    if abort_case=='aborted':
        def fail_drive(*args,**kwargs):raise RuntimeError('test backend failure')
        backend.drive=fail_drive
    report_a=controller.execute(wire_a)
    altered=bytearray(report_a);altered[-1]^=1
    assert command(30,bytes(altered),422)[0]!=0, 'tampered report must remain pending'
    lib.lease_test_fail_next_store(1);assert command(30,report_a,422)[0]!=0
    rc,out=command(30,report_a,422);assert rc==0,('report A',hex(rc),len(out))
    assert command(30,report_a,422)==(0,out), 'exact report replay must recover the same result'
    assert command(30,bytes(altered),422)[0]!=0, 'different report cannot replace pending result'
    if abort_case=='aborted':
        assert len(out)==88 and int.from_bytes(out[4:8],'big')==2
        abort(1,origin,wire_a,report_a);continue
    assert len(out)==422
    if abort_case=='complete':
        abort(1,origin,wire_a,report_a,out[88:]);continue
    receipt_a=out[88:];assert int.from_bytes(receipt_a[32:36],'little')==1
    assert receipt_a[68:100]==hashbytes(wire_a) and receipt_a[101:133]==hashbytes(report_a)
    bundle_b,_=operation(1)
    assert command(29,bundle_b)[0]!=0, 'pending receipt must block B'
    assert close()[0]!=0, 'pending receipt must block ordinary close'
    sig_a=cosign(customer,receipt_a)
    lib.lease_test_fail_next_store(1);assert confirm(sig_a)!=0
    assert confirm(sig_a)==0
    refused_provider_end() # ACTIVE, accepted operation and nothing pending
    if abort_case=='accepted_close':
        rc,term=close();assert rc==0 and term[36:68]==hashbytes(receipt_a[:270]+sig_a) and int.from_bytes(term[32:36],'little')==2
        assert close()==(0,term)
        print('PASS accepted-prefix close replay')
        reopen_after_close(False)
        continue
    assert confirm(sig_a)==0, 'replayed confirmation must be idempotent'
    before_negative=lib.lease_test_command_sign_count()
    # Independent adversarial cases at B's valid position, after confirmed A.
    # Re-sign the raw bodies with this lease's authorized customer so rejection
    # cannot be explained only by a stale signature or an outstanding receipt.
    fields=split_bundle(bundle_b)
    for offset in (20,52,84,148,180,212,216,232,248,249,250,282):
        parts=fields.copy();body=bytearray(parts[0][:338]);body[offset]^=1
        parts[0]=bytes(body)+lease.sign(bytes(body),customer)
        rc,unreleased=command(29,frame(parts))
        assert rc!=0 and not any(unreleased),('resigned B context',offset,hex(rc))
        assert lib.lease_test_command_sign_count()==before_negative,offset
    parts=fields.copy();signature=parts[0][338:];scalar=int.from_bytes(signature[32:],'big')
    parts[0]=parts[0][:338]+signature[:32]+(lease.P256_ORDER-scalar).to_bytes(32,'big')
    assert command(29,frame(parts))[0]!=0, 'noncanonical high-S authorization'
    for malformed in (bundle_b[:-1],bundle_b+b'X',b'\xff'*20+bundle_b[20:]):
        assert command(29,malformed)[0]!=0, 'hostile length framing'
    # The production dispatcher must reject old actuation, close, and
    # commissioning endpoints even when called directly around the coordinator.
    for legacy in (1,9,11,13,14,15,16,17,18,19,20,21,25):
        params=(Param*4)()
        assert invoke(None,legacy,0,params)==0xffff000a,('legacy endpoint',legacy)
    assert lib.lease_test_command_sign_count()==before_negative
    if reboot_case:
        # Fresh controller boot/floor must not reset the protected lease counter.
        controller=Controller(authority.public_key(),evidence,backend,monotonic_ns=clock)
        bundle_b,_=operation(1)
        assert lease.parse_intent(split_bundle(bundle_b)[0][:338])['receipt_sequence']==2
    # Prove that each decisive B request is correctly signed for its own lease
    # and current receipt slot. Scope denial must not hide stale fixture data.
    parts_b=split_bundle(bundle_b);body_b=parts_b[0][:338];intent_b=lease.parse_intent(body_b)
    lease.verify(body_b,parts_b[0][338:],pubxy(customer))
    assert (intent_b['job_id'],intent_b['receipt0_hash'],intent_b['customer_xy'],
            intent_b['policy_fingerprint'],intent_b['agreement_hash'],intent_b['receipt_sequence'],
            intent_b['run_nonce'],intent_b['scenario'],intent_b['operation_index']) == (
            job,origin,pubxy(customer),fingerprint,hashbytes(agreement),2,nonce,0,1)
    hello_b=protocol.strict_decode(parts_b[1],4096);binding_b=protocol.strict_decode(parts_b[2],4096)
    payload_b=protocol.strict_decode(parts_b[3],65536)
    assert lease.verify_scene_binding(intent_b,binding_b,runtime,protocol.encode)==parts_b[2]
    assert hashbytes(protocol.encode(static_command(payload_b)))==intent_b['static_command_sha256']
    assert payload_b['sequence']==hello_b['sequence_floor']+1
    assert payload_b['boot_id']==hello_b['boot_id'] and payload_b['challenge']==hello_b['challenge']
    assert payload_b['execution_id']==lease.derive_execution_id(body_b)
    progress=(C.c_uint32*4)()
    assert lib.lease_test_progress(progress)==0 and tuple(progress)==(2,2,2,1),tuple(progress)
    assert tuple(round(v*1_000_000) for v in backend.pos[:7])==tuple(payload_a['trajectory'][-1])
    before_b=lib.lease_test_command_sign_count()
    rc,wire_b=command(29,bundle_b)
    if abort_case and abort_case.startswith('provider_'):
        assert rc==0
        if abort_case=='provider_abort':
            def fail_drive(*args,**kwargs):raise RuntimeError('test backend failure')
            backend.drive=fail_drive
        if abort_case!='provider_pending':
            report_b=controller.execute(wire_b)
            rc,out=command(30,report_b,422);assert rc==0
            assert len(out)==(88 if abort_case=='provider_abort' else 422)
        expected_status={'provider_pending':3,'provider_customer':5,'provider_abort':6}[abort_case]
        assert state_details()[0][1:4]==(expected_status,2,2)
        prev=hashbytes(receipt_a[:270]+sig_a)
        rc,term=receipt_command(33);assert rc==0
        details,chain,_=state_details()
        assert details==(2,1,3,2,1) and chain==origin+prev
        assert lib.lease_test_state_size()==1256
        assert term[:32]==job and int.from_bytes(term[32:36],'little')==2 and term[36:68]==prev
        assert term[174:206]==origin
        assert term[68:100]==bytes(32) and term[101:133]==bytes(32)
        assert receipt_command(5)==(0,term)
        refused_provider_end()
        print('PASS provider end',abort_case,'chaining and close replay')
        continue
    if abort_case=='prefix':
        assert rc==0
        abort(2,hashbytes(receipt_a[:270]+sig_a),wire_b);continue
    if scope==3:
        assert rc==0,('allowed B',hex(rc));assert protocol.verify_sign1(wire_b,authority.public_key())['sequence']==(1 if reboot_case else 2)
        assert lib.lease_test_command_sign_count()==before_b+1
    else:
        assert rc!=0, 'A-only lease must reject B before signing'
        assert lib.lease_test_command_sign_count()==before_b, 'denied B reached command signing'
    print('PASS scope',scope,'signed A, published controller report, cosign, B',('allowed' if scope==3 else 'denied'), 'controller reboot' if reboot_case else 'same controller boot')

# A prior incompatible persistent record is never recreated or migrated.
lib.lease_test_reset()
lib.lease_test_truncate_state()
prior_size=lib.lease_test_state_size()
assert command(28,agreement+agreement_sig,334)[0]!=0
assert lib.lease_test_state_size()==prior_size
print('PASS incompatible protected record fails closed unchanged')

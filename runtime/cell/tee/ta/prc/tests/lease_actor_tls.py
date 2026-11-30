"""Independent host trace; chain import/OPEN and controller transport are explicit adapters."""
from pathlib import Path
import ctypes as C, hashlib, json, os, ssl, struct, subprocess, sys, threading, time
ROOT=Path(__file__).resolve().parents[6]
sys.path.insert(0,str(ROOT))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from ecdsa import NIST256p, SigningKey
from protocol.prc import lease
from protocol.opening.coordinator_auth import ALL_AUTH_SCOPES
from protocol.receipts.client_protocol import ReceiptV2
from protocol.receipts.platform_attestation import (TRANSCRIPT_DOMAIN, TRANSCRIPT_SIZE,
    LEASE_EXECUTION_TA_UUID, compute_attestation_key_id)
from runtime.client.customer.live_session import _require_opening_receipt_key
from runtime.client.coordinator_client import CoordinatorConnection, ManufacturingClient, build_tls_context as client_tls
from runtime.client.prc_work import run_prc_work
from runtime.cell.coordinator.prc_lease import PrcLeaseExecutor, PrcLeaseError
from runtime.cell.coordinator.server import CoordinatorTlsServer, CoordinatorSession, CommandOpenStatusProvider, build_tls_context
from runtime.cell.coordinator.receipt_store import ReceiptStore
from runtime.cell.coordinator.test_auth_session import Clock, _context, StaticContextProvider, AUTH_PRIVATE_KEY, JOB_ID, CHANNEL_ADDRESS
from runtime.cell.coordinator.test_channel_initialization import RecordingInitializer, CHANNEL_INSTANCE, CHANNEL_KEY
from runtime.cell.coordinator.test_session import FakeOpenStatusProvider

def main():
    # The deterministic scalar and canonical job field also feed the native
    # chain fixture. The auth context remains signed and checked over TLS.
    global AUTH_PRIVATE_KEY, JOB_ID, CHANNEL_ADDRESS, CHANNEL_INSTANCE, CHANNEL_KEY
    AUTH_PRIVATE_KEY = format(74, '064x')
    JOB_ID = format(3, '064x')
    import runtime.cell.coordinator.test_auth_session as auth_fixture
    from protocol.setup.signing import private_key_to_public_key_hex
    auth_fixture.AUTH_PRIVATE_KEY = AUTH_PRIVATE_KEY
    auth_fixture.AUTH_PUBLIC_KEY = private_key_to_public_key_hex(AUTH_PRIVATE_KEY)
    auth_fixture.JOB_ID = JOB_ID
    if os.environ.get('PRC_CHAIN_MANIFEST'):
        deployed=json.loads(Path(os.environ['PRC_CHAIN_MANIFEST']).read_text())['deployed']
        CHANNEL_ADDRESS=deployed['channel_address'].removeprefix('0x')
        CHANNEL_INSTANCE=deployed['channel_instance_hex'].removeprefix('0x')
        auth_fixture.CHANNEL_ADDRESS=CHANNEL_ADDRESS
        if os.environ.get('PRC_ROLE_DIR'):
            role=Path(os.environ['PRC_ROLE_DIR'])
            private_state=json.loads((role/'chain-private-state.json').read_text())
            CHANNEL_KEY=private_state['channel_decryption_key'].removeprefix('0x')
    WORK=Path(os.environ['PRC_POLICY_DIR']).parent
    SCENE=os.environ['PRC_SCENE_DIR']
    class Mem(C.Structure): _fields_=[('buffer',C.c_void_p),('size',C.c_size_t)]
    class Value(C.Structure): _fields_=[('a',C.c_uint32),('b',C.c_uint32)]
    class Param(C.Union): _fields_=[('memref',Mem),('value',Value)]
    lib=C.CDLL(os.environ['PRC_EMULATOR_SO'],mode=os.RTLD_LAZY)
    invoke=lib.TA_InvokeCommandEntryPoint
    invoke.argtypes=[C.c_void_p,C.c_uint32,C.c_uint32,C.POINTER(Param)];invoke.restype=C.c_uint32
    lib.lease_test_reset()
    events=[]
    def hashbytes(value):return hashlib.sha256(value).digest()
    def publicxy(key):return key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]
    class ActualTA:
        def call(self,cmd,data=None,cap=65536,params=None,pt=None):
            p=(Param*4)() if params is None else params
            keep=[]
            if data is not None:
                inp=C.create_string_buffer(data);keep.append(inp);p[0].memref=Mem(C.addressof(inp),len(data))
            output=C.create_string_buffer(cap);p[1].memref=Mem(C.addressof(output),cap)
            status=invoke(None,cmd,(5|(6<<4)) if pt is None else pt,p)
            if status: raise PrcLeaseError('Actual TA status '+hex(status))
            return output.raw[:p[1].memref.size]
        def begin_job(self,agreement): events.append('TA Receipt0');return self.call(28,agreement,334)
        def begin_run(self,scenario):
            assert scenario=='normal';p=(Param*4)();p[0].value=Value(1,0)
            return self.call(31,cap=16,params=p,pt=1|(6<<4))
        def authorize(self,*parts):
            events.append('TA authorize')
            return self.call(29,b''.join(struct.pack('>I',len(v)) for v in parts)+b''.join(parts))
        def verify(self,report):events.append('TA report authenticate');return self.call(30,report,422)
        def get_pubkey(self):
            out=C.create_string_buffer(64);p=(Param*4)();p[0].memref=Mem(C.addressof(out),64)
            assert invoke(None,0,6,p)==0
            return out.raw.hex()
        def get_state(self):
            out=C.create_string_buffer(334);p=(Param*4)();p[0].memref=Mem(C.addressof(out),334)
            assert invoke(None,3,6,p)==0
            return out.raw.hex()
        def confirm_state(self,sighex):
            events.append('TA customer confirm')
            inp=C.create_string_buffer(bytes.fromhex(sighex));p=(Param*4)();p[0].memref=Mem(C.addressof(inp),64)
            status=invoke(None,4,5|(2<<4),p)
            if status: raise PrcLeaseError('Actual TA confirm status '+hex(status))
        def pending(self):
            out=C.create_string_buffer(200);p=(Param*4)();p[0].memref=Mem(C.addressof(out),200)
            status=invoke(None,32,6,p)
            if status: raise PrcLeaseError('Actual TA pending status '+hex(status))
            raw=out.raw;status,sequence=struct.unpack('<II',raw[:8])
            names=('job_id','origin_hash','previous_confirmed_receipt_hash','command_digest','report_digest','pending_receipt_hash')
            return {'status':status,'sequence':sequence,**{name:raw[8+i*32:40+i*32].hex() for i,name in enumerate(names)}}
        def abort_pending_close(self,authhex):
            inp=C.create_string_buffer(bytes.fromhex(authhex));term=C.create_string_buffer(334);ack=C.create_string_buffer(320);p=(Param*4)()
            p[0].memref=Mem(C.addressof(inp),420);p[1].memref=Mem(C.addressof(term),334);p[2].memref=Mem(C.addressof(ack),320)
            status=invoke(None,12,5|(6<<4)|(6<<8),p)
            if status: raise PrcLeaseError('Actual TA abort status '+hex(status))
            return {'status':'ABORTED_PENDING_AND_CLOSED','terminal_receipt':term.raw.hex(),'q9_abort_ack_v1':ack.raw.hex()}
    helper=ActualTA()

    # Delay all scene imports until the ordinary work actor verifies the complete pinned scene.
    class LazyExecutor:
        def __init__(self):self.helper=helper;self.inner=None
        def initialize(self):
            if self.inner is not None:return
            from runtime.prc.common import modules
            protocol,_,fixture,scene,_,_=modules()
            from protected_robot_controller.backend import Observation
            from protected_robot_controller.controller import Controller
            _,program=scene.read_configuration()
            class ControllerClock:
                now=1_000_000_000
                def __call__(self):return self.now
            class TargetBackend:
                def __init__(self,clock,initial):self.clock=clock;self.pos=tuple(initial);self.step=0
                def read_initial(self):return self.sample_outputs()
                def drive(self,targets,**kwargs):self.pos=tuple(targets)+(targets[-1],)
                def step_physics(self,**kwargs):self.step+=1;self.clock.now+=8_333_333
                def sample_outputs(self):return Observation(self.step,self.step,round(self.step*1_000_000_000/120),self.clock(),self.pos,(True,)*8)
                def stop_or_hold(self,reason):pass
            clock=ControllerClock();backend=TargetBackend(clock,[v/1_000_000 for v in program['initial_target']+[program['initial_target'][-1]]])
            authority=ec.derive_private_key(72,ec.SECP256R1());evidence=ec.derive_private_key(71,ec.SECP256R1())
            controller=Controller(authority.public_key(),evidence,backend,monotonic_ns=clock)
            controller._Controller__sequence=16
            class PublishedControllerTransport:
                pending=False
                def call(self,raw,request_path,response_path):
                    assert not self.pending
                    request=protocol.strict_decode(raw,65664);request_path.write_bytes(raw)
                    if request['type']=='HELLO':response=controller.hello()
                    else:
                        # E6-3: the coordinator's transport is pending only during the call.
                        response={'version':1,'type':'EVIDENCE','evidence':controller.execute(request['command'])}
                    response_path.write_bytes(protocol.encode(response));events.append('controller '+request['type'])
                    return response
                def consume_authenticated_evidence(self):assert self.pending;self.pending=False
            self.inner=PrcLeaseExecutor(helper,PublishedControllerTransport(),protocol,fixture,scene,program,WORK/'coordinator-archive')
        def begin_run(self,scenario):self.initialize();return self.inner.begin_run(scenario)
        def dispatch(self,*args):self.initialize();return self.inner.dispatch(*args)
        @property
        def state(self):return self.inner.state if self.inner else 'READY'
    executor=LazyExecutor()
    # Synthetic signed platform evidence exercises the real pre-begin key join.
    # Its lab key/measurements do not establish admission or hardware attestation.
    platform_key=ec.derive_private_key(77,ec.SECP256R1())
    platform_xy=publicxy(platform_key);issuer_xy=publicxy(ec.derive_private_key(73,ec.SECP256R1()))
    transcript=(TRANSCRIPT_DOMAIN+(1).to_bytes(2,'big')+TRANSCRIPT_SIZE.to_bytes(4,'big')+
                bytes([3,0,0])+b'c'*32+b'd'*32+compute_attestation_key_id(platform_xy)+issuer_xy+
                LEASE_EXECUTION_TA_UUID+b's'*32+b'r'*32+b't'*32)
    assert len(transcript)==TRANSCRIPT_SIZE
    evidence=transcript+b'\x00\x02\x00\x40'+platform_xy+b'\x00\x40'+lease.sign(transcript,platform_key)
    opening_key_fixture={'platform_attestation_evidence_hex':evidence.hex()}
    if os.environ.get('PRC_ROLE_DIR'):
        opening_key_fixture=json.loads((Path(os.environ['PRC_ROLE_DIR'])/'chain-opening.json').read_text())
        evidence=bytes.fromhex(opening_key_fixture['platform_attestation_evidence_hex'])
    cert,key=WORK/'tls.crt',WORK/'tls.key'
    if os.environ.get('PRC_TLS_CERT'):
        cert,key=Path(os.environ['PRC_TLS_CERT']),Path(os.environ['PRC_TLS_KEY'])
    else:
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    cert_hash=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    clock=Clock()
    if os.environ.get('PRC_ROLE_DIR'):
        class LiveClock:
            offset=0
            @property
            def wall(self): return int(time.time())+self.offset
            def wall_time(self): return time.time()+self.offset
            def monotonic_time(self): return time.monotonic()+self.offset
            def advance(self,seconds): self.offset+=seconds
        clock=LiveClock()
    context=_context(clock,certificate_hash=cert_hash)
    if os.environ.get('PRC_ROLE_DIR'):
        from dataclasses import asdict
        from protocol.opening.coordinator_auth import build_authorization_context
        from protocol.opening.open_flow import make_init_deposit_notice
        role=Path(os.environ['PRC_ROLE_DIR'])
        opening=json.loads((role/'chain-opening.json').read_text())
        authorization=json.loads((role/'chain-authorization.json').read_text())
        manifest=json.loads(Path(os.environ['PRC_CHAIN_MANIFEST']).read_text())
        comms_key=json.loads((role/'client-comms-key.json').read_text())['private_key']
        tx=next(tx['tx_hash'] for tx in manifest['aztec_transactions'] if tx['label']=='init_and_deposit').removeprefix('0x')
        notice=make_init_deposit_notice(run_id=opening['run_id'],deal_id=opening['deal_id'],comms_private_key_hex=comms_key,
            channel_address=CHANNEL_ADDRESS,tx_hash=tx,deal_terms_commitment=authorization['deal_terms_commitment'])
        context=build_authorization_context(opening,authorization,notice,expected_run_id=opening['run_id'],
            expected_deal_id=opening['deal_id'],expected_cell_comms_pubkey=opening['sender_pubkey'],
            expected_client_comms_pubkey=authorization['sender_pubkey'],coordinator_certificate_pem=cert.read_text())
        (role/'init-deposit-notice.json').write_text(json.dumps(notice,sort_keys=True)+'\n')
        (role/'coordinator-auth-context.json').write_text(json.dumps(asdict(context),sort_keys=True)+'\n')
    initializer=RecordingInitializer(events)
    class ActualSessionTls(CoordinatorTlsServer):
        def create_session(self):
            self.session=CoordinatorSession(helper,receipt_store=self.receipt_store,channel_initializer=initializer,
                open_status_provider=self.open_status_provider,authorization_context_provider=StaticContextProvider(context),
                coordinator_certificate_der_sha256=cert_hash,wall_time=clock.wall_time,monotonic_time=clock.monotonic_time,
                prc_executor=executor)
            return self.session
    status_provider=FakeOpenStatusProvider()
    if os.environ.get('PRC_CHAIN_MANIFEST'):
        status_provider=CommandOpenStatusProvider([str(ROOT/'aztec/scripts/run_tsx_aztec_runtime.sh'),
            'apps/neutral/coordinator_open_status_provider.ts'],node_url=os.environ['AZTEC_NODE_URL'],
            wallet_alias='prc-lease-scope-observer',workdir=os.environ['AZTEC_TSX_WORKDIR'],timeout_seconds=300)
    listen_port=int(context.coordinator_tls_port) if os.environ.get('PRC_ROLE_DIR') else 0
    server=ActualSessionTls(('127.0.0.1',listen_port),ssl_context=build_tls_context(cert,key),tee_helper_path='/dev/null',tee_helper_command_prefix=None,
        receipt_store=ReceiptStore(WORK/'receipts'),pxe_queue=None,channel_initializer=initializer,open_status_provider=status_provider)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    policy=json.loads((WORK/'policy/policy.json').read_text());fingerprint=bytes.fromhex(policy['policy_fingerprint_sha256'])
    customer=ec.derive_private_key(int(AUTH_PRIVATE_KEY,16),ec.SECP256R1())
    agreement=lease.encode_agreement(job_id=bytes.fromhex(JOB_ID),customer_xy=publicxy(customer),policy_fingerprint=fingerprint,scope_mask=3)
    signed=agreement+lease.sign(agreement,customer)
    manifest=json.loads((ROOT/'integration/prc/dependencies.json').read_text())
    manifest['integration_trusted_setup']['ta_command_public_der_sha256']=hashbytes((WORK/'command.der').read_bytes()).hex()
    manifest['integration_trusted_setup']['controller_evidence_public_der_sha256']=hashbytes((WORK/'evidence.der').read_bytes()).hex()
    (WORK/'manifest.json').write_text(json.dumps(manifest))
    (WORK/'runtime.json').write_text('{"runtime_identity":{"synthetic":true}}\n')
    spec={'scene':SCENE,'manifest':str(WORK/'manifest.json'),'policy':str(WORK/'policy/policy.json'),
          'runtime_json':str(WORK/'runtime.json'),'scenario':'normal','operations':[0] if os.environ.get('PRC_GATE_DIR') else [0,1],
          'controller_seq_min':17,'controller_seq_max':100,'max_expiry_ns':2**63-1,'output':str(WORK/'client-archive')}
    (WORK/'spec.json').write_text(json.dumps(spec))
    try:
        with CoordinatorConnection('localhost',server.server_address[1],client_tls(str(cert))) as rejected:
            rejected._wfile.write(b'{"command":"prc_begin_run","scenario":"normal","request_counter":1}\n')
            rejected._wfile.flush()
            response=json.loads(rejected._rfile.readline())
            assert response['ok'] is False and 'authentication' in response['error']
            rejected.authenticate(context,AUTH_PRIVATE_KEY,requested_scopes=('job.begin','job.open'))
            rejected._wfile.write(b'{"command":"prc_begin_run","scenario":"normal","request_counter":1}\n')
            rejected._wfile.flush()
            response=json.loads(rejected._rfile.readline())
            assert response['ok'] is False and 'ungranted scope' in response['error']
        with CoordinatorConnection('localhost',server.server_address[1],client_tls(str(cert))) as conn:
            authenticated=conn.authenticate(context,AUTH_PRIVATE_KEY,requested_scopes=ALL_AUTH_SCOPES)
            assert conn._sock.version()=='TLSv1.3';events.append('TLS1.3 authenticated')
            returned_key=bytes.fromhex(conn.request({'command':'get_pubkey'})['pubkey'])
            assert _require_opening_receipt_key(opening_key_fixture,returned_key)==issuer_xy
            before_begin=list(events)
            # A valid P-256 substitute and a corrupted evidence envelope both
            # fail at the ordinary live actor's key boundary before any begin.
            for opening,claimed_key in (
                (opening_key_fixture,publicxy(ec.derive_private_key(99,ec.SECP256R1()))),
                ({'platform_attestation_evidence_hex':(evidence[:-1]+bytes([evidence[-1]^1])).hex()},returned_key),
            ):
                try:_require_opening_receipt_key(opening,claimed_key)
                except ValueError:pass
                else:raise AssertionError('substituted issuer or platform envelope accepted')
            assert events==before_begin and server.session.phase.value=='IDLE'
            response=conn.request({'command':'begin_job','message_type':'InitializationRequest','schema_version':'manufacturing_initialization_request/v1',
                'job_id':JOB_ID,'client_pubkey':publicxy(customer).hex(),'channel_address':CHANNEL_ADDRESS,
                'channel_instance_hex':CHANNEL_INSTANCE,'channel_decryption_key':CHANNEL_KEY,'prc_signed_agreement':signed.hex()})
            assert response['ok'],response
            receipt0=bytes.fromhex(response['receipt'])
            lease.verify_receipt0_for_prc(receipt0,agreement,signed[152:],job_id=bytes.fromhex(JOB_ID),customer_xy=publicxy(customer),
                policy_fingerprint=fingerprint,expected_scope_mask=3,receipt_issuer_xy=publicxy(ec.derive_private_key(73,ec.SECP256R1())))
            cosig=lease.sign(receipt0,customer)
            response=conn.request({'command':'confirm_state','client_cosig':cosig.hex()});assert response['ok'],response
            r0=ReceiptV2.from_hex((receipt0[:270]+cosig).hex())
            # Optional linked chain run: the external observer checks the real
            # channel; this coordinator still uses its labelled chain fixtures.
            gate_dir = Path(os.environ['PRC_GATE_DIR']) if os.environ.get('PRC_GATE_DIR') else None
            if gate_dir:
                fixture = {'job_id': JOB_ID, 'agreement_hex': agreement.hex(),
                    'agreement_signature_hex': signed[152:].hex(), 'receipt0_hex': r0.to_hex(),
                    'customer_private_scalar': int(AUTH_PRIVATE_KEY, 16), 'issuer_private_scalar': 73,
                    'policy_fingerprint': fingerprint.hex()}
                (gate_dir/'opening.json').write_text(json.dumps(fixture, indent=2)+'\n')
                deadline = time.monotonic() + int(os.environ.get('PRC_GATE_TIMEOUT', '3600'))
                while not (gate_dir/'OPEN_READY').is_file():
                    if time.monotonic() >= deadline: raise TimeoutError('chain OPEN marker not received')
                    time.sleep(0.5)
                ready = json.loads((gate_dir/'OPEN_READY').read_text())
                assert ready['receipt0_sha256'] == hashbytes(bytes.fromhex(r0.to_hex())).hex()
                events.append('external ordinary OPEN observer matched Receipt0')
            # Check existing OPEN gate on the authenticated connection before first work.
            blocked=conn.request({'command':'prc_begin_run','scenario':'normal'})
            assert blocked['ok'] is False and 'OPEN_CONFIRMED' in blocked['error']
            assert conn.request({'command':'confirm_open_onchain'})['ok'];events.append(
                'ordinary provider checked actual OPEN' if os.environ.get('PRC_CHAIN_MANIFEST') else 'normal-world OPEN fixture confirmed')
            client=ManufacturingClient(conn,client_sk=SigningKey.from_string(bytes.fromhex(AUTH_PRIVATE_KEY),curve=NIST256p))
            client.resume_from_receipt0(r0,jetson_pubkey=publicxy(ec.derive_private_key(73,ec.SECP256R1())),job_id=bytes.fromhex(JOB_ID))
            # Exercise withheld acceptance at the ordinary authenticated request
            # boundary, using a correctly signed B intent for receipt sequence 2.
            request = conn.request
            first_confirmation = True
            candidate_b = {}
            def gate_request(body, **kwargs):
                nonlocal first_confirmation
                if body.get('command') != 'confirm_state' or not first_confirmation:
                    return request(body, **kwargs)
                first_confirmation = False
                from runtime.prc.common import modules
                from copy import deepcopy
                protocol, _, fixture, scene, _, checker_module = modules()
                descriptor = protocol.strict_decode(bytes.fromhex(policy['descriptor_cbor_hex']),262144)
                response_a = json.loads((WORK/'client-archive/00/response.json').read_bytes())
                intent_a_bytes = (WORK/'client-archive/00/intent.bin').read_bytes()
                binding_a = protocol.strict_decode(bytes.fromhex(response_a['binding']),4096)
                authority = ec.derive_private_key(72,ec.SECP256R1())
                evidence_key = ec.derive_private_key(71,ec.SECP256R1())
                report = fixture.authenticated_evidence(bytes.fromhex(response_a['report']),evidence_key.public_key())
                # The controller evidence key signs the changed observations;
                # these are authentic negative vectors, not signature failures.
                deviated = deepcopy(report)
                deviated['samples'][len(deviated['samples'])//2][5][4] += 1000000
                incomplete = deepcopy(report)
                incomplete['samples'] = incomplete['samples'][:1]
                incomplete.update(sample_count=1,terminal_state='ABORTED',partial=True,reason='SENSOR')
                from pycose.algorithms import Es256
                from pycose.headers import Algorithm, KID
                from pycose.messages import Sign1Message
                from cryptography.exceptions import InvalidSignature
                def sign_report(value):
                    return Sign1Message(phdr={Algorithm: Es256, KID: protocol.key_id(evidence_key.public_key())},
                        uhdr={}, payload=protocol.encode(value), key=protocol.cose_private(evidence_key)).encode(tag=True)
                def verify_negative(candidate, expected_error):
                    before_count = len(client._receipts)
                    try:
                        client.prc_verify_and_confirm(candidate, agreement=signed,
                            signed_intent=intent_a_bytes, expected_policy=fingerprint,
                            expected_binding=binding_a, runtime=(WORK/'runtime.json').read_bytes(),
                            authority_key=authority.public_key(), evidence_key=evidence_key.public_key(),
                            checker=checker_module.SceneChecker(authority.public_key(),evidence_key.public_key(),checker_module.load_policy()),
                            protocol=protocol, fixture=fixture, scene_checker=checker_module,
                            program=scene.read_configuration()[1],
                            expected_static_sha256=hashbytes(descriptor['static_commands'][0]))
                    except (ValueError, RuntimeError, InvalidSignature) as exc:
                        assert expected_error in str(exc), (expected_error, str(exc))
                    else:
                        raise AssertionError('negative evidence obtained a customer co-signature')
                    assert len(client._receipts) == before_count
                from runtime.prc.verification import verify_leased_pair
                for variant, verdict in ((deviated, 'DEVIATED'), (incomplete, 'UNKNOWN')):
                    candidate = dict(response_a,report=sign_report(variant).hex())
                    if gate_dir:
                        (gate_dir/('negative-'+verdict.lower()+'-report.bin')).write_bytes(bytes.fromhex(candidate['report']))
                    assessment, _, _ = verify_leased_pair(agreement_raw=agreement,
                        signed_intent=intent_a_bytes, expected_job_id=bytes.fromhex(JOB_ID),
                        expected_origin=hashbytes(bytes.fromhex(r0.to_hex())),expected_customer_xy=publicxy(customer),
                        expected_policy=fingerprint,expected_receipt_sequence=1,expected_binding=binding_a,
                        runtime_json=(WORK/'runtime.json').read_bytes(),hello_raw=bytes.fromhex(response_a['hello']),
                        binding_raw=bytes.fromhex(response_a['binding']),command_raw=bytes.fromhex(response_a['command']),
                        report_raw=bytes.fromhex(candidate['report']),authority_key=authority.public_key(),
                        evidence_key=evidence_key.public_key(),checker=checker_module.SceneChecker(
                            authority.public_key(),evidence_key.public_key(),checker_module.load_policy()),
                        protocol=protocol,fixture=fixture,scene_checker=checker_module,program=scene.read_configuration()[1],
                        expected_static_sha256=hashbytes(descriptor['static_commands'][0]))
                    assert assessment['evidence_validation'] == 'VALID' and assessment['motion_verdict'] == verdict, assessment
                    verify_negative(candidate, 'not complete and conformant')
                for field in ('command','report'):
                    raw = bytearray.fromhex(response_a[field]); raw[-1] ^= 1
                    verify_negative(dict(response_a,**{field:bytes(raw).hex()}), '')
                verify_negative(dict(response_a,status='AUTHENTICATED_NON_EARNING_PENDING'), 'Incomplete')
                from tools.scene_objects import assess_objects
                profile = json.loads((Path(SCENE)/'scenes/manipulation/profile.json').read_bytes())
                objects = assess_objects([], 'R1', 'A', profile, checker_module.load_policy(), end_step=0, end_time_ns=0)
                assert objects['object_verdict'] == 'UNKNOWN' and objects['sensor_authenticated'] is False
                if gate_dir:
                    (gate_dir/'unsigned-object-observations.json').write_text('[]\n')
                    (gate_dir/'unsigned-object-assessment.json').write_text(json.dumps(objects,indent=2)+'\n')
                events.append('independent client rejects signed DEVIATED/incomplete and altered command/report')
                events.append('unsigned missing object observations: UNKNOWN, not authenticated')
                intent_a = lease.parse_intent((WORK/'client-archive/00/intent.bin').read_bytes()[:338])
                nonce = intent_a['run_nonce']
                runtime = (WORK/'runtime.json').read_bytes()
                binding_b = dict(descriptor['static_bindings'][0][1], run_id='normal-'+nonce.hex(),
                                 runtime_metadata_sha256=hashbytes(runtime).hex())
                raw_b = protocol.encode(binding_b)
                origin = hashbytes(bytes.fromhex(r0.to_hex()))
                intent_b = lease.encode_intent(job_id=bytes.fromhex(JOB_ID),receipt0_hash=origin,
                    customer_xy=publicxy(customer),policy_fingerprint=fingerprint,agreement_hash=hashbytes(agreement),
                    receipt_sequence=2,operation_id=lease.derive_operation_id(bytes.fromhex(JOB_ID),origin,2),
                    run_nonce=nonce,scenario=0,operation_index=1,static_command_sha256=hashbytes(descriptor['static_commands'][1]),
                    binding_sha256=hashbytes(raw_b),controller_seq_min=17,controller_seq_max=100,max_expiry_ns=2**63-1)
                signed_b = intent_b + lease.sign(intent_b, customer)
                candidate_b.update(intent=signed_b,binding=raw_b,runtime=runtime)
                lease.verify(intent_b, signed_b[338:], publicxy(customer))
                before = lib.lease_test_command_sign_count()
                blocked_b = request({'command':'prc_dispatch','signed_intent':signed_b.hex(),
                    'binding':raw_b.hex(),'runtime':runtime.hex(),'operation_index':1})
                assert not blocked_b['ok'] and 'pending' in blocked_b['error'], blocked_b
                assert lib.lease_test_command_sign_count() == before
                events.append('A withheld: valid B blocked before signing')
                accepted = request(body, **kwargs)
                assert accepted['ok'], accepted
                confirmed_state = helper.get_state()
                replay = request(body, **kwargs)
                assert replay['ok'], replay
                assert helper.get_state() == confirmed_state
                assert lib.lease_test_command_sign_count() == before
                events.append('same A signature retried; no second advancement')
                if gate_dir:
                    pending = ReceiptV2.from_hex(json.loads((WORK/'client-archive/00/response.json').read_bytes())['receipt'])
                    pending.client_cosig = bytes.fromhex(body['client_cosig'])
                    issuer, xy = publicxy(ec.derive_private_key(73,ec.SECP256R1())), publicxy(customer)
                    capture = {'jetson_pubkey_x':issuer[:32].hex(),'jetson_pubkey_y':issuer[32:].hex(),
                        'client_pubkey_x':xy[:32].hex(),'client_pubkey_y':xy[32:].hex(),
                        'receipts':[{'sequence':0,'receipt_hex':r0.to_hex()},
                                    {'sequence':1,'receipt_hex':pending.to_hex()}]}
                    response = json.loads((WORK/'client-archive/00/response.json').read_bytes())
                    for name in ('command','report','hello','binding'):
                        (gate_dir/(name+'.bin')).write_bytes(bytes.fromhex(response[name]))
                    (gate_dir/'intent.bin').write_bytes((WORK/'client-archive/00/intent.bin').read_bytes())
                    (gate_dir/'runtime.json').write_bytes(runtime)
                    (gate_dir/'capture.json').write_text(json.dumps(capture,indent=2)+'\n')
                return accepted
            conn.request = gate_request
            run_prc_work(client,spec_path=WORK/'spec.json',signed_agreement=signed,customer_private_key_hex=AUTH_PRIVATE_KEY)
            if gate_dir:
                assert client._sequence==2 and len(client.receipts)==2
                response_b=client.prc_dispatch(candidate_b['intent'],candidate_b['binding'],candidate_b['runtime'],1,request_timeout_seconds=240)
                command=__import__('runtime.prc.common',fromlist=['modules']).modules()[0].verify_sign1(bytes.fromhex(response_b['command']),ec.derive_private_key(72,ec.SECP256R1()).public_key())
                assert command['sequence']==18 and response_b['receipt']
                abort_requests=[]
                append=server.receipt_store.append
                fail_append=True
                def fail_once(job,record):
                    nonlocal fail_append
                    if record.get('event')=='prc_abort_pending_close' and fail_append:
                        fail_append=False
                        raise OSError('injected receipt-store interruption')
                    return append(job,record)
                server.receipt_store.append=fail_once
                def lose_abort_reply(body,**kwargs):
                    response=request(body,**kwargs)
                    if body.get('command')=='abort_pending_prc_receipt':
                        abort_requests.append(body)
                        if len(abort_requests)==2: raise TimeoutError('lost committed abort reply')
                    return response
                conn.request=lose_abort_reply
                try: client.abort_pending_prc(evidence_rejected=True)
                except RuntimeError: pass
                else: raise AssertionError('receipt-store interruption not simulated')
                assert server.session.phase.value=='JOB_ACTIVE'
                try: client.abort_pending_prc(evidence_rejected=True)
                except TimeoutError: pass
                else: raise AssertionError('lost abort reply not simulated')
                terminal=client.abort_pending_prc(evidence_rejected=True)
                assert abort_requests[0]==abort_requests[1]==abort_requests[2] and terminal.sequence==2
                assert terminal.prev_hash==hashbytes(bytes.fromhex(client.receipts[1].to_hex()))
                log=WORK/'receipts'/f'{JOB_ID}.jsonl'
                rows=[json.loads(line) for line in log.read_text().splitlines()]
                confirmed=[row for row in rows if row['event']=='prc_receipt_confirmed']
                assert len(confirmed)==2 and confirmed[0]['receipt']==confirmed[1]['receipt']==client.receipts[1].to_hex()
                assert len([row for row in rows if row['event']=='prc_abort_pending_close'])==1
                (gate_dir/'provider-receipts.jsonl').write_bytes(log.read_bytes())
                for name in ('command','report','hello','binding','receipt','ta_result'):
                    (gate_dir/('b-'+name+'.bin')).write_bytes(bytes.fromhex(response_b[name]))
                (gate_dir/'b-intent.bin').write_bytes(candidate_b['intent'])
                (gate_dir/'abort-authorization.bin').write_bytes(bytes.fromhex(abort_requests[0]['abort_authorization_v1']))
                events.append('B admitted; identical abort authorization recovered lost reply')
                assert server.session.phase.value=='IDLE'
            else:
                assert client._sequence==3 and len(client.receipts)==3
                for index in [0,1]:
                    response=json.loads((WORK/f'client-archive/{index:02}/response.json').read_bytes())
                    command=__import__('runtime.prc.common',fromlist=['modules']).modules()[0].verify_sign1(bytes.fromhex(response['command']),ec.derive_private_key(72,ec.SECP256R1()).public_key())
                    assert command['sequence']==17+index
                assert server.session.phase.value=='JOB_ACTIVE'
            before_signs=lib.lease_test_command_sign_count()
            # Real handler replay/expiry checks must run before any secure call.
            conn._wfile.write(json.dumps({'command':'prc_begin_run','scenario':'normal','request_counter':1}).encode()+b'\n')
            conn._wfile.flush()
            replay=json.loads(conn._rfile.readline())
            assert replay['ok'] is False and 'counter mismatch' in replay['error']
            clock.advance(901)
            expired=conn.request({'command':'prc_begin_run','scenario':'normal'})
            assert expired['ok'] is False and 'expired' in expired['error']
            assert lib.lease_test_command_sign_count()==before_signs
            print('PASS TLS1.3/authenticated counters + initializer fixture + actual TA Receipt0 + OPEN + independent verification; ' +
                  ('A confirmed, B admitted and aborted' if gate_dir else 'A/B confirmed') + '; controller seq 17/18')
            print(json.dumps({'events':events,'receipts':len(client.receipts),'next_receipt_sequence':client._sequence,'controller_sequences':[17,18],
                'boundaries':['host GP emulator','synthetic controller target backend','fixture chain initializer',
                              'signed opening context' if os.environ.get('PRC_ROLE_DIR') else 'fixture authorization context',
                              'ordinary chain OPEN provider' if os.environ.get('PRC_CHAIN_MANIFEST') else 'fixture chain OPEN',
                              'no OP-TEE or physical ROS']},indent=2))
    finally:
        server.shutdown();server.server_close();thread.join(timeout=2)


if __name__ == "__main__":
    main()

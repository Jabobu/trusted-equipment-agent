"""Host-only signed scene vectors through the customer negative actor.

The scene checker, lease/signature verifier and recorder are real. The authority,
controller, protected pending service and abort endpoint below are isolated test
fakes; they do not establish live TEE or transport behavior.
"""
import hashlib
import json
import os
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from ecdsa import NIST256p, SigningKey
from ecdsa.util import sigencode_string, sigdecode_string
from dataclasses import replace

from protocol.prc.lease import derive_execution_id, encode_agreement, sign
from runtime.client import prc_work
from runtime.client.coordinator_client import ManufacturingClient
from protocol.abort.pending_abort import Q9AbortPendingAuthorizationV1, Q9AbortPendingAckV1
from protocol.receipts.client_protocol import ReceiptV2, normalize_low_s, receipt_v2_full_hash, receipt_v2_signable_hash
from runtime.client.prc_fault_capture import PrcFaultRecorder
from runtime.prc.common import digest, modules, pinned_scene
from runtime.prc.lease_policy import build_lease_descriptor
from runtime.prc.lease_policy import command_template


@pytest.fixture(scope='module')
def scene_setup():
    scene_path = os.environ['PRC_SCENE_DIR']
    manifest = Path(__file__).resolve().parents[2] / 'integration/prc/dependencies.json'
    pinned_scene(scene_path, manifest)
    protocol, limits, fixture, scene, records, checker = modules()
    authority = ec.derive_private_key(72, ec.SECP256R1())
    evidence = ec.derive_private_key(71, ec.SECP256R1())
    pub = lambda k: k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    descriptor, _ = build_lease_descriptor(protocol, fixture, scene, records, pub(evidence), pub(authority))
    fingerprint = digest(protocol.encode(descriptor))
    _, program = scene.read_configuration()
    return scene_path, manifest, protocol, limits, fixture, scene, checker, authority, evidence, descriptor, fingerprint, program


@pytest.mark.parametrize('scenario,variant,should_abort', [
    ('incomplete', 'genuine', True),
    ('missed_grasp', 'genuine', True),
    ('incomplete', 'tamper', False),
    ('incomplete', 'status', False),
    ('missed_grasp', 'conformant', False),
    ('incomplete', 'pending_command', False),
    ('incomplete', 'pending_report', False),
    ('missed_grasp', 'pending_proposal', False),
    ('incomplete', 'capture_failure', False),
    ('incomplete', 'bad_ack', False),
])
def test_signed_negative_flow(scene_setup, tmp_path, monkeypatch, scenario, variant, should_abort):
    (scene_path, manifest, protocol, limits, fixture, scene, checker, authority, evidence,
     descriptor, fingerprint, program) = scene_setup
    monkeypatch.setattr(prc_work, 'pinned_scene', lambda *a: (Path(scene_path), {}))
    monkeypatch.setattr(prc_work, 'trusted_identity_pins', lambda *a: {})
    monkeypatch.setattr(prc_work, 'require_lease_policy', lambda *a: ({'descriptor': descriptor}, fingerprint))
    runtime = tmp_path / 'runtime.json'; runtime.write_text('{"runtime_identity": {}}')
    output = tmp_path / 'run'
    spec = tmp_path / 'spec.json'; spec.write_text(json.dumps({
        'scene': scene_path, 'manifest': str(manifest), 'policy': 'test-only', 'runtime_json': str(runtime),
        'scenario': scenario, 'operations': [0], 'controller_seq_min': 1, 'controller_seq_max': 2,
        'max_expiry_ns': 100_000_000_000, 'output': str(output)}))
    customer = ec.derive_private_key(1, ec.SECP256R1())
    xy = customer.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]
    agreement = encode_agreement(job_id=b'j'*32, customer_xy=xy, policy_fingerprint=bytes.fromhex(fingerprint), scope_mask=3)
    signed_agreement = agreement + sign(agreement, customer)
    receipt0 = ReceiptV2(job_id=b'j'*32, sequence=0, prev_hash=bytes(32), command_digest=b'd'*32,
        policy_verdict=0, sensor_digest=bytes(32), post_fk_ok=False, timestamp_ms=0,
        origin_hash=bytes(32), jetson_sig=bytes(64), client_cosig=bytes(64))
    origin = receipt_v2_full_hash(receipt0)
    device_sk = SigningKey.from_secret_exponent(73,curve=NIST256p)
    class FakeService:
        def __init__(self): self.calls=[]; self.pending=None
        def request(self, payload, **kw):
            name = payload['command']; self.calls.append(name)
            if name == 'prc_dispatch':
                intent=bytes.fromhex(payload['signed_intent']); binding=bytes.fromhex(payload['binding'])
                hello={'version':1, 'type':'HELLO', 'profile':protocol.PROFILE,
                       'robot_id':limits.ROBOT_ID, 'controller_id':limits.CONTROLLER_ID,
                       'config_digest':limits.CONFIG_DIGEST, 'boot_id':b'b'*32, 'challenge':b'c'*32,
                       'sequence_floor':0, 'expires_ns':100_000_000_000,
                       'evidence_key_id':protocol.key_id(evidence.public_key())}
                command=command_template(program, 0, hello, fixture, scene)
                command['authorization_context_digest']=hashlib.sha256(binding).digest()
                command['execution_id']=derive_execution_id(intent[:338])
                command_raw=fixture.sign_command(command, authority)
                rows=[]
                expected_count=1+len(command['trajectory'])+command['hold_steps']
                if scenario == 'incomplete': assert expected_count > 121
                for i in range(121 if scenario == 'incomplete' else expected_count):
                    pos=(list(command['initial_positions']) if i == 0 else
                         list(command['trajectory'][min(i-1,len(command['trajectory'])-1)]) +
                         [command['trajectory'][min(i-1,len(command['trajectory'])-1)][6]])
                    if scenario != 'incomplete' and variant != 'conformant': pos[0] += 100_000
                    rows.append([i,i,i,round(i*1_000_000_000/120),i*8_333_333,pos,[True]*8])
                report={name:command[name] for name in fixture._CONTEXT_FIELDS}
                report.update(version=1,type='EVIDENCE',evidence_key_id=protocol.key_id(evidence.public_key()),
                    command_digest=hashlib.sha256(command_raw).digest(),samples=rows,sample_count=len(rows),
                    expected_sample_count=1+len(command['trajectory'])+command['hold_steps'],
                    terminal_state='ABORTED' if scenario == 'incomplete' else 'COMPLETE',
                    partial=scenario == 'incomplete',reason='SENSOR' if scenario == 'incomplete' else 'NONE')
                from pycose.algorithms import Es256
                from pycose.headers import Algorithm, KID
                from pycose.messages import Sign1Message
                report_raw = Sign1Message(phdr={Algorithm: Es256, KID: protocol.key_id(evidence.public_key())},
                    uhdr={}, payload=protocol.encode(report), key=fixture.cose_private(evidence)).encode(tag=True)
                if variant == 'tamper': report_raw=report_raw[:-1]+bytes([report_raw[-1]^1])
                receipt=b'' if scenario == 'incomplete' else ReceiptV2(
                    job_id=b'j'*32,sequence=1,prev_hash=b'p'*32,command_digest=hashlib.sha256(command_raw).digest(),
                    policy_verdict=1,sensor_digest=hashlib.sha256(report_raw).digest(),post_fk_ok=False,
                    timestamp_ms=0,origin_hash=origin,jetson_sig=bytes(64),client_cosig=bytes(64)).to_bytes()
                self.pending={'job_id':(b'j'*32).hex(), 'origin_hash':origin.hex(),
                              'previous_confirmed_receipt_hash':origin.hex(), 'sequence':1,
                              'command_digest':hashlib.sha256(command_raw).hexdigest(),
                              'report_digest':hashlib.sha256(report_raw).hexdigest(),
                              'pending_receipt_hash':hashlib.sha256(receipt).hexdigest() if receipt else bytes(32).hex()}
                if variant.startswith('pending_'):
                    key={'pending_command':'command_digest','pending_report':'report_digest',
                         'pending_proposal':'pending_receipt_hash'}[variant]; self.pending[key]='11'*32
                return {'ok':True,'status':('AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE' if scenario != 'incomplete' or variant == 'status' else 'AUTHENTICATED_NON_EARNING_PENDING'),
                        'hello':protocol.encode(hello).hex(), 'binding':binding.hex(), 'command':command_raw.hex(),
                        'report':report_raw.hex(), 'receipt':receipt.hex()}
            if name == 'get_prc_pending': return {'ok':True,'pending':self.pending}
            if name == 'abort_pending_prc_receipt':
                auth=Q9AbortPendingAuthorizationV1.from_bytes(bytes.fromhex(payload['abort_authorization_v1']))
                assert client._vk.verify_digest(auth.client_signature,auth.prehash(),sigdecode=sigdecode_string)
                assert auth.job_id==b'j'*32 and auth.origin_hash==origin and auth.pending_sequence==1
                assert auth.previous_confirmed_receipt_hash==origin
                assert auth.pending_command_digest.hex()==self.pending['command_digest']
                assert auth.pending_sensor_digest.hex()==self.pending['report_digest']
                assert auth.pending_receipt_hash.hex()==self.pending['pending_receipt_hash']
                terminal=ReceiptV2(job_id=b'j'*32,sequence=1,prev_hash=origin,command_digest=bytes(32),
                    policy_verdict=0,sensor_digest=bytes(32),post_fk_ok=False,timestamp_ms=1,
                    origin_hash=origin,jetson_sig=bytes(64),client_cosig=bytes(64))
                terminal.jetson_sig=normalize_low_s(device_sk.sign_digest(receipt_v2_signable_hash(terminal),sigencode=sigencode_string))
                ack=Q9AbortPendingAckV1(job_id=auth.job_id,origin_hash=origin,abandoned_sequence=1,
                    reason_code=auth.reason_code,pending_receipt_hash=auth.pending_receipt_hash,
                    terminal_receipt_hash=receipt_v2_full_hash(terminal),previous_confirmed_receipt_hash=origin,
                    abort_authorization_hash=auth.hash(),verifier_diagnostic_hash=auth.verifier_diagnostic_hash,
                    elapsed_ms_since_job_start=1,ta_signature=bytes(64))
                ack=replace(ack,ta_signature=normalize_low_s(device_sk.sign_digest(ack.prehash(),sigencode=sigencode_string)))
                ack_raw=ack.to_bytes()
                if variant == 'bad_ack': ack_raw=ack_raw[:-1]+bytes([ack_raw[-1]^1])
                return {'ok':True,'terminal_receipt':terminal.to_hex(),'q9_abort_ack_v1':ack_raw.hex()}
            raise AssertionError(name)
    service=FakeService(); recorder=PrcFaultRecorder(service, output)
    if variant == 'capture_failure':
        original=recorder.save
        def fail(name,data):
            if name == 'prc_dispatch.response.json': raise OSError('simulated persistence failure')
            return original(name,data)
        monkeypatch.setattr(recorder,'save',fail)
    client=ManufacturingClient(recorder, client_sk=SigningKey.from_secret_exponent(1,curve=NIST256p))
    client._job_id=b'j'*32; client._sequence=1; client._receipts=[receipt0]
    client._jetson_pubkey=device_sk.get_verifying_key().to_string()
    client.prc_begin_run=lambda scenario: b'n'*16
    client.prc_verify_and_confirm=lambda *a,**kw: (_ for _ in ()).throw(AssertionError('must not co-sign'))
    def run(): return prc_work.run_prc_work(client,spec_path=spec,signed_agreement=signed_agreement,
                          customer_private_key_hex='01'.zfill(64), fault_mode=('incomplete' if scenario=='incomplete' else 'deviated'), fault_recorder=recorder)
    if should_abort:
        assert run() is True
        assert service.calls == ['prc_dispatch','get_prc_pending','abort_pending_prc_receipt']
        assert (output/'non-earning-evidence/terminal-receipt.bin').read_bytes() == client._receipts[-1].to_bytes()
        assert client._job_done and client._job_id is None and len(client._receipts)==2
        assessment=json.loads((output/'non-earning-evidence/independent-assessment.json').read_bytes())
        assert assessment['result']['motion_verdict'] == ('UNKNOWN' if scenario == 'incomplete' else 'DEVIATED')
        if scenario == 'incomplete':
            assert assessment['result']['coverage']['reported_captured_samples'] == 121
    else:
        expected = (InvalidSignature if variant == 'tamper' else OSError if variant == 'capture_failure' else RuntimeError)
        with pytest.raises(expected) as error: run()
        if variant.startswith('pending_'):
            assert 'pending state does not match' in str(error.value)
        if variant in ('status', 'conformant'):
            assert 'does not match the requested fault' in str(error.value)
        if variant == 'capture_failure':
            assert recorder.last_dispatch_response is None
        if variant == 'bad_ack':
            assert service.calls.count('abort_pending_prc_receipt') == 1
            assert not client._job_done and len(client._receipts)==1
            assert (output/'non-earning-evidence/abort-acknowledgement.bin').exists()
        else:
            assert 'abort_pending_prc_receipt' not in service.calls
        assert service.calls.count('prc_dispatch') == 1


@pytest.mark.skipif(not os.environ.get('PRC_SCENE_DIR'),
                    reason='PRC_SCENE_DIR must identify the separately pinned published scene')
def test_retrieved_payload_passes_the_real_customer_verifier(scene_setup, tmp_path, monkeypatch):
    from protocol.setup.signing import private_key_to_public_key_hex
    from protocol.prc.lease import SCENARIOS, parse_intent
    from protocol.receipts.client_protocol import verify_client_cosig_v2
    from runtime.cell.coordinator import test_auth_session as auth_fixture
    from runtime.cell.coordinator.server import CachedOpenConfirmation, CoordinatorRuntimeLease, SessionPhase
    from runtime.cell.coordinator.test_auth_session import Clock, _authenticate, _context, _session

    fixture_dir = Path(__file__).resolve().parents[2] / 'integration/prc-receipt-settlement/abort-replay'
    opening = json.loads((fixture_dir / 'opening.json').read_text())
    capture = json.loads((fixture_dir / 'capture.json').read_text())
    signed_intent = (fixture_dir / 'b-intent.bin').read_bytes()
    runtime = (fixture_dir / 'runtime.json').read_bytes()
    payload = {name: (fixture_dir / ('b-' + name + '.bin')).read_bytes().hex()
               for name in ('hello', 'binding', 'command', 'report', 'ta_result', 'receipt')}
    payload['status'] = 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE'

    (_, _, protocol, _, fixture, _, checker_module, authority, evidence,
     descriptor, fingerprint, program) = scene_setup
    assert fingerprint == opening['policy_fingerprint']
    intent = parse_intent(signed_intent[:338])
    scenario, index = SCENARIOS[intent['scenario']], intent['operation_index']
    binding = dict(descriptor['static_bindings'][intent['scenario']][index],
                   run_id=scenario + '-' + intent['run_nonce'].hex(),
                   runtime_metadata_sha256=hashlib.sha256(runtime).hexdigest())
    checker = checker_module.SceneChecker(authority.public_key(), evidence.public_key(), checker_module.load_policy())

    private_key = format(74, '064x')
    monkeypatch.setattr(auth_fixture, 'JOB_ID', opening['job_id'])
    monkeypatch.setattr(auth_fixture, 'AUTH_PUBLIC_KEY', private_key_to_public_key_hex(private_key))
    clock, lease = Clock(), CoordinatorRuntimeLease()
    context = _context(clock)
    first = _session(tmp_path / 'first', clock=clock, context=context, runtime_lease=lease)
    _, _, auth = _authenticate(first, context, private_key=private_key)
    lease.acquire(first._lease_owner, opening['job_id'])
    receipt0, receipt_a = (ReceiptV2.from_hex(row['receipt_hex']) for row in capture['receipts'])
    first.job_id_hex, first.client_pubkey_hex = opening['job_id'], context.client_authorization_pubkey
    first.receipt0_hex, first.receipt0_hash_hex = receipt0.to_hex(), receipt_v2_full_hash(receipt0).hex()
    first.channel_address, first.receipt0_confirmed = context.channel_address, True
    first._prc_job, first.phase = True, SessionPhase.JOB_ACTIVE
    first._open_confirmation = CachedOpenConfirmation(job_id_hex=opening['job_id'],
        channel_address=context.channel_address, receipt0_hash_hex=first.receipt0_hash_hex,
        latest_receipt_hash_hex=first.receipt0_hash_hex, detail='fixture', source_command='fixture',
        confirmed_at='2026-11-11T00:00:00Z')
    first._receipt_store.append(opening['job_id'], {'event': 'prc_receipt_confirmed', 'receipt': receipt_a.to_hex()})

    class FixtureTA:
        current = payload['receipt']
        def get_state(self): return self.current
        def pending(self): return {'job_id': opening['job_id'], 'origin_hash': first.receipt0_hash_hex}
        def confirm_state(self, signature):
            receipt = ReceiptV2.from_hex(self.current)
            receipt.client_cosig = bytes.fromhex(signature)
            assert verify_client_cosig_v2(receipt, bytes.fromhex(context.client_authorization_pubkey))
            self.current = receipt.to_hex()
    class FixtureExecutor:
        dispatches = 0
        def __init__(self, helper): self.helper = helper
        def dispatch(self, intent_bytes, binding_bytes, runtime_bytes, operation_index):
            self.dispatches += 1
            assert (intent_bytes, binding_bytes, runtime_bytes, operation_index) == (
                signed_intent, bytes.fromhex(payload['binding']), runtime, index)
            return dict(payload)
    helper = FixtureTA()
    executor = FixtureExecutor(helper)
    first._tee_helper, first._prc_executor = helper, executor
    original = first.handle_request({'command': 'prc_dispatch', 'request_counter': auth['next_request_counter'],
        'signed_intent': signed_intent.hex(), 'binding': payload['binding'],
        'runtime': runtime.hex(), 'operation_index': index})
    second = _session(tmp_path / 'second', clock=clock, context=context, runtime_lease=lease, challenge_byte=0x43)
    second._tee_helper, second._prc_executor, second._receipt_store = helper, executor, first._receipt_store
    _, _, auth = _authenticate(second, context, private_key=private_key)
    retrieved = second.handle_request({'command': 'get_prc_result', 'request_counter': auth['next_request_counter'],
                                       'execution_id': derive_execution_id(signed_intent[:338]).hex()})
    assert {name: retrieved[name] for name in payload} == {name: original[name] for name in payload}

    class LocalConnection:
        counter = auth['next_request_counter'] + 1
        def request(self, request, **_kwargs):
            counter = self.counter
            self.counter += 1
            return second.handle_request(dict(request, request_counter=counter))
    client = ManufacturingClient(LocalConnection(), client_sk=SigningKey.from_secret_exponent(74, curve=NIST256p))
    client._job_id, client._sequence = bytes.fromhex(opening['job_id']), 2
    client._receipts = [receipt0, receipt_a]
    client._jetson_pubkey = bytes.fromhex(capture['jetson_pubkey_x'] + capture['jetson_pubkey_y'])
    agreement = bytes.fromhex(opening['agreement_hex'] + opening['agreement_signature_hex'])
    receipt = client.prc_verify_and_confirm(retrieved, agreement=agreement, signed_intent=signed_intent,
        expected_policy=bytes.fromhex(opening['policy_fingerprint']), expected_binding=binding, runtime=runtime,
        authority_key=authority.public_key(), evidence_key=evidence.public_key(), checker=checker,
        protocol=protocol, fixture=fixture, scene_checker=checker_module, program=program,
        expected_static_sha256=hashlib.sha256(descriptor['static_commands'][index]).digest())
    assert receipt.sequence == 2 and receipt.client_cosig != bytes(64)
    assert executor.dispatches == 1

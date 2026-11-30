"""A lost work response is recovered and verified without redispatching work."""
import hashlib
import json
from argparse import Namespace
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from runtime.client.customer.session import JournalledConnection
from runtime.client.customer.store import CustomerStore
from runtime.client.customer import live_session as live


def test_retained_operation_reenters_verifier_with_original_signed_bytes(tmp_path, monkeypatch):
    from protocol.prc.lease import encode_agreement, sign
    from protocol.setup.signing import private_key_to_public_key_hex
    import runtime.prc.common as common
    import runtime.cell.coordinator.prc_lease as lease_policy

    key = ec.derive_private_key(1, ec.SECP256R1())
    public = key.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    customer = bytes.fromhex(private_key_to_public_key_hex('01'.zfill(64)))
    job, origin, fingerprint = b'j' * 32, b'o' * 32, b'p' * 32
    agreement = encode_agreement(job_id=job, customer_xy=customer,
                                  policy_fingerprint=fingerprint, scope_mask=1)
    signed_agreement = agreement + sign(agreement, key)
    runtime = tmp_path / 'runtime.json'
    runtime.write_text('{"runtime_identity":{}}')
    output = tmp_path / 'work'
    spec_path = tmp_path / 'spec.json'
    spec_path.write_text(json.dumps(dict(scene='scene', manifest='manifest', policy='policy',
        runtime_json=str(runtime), scenario='normal', operations=[0], controller_seq_min=1,
        controller_seq_max=100, max_expiry_ns=1000, output=str(output))))
    descriptor = dict(ta_command_public_der=public, controller_evidence_public_der=public,
        static_bindings=[[{'cell': 'fixture'}]], static_commands=[b'command'])
    monkeypatch.setattr(common, 'pinned_scene', lambda *a: (tmp_path, None))
    monkeypatch.setattr(common, 'trusted_identity_pins', lambda *a: {})
    protocol = SimpleNamespace(encode=lambda v: json.dumps(v, sort_keys=True).encode())
    checker = SimpleNamespace(SceneChecker=lambda *a: object(), load_policy=lambda: {})
    scene = SimpleNamespace(read_configuration=lambda: ({}, {}))
    monkeypatch.setattr(common, 'modules', lambda: (protocol, None, object(), scene, None, checker))
    monkeypatch.setattr(lease_policy, 'require_lease_policy', lambda *a: ({'descriptor': descriptor}, fingerprint.hex()))

    calls, verified = [], []
    retained = {'ok': True, 'status': 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE', 'report': 'retained'}

    class Coordinator:
        def request(self, payload, **kwargs):
            calls.append(payload['command'])
            if payload['command'] == 'prc_begin_run':
                return {'ok': True, 'nonce': 'ab' * 16}
            if payload['command'] == 'prc_dispatch':
                raise ConnectionError('lost after execution')
            if payload['command'] == 'get_state':
                return {'ok': True, 'state': 'JOB_ACTIVE', 'job_id': job.hex(),
                        'open_confirmed': True, 'operation_in_flight': None, 'blocked': False,
                        'blocked_reason': None}
            if payload['command'] == 'get_prc_result':
                return retained
            pytest.fail('unexpected coordinator command')

    class Client:
        _job_id, _sequence = job, 1
        def __init__(self, conn):
            self.conn = conn
        def _receipt0_hash(self):
            return origin
        def prc_begin_run(self, scenario):
            return bytes.fromhex(self.conn.request({'command': 'prc_begin_run', 'scenario': scenario})['nonce'])
        def prc_dispatch(self, signed_intent, binding, runtime, index, **kwargs):
            return self.conn.request({'command': 'prc_dispatch', 'signed_intent': signed_intent.hex(),
                'binding': binding.hex(), 'runtime': runtime.hex(), 'operation_index': index})
        def prc_verify_and_confirm(self, response, **kwargs):
            # This boundary is the existing verifier, with original input bytes,
            # rather than an acknowledgement inferred from the retained status.
            assert response == retained
            assert kwargs['signed_intent'] == (output / '00/intent.bin').read_bytes()
            verified.append(hashlib.sha256(kwargs['signed_intent']).hexdigest())
            return SimpleNamespace(to_hex=lambda: 'aa')

    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease(job.hex(), 'run')
        first = Client(JournalledConnection(Coordinator(), store, job.hex()))
        with pytest.raises(ConnectionError, match='lost after execution'):
            live._resume_prc_work(first, spec_path=str(spec_path), signed_agreement=signed_agreement,
                                   customer_private_key_hex='01'.zfill(64))
        original = (output / '00/intent.bin').read_bytes()
        resumed = JournalledConnection(Coordinator(), store, job.hex(), resume=True)
        resumed.recover()
        live._resume_prc_work(Client(resumed), spec_path=str(spec_path), signed_agreement=signed_agreement,
                             customer_private_key_hex='01'.zfill(64))
        assert calls.count('prc_dispatch') == 1
        assert calls.count('get_prc_result') == 1
        assert verified == [hashlib.sha256(original).hexdigest()]


def test_session_owns_initial_open_chain_read(tmp_path, monkeypatch):
    from runtime.client.customer import lifecycle
    lease = 'aa' * 32
    config = tmp_path / 'config.json'
    config.write_text(json.dumps({'repository': str(tmp_path), 'role_root': str(tmp_path), 'customer_account': {'alias': 'customer', 'address': 'bb'}}))
    args = Namespace(customer_actor_config=str(config), open_confirmed_file=None,
        open_accepted_out=str(tmp_path / 'notice.json'), manifest=str(tmp_path / 'manifest.json'),
        out=str(tmp_path / 'Receipt0.json'), expected_cell_comms_pubkey='cc' * 64)
    called = []

    def actor(store, command, deal_id, run_id, invocation, *, acquire_lock):
        assert command == 'run' and deal_id == lease and not acquire_lock
        spec = invocation['spec']
        assert spec['actor'] == 'apps/client/distributed_client_confirm_open.ts'
        assert spec['transactions'] == 0
        argv = spec['args']
        path = argv[argv.index('--out') + 1]
        with open(path, 'w') as handle:
            json.dump({'status': 'OPEN_CONFIRMED'}, handle)
        called.append(spec)
        return {'status': 'done'}

    monkeypatch.setattr(lifecycle, 'actor_stage', actor)
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease(lease, 'run')
        live._perform_customer_open_check(store, args, {'run_id': 'run'}, lease)
    assert len(called) == 1
    assert json.loads(open(args.open_confirmed_file).read())['status'] == 'OPEN_CONFIRMED'

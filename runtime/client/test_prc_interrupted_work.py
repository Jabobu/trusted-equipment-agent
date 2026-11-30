"""Lab interruption modes exercise the real work loop with isolated fakes."""
import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from runtime.client import prc_work


@pytest.fixture
def work(tmp_path, monkeypatch):
    public = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    descriptor = {'ta_command_public_der': public, 'controller_evidence_public_der': public,
                  'static_bindings': [[{}, {}] for _ in prc_work.SCENARIOS],
                  'static_commands': [b'a', b'b']}
    monkeypatch.setattr(prc_work, 'pinned_scene', lambda *args: (tmp_path, {}))
    monkeypatch.setattr(prc_work, 'trusted_identity_pins', lambda *args: {})
    monkeypatch.setattr(prc_work, 'require_lease_policy', lambda *args: ({'descriptor': descriptor}, 'ab' * 32))
    protocol = SimpleNamespace(encode=lambda value: json.dumps(value, sort_keys=True).encode())
    scene = SimpleNamespace(read_configuration=lambda: (None, {}))
    checker = SimpleNamespace(SceneChecker=lambda *args: object(), load_policy=lambda: {})
    monkeypatch.setattr(prc_work, 'modules', lambda: (protocol, None, None, scene, None, checker))
    runtime = tmp_path / 'runtime.json'
    runtime.write_text('{"runtime_identity": {}}')
    output = tmp_path / 'output'
    spec = tmp_path / 'spec.json'
    spec.write_text(json.dumps(dict(scene='scene', manifest='manifest', policy='policy',
        runtime_json=str(runtime), scenario='normal', operations=[0, 1], controller_seq_min=1,
        controller_seq_max=2, max_expiry_ns=100, output=str(output))))
    agreement = bytearray(216)
    agreement[55:119] = b'c' * 64
    agreement[151] = 3

    class Client:
        _job_id = b'j' * 32
        _sequence = 1
        def __init__(self): self.calls = []
        def _receipt0_hash(self): return b'o' * 32
        def prc_begin_run(self, scenario): return b'n' * 16
        def prc_dispatch(self, intent, binding, runtime, index, **kwargs):
            self.calls.append(('dispatch', index))
            return {'status': 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE'}
        def prc_verify_and_confirm(self, response, **kwargs):
            self.calls.append(('confirm', self._sequence))
            self._sequence += 1
            return SimpleNamespace(to_hex=lambda: 'aa')
    return Client(), spec, bytes(agreement), output


@pytest.mark.parametrize('mode,expected', [
    ('leave_operation_pending', [('dispatch', 0), ('confirm', 1), ('dispatch', 1)]),
    ('stop_after_first_operation', [('dispatch', 0), ('confirm', 1)]),
])
def test_interrupted_work_leaves_only_first_receipt_confirmed(work, mode, expected):
    client, spec, agreement, output = work
    prc_work.run_prc_work(client, spec_path=spec, signed_agreement=agreement,
                          customer_private_key_hex='01'.zfill(64), **{mode: True})
    assert client.calls == expected
    assert (output / '00' / 'confirmed-receipt.bin').read_bytes() == b'\xaa'
    assert not (output / '01' / 'confirmed-receipt.bin').exists()
    assert (output / '01' / 'response.json').exists() == (mode == 'leave_operation_pending')


def test_pending_mode_rejects_non_earning_response(work):
    client, spec, agreement, output = work
    dispatch = client.prc_dispatch
    def non_earning(intent, binding, runtime, index, **kwargs):
        response = dispatch(intent, binding, runtime, index, **kwargs)
        if index == 1:
            response['status'] = 'AUTHENTICATED_NON_EARNING_PENDING'
        return response
    client.prc_dispatch = non_earning
    with pytest.raises(RuntimeError, match='did not reach pending customer acceptance'):
        prc_work.run_prc_work(client, spec_path=spec, signed_agreement=agreement,
                              customer_private_key_hex='01'.zfill(64), leave_operation_pending=True)
    assert client.calls == [('dispatch', 0), ('confirm', 1), ('dispatch', 1)]
    assert not (output / '01' / 'confirmed-receipt.bin').exists()


def test_interrupted_modes_require_two_operations_before_start(work):
    client, spec, agreement, output = work
    value = json.loads(spec.read_text())
    value['operations'] = [0]
    spec.write_text(json.dumps(value))
    with pytest.raises(ValueError, match='exactly two normal operations'):
        prc_work.run_prc_work(client, spec_path=spec, signed_agreement=agreement,
                              customer_private_key_hex='01'.zfill(64), leave_operation_pending=True)
    assert client.calls == []
    assert not output.exists()


def test_resume_replays_first_dispatch_and_sends_only_second(work, tmp_path, monkeypatch):
    from runtime.cell.coordinator import prc_lease
    from runtime.client.customer.session import JournalledConnection
    from runtime.client.customer.store import CustomerStore
    from runtime.client.customer.live_session import _resume_prc_work
    from runtime.prc import common

    original, spec, agreement, output = work
    monkeypatch.setattr(prc_lease, 'require_lease_policy', prc_work.require_lease_policy)
    for name in ('pinned_scene', 'trusted_identity_pins', 'modules'):
        monkeypatch.setattr(common, name, getattr(prc_work, name))

    class Transport:
        def __init__(self): self.sent = []
        def request(self, payload, **kwargs):
            self.sent.append(payload)
            if payload['command'] == 'prc_begin_run':
                return {'ok': True, 'nonce': (b'n' * 16).hex()}
            if payload['command'] == 'prc_dispatch':
                return {'ok': True, 'status': 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE'}
            return {'ok': True}

    class Client(type(original)):
        def __init__(self, conn):
            self.conn = conn
            self._sequence = 1
        def prc_begin_run(self, scenario):
            return bytes.fromhex(self.conn.request({'command': 'prc_begin_run', 'scenario': scenario})['nonce'])
        def prc_dispatch(self, intent, binding, runtime, index, **kwargs):
            return self.conn.request({'command': 'prc_dispatch', 'signed_intent': intent.hex(),
                                      'binding': binding.hex(), 'runtime': runtime.hex(), 'operation_index': index})
        def prc_verify_and_confirm(self, response, **kwargs):
            self.conn.request({'command': 'confirm_state', 'client_cosig': ('%02x' % self._sequence) * 64})
            self._sequence += 1
            return SimpleNamespace(to_hex=lambda: 'aa')

    lease = 'ab' * 32
    transport = Transport()
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease(lease, 'run')
        first = Client(JournalledConnection(transport, store, lease))
        prc_work.run_prc_work(first, spec_path=spec, signed_agreement=agreement,
            customer_private_key_hex='01'.zfill(64), stop_after_first_operation=True)
        assert [p['operation_index'] for p in transport.sent if p['command'] == 'prc_dispatch'] == [0]
        resumed_transport = Transport()
        conn = JournalledConnection(resumed_transport, store, lease, resume=True)
        conn.recover()
        second = Client(conn)
        _resume_prc_work(second, spec_path=spec, signed_agreement=agreement,
                         customer_private_key_hex='01'.zfill(64))
        assert [p['operation_index'] for p in resumed_transport.sent if p['command'] == 'prc_dispatch'] == [1]
        assert (output / '01' / 'confirmed-receipt.bin').read_bytes() == b'\xaa'

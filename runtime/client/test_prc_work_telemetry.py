"""B5: customer dispatch telemetry never interrupts dispatch or evidence persistence."""
import hashlib
import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from protocol.prc.lease import encode_agreement, sign
from runtime.client import prc_response_loss
from runtime.client import prc_work


@pytest.fixture
def work(tmp_path, monkeypatch):
    key = ec.derive_private_key(1, ec.SECP256R1())
    xy = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]
    pub = lambda k: k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    command_der, evidence_der = pub(key), pub(ec.derive_private_key(2, ec.SECP256R1()))
    digest = lambda x: hashlib.sha256(x).hexdigest()
    descriptor = {'ta_command_public_der': command_der, 'controller_evidence_public_der': evidence_der,
                  'static_bindings': [[{'schema_version': 3}, {'schema_version': 3}], [], [], []],
                  'static_commands': [b'a', b'b']}
    fingerprint = b'p' * 32
    policy = {'descriptor': descriptor}
    monkeypatch.setattr(prc_work, 'pinned_scene', lambda *_: (tmp_path, None))
    monkeypatch.setattr(prc_work, 'require_lease_policy', lambda *_: (policy, fingerprint.hex()))
    monkeypatch.setattr(prc_work, 'trusted_identity_pins', lambda *_: {})
    protocol = SimpleNamespace(encode=lambda x: repr(x).encode())
    scene = SimpleNamespace(read_configuration=lambda: ({}, {}))
    checker = SimpleNamespace(SceneChecker=lambda *a: object(), load_policy=lambda: {})
    monkeypatch.setattr(prc_work, 'modules', lambda: (protocol, None, None, scene, None, checker))
    runtime = tmp_path / 'runtime.json'
    runtime.write_text('{"runtime_identity": {}}')

    def spec(operations):
        path = tmp_path / f'spec-{len(operations)}.json'
        path.write_text(json.dumps({
            'scene': 'scene', 'manifest': 'manifest', 'policy': 'policy', 'runtime_json': str(runtime),
            'scenario': 'normal', 'operations': operations, 'controller_seq_min': 1,
            'controller_seq_max': 100, 'max_expiry_ns': 1000, 'output': str(tmp_path / f'archive-{len(operations)}')}))
        return path

    agreement = encode_agreement(job_id=b'j' * 32, customer_xy=xy, policy_fingerprint=fingerprint, scope_mask=3)
    return SimpleNamespace(spec=spec, agreement=agreement + sign(agreement, key), tmp=tmp_path)


class RaisingLog:
    def __init__(self):
        self.events = []

    def emit(self, event, **fields):
        self.events.append((event, fields))
        raise OSError('event log unavailable')


class FakeClient:
    _job_id, _sequence = b'j' * 32, 1

    def __init__(self, log):
        self.events = []
        self._measurement_log = log

    def _receipt0_hash(self):
        return b'o' * 32

    def prc_begin_run(self, scenario):
        return b'n' * 16

    def prc_dispatch(self, signed, binding, runtime, index, **kw):
        self.events.append(('dispatch', index))
        return {'ok': True}

    def prc_verify_and_confirm(self, response, **kw):
        self.events.append(('confirm', self._sequence))
        self._sequence += 1
        return SimpleNamespace(to_hex=lambda: 'aa')


def test_raising_measurement_log_keeps_dispatch_result_and_persisted_evidence(work, capsys):
    log = RaisingLog()
    client = FakeClient(log)
    prc_work.run_prc_work(client, spec_path=work.spec([0, 1]), signed_agreement=work.agreement,
                          customer_private_key_hex='01'.zfill(64))
    assert client.events == [('dispatch', 0), ('confirm', 1), ('dispatch', 1), ('confirm', 2)]
    for index in (0, 1):
        operation = work.tmp / 'archive-2' / f'{index:02d}'
        assert json.loads((operation / 'response.json').read_text()) == {'ok': True}
        assert (operation / 'confirmed-receipt.bin').read_bytes() == b'\xaa'
    assert [e for e, _ in log.events][:4] == ['client.prc_dispatch_start', 'client.prc_dispatch_done',
                                              'client.prc_verify_and_confirm_start', 'client.prc_verify_and_confirm_done']
    assert 'EVENT_LOG_ERROR client' in capsys.readouterr().err


def test_response_loss_spans_are_emitted_best_effort_with_operation_context(work, monkeypatch):
    calls = []
    monkeypatch.setattr(prc_response_loss, 'dispatch_expecting_loss', lambda *a, **k: calls.append('dispatch'))
    monkeypatch.setattr(prc_response_loss, 'wait_for_give_up', lambda *a, **k: calls.append('give_up'))
    monkeypatch.setattr(prc_response_loss, 'reconnect', lambda *a, **k: calls.append('reconnect'))
    monkeypatch.setattr(prc_response_loss, 'abort_after_loss', lambda *a, **k: calls.append('abort'))
    log = RaisingLog()
    client = FakeClient(log)
    assert prc_work.run_prc_work(client, spec_path=work.spec([0]), signed_agreement=work.agreement,
                                 customer_private_key_hex='01'.zfill(64),
                                 response_loss={'journal': work.tmp / 'j', 'give_up_timeout_seconds': 1,
                                                'open_connection': object()}) is True
    assert calls == ['dispatch', 'give_up', 'reconnect', 'abort']
    names = [e for e, _ in log.events]
    assert names == ['client.prc_response_loss_start', 'client.prc_response_loss_done',
                     'client.prc_response_loss_give_up', 'client.prc_response_loss_reconnect_start',
                     'client.prc_response_loss_reconnect_done', 'client.prc_response_loss_abort_start',
                     'client.prc_response_loss_abort_done']
    assert all(f == {'operation_index': 0, 'sequence': 1, 'path': 'response_loss'} for _, f in log.events)

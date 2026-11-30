"""Lab-only begin abandonment exits before Receipt0 confirmation."""
import hashlib
import sys
from types import SimpleNamespace

import pytest

from runtime.client.customer import live_session as session


def required_args(tmp_path):
    return ['session', '--manifest', 'manifest', '--client-private-state', 'private',
            '--opening-package', 'package', '--opening-authorization', 'authorization',
            '--init-deposit-notice', 'notice', '--expected-client-comms-pubkey', 'aa' * 64,
            '--comms-private-key', 'key', '--client-auth-private-key', 'same',
            '--expected-cell-comms-pubkey', 'bb', '--out', str(tmp_path / 'ready.json')]


def test_begin_exit_does_not_sign_confirm_or_publish_receipt0(tmp_path, monkeypatch, capsys):
    args = required_args(tmp_path) + ['--lab-only', '--leave-receipt0-unconfirmed',
                                     '--receipt-out', str(tmp_path / 'receipt.hex')]
    monkeypatch.setattr(sys, 'argv', args)
    deal = '11' * 32
    channel = '22' * 32
    docs = {'manifest': {'run': {'deal_id_hex': deal, 'run_id': 'r'}},
            'package': {'opening_request_hex': '00', 'coordinator_tls_cert_pem': 'cert'},
            'authorization': {}, 'notice': {'channel_address': channel}, 'private': {}}
    monkeypatch.setattr(session, '_read_json', lambda path: docs[path])
    monkeypatch.setattr(session, '_required_channel_instance_hex', lambda manifest: 'aa')
    monkeypatch.setattr(session, '_channel_decryption_key', lambda *a, **kw: 'secret')
    monkeypatch.setattr(session, '_private_key_hex', lambda path: '01'.zfill(64))
    monkeypatch.setattr(session, 'private_key_to_public_key_hex', lambda key: 'aa' * 64)
    monkeypatch.setattr(session, 'parse_opening_request_v1', lambda raw: SimpleNamespace(
        client_authorization_public_key=bytes.fromhex('aa' * 64)))
    monkeypatch.setattr(session, 'build_authorization_context', lambda *a, **kw: object())
    monkeypatch.setattr(session, '_load_prc_agreement', lambda *a: None)
    monkeypatch.setattr(session, '_check_prc_opening_terms', lambda *a: None)
    monkeypatch.setattr(session, '_lease_terms', lambda *a: {})
    monkeypatch.setattr(session, 'build_tls_context', lambda **kw: None)
    monkeypatch.setattr(session, '_verify_receipt0', lambda *a, **kw: None)
    monkeypatch.setattr(session, '_low_s_cosign', lambda *a: pytest.fail('must not sign Receipt0'))
    receipt = SimpleNamespace(to_hex=lambda: '1234')
    monkeypatch.setattr(session, 'Receipt', SimpleNamespace(from_hex=lambda value: receipt))
    calls = []
    class Connection:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def authenticate(self, *a, **kw): return {'granted_scopes': []}
        def request(self, payload, **kw):
            calls.append(payload['command'])
            if payload['command'] == 'get_pubkey': return {'ok': True, 'pubkey': '11' * 64}
            if payload['command'] == 'begin_job':
                return {'ok': True, 'receipt': '1234', 'initialization': {
                    'status': 'CHANNEL_KEY_IMPORTED', 'channel_address': channel,
                    'channel_instance_sha256': hashlib.sha256(bytes.fromhex('aa')).hexdigest()}}
            pytest.fail('unexpected coordinator request: ' + payload['command'])
    monkeypatch.setattr(session, 'CoordinatorConnection', Connection)
    assert session.main() == 0
    assert calls == ['get_pubkey', 'begin_job']
    assert (tmp_path / 'receipt.hex').read_text() == '1234\n'
    assert not (tmp_path / 'ready.json').exists()
    assert 'RECEIPT0_LEFT_UNCONFIRMED' in capsys.readouterr().out


@pytest.mark.parametrize('flags,match', [
    (['--leave-receipt0-unconfirmed'], 'require explicit --lab-only'),
    (['--lab-only', '--leave-receipt0-unconfirmed', '--wait-open-accepted'], 'cannot be combined'),
    (['--lab-only', '--leave-prc-operation-pending'], 'requires a fresh open session'),
    (['--lab-only', '--stop-after-first-prc-operation'], 'requires a fresh open session'),
])
def test_lab_mode_guards_reject_invalid_combinations(tmp_path, monkeypatch, flags, match):
    monkeypatch.setattr(sys, 'argv', required_args(tmp_path) + flags)
    with pytest.raises(SystemExit, match=match):
        session.main()

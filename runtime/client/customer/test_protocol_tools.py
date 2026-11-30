import hashlib
import json

import pytest

from protocol.setup.messages import verify_signed_message
from protocol.opening import test_open_flow as sample
from runtime.client.customer.protocol_tools import run_protocol_tool
from runtime.client.customer.store import CustomerStore, StoreError


def test_opening_envelope_is_signed_once_and_refuses_changed_request(tmp_path):
    package = sample.package()
    request = tmp_path / 'request.json'
    request.write_text(json.dumps({'opening_request_hex': package['opening_request_hex']}))
    output = tmp_path / 'opening.json'
    fields = {'request': str(request), 'run_id': sample.RUN_ID, 'deal_id': package['deal_id'],
              'comms_private_key': sample.COMMS_CLIENT_KEY, 'out': str(output)}
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease(package['deal_id'], sample.RUN_ID)
        first = run_protocol_tool(store, 'opening-request', fields)
        retained = output.read_bytes()
        second = run_protocol_tool(store, 'opening-request', fields)
        assert first == second and output.read_bytes() == retained
        verify_signed_message(json.loads(retained), expected_message_type='OpeningRequest')
        assert store.db.execute('SELECT sha256 FROM artifacts').fetchone()[0] == hashlib.sha256(retained).hexdigest()
        request.write_text(json.dumps({'opening_request_hex': '00' * 256}))
        with pytest.raises(StoreError, match='differs'):
            run_protocol_tool(store, 'opening-request', fields)


def test_deposit_notice_is_retained_and_matches_manifest(tmp_path):
    package = sample.package()
    manifest = tmp_path / 'deposit.json'
    data = {'run': {'run_id': sample.RUN_ID, 'deal_id_hex': package['deal_id']},
        'deployed': {'channel_address': '03' * 32},
        'deal_terms': {'deal_terms_commitment': '04' * 32},
        'aztec_transactions': [{'label': 'init_and_deposit', 'tx_hash': '05' * 32}]}
    manifest.write_text(json.dumps(data))
    output = tmp_path / 'notice.json'
    fields = {'manifest': str(manifest), 'private_key_hex': sample.COMMS_CLIENT_KEY, 'out': str(output)}
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease(package['deal_id'], sample.RUN_ID)
        first = run_protocol_tool(store, 'init-deposit-notice', fields)
        original = output.read_bytes()
        assert run_protocol_tool(store, 'init-deposit-notice', fields) == first
        assert output.read_bytes() == original
        data['deployed']['channel_address'] = '06' * 32
        manifest.write_text(json.dumps(data))
        with pytest.raises(StoreError, match='differs'):
            run_protocol_tool(store, 'init-deposit-notice', fields)


def test_agreement_retains_original_signature_and_checks_scope(tmp_path):
    from protocol.opening.atomic_protocol import parse_opening_request_v1
    request = sample.opening_request_hex()
    deal = parse_opening_request_v1(bytes.fromhex(request)).deal_id.hex()
    private_state = tmp_path / 'private.json'
    private_state.write_text(json.dumps({'opening_request_status': 'OUTSTANDING',
        'opening_request_hex': request, 'client_authorization_private_key': sample.AUTH_CLIENT_KEY}))
    private_state.chmod(0o600)
    agreement = tmp_path / 'agreement.bin'
    fields = {'private_state': str(private_state), 'policy_fingerprint': '11' * 32,
              'scope_mask': 3, 'out': str(agreement)}
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease(deal, sample.RUN_ID)
        first = run_protocol_tool(store, 'sign-agreement', fields)
        original = agreement.read_bytes()
        assert run_protocol_tool(store, 'sign-agreement', fields) == first
        assert agreement.read_bytes() == original
        with pytest.raises(StoreError, match='different scope'):
            run_protocol_tool(store, 'sign-agreement', {**fields, 'scope_mask': 1})


@pytest.mark.parametrize('tool', ['opening-request', 'init-deposit-notice'])
def test_posted_setup_message_is_restored_byte_for_byte_to_new_path(tmp_path, monkeypatch, tool):
    from lab.lease_acceptance.actors import customer_protocol
    from protocol.opening import open_flow
    package = sample.package()
    deal = package['deal_id']
    first_path = tmp_path / 'first.json'
    if tool == 'opening-request':
        source = tmp_path / 'request.json'
        source.write_text(json.dumps({'opening_request_hex': package['opening_request_hex']}))
        fields = {'request': str(source), 'run_id': sample.RUN_ID, 'deal_id': deal,
                  'comms_private_key': sample.COMMS_CLIENT_KEY, 'out': str(first_path)}
    else:
        source = tmp_path / 'manifest.json'
        source.write_text(json.dumps({'run': {'run_id': sample.RUN_ID, 'deal_id_hex': deal},
            'deployed': {'channel_address': '03' * 32},
            'deal_terms': {'deal_terms_commitment': '04' * 32},
            'aztec_transactions': [{'label': 'init_and_deposit', 'tx_hash': '05' * 32}]}))
        fields = {'manifest': str(source), 'private_key_hex': sample.COMMS_CLIENT_KEY, 'out': str(first_path)}
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease(deal, sample.RUN_ID)
        run_protocol_tool(store, tool, fields)
        original = first_path.read_bytes()
        with store.db:
            store.db.execute("UPDATE requests SET request_id='api-1', delivery_state='received' WHERE lease_id=?", (deal,))
        if tool == 'opening-request':
            monkeypatch.setattr(customer_protocol, 'opening_request', lambda _: pytest.fail('must not sign again'))
        else:
            monkeypatch.setattr(open_flow, 'make_init_deposit_notice', lambda **_: pytest.fail('must not sign again'))
        restored = tmp_path / 'new-path.json'
        result = run_protocol_tool(store, tool, {**fields, 'out': str(restored)})
        assert restored.read_bytes() == original
        assert result['message_sha256'] == hashlib.sha256(original).hexdigest()
        assert store.db.execute('SELECT count(*) FROM requests').fetchone()[0] == 1


def test_protocol_signing_obeys_per_lease_lock(tmp_path):
    package = sample.package()
    deal = package['deal_id']
    request = tmp_path / 'request.json'
    request.write_text(json.dumps({'opening_request_hex': package['opening_request_hex']}))
    fields = {'request': str(request), 'run_id': sample.RUN_ID, 'deal_id': deal,
              'comms_private_key': sample.COMMS_CLIENT_KEY, 'out': str(tmp_path / 'message.json')}
    with CustomerStore(tmp_path / 'state') as one, CustomerStore(tmp_path / 'state') as two:
        one.create_lease(deal, sample.RUN_ID)
        with one.lease_lock(deal):
            with pytest.raises(StoreError, match='already has a writer'):
                run_protocol_tool(two, 'opening-request', fields)
        assert not (tmp_path / 'message.json').exists()


def test_agreement_restored_across_paths_without_resigning(tmp_path, monkeypatch):
    from lab.lease_acceptance.actors import customer_protocol
    from protocol.opening.atomic_protocol import parse_opening_request_v1
    request = sample.opening_request_hex()
    deal = parse_opening_request_v1(bytes.fromhex(request)).deal_id.hex()
    private_state = tmp_path / 'private.json'
    private_state.write_text(json.dumps({'opening_request_status': 'OUTSTANDING',
        'opening_request_hex': request, 'client_authorization_private_key': sample.AUTH_CLIENT_KEY}))
    private_state.chmod(0o600)
    first = tmp_path / 'first.bin'
    fields = {'private_state': str(private_state), 'policy_fingerprint': '11' * 32,
              'scope_mask': 3, 'out': str(first)}
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease(deal, sample.RUN_ID)
        run_protocol_tool(store, 'sign-agreement', fields)
        signed = first.read_bytes()
        monkeypatch.setattr(customer_protocol, 'sign_agreement', lambda _: pytest.fail('must not sign again'))
        second = tmp_path / 'second.bin'
        run_protocol_tool(store, 'sign-agreement', {**fields, 'out': str(second)})
        assert second.read_bytes() == signed
        first.unlink()
        third = tmp_path / 'third.bin'
        run_protocol_tool(store, 'sign-agreement', {**fields, 'out': str(third)})
        assert third.read_bytes() == signed
        second.unlink()
        third.unlink()
        with pytest.raises(StoreError, match='agreement is unavailable'):
            run_protocol_tool(store, 'sign-agreement', {**fields, 'out': str(tmp_path / 'fourth.bin')})

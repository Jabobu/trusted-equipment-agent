import json

import pytest

from protocol.setup.messages import SignatureVerificationError
from protocol.setup.signing import private_key_to_public_key_hex
from protocol.opening import test_open_flow as sample
from .setup import opening_request, record_package
from .store import CustomerStore, StoreError


class Provider:
    def __init__(self):
        self.key_id = private_key_to_public_key_hex(sample.COMMS_CLIENT_KEY)
        self.sent = []
        self.drop = True

    def post_message(self, data):
        self.sent.append(data)
        if self.drop:
            self.drop = False
            raise ConnectionError('response lost')
        return {'request_id':'api-1','status':'received'}


def test_signed_opening_request_is_retained_and_reused(tmp_path):
    package = sample.package()
    deal = package['deal_id']
    artifact = {'opening_request_hex':package['opening_request_hex']}
    client = Provider()
    with CustomerStore(tmp_path) as store:
        store.create_lease(deal, sample.RUN_ID)
        with pytest.raises(ConnectionError):
            opening_request(store, client, deal, artifact, sample.COMMS_CLIENT_KEY)
        opening_request(store, client, deal, artifact, sample.COMMS_CLIENT_KEY)
        assert client.sent[0] == client.sent[1]
        record_package(store, deal, package, cell_key=package['sender_pubkey'], opening_request_artifact=artifact)
        assert store.db.execute('SELECT count(*) FROM provider_messages').fetchone()[0] == 1
        with pytest.raises(StoreError, match='different customer request'):
            record_package(store, deal, package, cell_key=package['sender_pubkey'],
                           opening_request_artifact={'opening_request_hex':'00'})
        with pytest.raises(SignatureVerificationError):
            record_package(store, deal, {**package, 'signature':'01'*64},
                           cell_key=package['sender_pubkey'], opening_request_artifact=artifact)


def test_withdrawal_accepts_result_for_earlier_request(tmp_path):
    from protocol.setup.messages import make_unsigned_message, message_hash_hex, sign_message
    from .setup import withdraw
    package = sample.package()
    deal = package['deal_id']
    artifact = {'opening_request_hex': package['opening_request_hex']}
    private_state = tmp_path / 'private.json'
    private_state.write_text(json.dumps({'run_id':sample.RUN_ID, 'deal_id':deal,
        'opening_request_hex':package['opening_request_hex'],
        'opening_request_hash':package['opening_request_hash']}))
    private_state.chmod(0o600)
    class API:
        cell_comms_key = package['sender_pubkey']
        key_id = private_key_to_public_key_hex(sample.COMMS_CLIENT_KEY)
        def post_message(self, raw):
            return {'request_id':'api-2','status':'received'}
        def get_request(self, request_id):
            result = sign_message(make_unsigned_message('PackageWithdrawalResult', run_id=sample.RUN_ID,
                deal_id=deal, sender_pubkey=self.cell_comms_key, opening_package_hash=message_hash_hex(package),
                opening_request_hash=package['opening_request_hash'], client_comms_pubkey=self.key_id,
                withdrawal_hash='55'*32, outcome='withdrawn', reason=''), sample.COMMS_CELL_KEY)
            return {'request_id':request_id, 'status':'withdrawn', 'result':result}
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease(deal, sample.RUN_ID)
        record_package(store, deal, package, cell_key=package['sender_pubkey'], opening_request_artifact=artifact)
        result = withdraw(store, API(), deal, str(private_state), sample.COMMS_CLIENT_KEY, wait_seconds=0)
        assert result['deciding_withdrawal_hash'] == '55'*32
        assert result['status'] == 'withdrawn'


def test_withdrawal_rejects_status_contradicting_signed_decision(tmp_path):
    from protocol.setup.messages import make_unsigned_message, sign_message, message_hash_hex
    from .setup import withdraw

    package = sample.package()
    deal = package['deal_id']
    client_key = sample.COMMS_CLIENT_KEY
    client_pub = private_key_to_public_key_hex(client_key)
    withdrawal = sign_message(make_unsigned_message('PackageWithdrawal', run_id=sample.RUN_ID, deal_id=deal,
        sender_pubkey=client_pub, opening_package_hash=message_hash_hex(package),
        opening_request_hash=package['opening_request_hash'], cell_comms_pubkey=package['sender_pubkey']), client_key)
    decision = sign_message(make_unsigned_message('PackageWithdrawalResult', run_id=sample.RUN_ID, deal_id=deal,
        sender_pubkey=package['sender_pubkey'], opening_package_hash=message_hash_hex(package),
        opening_request_hash=package['opening_request_hash'], client_comms_pubkey=client_pub,
        withdrawal_hash=message_hash_hex(withdrawal), outcome='refused', reason='admitted'), sample.COMMS_CELL_KEY)
    class Client:
        key_id = client_pub
        cell_comms_key = package['sender_pubkey']
        def post_message(self, data):
            return {'request_id': 'api-1', 'status': 'received'}
        def get_request(self, request_id):
            return {'request_id': request_id, 'status': 'withdrawn', 'result': decision}
    with CustomerStore(tmp_path) as store:
        store.create_lease(deal, sample.RUN_ID)
        with store.db:
            store.db.execute('INSERT INTO provider_messages VALUES(?,?,?,?)',
                (message_hash_hex(package), deal, 'OpeningPackage', json.dumps(package).encode()))
            store.db.execute('INSERT INTO requests(message_hash,lease_id,envelope,delivery_state) VALUES(?,?,?,?)',
                (message_hash_hex(withdrawal), deal, json.dumps(withdrawal).encode(), 'unsent'))
        with pytest.raises(StoreError, match='contradicts signed outcome'):
            withdraw(store, Client(), deal, 'unused', client_key, wait_seconds=0)
        assert store.db.execute('SELECT count(*) FROM provider_messages').fetchone()[0] == 1


def test_prc_agreement_signed_once_and_verified_on_reuse(tmp_path):
    from .setup import ensure_prc_agreement
    from protocol.opening.atomic_protocol import parse_opening_request_v1
    request = sample.opening_request_hex()
    deal = parse_opening_request_v1(bytes.fromhex(request)).deal_id.hex()
    private_state = tmp_path / 'private.json'
    private_state.write_text(json.dumps({'opening_request_status':'OUTSTANDING',
        'opening_request_hex':request, 'client_authorization_private_key':sample.AUTH_CLIENT_KEY}))
    private_state.chmod(0o600)
    agreement = tmp_path / 'agreement.bin'
    spec = {'args':['--private-state',str(private_state), '--prc-signed-agreement',str(agreement),
                    '--prc-policy-fingerprint','11'*32, '--prc-scope-mask','3']}
    assert ensure_prc_agreement(spec, deal) == str(agreement)
    before = agreement.read_bytes()
    ensure_prc_agreement(spec, deal)
    assert agreement.read_bytes() == before
    spec['args'][-1] = '1'
    with pytest.raises(StoreError, match='different scope'):
        ensure_prc_agreement(spec, deal)

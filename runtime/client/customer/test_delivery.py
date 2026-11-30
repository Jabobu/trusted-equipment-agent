import json

import pytest

from protocol.setup.messages import make_unsigned_message, sign_message
from protocol.setup.signing import private_key_to_public_key_hex
from .delivery import post_message
from .store import CustomerStore, StoreError


class Provider:
    def __init__(self, key):
        self.key_id = key
        self.sent = []
        self.fail = True

    def post_message(self, data):
        self.sent.append(data)
        if self.fail:
            self.fail = False
            raise ConnectionError('response lost')
        return {'request_id':'api-1', 'status':'received'}


def test_post_reuses_envelope_after_response_loss(tmp_path):
    private = '01' * 32
    public = private_key_to_public_key_hex(private)
    deal = 'ab' * 32
    message = sign_message(make_unsigned_message('PackageWithdrawal', run_id='run', deal_id=deal,
        sender_pubkey=public, opening_package_hash='11'*32, opening_request_hash='22'*32,
        cell_comms_pubkey=public), private)
    data = json.dumps(message).encode()
    client = Provider(public)
    with CustomerStore(tmp_path) as store:
        store.create_lease(deal, 'run')
        with pytest.raises(ConnectionError):
            post_message(store, client, deal, data)
        assert store.records(deal)[-1]['kind'] == 'uncertain'
        with pytest.raises(StoreError, match='different envelope'):
            post_message(store, client, deal, json.dumps(message, indent=2).encode())
        assert post_message(store, client, deal, data)['request_id'] == 'api-1'
        assert client.sent == [data, data]
        assert store.lease_status(deal)['unresolved'] == []
        assert post_message(store, client, deal, data)['request_id'] == 'api-1'
        assert client.sent == [data, data]


def _envelope(kind, private, public, deal):
    from protocol.opening.atomic_protocol import build_opening_request_v1
    from protocol.setup.test_messages import sample_unsigned_message
    import hashlib
    if kind == 'OpeningRequest':
        request = build_opening_request_v1(deal_id=bytes.fromhex(deal), chain_context=(2).to_bytes(32, 'big'),
            registry_address=(3).to_bytes(32, 'big'), registry_root=(4).to_bytes(32, 'big'), registered_cell_leaf=(5).to_bytes(32, 'big'),
            client_authorization_public_key=bytes.fromhex(public))
        fields = {'opening_request_hex': request.hex(), 'opening_request_hash': hashlib.sha256(request).hexdigest()}
    elif kind == 'OpeningAuthorization':
        unsigned = sample_unsigned_message()
        fields = {k:v for k,v in unsigned.items() if k not in {'schema_version','message_type','run_id','deal_id','from_role','generated_at','sender_pubkey'}}
    elif kind == 'InitDepositNotice':
        fields = {'channel_address':'11'*32, 'tx_hash':'22'*32, 'deal_terms_commitment':'33'*32}
    else:
        fields = {'opening_package_hash':'11'*32, 'opening_request_hash':'22'*32, 'cell_comms_pubkey':public}
    return json.dumps(sign_message(make_unsigned_message(kind, run_id='run', deal_id=deal,
        sender_pubkey=public, **fields), private), sort_keys=True).encode()


@pytest.mark.parametrize('kind', ['OpeningRequest','OpeningAuthorization','InitDepositNotice','PackageWithdrawal'])
@pytest.mark.parametrize('crash', ['before_send','after_send','after_result_commit'])
def test_each_setup_message_crash_keeps_original_identity(tmp_path, monkeypatch, kind, crash):
    private = '01'*32
    public = private_key_to_public_key_hex(private)
    deal = '01'*32
    raw = _envelope(kind, private, public, deal)
    delivered = {}
    calls = []

    class DeduplicatingProvider:
        key_id = public
        def post_message(self, body):
            calls.append(body)
            reply = delivered.setdefault(body, {'request_id':'api-1','status':'received'})
            if crash == 'after_send' and len(calls) == 1:
                raise ConnectionError('lost reply')
            return reply

    client = DeduplicatingProvider()
    with CustomerStore(tmp_path) as store:
        store.create_lease(deal, 'run')
        append = store.append
        def fail(*args, **kwargs):
            if crash == 'before_send' and kwargs['kind'] == 'intent':
                raise OSError('crash before send')
            result = append(*args, **kwargs)
            if crash == 'after_result_commit' and kwargs['kind'] == 'result':
                raise OSError('crash after result committed')
            return result
        monkeypatch.setattr(store, 'append', fail)
        with pytest.raises((OSError, ConnectionError)):
            post_message(store, client, deal, raw)
        if crash == 'before_send':
            assert not calls
        monkeypatch.setattr(store, 'append', append)
        assert post_message(store, client, deal, raw)['request_id'] == 'api-1'
        assert len(delivered) == 1
        assert all(body == raw for body in calls)
        assert len(calls) == (2 if crash == 'after_send' else 1)

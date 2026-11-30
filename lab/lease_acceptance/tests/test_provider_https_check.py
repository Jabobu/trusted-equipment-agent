"""The signed HTTPS readiness check expects exactly an authenticated 404 for an absent request."""
import json
import sys
import types

import pytest

from lab.lease_acceptance import provider_https_check as P
from lab.lease_acceptance.site import Site

CELL_KEY, CUSTOMER_PUBLIC = '04' + 'aa' * 64, '04' + 'bb' * 64


class APIError(RuntimeError):
    def __init__(self, status, body):
        super().__init__(status)
        self.status, self.body = status, body


@pytest.fixture
def setup(tmp_path, monkeypatch):
    endpoint = tmp_path / 'provider-endpoint.json'
    endpoint.write_text(json.dumps({'cell_address': 'c1', 'registry_address': 'r1'}))
    key = tmp_path / 'customer-key.json'
    key.write_text(json.dumps({'private_key': '02' * 32}))
    site = Site(tmp_path / 'site.json', {
        'provider': {'endpoint_file': str(endpoint), 'registry_address': '0xR1'},
        'cell': {'comms_public_key': CELL_KEY, 'account': {'address': '0xC1'}},
        'customer': {'comms_private_key': str(key), 'comms_public_key': '0x' + CUSTOMER_PUBLIC}})
    seen = {}
    monkeypatch.setattr('protocol.setup.messages.verify_provider_endpoint',
                        lambda data, expected_cell_comms_pubkey: seen.setdefault('pin', 'ee' * 32))
    https = types.ModuleType('runtime.client.customer.https')
    https.ProviderAPIError, https.ProviderClient = APIError, object
    monkeypatch.setitem(sys.modules, 'runtime.client.customer.https', https)
    return site, endpoint


def client(answer, key_id=CUSTOMER_PUBLIC):
    class Client:
        def __init__(self, data, cell_key, private_key):
            assert cell_key == CELL_KEY and private_key == '02' * 32
            self.key_id = key_id

        def get_request(self, request_id):
            assert request_id.startswith('readiness-probe-')
            if answer is None:
                return {'status': 'pending'}
            raise APIError(*answer)
    return Client


def test_authenticated_404_passes(setup):
    site, endpoint = setup
    assert P.check(site, endpoint, client_factory=client((404, {'error': 'not found'}))) == {
        'authenticated_http_status': 404, 'endpoint_digest': 'ee' * 32}


@pytest.mark.parametrize('answer,message', [
    ((401, {'error': 'unauthorized'}), 'observed HTTP 401'),
    ((404, {'error': 'other'}), 'observed HTTP 404'),
    (None, 'unexpected existing provider request'),
])
def test_anything_but_an_authenticated_404_fails(setup, answer, message):
    site, endpoint = setup
    with pytest.raises(SystemExit, match=message):
        P.check(site, endpoint, client_factory=client(answer))


def test_wrong_endpoint_cell_or_customer_identity_fails(setup, tmp_path):
    site, endpoint = setup
    other = tmp_path / 'other.json'
    other.write_text(endpoint.read_text())
    with pytest.raises(SystemExit, match='configured for the customer'):
        P.check(site, other, client_factory=client((404, {'error': 'not found'})))
    with pytest.raises(SystemExit, match='customer identity'):
        P.check(site, endpoint, client_factory=client((404, {'error': 'not found'}), key_id='04' + 'cc' * 64))
    endpoint.write_text(json.dumps({'cell_address': 'c2', 'registry_address': 'r1'}))
    with pytest.raises(SystemExit, match='different cell or registry'):
        P.check(site, endpoint, client_factory=client((404, {'error': 'not found'})))

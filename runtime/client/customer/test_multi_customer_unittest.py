"""Two customer stores against a shared authenticated API test double.

The socketless case exercises maintained-library signing and verification on
restricted hosts; the same scenario is also run over real loopback TLS.
"""
import datetime
import hashlib
import json
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit

try:
    from cheroot.ssl.builtin import BuiltinSSLAdapter
    from cheroot.wsgi import Server
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from http_message_signatures import HTTPMessageVerifier, HTTPSignatureKeyResolver, algorithms
    from protocol.setup.messages import make_unsigned_message, sign_message, verify_signed_message, message_hash_hex
    from protocol.setup.signing import private_key_to_public_key_hex
    from protocol.opening.open_flow import make_init_deposit_notice
    from .https import ProviderAPIError, ProviderClient
    from .delivery import post_message
    from .store import CustomerStore, StoreError
    from .api_cli import _provider_messages
    AVAILABLE = True
except ImportError:
    AVAILABLE = False


@unittest.skipUnless(AVAILABLE, 'customer HTTPS dependencies are not installed')
class SharedProviderFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        now = datetime.datetime.now(datetime.timezone.utc)
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(key, hashes.SHA256()))
        self.cert = cert
        self.cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        self.key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption())
        self.spki = hashlib.sha256(key.public_key().public_bytes(serialization.Encoding.DER,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        self.cell_private = '01' * 32
        self.cell_public = private_key_to_public_key_hex(self.cell_private)
        self.now = now
        self.requests = {}
        self.message_ids = {}
        self.leases = {}

    def endpoint(self, port=9444):
        return sign_message(make_unsigned_message('ProviderEndpoint', run_id='registration', deal_id='00'*32,
            sender_pubkey=self.cell_public, api_url=f'https://127.0.0.1:{port}',
            tls_certificate_pem=self.cert_pem, tls_spki_sha256=self.spki,
            valid_from=(self.now - datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ'),
            valid_until=(self.now + datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ'),
            cell_address='11'*32, registry_address='22'*32), self.cell_private)

    def handle(self, method, url, headers, body):
        class Resolver(HTTPSignatureKeyResolver):
            def resolve_public_key(self, key_id):
                data = bytes.fromhex(key_id)
                if len(data) != 64:
                    raise ValueError('wrong key length')
                return ec.EllipticCurvePublicNumbers(int.from_bytes(data[:32], 'big'),
                    int.from_bytes(data[32:], 'big'), ec.SECP256R1()).public_key()
        request = SimpleNamespace(method=method, url=url, headers=headers)
        covered = ('@method', '@authority', '@path', '@query') + (('content-digest',) if body is not None else ())
        result = HTTPMessageVerifier(signature_algorithm=algorithms.ECDSA_P256_SHA256,
            key_resolver=Resolver()).verify(request, require_components=covered, body=body)
        if len(result) != 1 or result[0].label != 'sig1':
            raise ValueError('unexpected signature label')
        owner = result[0].parameters['keyid']
        path = urlsplit(url).path
        if method == 'POST' and path == '/v1/messages':
            message = json.loads(body)
            verify_signed_message(message, expected_sender_pubkey=owner)
            identity = (message['message_type'], message_hash_hex(message))
            if identity in self.message_ids:
                row = self.requests[self.message_ids[identity]]
                return 200, {'request_id': row['id'], 'status': row['status']}
            deal = message['deal_id']
            request_id = f'api-{len(self.requests)+1}'
            self.message_ids[identity] = request_id
            self.requests[request_id] = {'id': request_id, 'owner': owner, 'deal': deal, 'status': 'pending'}
            self.leases[deal] = owner
            return 202, {'request_id': request_id, 'status': 'received'}
        if method == 'GET' and path.startswith('/v1/requests/'):
            row = self.requests.get(path.rsplit('/', 1)[-1])
            if not row or row['owner'] != owner:
                return 404, {'error': 'not found'}
            return 200, {'request_id': row['id'], 'status': row['status']}
        if method == 'GET' and path.startswith('/v1/leases/'):
            deal = path.rsplit('/', 1)[-1]
            if self.leases.get(deal) != owner:
                return 404, {'error': 'not found'}
            return 200, {'deal_id': deal, 'messages': [], 'projection': {'package_state': 'issued',
                'admission_state': 'pending', 'admission_reason': None, 'slot_held': False,
                'open_status': 'unopened', 'release_seen': False, 'as_of': 'now', 'last_poll': 'now'}}
        return 404, {'error': 'not found'}

    def scenario(self, port):
        endpoint = self.endpoint(port)
        private_keys = ['02'*32, '03'*32]
        deals = ['11'*32, '22'*32]
        clients = [ProviderClient(endpoint, self.cell_public, key) for key in private_keys]
        stores = [CustomerStore(self.root / f'customer-{i}') for i in range(2)]
        for store in stores:
            self.addCleanup(store.close)
        posted = []
        for i in range(2):
            stores[i].create_lease(deals[i], f'run-{i}')
            message = make_init_deposit_notice(run_id=f'run-{i}', deal_id=deals[i],
                comms_private_key_hex=private_keys[i], channel_address='12'*32,
                tx_hash='23'*32, deal_terms_commitment='01'*32)
            raw = (json.dumps(message, sort_keys=True, separators=(',', ':'))+'\n').encode()
            with stores[i].lease_lock(deals[i]):
                posted.append(post_message(stores[i], clients[i], deals[i], raw))
                self.assertEqual(post_message(stores[i], clients[i], deals[i], raw), posted[-1])
        self.assertNotEqual(posted[0]['request_id'], posted[1]['request_id'])
        for i in range(2):
            other = 1-i
            with self.assertRaises(ProviderAPIError) as cm:
                clients[i].get_request(posted[other]['request_id'])
            self.assertEqual(cm.exception.status, 404)
            with self.assertRaises(ProviderAPIError) as cm:
                clients[i].get_lease(deals[other])
            self.assertEqual(cm.exception.status, 404)
        # The fake manager records a single winner. Both owners can still read
        # their own terminal history, without resubmitting any message.
        self.requests[posted[0]['request_id']]['status'] = 'admitted'
        self.requests[posted[1]['request_id']]['status'] = 'refused'
        self.assertEqual(clients[0].get_request(posted[0]['request_id'])['status'], 'admitted')
        self.assertEqual(clients[1].get_request(posted[1]['request_id'])['status'], 'refused')
        self.assertEqual(clients[0].get_lease(deals[0])['deal_id'], deals[0])
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(len(stores[0].records(deals[0])), 2)
        self.assertEqual(len(stores[1].records(deals[1])), 2)

    def test_two_customer_stores_with_verified_signatures_offline(self):
        fixture = self
        class FakeConnection:
            def __init__(self, host, port, **kwargs):
                self.sock = self
            def connect(self):
                pass
            def getpeercert(self, binary_form=False):
                return fixture.cert.public_bytes(serialization.Encoding.DER)
            def request(self, method, path, body, headers):
                self.status, self.value = fixture.handle(method, 'https://127.0.0.1:9444'+path, headers, body)
            def getresponse(self):
                return SimpleNamespace(status=self.status, read=lambda *_: json.dumps(self.value).encode())
            def close(self):
                pass
        with patch('runtime.client.customer.https.http.client.HTTPSConnection', FakeConnection):
            self.scenario(9444)

    def test_two_customer_stores_over_loopback_tls(self):
        cert = self.root / 'tls.pem'
        key = self.root / 'tls-key.pem'
        cert.write_text(self.cert_pem)
        key.write_bytes(self.key_pem)
        def app(env, start_response):
            headers = {k[5:].replace('_', '-'): v for k, v in env.items() if k.startswith('HTTP_')}
            length = int(env.get('CONTENT_LENGTH') or 0)
            body = env['wsgi.input'].read(length) if length else None
            url = 'https://' + env['HTTP_HOST'] + env['PATH_INFO']
            if env['QUERY_STRING']:
                url += '?' + env['QUERY_STRING']
            try:
                status, value = self.handle(env['REQUEST_METHOD'], url, headers, body)
            except Exception as exc:
                status, value = 400, {'error': str(exc)}
            raw = json.dumps(value).encode()
            start_response(f'{status} '+{200:'OK',202:'Accepted',400:'Bad Request',404:'Not Found'}[status],
                           [('Content-Type','application/json'), ('Content-Length',str(len(raw)))])
            return [raw]
        server = Server(('127.0.0.1', 0), app, numthreads=2)
        server.ssl_adapter = BuiltinSSLAdapter(str(cert), str(key))
        try:
            server.prepare()
        except (PermissionError, OSError) as exc:
            self.skipTest('loopback sockets unavailable: '+str(exc))
        thread = threading.Thread(target=server.serve, daemon=True)
        thread.start()
        def stop():
            server.stop()
            thread.join(timeout=5)
        self.addCleanup(stop)
        self.scenario(server.socket.getsockname()[1])

    def test_withdrawal_result_can_name_an_earlier_withdrawal(self):
        from protocol.setup.messages import canonical_json_bytes
        customer_key = '02'*32
        customer = private_key_to_public_key_hex(customer_key)
        deal = '33'*32
        run_id = 'withdrawal-run'
        # Package has already been validated and retained; two withdrawals can
        # name it, and the provider's signed decision can refer to the first.
        package = {'message_type': 'OpeningPackage', 'opening_request_hash': '45'*32}
        withdrawals = [sign_message(make_unsigned_message('PackageWithdrawal', run_id=run_id, deal_id=deal,
            sender_pubkey=customer, opening_package_hash=message_hash_hex(package),
            opening_request_hash=package['opening_request_hash'], cell_comms_pubkey=self.cell_public,
            generated_at=f'2026-01-0{i+1}T00:00:00Z'), customer_key) for i in range(2)]
        result = sign_message(make_unsigned_message('PackageWithdrawalResult', run_id=run_id, deal_id=deal,
            sender_pubkey=self.cell_public, opening_package_hash=message_hash_hex(package),
            opening_request_hash=package['opening_request_hash'], client_comms_pubkey=customer,
            withdrawal_hash=message_hash_hex(withdrawals[0]), outcome='withdrawn', reason=''), self.cell_private)
        client = SimpleNamespace(cell_comms_key=self.cell_public, key_id=customer,
                                 endpoint={'registry_address': '22'*32})
        with CustomerStore(self.root / 'withdrawal') as store:
            store.create_lease(deal, run_id)
            with store.db:
                store.db.execute('INSERT INTO provider_messages VALUES(?,?,?,?)',
                    (message_hash_hex(package), deal, 'OpeningPackage', canonical_json_bytes(package)))
                for i, withdrawal in enumerate(withdrawals):
                    store.db.execute('INSERT INTO requests(message_hash,lease_id,envelope,request_id,delivery_state) VALUES(?,?,?,?,?)',
                        (message_hash_hex(withdrawal), deal, canonical_json_bytes(withdrawal), f'api-{i+1}', 'received'))
            self.assertNotEqual(result['withdrawal_hash'], message_hash_hex(withdrawals[1]))
            _provider_messages(store, client, deal, run_id, [result])
            bad = sign_message({**result, 'opening_package_hash':'67'*32}, self.cell_private)
            with self.assertRaises(StoreError):
                _provider_messages(store, client, deal, run_id, [bad])
            bad_customer = sign_message({**result, 'client_comms_pubkey': private_key_to_public_key_hex('03'*32)}, self.cell_private)
            with self.assertRaises(StoreError):
                _provider_messages(store, client, deal, run_id, [bad_customer])
            with self.assertRaises(ValueError):
                _provider_messages(store, client, deal, run_id, [{**result, 'signature': '00'*64}])
            self.assertEqual(store.db.execute('SELECT count(*) FROM provider_messages').fetchone()[0], 2)

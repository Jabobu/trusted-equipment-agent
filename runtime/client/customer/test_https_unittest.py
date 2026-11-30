"""Real loopback TLS and maintained-library signature interoperability."""
import datetime
import hashlib
import json
import socket
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

try:
    from cheroot.ssl.builtin import BuiltinSSLAdapter
    from cheroot.wsgi import Server
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from http_message_signatures import HTTPMessageVerifier, HTTPSignatureKeyResolver, algorithms
    from .https import ProviderClient
    from protocol.setup.messages import make_unsigned_message, sign_message
    from protocol.setup.signing import private_key_to_public_key_hex
    AVAILABLE = True
except ImportError:
    AVAILABLE = False


@unittest.skipUnless(AVAILABLE, 'customer HTTPS dependencies are not installed')
class ProviderClientTLS(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(self.key, hashes.SHA256()))
        pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        key_pem = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption())
        cert_path, key_path = Path(self.temp.name) / 'cert.pem', Path(self.temp.name) / 'key.pem'
        cert_path.write_text(pem)
        key_path.write_bytes(key_pem)
        self.spki = hashlib.sha256(self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        self.seen = []
        customer_private = '02' * 32
        public_hex = private_key_to_public_key_hex(customer_private)
        xy = bytes.fromhex(public_hex)
        public_key = ec.EllipticCurvePublicNumbers(int.from_bytes(xy[:32], 'big'), int.from_bytes(xy[32:], 'big'), ec.SECP256R1()).public_key()

        class Resolver(HTTPSignatureKeyResolver):
            def resolve_public_key(self, key_id):
                return public_key if key_id == public_hex else None

        def app(env, start_response):
            headers = {key[5:].replace('_', '-'): value for key, value in env.items() if key.startswith('HTTP_')}
            if env.get('CONTENT_TYPE'):
                headers['Content-Type'] = env['CONTENT_TYPE']
            length = int(env.get('CONTENT_LENGTH') or 0)
            body = env['wsgi.input'].read(length) if length else None
            request = SimpleNamespace(method=env['REQUEST_METHOD'], url='https://' + env['HTTP_HOST'] + env['PATH_INFO'] + ('?' + env['QUERY_STRING'] if env['QUERY_STRING'] else ''), headers=headers)
            try:
                verifier = HTTPMessageVerifier(signature_algorithm=algorithms.ECDSA_P256_SHA256, key_resolver=Resolver())
                verifier.verify(request, require_components=('@method', '@authority', '@path', '@query'), body=body)
                self.seen.append((request.method, request.url, body))
                response = b'{"request_id":"api-1","status":"received"}'
                start_response('202 Accepted', [('Content-Type','application/json'), ('Content-Length', str(len(response)))])
                return [response]
            except Exception as exc:
                response = str(exc).encode()
                start_response('400 Bad Request', [('Content-Length', str(len(response)))])
                return [response]

        self.server = Server(('127.0.0.1', 0), app, numthreads=2)
        self.server.ssl_adapter = BuiltinSSLAdapter(str(cert_path), str(key_path))
        try:
            self.server.prepare()
        except (PermissionError, OSError) as exc:
            self.skipTest('loopback sockets unavailable: ' + str(exc))
        self.thread = threading.Thread(target=self.server.serve, daemon=True)
        self.thread.start()
        self.addCleanup(self.shutdown)
        port = self.server.socket.getsockname()[1]
        self.cell_private = '01' * 32
        self.cell_public = private_key_to_public_key_hex(self.cell_private)
        start = (now - datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
        end = (now + datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
        self.endpoint = sign_message(make_unsigned_message('ProviderEndpoint', run_id='reg', deal_id='00'*32,
            sender_pubkey=self.cell_public, api_url=f'https://127.0.0.1:{port}', tls_certificate_pem=pem,
            tls_spki_sha256=self.spki, valid_from=start, valid_until=end, cell_address='11'*32,
            registry_address='22'*32), self.cell_private)
        self.customer_private = customer_private

    def shutdown(self):
        self.server.stop()
        self.thread.join(timeout=5)

    def test_signed_post_is_verified_by_library(self):
        client = ProviderClient(self.endpoint, self.cell_public, self.customer_private)
        self.assertEqual(client.post_message(b'{"hello":"world"}')['request_id'], 'api-1')
        self.assertEqual(self.seen[0][2], b'{"hello":"world"}')

    def test_wrong_certificate_refused_before_sending(self):
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'other')])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(key, hashes.SHA256()))
        unsigned = dict(self.endpoint)
        unsigned['tls_certificate_pem'] = cert.public_bytes(serialization.Encoding.PEM).decode()
        unsigned.pop('signature')
        client = ProviderClient(sign_message(unsigned, self.cell_private), self.cell_public, self.customer_private)
        with self.assertRaises(ssl.SSLError):
            client.get_lease('ab')
        self.assertEqual(self.seen, [])

    def test_wrong_spki_refused_before_sending(self):
        unsigned = dict(self.endpoint)
        unsigned['tls_spki_sha256'] = '00'*32
        unsigned.pop('signature')
        endpoint = sign_message(unsigned, self.cell_private)
        client = ProviderClient(endpoint, self.cell_public, self.customer_private)
        with self.assertRaises(ssl.SSLError):
            client.get_lease('ab')
        self.assertEqual(self.seen, [])


@unittest.skipUnless(AVAILABLE, 'customer HTTPS dependencies are not installed')
class SigningWithoutSocket(unittest.TestCase):
    def test_signed_post_uses_real_verifier(self):
        from unittest.mock import patch
        now = datetime.datetime.now(datetime.timezone.utc)
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
        spki = hashlib.sha256(key.public_key().public_bytes(serialization.Encoding.DER,
                              serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        private = '01' * 32
        public = private_key_to_public_key_hex(private)
        endpoint = sign_message(make_unsigned_message('ProviderEndpoint', run_id='reg', deal_id='00'*32,
            sender_pubkey=public, api_url='https://example.test:9444',
            tls_certificate_pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
            tls_spki_sha256=spki, valid_from=(now - datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ'),
            valid_until=(now + datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ'),
            cell_address='11'*32, registry_address='22'*32), private)
        client = ProviderClient(endpoint, public, private)
        sent = []
        class FakeConnection:
            def __init__(self, *args, **kwargs):
                self.sock = self
            def connect(self):
                pass
            def getpeercert(self, binary_form=False):
                return cert.public_bytes(serialization.Encoding.DER)
            def request(self, method, path, body, headers):
                sent.append(SimpleNamespace(method=method, url='https://example.test:9444' + path, headers=headers))
            def getresponse(self):
                return SimpleNamespace(status=202, read=lambda *_: b'{"request_id":"api-1","status":"received"}')
            def close(self):
                pass
        class Resolver(HTTPSignatureKeyResolver):
            def resolve_public_key(self, key_id):
                return client.private_key.public_key() if key_id == public else None
        with patch('runtime.client.customer.https.http.client.HTTPSConnection', FakeConnection):
            self.assertEqual(client.post_message(b'{"test":1}')['request_id'], 'api-1')
        verifier = HTTPMessageVerifier(signature_algorithm=algorithms.ECDSA_P256_SHA256, key_resolver=Resolver())
        verifier.verify(sent[0], require_components=('@method','@authority','@path','@query','content-digest'), body=b'{"test":1}')


if __name__ == '__main__':
    unittest.main()

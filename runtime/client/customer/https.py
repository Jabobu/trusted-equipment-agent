"""Pinned TLS and RFC 9421 client for the provider setup API."""
from __future__ import annotations

import base64
import datetime
import hashlib
import http.client
import json
import secrets
import ssl
from types import SimpleNamespace
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from http_message_signatures import HTTPMessageSigner, HTTPSignatureKeyResolver, algorithms

from protocol import provider_api as api
from protocol.setup.messages import verify_provider_endpoint


class ProviderAPIError(RuntimeError):
    def __init__(self, status, body):
        super().__init__(f'provider API returned HTTP {status}')
        self.status = status
        self.body = body


class _Key(HTTPSignatureKeyResolver):
    def __init__(self, private_key, key_id):
        self.private_key = private_key
        self.key_id = key_id

    def resolve_private_key(self, key_id):
        if key_id != self.key_id:
            raise ValueError('unexpected key id')
        return self.private_key

    def resolve_public_key(self, key_id):
        return self.private_key.public_key() if key_id == self.key_id else None


class ProviderClient:
    def __init__(self, endpoint, cell_comms_key, private_key_hex):
        self.endpoint = dict(endpoint)
        self.cell_comms_key = cell_comms_key
        verify_provider_endpoint(self.endpoint, expected_cell_comms_pubkey=cell_comms_key)
        self.url = self.endpoint['api_url'].rstrip('/')
        self.parts = urlsplit(self.url)
        if self.parts.scheme != 'https' or not self.parts.hostname or self.parts.path not in ('', '/') or self.parts.query or self.parts.fragment or self.parts.username:
            raise ValueError('provider API URL must be an HTTPS origin')
        if len(private_key_hex) != 64 or private_key_hex != private_key_hex.lower():
            raise ValueError('invalid customer private key')
        self.private_key = ec.derive_private_key(int(private_key_hex, 16), ec.SECP256R1())
        numbers = self.private_key.public_key().public_numbers()
        self.key_id = (numbers.x.to_bytes(32, 'big') + numbers.y.to_bytes(32, 'big')).hex()
        self.signer = HTTPMessageSigner(signature_algorithm=algorithms.ECDSA_P256_SHA256,
                                        key_resolver=_Key(self.private_key, self.key_id))

    def request(self, method, path, body=None):
        verify_provider_endpoint(self.endpoint, expected_cell_comms_pubkey=self.cell_comms_key)
        if method not in ('GET', 'POST') or not path.startswith('/') or path.startswith('//'):
            raise ValueError('invalid provider request')
        if body is not None and (not isinstance(body, bytes) or len(body) > api.MAX_BODY_BYTES):
            raise ValueError('invalid provider request body')
        headers = {'Content-Type': 'application/json'} if body is not None else {}
        message = SimpleNamespace(method=method, url=self.url + path, headers=headers)
        if path != api.HEALTH_PATH:
            created = datetime.datetime.now(datetime.timezone.utc)
            self.signer.sign(message, key_id=self.key_id, label=api.SIGNATURE_LABEL,
                             created=created, expires=created + datetime.timedelta(seconds=api.SIGNATURE_MAX_AGE_SECONDS),
                             nonce=base64.urlsafe_b64encode(secrets.token_bytes(api.NONCE_BYTES)).decode().rstrip('='),
                             covered_component_ids=api.COVERED_COMPONENTS, body=body)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        # The signed record, not a DNS name or system CA, authenticates this peer.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cadata=self.endpoint['tls_certificate_pem'])
        conn = http.client.HTTPSConnection(self.parts.hostname, self.parts.port or 443,
                                           timeout=api.SOCKET_TIMEOUT_SECONDS, context=context)
        try:
            conn.connect()
            certificate = x509.load_der_x509_certificate(conn.sock.getpeercert(binary_form=True))
            spki = certificate.public_key().public_bytes(serialization.Encoding.DER,
                                                          serialization.PublicFormat.SubjectPublicKeyInfo)
            if not secrets.compare_digest(hashlib.sha256(spki).hexdigest(), self.endpoint['tls_spki_sha256']):
                raise ssl.SSLError('provider SPKI pin mismatch')
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            raw = response.read(api.MAX_BODY_BYTES + 1)
            if len(raw) > api.MAX_BODY_BYTES:
                raise ProviderAPIError(response.status, 'provider response exceeds body limit')
            try:
                value = json.loads(raw)
            except (ValueError, UnicodeDecodeError) as exc:
                raise ProviderAPIError(response.status, raw) from exc
            if not 200 <= response.status < 300:
                raise ProviderAPIError(response.status, value)
            return value
        finally:
            conn.close()

    def post_message(self, envelope_bytes):
        return self.request('POST', api.MESSAGES_PATH, envelope_bytes)

    def get_request(self, request_id):
        return self.request('GET', api.request_path(request_id))

    def get_lease(self, deal_id):
        return self.request('GET', api.lease_path(deal_id))

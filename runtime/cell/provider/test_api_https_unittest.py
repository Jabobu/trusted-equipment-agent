"""Provider API over real TLS using the customer runtime and maintained signer.

Run with the provider/customer dependency environment using unittest.  The
ordinary host suite skips this module when those optional dependencies are absent.
"""
import base64
import datetime
import errno
import hashlib
import http.client
import io
import json
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from http_message_signatures import HTTPMessageSigner, HTTPSignatureKeyResolver, algorithms
    import cheroot
    from runtime.client.customer.https import ProviderAPIError, ProviderClient
    from protocol.setup.messages import make_unsigned_message, sign_message
    from protocol.setup.signing import private_key_to_public_key_hex
    from runtime.cell.provider.store import SqliteStore
    from protocol import provider_api as contract
    AVAILABLE = True
except ImportError:
    AVAILABLE = False


def manager_materials(deal_number, customer_key, certificate):
    """Produce a cryptographically valid package and its paired messages."""
    from protocol.opening.atomic_protocol import build_opening_request_v1
    from protocol.opening.cell_commitment_statement import build_statement, opening_challenge, opening_platform_challenge, PURPOSE_OPENING
    from protocol.opening.open_flow import make_opening_package, make_opening_authorization, make_init_deposit_notice
    from protocol.receipts.platform_attestation import (ALGORITHM_P256_SHA256, LEASE_EXECUTION_TA_UUID,
        PURPOSE_OPENING as PLATFORM_PURPOSE_OPENING, compute_attestation_key_id)
    from protocol.setup.signing import sign_digest_hex
    from ecdsa import NIST256p, SigningKey
    from ecdsa.util import sigencode_string
    def field(n):
        return n.to_bytes(32, 'big').hex()
    auth_key, receipt_key, attest_key = '04' * 32, '05' * 32, '06' * 32
    request = build_opening_request_v1(deal_id=bytes.fromhex(field(deal_number)),
        chain_context=bytes.fromhex(field(14)), registry_address=bytes.fromhex(field(15)),
        registry_root=bytes.fromhex(field(2)), registered_cell_leaf=bytes.fromhex(field(3)),
        client_authorization_public_key=bytes.fromhex(private_key_to_public_key_hex(auth_key)))
    request_hash = hashlib.sha256(request).digest()
    receipt_public = bytes.fromhex(private_key_to_public_key_hex(receipt_key))
    statement = build_statement(purpose=PURPOSE_OPENING, chain_context=bytes.fromhex(field(14)),
        registry_address=bytes.fromhex(field(15)), registered_cell_leaf=bytes.fromhex(field(3)),
        cell_commitment=bytes.fromhex(field(4)), commitment_epoch=1,
        challenge=opening_challenge(request_hash, bytes.fromhex(field(6))),
        receipt_public_key_hash=hashlib.sha256(receipt_public).digest(), policy_context=bytes.fromhex(field(5)))
    statement_signature = sign_digest_hex(receipt_key, hashlib.sha256(statement).digest())
    attest_public = bytes.fromhex(private_key_to_public_key_hex(attest_key))
    transcript = bytearray(308)
    transcript[:27] = b'MFG_PLATFORM_ATTESTATION_V1'
    transcript[27:29] = (1).to_bytes(2, 'big')
    transcript[29:33] = (308).to_bytes(4, 'big')
    transcript[33] = PLATFORM_PURPOSE_OPENING
    transcript[36:68] = opening_platform_challenge(request_hash, statement)
    transcript[68:100] = hashlib.sha256(b'test-device').digest()
    transcript[100:132] = compute_attestation_key_id(attest_public)
    transcript[132:196] = receipt_public
    transcript[196:212] = LEASE_EXECUTION_TA_UUID
    transcript[212:244] = hashlib.sha256(b'test-shdr').digest()
    transcript[244:276] = hashlib.sha256(b'test-ta').digest()
    transcript[276:308] = hashlib.sha256(b'test-tee').digest()
    signature = SigningKey.from_string(bytes.fromhex(attest_key), curve=NIST256p).sign_digest_deterministic(
        hashlib.sha256(transcript).digest(), hashfunc=hashlib.sha256, sigencode=sigencode_string)
    r, sig_s = int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:], 'big')
    if sig_s > NIST256p.order // 2:
        sig_s = NIST256p.order - sig_s
    signature = r.to_bytes(32, 'big') + sig_s.to_bytes(32, 'big')
    evidence = bytes(transcript) + ALGORITHM_P256_SHA256.to_bytes(2, 'big') + (64).to_bytes(2, 'big') + attest_public + (64).to_bytes(2, 'big') + signature
    package = make_opening_package(run_id='api-race', comms_private_key_hex='01' * 32,
        opening_request_hex=request.hex(), registry_root=field(2), admission_profile_commitment=field(5),
        registered_cell_leaf=field(3), cell_commitment=field(4), device_binding_commitment=field(7),
        availability_epoch_snapshot=field(6), platform_attestation_evidence_hex=evidence.hex(),
        cell_commitment_statement_hex=statement.hex(), cell_commitment_statement_signature_hex=statement_signature,
        commitment_epoch=1, chain_context=field(14), registry_address=field(15),
        coordinator_tls_host='localhost', coordinator_tls_port=9443, coordinator_tls_cert_pem=certificate)
    authorization = make_opening_authorization(package, comms_private_key_hex=customer_key,
        client_authorization_private_key_hex=auth_key, deal_terms_commitment=field(8),
        registry_merkle_path=[field(i + 20) for i in range(8)], registry_merkle_index_bits=[False] * 8)
    notice = make_init_deposit_notice(run_id=package['run_id'], deal_id=package['deal_id'],
        comms_private_key_hex=customer_key, channel_address=field(10 + deal_number),
        tx_hash=field(11 + deal_number), deal_terms_commitment=authorization['deal_terms_commitment'])
    return package, authorization, notice


def exercise_manager_ordering(test, store, certificate, key_path, post, get, *, include_withdrawal=True):
    """Run real inbox consumers after simultaneous competing API submissions."""
    from dataclasses import asdict
    from protocol.setup.messages import message_hash_hex
    from runtime.cell.provider.admission import IssuedPackage
    from runtime.cell.provider.admission_step import admit_from_inbox
    from runtime.cell.provider.setup_messages import SetupMessageStore
    from runtime.cell.provider.manager import run_once
    from runtime.cell.provider.policy import Policy
    from runtime.cell.provider.store import digest
    from runtime.cell.provider.withdrawal import withdraw_packages
    class Coordinator:
        def __init__(self):
            self.requests = []
        def observe(self, lease_id):
            return {'job_phase': 'idle', 'in_flight_operation': None, 'generation': 0,
                    'blocked_reason': None, 'begin_used': False, 'ta_lease_state': 'none',
                    'executor_state': 'ready', 'last_refusal_reason': None,
                    'customer_idle_seconds': None, 'ta_pending': None, 'cleanup_block': None}
        def request(self, request):
            self.requests.append(request)
            return {'ok': True, 'result': {'activation_digest': 'ab' * 32}}
    class Chain:
        def available_at_epoch(self, epoch): return True
        def acceptance_deadline(self, channel): return 100
        def channel_state(self, channel): return SimpleNamespace(challenge_window=20)
    policy = Policy.from_dict({'version': 1, 'allowed_scopes': ['state.read', 'job.begin'],
        'allowed_prc_scope_mask': 3, 'min_escrow': 1, 'max_escrow': 1000,
        'min_transitions': 1, 'max_transitions': 10, 'accepted_token_classes': ['0x' + 'ab' * 32],
        'deadline_margin_blocks': 5, 'setup_timeout_blocks': 47, 'idle_time_seconds': 300,
        'min_challenge_window_blocks': 20, 'customer_grace_blocks': 5})
    coordinator = Coordinator()
    key_path.write_text('01' * 32)
    ctx = SimpleNamespace(store=store, messages=SetupMessageStore(store), coordinator=coordinator,
                          chain=Chain(), policy=policy,
                          config={'package_lifetime_blocks': 20, 'cell_comms_private_key': str(key_path)})
    materials = []
    for number, customer_key in ((1, '02' * 32), (2, '03' * 32)):
        package, authorization, notice = manager_materials(number, customer_key, certificate)
        customer_public = private_key_to_public_key_hex(customer_key)
        issued = IssuedPackage(package, package['run_id'], package['deal_id'],
            private_key_to_public_key_hex('01' * 32), customer_public, certificate, 'cell')
        store.append(package['deal_id'], action_id='issue', step='opening_package', kind='result',
                     input_digest=digest(package), evidence={'issued': asdict(issued), 'issued_block': 10})
        materials.append((customer_key, package, authorization, notice))
    old_key, old_package, old_auth, old_notice = materials[0]
    new_key, new_package, new_auth, new_notice = materials[1]
    withdrawal = sign_message(make_unsigned_message('PackageWithdrawal', run_id=old_package['run_id'],
        deal_id=old_package['deal_id'], sender_pubkey=private_key_to_public_key_hex(old_key),
        opening_package_hash=message_hash_hex(old_package), opening_request_hash=old_package['opening_request_hash'],
        cell_comms_pubkey=private_key_to_public_key_hex('01' * 32)), old_key)
    old_auth_id = post(old_key, old_auth)['request_id']
    old_notice_id = post(old_key, old_notice)['request_id']
    new_auth_id = post(new_key, new_auth)['request_id']
    new_notice_id = post(new_key, new_notice)['request_id']
    withdrawal_id = post(old_key, withdrawal)['request_id'] if include_withdrawal else None
    test.assertEqual(get(old_key, old_auth_id)['status'], 'received')
    outcomes = run_once(ctx, current_block=11, steps=[withdraw_packages, admit_from_inbox])
    if not include_withdrawal:
        # The first valid pair durably claims the one slot. The next pair is
        # refused by the same manager poll, regardless of HTTP arrival order.
        test.assertTrue(any(o['lease_id'] == old_package['deal_id'] and o['status'] == 'admitted' for o in outcomes), outcomes)
        test.assertTrue(any(o['lease_id'] == new_package['deal_id'] and o['status'] == 'refused' for o in outcomes), outcomes)
        test.assertEqual(store.slot()['lease_id'], old_package['deal_id'])
        test.assertEqual(len(coordinator.requests), 1)
        test.assertEqual(get(old_key, old_auth_id)['status'], 'admitted')
        # An unclaimed pair refusal does not finalize the individual message.
        test.assertEqual(get(new_key, new_auth_id)['status'], 'pending')
        test.assertIn('refused', get(new_key, new_auth_id)['reason'])
        return
    test.assertEqual(outcomes[0]['status'], 'withdrawn')
    test.assertTrue(any(o['lease_id'] == new_package['deal_id'] and o['status'] == 'admitted' for o in outcomes), outcomes)
    test.assertEqual(store.slot()['lease_id'], new_package['deal_id'])
    test.assertEqual(len(coordinator.requests), 1)
    test.assertEqual(get(old_key, withdrawal_id)['status'], 'withdrawn')
    test.assertEqual(get(old_key, old_auth_id)['reason'], 'package withdrawn')
    test.assertEqual(get(old_key, old_notice_id)['reason'], 'package withdrawn')
    test.assertEqual(get(new_key, new_auth_id)['status'], 'admitted')
    test.assertEqual(get(new_key, new_notice_id)['status'], 'admitted')
    before = store.records(new_package['deal_id'])
    test.assertEqual(post(old_key, old_auth)['request_id'], old_auth_id)
    run_once(ctx, current_block=12, steps=[withdraw_packages, admit_from_inbox])
    test.assertEqual(store.records(new_package['deal_id']), before)
    test.assertEqual(store.slot()['lease_id'], new_package['deal_id'])
    test.assertEqual(len(coordinator.requests), 1)


@unittest.skipUnless(AVAILABLE, 'provider HTTPS dependencies are not installed')
class ProviderHTTPS(unittest.TestCase):
    def setUp(self):
        from runtime.cell.provider.api_server import ProviderAPIServer
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.db = root / 'state' / 'provider.sqlite'
        self.store = SqliteStore(root / 'store', self.db, create=True, require_guard=False)
        self.addCleanup(self.store.close)
        self.key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, '127.0.0.1')])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(self.key, hashes.SHA256()))
        self.pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        cert_path, key_path = root / 'cert.pem', root / 'key.pem'
        cert_path.write_text(self.pem)
        key_path.write_bytes(self.key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.spki = hashlib.sha256(self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        self.cert_path, self.key_path = cert_path, key_path
        self.server = ProviderAPIServer(self.db, '127.0.0.1', 0, cert_path, key_path)
        try:
            self.server.start()
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EACCES) or 'Operation not permitted' in str(exc):
                self.skipTest('loopback sockets unavailable: ' + str(exc))
            raise
        self.addCleanup(self.server.stop)
        self.port = self.server.port
        self.cell_key = '01' * 32
        self.cell_public = private_key_to_public_key_hex(self.cell_key)
        self.endpoint = self.make_endpoint()
        self.client = self.make_client('02' * 32)
        self.other = self.make_client('03' * 32)

    def make_endpoint(self, **changes):
        now = datetime.datetime.now(datetime.timezone.utc)
        fields = dict(api_url=f'https://127.0.0.1:{self.port}', tls_certificate_pem=self.pem,
                      tls_spki_sha256=self.spki,
                      valid_from=(now - datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ'),
                      valid_until=(now + datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ'),
                      cell_address='11' * 32, registry_address='22' * 32)
        fields.update(changes)
        return sign_message(make_unsigned_message('ProviderEndpoint', run_id='registration',
            deal_id='00' * 32, sender_pubkey=self.cell_public, **fields), self.cell_key)

    def make_client(self, key):
        return ProviderClient(self.endpoint, self.cell_public, key)

    def notice(self, key='02' * 32, deal='44' * 32, run='test'):
        message = make_unsigned_message('InitDepositNotice', run_id=run, deal_id=deal,
            sender_pubkey=private_key_to_public_key_hex(key), channel_address='55' * 32,
            tx_hash='66' * 32, deal_terms_commitment='77' * 32)
        return sign_message(message, key)

    @staticmethod
    def encode(message):
        return json.dumps(message, separators=(',', ':')).encode()

    def signed(self, method, path, body=None, *, key='02' * 32, created=None,
               expires=None, nonce=None, components=None):
        private = ec.derive_private_key(int(key, 16), ec.SECP256R1())
        key_id = private_key_to_public_key_hex(key)
        class Resolver(HTTPSignatureKeyResolver):
            def resolve_private_key(self, requested):
                return private if requested == key_id else None
        headers = {'Content-Type': 'application/json'} if body is not None else {}
        msg = SimpleNamespace(method=method, url=f'https://127.0.0.1:{self.port}' + path, headers=headers)
        created = created or datetime.datetime.now(datetime.timezone.utc)
        expires = expires or created + datetime.timedelta(seconds=60)
        nonce = nonce or base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip('=')
        signer = HTTPMessageSigner(signature_algorithm=algorithms.ECDSA_P256_SHA256, key_resolver=Resolver())
        signer.sign(msg, key_id=key_id, label='sig1', created=created, expires=expires,
                    nonce=nonce, covered_component_ids=components or contract.COVERED_COMPONENTS, body=body)
        return headers

    def raw(self, method, path, body=None, headers=None):
        context = ssl.create_default_context(cadata=self.pem)
        context.check_hostname = False
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        conn = http.client.HTTPSConnection('127.0.0.1', self.port, context=context, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            data = response.read()
            return response.status, dict(response.getheaders()), data
        finally:
            conn.close()

    def declared_oversize(self, path, headers, length):
        """Send only the headers of an over-limit request and read the reply.

        The server refuses on the declared Content-Length and closes the connection,
        so a client still writing a large body would see a broken pipe instead.
        """
        context = ssl.create_default_context(cadata=self.pem)
        context.check_hostname = False
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        conn = http.client.HTTPSConnection('127.0.0.1', self.port, context=context, timeout=10)
        try:
            conn.putrequest('POST', path, skip_accept_encoding=True)
            for name, value in headers.items():
                conn.putheader(name, value)
            conn.putheader('Content-Length', str(length))
            conn.endheaders()
            response = conn.getresponse()
            response.read()
            return response.status
        finally:
            conn.close()

    def manager_ordering_over_tls(self, include_withdrawal):
        self.store.set_intake_paused(False)
        clients = {'02' * 32: self.client, '03' * 32: self.other}
        def post(key, message):
            return clients[key].post_message(self.encode(message))
        def get(key, request_id):
            return clients[key].get_request(request_id)
        exercise_manager_ordering(self, self.store, self.pem, Path(self.temp.name) / 'cell.key', post, get, include_withdrawal=include_withdrawal)

    def test_manager_ordering_and_old_customer_replay_over_tls(self):
        self.manager_ordering_over_tls(True)

    def test_competing_admissions_over_tls(self):
        self.manager_ordering_over_tls(False)

    def test_paused_intake_health_and_durable_idempotency(self):
        body = self.encode(self.notice())
        self.assertEqual(self.client.request('GET', '/health'), {'ok': True})
        with self.assertRaises(ProviderAPIError) as failed:
            self.client.post_message(body)
        self.assertEqual(failed.exception.status, 503)
        self.store.set_intake_paused(False)
        first = self.client.post_message(body)
        self.assertEqual(first, {'request_id': 'api-1', 'status': 'received'})
        self.assertEqual(self.client.get_request(first['request_id'])['status'], 'received')
        # Simulate losing the response and reconnecting with a fresh signature.
        retry = self.client.post_message(body)
        self.assertEqual(retry['request_id'], first['request_id'])
        self.assertEqual(self.store.conn.execute('SELECT count(*) FROM inbox').fetchone()[0], 1)
        self.store.set_intake_paused(True)
        self.assertEqual(self.client.get_request(first['request_id'])['request_id'], first['request_id'])
        with self.assertRaises(ProviderAPIError) as failed:
            self.client.post_message(body)
        self.assertEqual(failed.exception.status, 503)

    def test_owner_scope_and_two_customers(self):
        self.store.set_intake_paused(False)
        first = self.client.post_message(self.encode(self.notice()))
        second_deal = '88' * 32
        second = self.other.post_message(self.encode(self.notice('03' * 32, second_deal)))
        self.assertEqual(self.client.get_request(first['request_id'])['request_id'], first['request_id'])
        self.assertEqual(self.other.get_request(second['request_id'])['request_id'], second['request_id'])
        for client, path in ((self.other, '/v1/requests/' + first['request_id']),
                             (self.client, '/v1/requests/' + second['request_id']),
                             (self.other, '/v1/leases/' + '44' * 32),
                             (self.client, '/v1/requests/api-999999')):
            with self.assertRaises(ProviderAPIError) as failed:
                client.request('GET', path)
            self.assertEqual(failed.exception.status, 404)

    def test_authentication_failures_and_nonce_replay(self):
        self.store.set_intake_paused(False)
        path = '/v1/messages'
        body = self.encode(self.notice())
        now = datetime.datetime.now(datetime.timezone.utc)
        cases = [({}, body),
                 (self.signed('POST', path, body, components=('@method', '@authority', '@path')), body),
                 (self.signed('POST', path, body, created=now - datetime.timedelta(seconds=301),
                              expires=now - datetime.timedelta(seconds=241)), body),
                 (self.signed('POST', path, body, created=now - datetime.timedelta(seconds=70),
                              expires=now - datetime.timedelta(seconds=10)), body),
                 (self.signed('POST', path, body, created=now, expires=now + datetime.timedelta(seconds=61)), body),
                 (self.signed('POST', path, body), body + b' '),
                 (self.signed('POST', path, body, key='03' * 32), body)]
        bad = dict(self.notice()); bad['signature'] = '00' * 64
        bad_body = self.encode(bad)
        cases.append((self.signed('POST', path, bad_body), bad_body))
        unknown = dict(self.notice()); unknown['message_type'] = 'Unknown'
        unknown_body = self.encode(unknown)
        cases.append((self.signed('POST', path, unknown_body), unknown_body))
        for headers, payload in cases:
            with self.subTest(headers=headers):
                status, _, _ = self.raw('POST', path, payload, headers)
                self.assertFalse(200 <= status < 300, status)
        headers = self.signed('POST', path, body)
        self.assertEqual(self.raw('POST', path, body, headers)[0], 202)
        self.assertFalse(200 <= self.raw('POST', path, body, headers)[0] < 300)
        self.assertEqual(self.store.conn.execute('SELECT count(*) FROM inbox').fetchone()[0], 1)

    def test_limits_and_duplicate_at_capacity(self):
        self.store.set_intake_paused(False)
        path = '/v1/messages'
        body = b'x' * (contract.MAX_BODY_BYTES + 1)
        headers = {k: v for k, v in self.signed('POST', path, body).items() if k.lower() != 'content-length'}
        self.assertEqual(self.declared_oversize(path, headers, len(body)), 413)
        bodies = [self.encode(self.notice(run='test-' + str(i))) for i in range(9)]
        first = self.client.post_message(bodies[0])
        for item in bodies[1:8]:
            self.client.post_message(item)
        with self.assertRaises(ProviderAPIError) as failed:
            self.client.post_message(bodies[8])
        self.assertEqual(failed.exception.status, 429)
        self.assertEqual(self.client.post_message(bodies[0])['request_id'], first['request_id'])

    def test_restart_preserves_delivery_and_nonce(self):
        self.store.set_intake_paused(False)
        path = '/v1/messages'
        body = self.encode(self.notice())
        headers = self.signed('POST', path, body)
        self.assertEqual(self.raw('POST', path, body, headers)[0], 202)
        from runtime.cell.provider.api_server import ProviderAPIServer
        self.server.stop()
        self.server = ProviderAPIServer(self.db, '127.0.0.1', self.port, self.cert_path, self.key_path)
        self.server.start()
        self.addCleanup(self.server.stop)
        self.assertFalse(200 <= self.raw('POST', path, body, headers)[0] < 300)
        self.assertEqual(self.client.post_message(body)['request_id'], 'api-1')
        self.assertEqual(self.client.get_request('api-1')['status'], 'received')

    def test_actor_wait_does_not_block_api(self):
        # A real poll step waits for a 60-second actor subprocess. Requests
        # must work throughout that wait and the actor must finish normally.
        started = threading.Event()
        finished = threading.Event()
        actor = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
        from runtime.cell.provider.manager import run_once
        errors = []
        def fake_actor_step(ctx, *, current_block):
            started.set()
            self.assertEqual(actor.wait(), 0)
            return []
        def poll():
            try:
                run_once(SimpleNamespace(store=None), current_block=1, steps=[fake_actor_step])
            except BaseException as exc:
                errors.append(exc)
            finally:
                finished.set()
        waiter = threading.Thread(target=poll, daemon=True)
        waiter.start()
        self.addCleanup(lambda: waiter.join(timeout=5))
        self.addCleanup(lambda: actor.terminate() if actor.poll() is None else None)
        self.assertTrue(started.wait(5))
        for delay in (0, 25, 25):
            if delay:
                self.assertFalse(finished.wait(delay))
            before = time.monotonic()
            self.assertEqual(self.client.request('GET', '/health'), {'ok': True})
            self.assertLess(time.monotonic() - before, 5)
            self.assertIsNone(actor.poll())
        self.assertTrue(finished.wait(20))
        waiter.join(timeout=1)
        self.assertEqual(errors, [])
        self.assertEqual(actor.returncode, 0)

    def test_handler_pool_queues_seventeenth_request(self):
        # Hold real WSGI handlers only after TLS has completed, so observing
        # the seventeenth entry proves that a worker was actually freed.
        permits = threading.Semaphore(0)
        all_started = threading.Event()
        seventeenth_started = threading.Event()
        lock = threading.Lock()
        entries = []
        errors = []
        app = self.server.server.wsgi_app
        def blocked_app(env, start_response):
            with lock:
                entries.append(time.monotonic())
                if len(entries) == contract.MAX_CONCURRENT_HANDLERS:
                    all_started.set()
                if len(entries) > contract.MAX_CONCURRENT_HANDLERS:
                    seventeenth_started.set()
            if not permits.acquire(timeout=8):
                raise RuntimeError('test did not release handler')
            return app(env, start_response)
        self.server.server.wsgi_app = blocked_app
        self.store.set_intake_paused(False)
        requests = []
        for index in range(contract.MAX_CONCURRENT_HANDLERS + 1):
            key = (index + 2).to_bytes(32, 'big').hex()
            requests.append((self.make_client(key), self.encode(self.notice(key=key, run='load-' + str(index)))))
        results = [None] * len(requests)
        def request(index):
            try:
                client, body = requests[index]
                results[index] = client.post_message(body)
            except BaseException as exc:
                with lock:
                    errors.append(exc)
        threads = [threading.Thread(target=request, args=(index,), daemon=True)
                   for index in range(len(requests))]
        try:
            for thread in threads[:-1]:
                thread.start()
            self.assertTrue(all_started.wait(5), 'first 16 requests did not reach handlers')
            threads[-1].start()
            self.assertFalse(seventeenth_started.wait(0.5), 'server exceeded handler limit')
            permits.release()
            self.assertTrue(seventeenth_started.wait(5), 'queued request did not enter after a handler exited')
        finally:
            for _ in threads:
                permits.release()
            for thread in threads:
                if thread.ident is not None:
                    thread.join(timeout=5)
            self.server.server.wsgi_app = app
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(len(entries), contract.MAX_CONCURRENT_HANDLERS + 1)
        self.assertEqual(len({result['request_id'] for result in results}), len(requests))
        self.assertTrue(all(result['status'] == 'received' for result in results))
        self.assertEqual(self.store.conn.execute('SELECT count(*) FROM inbox').fetchone()[0], len(requests))
        for (client, body), original in zip(requests, results):
            self.assertEqual(client.post_message(body)['request_id'], original['request_id'])

    def test_dropped_request_before_body_does_not_create_delivery(self):
        self.store.set_intake_paused(False)
        body = self.encode(self.notice())
        headers = self.signed('POST', '/v1/messages', body)
        context = ssl.create_default_context(cadata=self.pem)
        context.check_hostname = False
        conn = http.client.HTTPSConnection('127.0.0.1', self.port, context=context, timeout=10)
        conn.connect()
        conn.putrequest('POST', '/v1/messages')
        conn.putheader('Content-Length', str(len(body)))
        for name, value in headers.items():
            conn.putheader(name, value)
        conn.endheaders()
        conn.send(body[:10])
        conn.close()
        # A subsequent signed health/read proves the server remains responsive;
        # the incomplete request never enters the durable inbox.
        self.assertEqual(self.client.request('GET', '/health'), {'ok': True})
        self.assertEqual(self.store.conn.execute('SELECT count(*) FROM inbox').fetchone()[0], 0)

    def test_wrong_certificate_is_refused(self):
        from runtime.cell.provider.tests.https_fixture import make_certificate
        other_dir = Path(self.temp.name) / 'other'
        other_dir.mkdir()
        other_cert, _, *_ = make_certificate(other_dir)
        endpoint = self.make_endpoint(tls_certificate_pem=Path(other_cert).read_text())
        with self.assertRaises(ssl.SSLError):
            ProviderClient(endpoint, self.cell_public, '02' * 32).get_lease('44' * 32)

    def test_customer_pin_and_endpoint_validity(self):
        bad = self.make_endpoint(tls_spki_sha256='00' * 32)
        with self.assertRaises(ssl.SSLError):
            ProviderClient(bad, self.cell_public, '02' * 32).get_lease('44' * 32)
        now = datetime.datetime.now(datetime.timezone.utc)
        expired = self.make_endpoint(valid_from=(now - datetime.timedelta(days=2)).strftime('%Y-%m-%dT%H:%M:%SZ'),
                                     valid_until=(now - datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ'))
        with self.assertRaises(ValueError):
            ProviderClient(expired, self.cell_public, '02' * 32)


@unittest.skipUnless(AVAILABLE, 'provider HTTPS dependencies are not installed')
class ProviderWSGI(unittest.TestCase):
    """The same signed requests exercise the handler when sockets are unavailable."""
    def setUp(self):
        from runtime.cell.provider.api_server import ProviderAPIServer
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = SqliteStore(root / 'store', root / 'state.sqlite', create=True, require_guard=False)
        self.addCleanup(self.store.close)
        from runtime.cell.provider.tests.https_fixture import make_certificate
        cert_path, key_path, *_ = make_certificate(root)
        self.certificate = Path(cert_path).read_text()
        self.server = ProviderAPIServer(self.store.db_path, '127.0.0.1', 0, cert_path, key_path)
        self.store.set_intake_paused(False)
        self.key = '02' * 32
        self.public = private_key_to_public_key_hex(self.key)
        self.private = ec.derive_private_key(int(self.key, 16), ec.SECP256R1())

    def signed(self, method, path, body=None, *, nonce=None, created=None, expires=None, components=None):
        from runtime.client.customer.https import _Key
        headers = {}
        message = SimpleNamespace(method=method, url='https://localhost:9444' + path, headers=headers)
        created = created or datetime.datetime.now(datetime.timezone.utc)
        HTTPMessageSigner(signature_algorithm=algorithms.ECDSA_P256_SHA256,
            key_resolver=_Key(self.private, self.public)).sign(
                message, key_id=self.public, label='sig1', created=created,
                expires=expires or created + datetime.timedelta(seconds=60),
                nonce=nonce or base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip('='),
                covered_component_ids=components or contract.COVERED_COMPONENTS, body=body)
        return headers

    def request(self, method, path, body=None, headers=None):
        path, _, query = path.partition('?')
        env = {'REQUEST_METHOD': method, 'PATH_INFO': path, 'QUERY_STRING': query,
               'HTTP_HOST': 'localhost:9444', 'CONTENT_LENGTH': str(len(body or b'')),
               'wsgi.input': io.BytesIO(body or b'')}
        for key, value in (headers or {}).items():
            env['HTTP_' + key.upper().replace('-', '_')] = value
        return self.server._handle(env)

    def manager_ordering(self, include_withdrawal):
        def use_key(key):
            self.key = key
            self.public = private_key_to_public_key_hex(key)
            self.private = ec.derive_private_key(int(key, 16), ec.SECP256R1())
        def post(key, message):
            use_key(key)
            body = json.dumps(message).encode()
            status, value, _ = self.request('POST', '/v1/messages', body, self.signed('POST', '/v1/messages', body))
            self.assertIn(status, (200, 202))
            return value
        def get(key, request_id):
            use_key(key)
            path = '/v1/requests/' + request_id
            status, value, _ = self.request('GET', path, headers=self.signed('GET', path))
            self.assertEqual(status, 200)
            return value
        exercise_manager_ordering(self, self.store, self.certificate, Path(self.temp.name) / 'cell.key', post, get, include_withdrawal=include_withdrawal)

    def test_manager_ordering_and_old_customer_replay(self):
        self.manager_ordering(True)

    def test_competing_admissions(self):
        self.manager_ordering(False)

    def test_handler_pool_is_bounded(self):
        self.assertEqual(self.server.server.requests.min, contract.MAX_CONCURRENT_HANDLERS)
        self.assertEqual(self.server.server.requests.max, contract.MAX_CONCURRENT_HANDLERS)
        self.assertEqual(self.server.server.timeout, contract.SOCKET_TIMEOUT_SECONDS)

    def test_customer_signer_nonce_digest_and_intake(self):
        envelope = sign_message(make_unsigned_message('InitDepositNotice', run_id='test',
            deal_id='44' * 32, sender_pubkey=self.public, channel_address='55' * 32,
            tx_hash='66' * 32, deal_terms_commitment='77' * 32), self.key)
        body = json.dumps(envelope).encode()
        path = '/v1/messages'
        headers = self.signed('POST', path, body)
        status, data, _ = self.request('POST', path, body, headers)
        self.assertEqual((status, data), (202, {'request_id': 'api-1', 'status': 'received'}))
        self.assertEqual(self.request('POST', path, body, headers)[0], 401)
        self.assertEqual(self.request('POST', path, body + b' ', self.signed('POST', path, body))[0], 401)
        self.assertEqual(self.request('POST', path, body, self.signed('POST', path, body))[0], 200)
        self.store.set_intake_paused(True)
        self.assertEqual(self.request('POST', path, body, self.signed('POST', path, body))[0], 503)
        status, data, _ = self.request('GET', '/v1/requests/api-1', headers=self.signed('GET', '/v1/requests/api-1'))
        self.assertEqual((status, data['request_id']), (200, 'api-1'))
        self.assertEqual(self.store.conn.execute('SELECT count(*) FROM inbox').fetchone()[0], 1)

    def test_signature_binding_and_owner_scope(self):
        path = '/v1/messages'
        envelope = sign_message(make_unsigned_message('InitDepositNotice', run_id='test',
            deal_id='44' * 32, sender_pubkey=self.public, channel_address='55' * 32,
            tx_hash='66' * 32, deal_terms_commitment='77' * 32), self.key)
        body = json.dumps(envelope).encode()
        self.assertEqual(self.request('POST', path, body, self.signed('POST', path, body))[0], 202)
        bad = dict(envelope, signature='00' * 64)
        bad_body = json.dumps(bad).encode()
        self.assertEqual(self.request('POST', path, bad_body, self.signed('POST', path, bad_body))[0], 400)
        bad = dict(envelope, message_type='Unknown')
        bad_body = json.dumps(bad).encode()
        self.assertEqual(self.request('POST', path, bad_body, self.signed('POST', path, bad_body))[0], 400)
        own_key, own_private, own_public = self.key, self.private, self.public
        self.key = '03' * 32
        self.private = ec.derive_private_key(int(self.key, 16), ec.SECP256R1())
        self.public = private_key_to_public_key_hex(self.key)
        self.assertEqual(self.request('POST', path, body, self.signed('POST', path, body))[0], 400)
        lookup = '/v1/requests/api-1'
        absent = '/v1/requests/api-999'
        self.assertEqual(self.request('GET', lookup, headers=self.signed('GET', lookup))[:2],
                         self.request('GET', absent, headers=self.signed('GET', absent))[:2])
        self.key, self.private, self.public = own_key, own_private, own_public

    def test_body_and_per_key_bounds(self):
        path = '/v1/messages'
        oversized = b'x' * (contract.MAX_BODY_BYTES + 1)
        self.assertEqual(self.request('POST', path, oversized)[0], 413)
        bodies = []
        for index in range(9):
            envelope = sign_message(make_unsigned_message('InitDepositNotice', run_id='test-' + str(index),
                deal_id='44' * 32, sender_pubkey=self.public, channel_address='55' * 32,
                tx_hash='66' * 32, deal_terms_commitment='77' * 32), self.key)
            bodies.append(json.dumps(envelope).encode())
        for body in bodies[:8]:
            self.assertEqual(self.request('POST', path, body, self.signed('POST', path, body))[0], 202)
        status, _, headers = self.request('POST', path, bodies[8], self.signed('POST', path, bodies[8]))
        self.assertEqual(status, 429)
        self.assertIn('Retry-After', dict(headers))
        self.assertEqual(self.request('POST', path, bodies[0], self.signed('POST', path, bodies[0]))[0], 200)
        query = '/v1/leases?limit=51'
        self.assertEqual(self.request('GET', query, headers=self.signed('GET', query))[0], 400)

    def test_global_bound_and_pagination(self):
        from protocol.opening.atomic_protocol import build_opening_request_v1
        for index in range(1, 4):
            deal = index.to_bytes(32, 'big')
            encoded = build_opening_request_v1(deal_id=deal, chain_context=(4).to_bytes(32, 'big'),
                registry_address=(5).to_bytes(32, 'big'), registry_root=(6).to_bytes(32, 'big'),
                registered_cell_leaf=(7).to_bytes(32, 'big'), client_authorization_public_key=bytes.fromhex(self.public))
            message = sign_message(make_unsigned_message('OpeningRequest', run_id='test', deal_id=deal.hex(),
                sender_pubkey=self.public, opening_request_hex=encoded.hex(),
                opening_request_hash=hashlib.sha256(encoded).hexdigest()), self.key)
            body = json.dumps(message).encode()
            self.assertEqual(self.request('POST', '/v1/messages', body, self.signed('POST', '/v1/messages', body))[0], 202)
        query = '/v1/leases?limit=2'
        status, page, _ = self.request('GET', query, headers=self.signed('GET', query))
        self.assertEqual(status, 200)
        self.assertEqual([item['deal_id'] for item in page['leases']], [(3).to_bytes(32, 'big').hex(), (2).to_bytes(32, 'big').hex()])
        query = '/v1/leases?limit=2&cursor=' + page['next_cursor']
        status, page, _ = self.request('GET', query, headers=self.signed('GET', query))
        self.assertEqual(status, 200)
        self.assertEqual([item['deal_id'] for item in page['leases']], [(1).to_bytes(32, 'big').hex()])
        self.assertIsNone(page['next_cursor'])
        # Populate independent keys without expensive signing; handlers count rows,
        # while each row's schema and uniqueness constraints remain enforced.
        self.store.conn.executemany(
            "INSERT INTO inbox (delivery_id,message_type,sender_pubkey,deal_id,message_hash,retained_ref,envelope_json,received_at,acked_at) VALUES (?,?,?,?,?,NULL,?,?,NULL)",
            [('other-' + str(i), 'InitDepositNotice', 'other-' + str(i), 'deal-' + str(i),
              'hash-' + str(i), '{}', 'now') for i in range(509)])
        self.store.conn.execute("UPDATE inbox SET acked_at='done' WHERE sender_pubkey=?", (self.public,))
        # 509 unacknowledged + three more = 512, from keys other than this client.
        self.store.conn.executemany("INSERT INTO inbox (delivery_id,message_type,sender_pubkey,deal_id,message_hash,retained_ref,envelope_json,received_at,acked_at) VALUES (?,?,?,?,?,NULL,?,?,NULL)",
            [('full-' + str(i), 'InitDepositNotice', 'full-' + str(i), 'full-deal-' + str(i),
              'full-hash-' + str(i), '{}', 'now') for i in range(3)])
        envelope = sign_message(make_unsigned_message('InitDepositNotice', run_id='extra',
            deal_id='44' * 32, sender_pubkey=self.public, channel_address='55' * 32,
            tx_hash='66' * 32, deal_terms_commitment='77' * 32), self.key)
        body = json.dumps(envelope).encode()
        status, _, headers = self.request('POST', '/v1/messages', body, self.signed('POST', '/v1/messages', body))
        self.assertEqual(status, 429)
        self.assertIn('Retry-After', dict(headers))

    def test_bad_signature_and_coverage_rejected(self):
        path = '/v1/requests/api-1'
        headers = self.signed('GET', path, components=('@method', '@authority', '@path'))
        self.assertEqual(self.request('GET', path, headers=headers)[0], 401)
        headers = self.signed('GET', path)
        headers['Signature'] = headers['Signature'].replace('sig1=:', 'sig1=:AAAA', 1)
        self.assertEqual(self.request('GET', path, headers=headers)[0], 401)
        headers = self.signed('GET', path)
        headers['Signature-Input'] = headers['Signature-Input'].replace('ecdsa-p256-sha256', 'hmac-sha256')
        self.assertEqual(self.request('GET', path, headers=headers)[0], 401)

    def test_timing_and_unauthenticated_refusals(self):
        path = '/v1/requests/api-1'
        now = datetime.datetime.now(datetime.timezone.utc)
        self.assertEqual(self.request('GET', path)[0], 401)
        for created, expires in ((now - datetime.timedelta(seconds=301), now - datetime.timedelta(seconds=241)),
                                 (now - datetime.timedelta(seconds=70), now - datetime.timedelta(seconds=10)),
                                 (now, now + datetime.timedelta(seconds=61))):
            self.assertEqual(self.request('GET', path, headers=self.signed('GET', path,
                created=created, expires=expires))[0], 401)


@unittest.skipUnless(AVAILABLE, 'provider HTTPS dependencies are not installed')
class ProviderCryptography(unittest.TestCase):
    def test_rfc9421_b24_vector(self):
        from runtime.cell.provider.tests.https_fixture import RFC_PUBLIC_PEM, RFC_B24_BASE, RFC_B24_SIGNATURE
        alg = algorithms.ECDSA_P256_SHA256(public_key=RFC_PUBLIC_PEM)
        signature = base64.b64decode(RFC_B24_SIGNATURE)
        alg.verify(signature, RFC_B24_BASE.encode())
        with self.assertRaises(Exception):
            alg.verify(signature, RFC_B24_BASE.replace('"@status": 200', '"@status": 201').encode())

    def test_endpoint_generation_and_customer_verification(self):
        import ipaddress
        from runtime.cell.provider.api_endpoint import generate_endpoint
        from protocol.setup.messages import verify_provider_endpoint
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cell_private = '01' * 32
            cell_public = private_key_to_public_key_hex(cell_private)
            (root / 'cell.key').write_text(cell_private)
            config = {'api_bind_address': '127.0.0.1', 'api_port': 9444,
                      'api_private_key': str(root / 'credentials' / 'api.key'),
                      'api_certificate': str(root / 'credentials' / 'api.crt'),
                      'api_endpoint_record': str(root / 'public' / 'endpoint.json'),
                      'cell_comms_private_key': str(root / 'cell.key'), 'cell_comms_pubkey': cell_public,
                      'cell_address': '11' * 32, 'registry_address': '22' * 32}
            endpoint = generate_endpoint(config)
            verify_provider_endpoint(endpoint, expected_cell_comms_pubkey=cell_public)
            self.assertEqual(json.loads(Path(config['api_endpoint_record']).read_text()), endpoint)
            self.assertEqual(Path(config['api_private_key']).stat().st_mode & 0o777, 0o600)
            cert = x509.load_pem_x509_certificate(Path(config['api_certificate']).read_bytes())
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            self.assertEqual(san.get_values_for_type(x509.IPAddress), [ipaddress.ip_address('127.0.0.1')])
            spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            self.assertEqual(hashlib.sha256(spki).hexdigest(), endpoint['tls_spki_sha256'])
            ProviderClient(endpoint, cell_public, '02' * 32)
            with self.assertRaises(FileExistsError):
                generate_endpoint(config)


if __name__ == '__main__':
    unittest.main()

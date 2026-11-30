"""Provider HTTPS transport. Lifecycle decisions remain in the manager poll loop."""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import re
import sqlite3
import ssl
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, unquote

from protocol import provider_api as api
from protocol.setup.messages import canonical_json_text, message_hash_hex, verify_signed_message
from .store import connect_db


class AuthenticationError(ValueError):
    pass


def _verify_request(method, url, headers, body):
    # Use the maintained library for structured-field parsing, digest verification,
    # signature-base construction and ECDSA verification.
    from cryptography.hazmat.primitives.asymmetric import ec
    from http_message_signatures import HTTPMessageVerifier, HTTPSignatureKeyResolver, algorithms

    class Resolver(HTTPSignatureKeyResolver):
        def resolve_public_key(self, key_id):
            if not isinstance(key_id, str) or not re.fullmatch(r'[0-9a-f]{128}', key_id):
                raise ValueError('invalid key id')
            data = bytes.fromhex(key_id)
            return ec.EllipticCurvePublicNumbers(int.from_bytes(data[:32], 'big'),
                int.from_bytes(data[32:], 'big'), ec.SECP256R1()).public_key()

    verifier = HTTPMessageVerifier(signature_algorithm=algorithms.ECDSA_P256_SHA256, key_resolver=Resolver())
    verifier.max_clock_skew = datetime.timedelta(seconds=api.SIGNATURE_CLOCK_SKEW_SECONDS)
    message = SimpleNamespace(method=method, url=url, headers=headers)
    try:
        parsed = list(verifier._get_sig_inputs_and_signatures(message))
        if len(parsed) != 1 or parsed[0][0] != api.SIGNATURE_LABEL:
            raise ValueError('unexpected signature label')
        params = parsed[0][1].params
        if params.get('alg') != api.SIGNATURE_ALGORITHM:
            raise ValueError('unexpected algorithm')
        created, expires = params.get('created'), params.get('expires')
        now = time.time()
        if (type(created) is not int or type(expires) is not int or
                abs(now - created) > api.SIGNATURE_CLOCK_SKEW_SECONDS or
                expires < now or expires < created or expires > created + api.SIGNATURE_MAX_AGE_SECONDS):
            raise ValueError('invalid signature lifetime')
        nonce = params.get('nonce')
        if not isinstance(nonce, str) or not re.fullmatch(r'[A-Za-z0-9_-]{22}', nonce):
            raise ValueError('invalid nonce')
        nonce_bytes = base64.urlsafe_b64decode(nonce + '==')
        if (len(nonce_bytes) != api.NONCE_BYTES or
                base64.urlsafe_b64encode(nonce_bytes).decode().rstrip('=') != nonce):
            raise ValueError('invalid nonce')
        if body is not None:
            digest = headers.get('Content-Digest')
            if digest is None:
                raise ValueError('missing content digest')
            digests = verifier.content_digest_class._parse(digest)
            if set(digests) != {api.CONTENT_DIGEST_ALGORITHM}:
                raise ValueError('unexpected digest algorithm')
            verifier.content_digest_class.verify(digest, body)
        components = api.COVERED_COMPONENTS + ((api.BODY_COMPONENT,) if body is not None else ())
        if tuple(item.value for item in parsed[0][1]) != components or any(item.params for item in parsed[0][1]):
            raise ValueError('unexpected covered components')
        results = verifier.verify(message, max_age=datetime.timedelta(seconds=api.SIGNATURE_CLOCK_SKEW_SECONDS),
                                  require_components=components, body=body)
        if len(results) != 1 or results[0].label != api.SIGNATURE_LABEL:
            raise ValueError('unexpected signature')
        return results[0].parameters['keyid'], nonce, expires
    except Exception as exc:
        raise AuthenticationError('invalid request authentication') from exc


class ProviderAPIServer:
    def __init__(self, db_path, bind_address, port, cert_path, key_path, *, store_dir=None,
                 package_lifetime_blocks=None):
        from cheroot import wsgi
        from cheroot.ssl.builtin import BuiltinSSLAdapter
        self.db_path = str(db_path)
        self.store_dir = Path(store_dir) if store_dir else None
        self.package_lifetime_blocks = package_lifetime_blocks
        self.server = wsgi.Server((bind_address, port), self._application,
                                  numthreads=api.MAX_CONCURRENT_HANDLERS, max=api.MAX_CONCURRENT_HANDLERS,
                                  accepted_queue_size=api.MAX_CONCURRENT_HANDLERS,
                                  timeout=api.SOCKET_TIMEOUT_SECONDS)
        self.server.max_request_header_size = 16384
        # The application handles Content-Length so it can consistently return JSON 413.
        self.server.max_request_body_size = api.MAX_BODY_BYTES
        self.server.ssl_adapter = BuiltinSSLAdapter(str(cert_path), str(key_path))
        self.server.ssl_adapter.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.server.ssl_adapter.context.maximum_version = ssl.TLSVersion.TLSv1_3
        self.thread = None
        self.port = port

    def start(self):
        # Cheroot workers inherit their creator's daemon flag, so prepare them
        # inside the daemon server thread. Report bind errors synchronously.
        ready = threading.Event()
        errors = []

        def serve():
            try:
                self.server.prepare()
                self.port = self.server.socket.getsockname()[1]
            except BaseException as exc:
                errors.append(exc)
                ready.set()
                return
            ready.set()
            self.server.serve()

        self.thread = threading.Thread(target=serve, name='provider-https', daemon=True)
        self.thread.start()
        ready.wait()
        if errors:
            self.thread.join()
            raise errors[0]
        return self

    def stop(self):
        self.server.stop()
        if self.thread is not None:
            self.thread.join(timeout=api.SOCKET_TIMEOUT_SECONDS + 1)

    def _snapshot(self):
        if self.store_dir is None:
            return {}
        try:
            data = json.loads((self.store_dir / 'status.json').read_text())
            return {'current_block': data.get('last_poll_block'), 'last_poll': data.get('last_poll_at')}
        except (OSError, ValueError, TypeError):
            return {}

    def _application(self, environ, start_response):
        try:
            status, data, extra = self._handle(environ)
        except Exception:
            # Never return internal details or paths to an API caller.
            status, data, extra = 500, {'error': 'internal error'}, []
        content = json.dumps(data, separators=(',', ':')).encode()
        reason = {200: 'OK', 202: 'Accepted', 400: 'Bad Request', 401: 'Unauthorized',
                  404: 'Not Found', 413: 'Content Too Large', 429: 'Too Many Requests',
                  500: 'Internal Server Error', 503: 'Service Unavailable'}[status]
        start_response(f'{status} {reason}', [('Content-Type', 'application/json'),
                       ('Content-Length', str(len(content)))] + extra)
        return [content]

    def _handle(self, env):
        method, path = env['REQUEST_METHOD'], env.get('PATH_INFO', '')
        if method == 'GET' and path == api.HEALTH_PATH and not env.get('QUERY_STRING'):
            return 200, {'ok': True}, []
        try:
            length = int(env.get('CONTENT_LENGTH') or '0')
            if length < 0:
                raise ValueError
        except ValueError:
            return 400, {'error': 'invalid request'}, []
        if length > api.MAX_BODY_BYTES:
            return 413, {'error': 'body too large'}, []
        body = env['wsgi.input'].read(length) if length else (b'' if method == 'POST' else None)
        if body is not None and len(body) != length:
            return 400, {'error': 'invalid request'}, []
        headers = {key[5:].replace('_', '-').title(): value for key, value in env.items()
                   if key.startswith('HTTP_')}
        if env.get('CONTENT_TYPE'):
            headers['Content-Type'] = env['CONTENT_TYPE']
        authority = env.get('HTTP_HOST', '')
        # WSGI preserves raw request target in cheroot's REQUEST_URI.
        raw_path = env.get('REQUEST_URI', path + ('?' + env['QUERY_STRING'] if env.get('QUERY_STRING') else ''))
        if not authority or not raw_path.startswith('/'):
            return 400, {'error': 'invalid request'}, []
        try:
            owner, nonce, expires = _verify_request(method, 'https://' + authority + raw_path, headers, body)
        except AuthenticationError:
            return 401, {'error': 'unauthorized'}, []
        conn = connect_db(self.db_path)
        try:
            conn.execute('BEGIN IMMEDIATE')
            try:
                conn.execute('DELETE FROM api_nonces WHERE expires < ?', (int(time.time()),))
                conn.execute('INSERT INTO api_nonces VALUES (?,?,?)', (owner, nonce, expires))
                conn.commit()
            except sqlite3.IntegrityError:
                conn.rollback()
                return 401, {'error': 'unauthorized'}, []
            except BaseException:
                conn.rollback()
                raise
            snapshot = self._snapshot()
            if method == 'POST' and path == api.MESSAGES_PATH and not env.get('QUERY_STRING'):
                return self._post(conn, owner, body)
            from .api_status import request_status, lease_response, leases_response
            conn.execute('BEGIN')  # One consistent journal/projection snapshot per response.
            kwargs = {'current_block': snapshot.get('current_block'),
                      'package_lifetime_blocks': self.package_lifetime_blocks}
            if method == 'GET' and path.startswith(api.REQUESTS_PATH + '/') and not env.get('QUERY_STRING'):
                delivery = unquote(path[len(api.REQUESTS_PATH) + 1:])
                row = conn.execute('SELECT sender_pubkey FROM inbox WHERE delivery_id=?', (delivery,)).fetchone()
                value = request_status(conn, delivery, **kwargs) if row and row[0] == owner else None
            elif method == 'GET' and path.startswith(api.LEASES_PATH + '/') and not env.get('QUERY_STRING'):
                value = lease_response(conn, unquote(path[len(api.LEASES_PATH) + 1:]), owner,
                                       last_poll=snapshot.get('last_poll'), **kwargs)
            elif method == 'GET' and path == api.LEASES_PATH:
                try:
                    query = parse_qs(env.get('QUERY_STRING', ''), keep_blank_values=True, strict_parsing=True)
                    if set(query) - {'cursor', 'limit'} or any(len(v) != 1 for v in query.values()):
                        raise ValueError
                    limit = int(query.get('limit', ['50'])[0])
                    if not 1 <= limit <= api.MAX_PAGE_SIZE:
                        raise ValueError
                    value = leases_response(conn, owner, query.get('cursor', [None])[0], limit,
                                             last_poll=snapshot.get('last_poll'), **kwargs)
                except ValueError:
                    return 400, {'error': 'invalid query'}, []
            else:
                value = None
            return (200, value, []) if value is not None else (404, {'error': 'not found'}, [])
        finally:
            conn.close()

    def _post(self, conn, owner, body):
        try:
            message = json.loads(body)
            if not isinstance(message, dict) or message.get('message_type') not in api.CUSTOMER_MESSAGE_TYPES:
                raise ValueError('unknown message type')
            verify_signed_message(message, expected_sender_pubkey=owner)
            envelope = canonical_json_text(message)
            digest = message_hash_hex(message)
        except (ValueError, TypeError, KeyError, UnicodeDecodeError):
            return 400, {'error': 'invalid message'}, []
        conn.execute('BEGIN IMMEDIATE')
        try:
            if conn.execute('SELECT intake_paused FROM schema_meta WHERE id=1').fetchone()[0]:
                conn.rollback()
                return 503, {'error': 'intake paused'}, []
            existing = conn.execute('SELECT delivery_id FROM inbox WHERE message_type=? AND message_hash=?',
                                    (message['message_type'], digest)).fetchone()
            if existing:
                conn.commit()
                from .api_status import request_status
                snapshot = self._snapshot()
                state = request_status(conn, existing[0], current_block=snapshot.get('current_block'),
                                       package_lifetime_blocks=self.package_lifetime_blocks)
                return 200, {'request_id': existing[0], 'status': state['status']}, []
            total = conn.execute('SELECT count(*) FROM inbox WHERE acked_at IS NULL').fetchone()[0]
            own = conn.execute('SELECT count(*) FROM inbox WHERE acked_at IS NULL AND sender_pubkey=?', (owner,)).fetchone()[0]
            if total >= api.MAX_UNACKNOWLEDGED_TOTAL or own >= api.MAX_UNACKNOWLEDGED_PER_KEY:
                conn.rollback()
                return 429, {'error': 'inbox full'}, [('Retry-After', '10')]
            ids = conn.execute("SELECT delivery_id FROM inbox WHERE delivery_id LIKE 'api-%'").fetchall()
            delivery = 'api-' + str(max((int(row[0][4:]) for row in ids), default=0) + 1)
            conn.execute('INSERT INTO inbox (delivery_id,message_type,sender_pubkey,deal_id,message_hash,retained_ref,'
                         'envelope_json,received_at,acked_at,envelope_sha256) VALUES (?,?,?,?,?,NULL,?,?,NULL,?)',
                         (delivery, message['message_type'], owner, message['deal_id'], digest, envelope,
                          datetime.datetime.now(datetime.timezone.utc).isoformat(),
                          hashlib.sha256(envelope.encode('utf-8')).hexdigest()))
            conn.commit()
            return 202, {'request_id': delivery, 'status': 'received'}, []
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise


def start_api(config):
    return ProviderAPIServer(config['db_path'], config['api_bind_address'], config['api_port'],
                             config['api_certificate'], config['api_private_key'],
                             store_dir=config['store_dir'],
                             package_lifetime_blocks=config.get('package_lifetime_blocks')).start()

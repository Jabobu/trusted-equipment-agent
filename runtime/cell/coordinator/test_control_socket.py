"""Host-only control socket, fencing, and provider-manager integration tests."""
import hashlib
import io
import json
import itertools
import os
from pathlib import Path
import socket
import struct
import tempfile
import threading
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from protocol.coordinator_control import ControlContractError, decode_line, encode_line, validate_request
from protocol.setup.signing import private_key_to_public_key_hex
from protocol.opening.coordinator_auth import ALL_AUTH_SCOPES
from protocol.opening.test_coordinator_auth import _materials
from protocol.opening.test_open_flow import COMMS_CELL_KEY, COMMS_CLIENT_KEY
from protocol.prc.lease import derive_execution_id
from runtime.cell.coordinator.control_socket import CoordinatorControl, CoordinatorControlSocket, _ControlHandler
from runtime.cell.coordinator.prc_lease import PrcLeaseHelper
from runtime.cell.coordinator.receipt_store import ReceiptStore
from runtime.cell.coordinator.server import (
    CachedOpenConfirmation, ChannelInitialization, CommandTermsChecker, CoordinatorProtocolError,
    CoordinatorRuntimeLease, CoordinatorSession, SessionPhase, build_terms_checker,
)
from runtime.cell.coordinator.tee_helper import TeeHelperError
from runtime.cell.coordinator.test_auth_session import (
    AUTH_PUBLIC_KEY, CERTIFICATE_HASH, CHANNEL_ADDRESS, JOB_ID, Clock, _authenticate, _begin_request as _old_begin_request, _context,
)
from runtime.cell.coordinator.test_reconnect_overlap import PausedExecutor, _in_thread, _receipt0_for
from runtime.cell.coordinator.test_session import make_receipt_hex
from runtime.cell.provider.admission import IssuedPackage
from runtime.cell.provider.control import CoordinatorControlClient
from runtime.cell.provider.manager import ProviderManager
from runtime.cell.provider.policy import Policy
from runtime.cell.provider.store import Store, digest
from runtime.cell.provider.test_admission import policy_data
from runtime.cell.provider.test_manager import Chain


class FakeTA:
    def __init__(self):
        self.receipt = None
        self.calls = []
        self.begin_entered = None
        self.begin_continue = None
        self.terminal = make_receipt_hex(job_id=bytes.fromhex(JOB_ID), sequence=1,
            command_digest=bytes(32), sensor_digest=bytes(32), origin_hash=b'x' * 32)

    def get_state(self):
        self.calls.append('get_state')
        if self.receipt is None:
            raise TeeHelperError('getstate', 1, 'getstate failed: 0xffff0007')
        return self.receipt

    def begin_job(self, job_id, client_pubkey):
        self.calls.append('begin_job')
        if self.begin_entered:
            self.begin_entered.set()
            assert self.begin_continue.wait(10)
        self.receipt = _receipt0_for(job_id)
        return self.receipt

    def close_job(self):
        self.calls.append('close_job')
        if self.receipt == self.terminal:
            return self.receipt
        return self._terminal()

    def provider_end(self):
        self.calls.append('provider_end')
        return self._terminal()

    def _terminal(self):
        from protocol.receipts.client_protocol import ReceiptV2
        prior = ReceiptV2.from_hex(self.receipt)
        previous_hash = hashlib.sha256(bytes.fromhex(self.receipt)).digest()
        origin = previous_hash if prior.sequence == 0 else prior.origin_hash
        result = bytearray.fromhex(make_receipt_hex(job_id=prior.job_id, sequence=prior.sequence + 1,
            command_digest=bytes(32), sensor_digest=bytes(32), origin_hash=origin))
        result[36:68] = previous_hash
        self.receipt = self.terminal = result.hex()
        return self.receipt


class PendingHelper:
    def __init__(self):
        self.value = None

    def pending(self):
        return self.value


def _begin_request(counter=1):
    return {**_old_begin_request(counter), 'message_type': 'InitializationRequest',
        'schema_version': 'manufacturing_initialization_request/v1', 'channel_instance_hex': '01',
        'channel_decryption_key': '01' * 32,
        'lease_terms': {'schema_version': 'manufacturing_lease_terms/v1', 'rules_cid': '01',
            'escrow_amount': '0a', 'max_transitions': '02', 'client_address': '01', 'token_address': '01'}}


class AcceptTerms:
    def check(self, payload):
        pass


class ImportChannel:
    def __init__(self, commitment):
        self.commitment = commitment
        self.token_class = "ab" * 32
        self.calls = []

    def initialize_channel(self, **kwargs):
        self.calls.append(kwargs)
        return ChannelInitialization(kwargs['channel_address'], '00' * 32, '00' * 32,
                                     deal_terms_commitment=self.commitment,
                                     token_contract_class_id=self.token_class)


class Environment:
    def __init__(self, tmp_path, certificate_hash=CERTIFICATE_HASH, executor=None):
        self.clock = Clock()
        self.context = _context(self.clock) if certificate_hash == CERTIFICATE_HASH else None
        self.runtime = CoordinatorRuntimeLease()
        self.receipts = ReceiptStore(tmp_path / 'receipts')
        self.ta = FakeTA()
        self.executor = executor or SimpleNamespace(state='READY', helper=PendingHelper())
        self.control = CoordinatorControl(tmp_path / 'activations', self.runtime, self.receipts,
            self.ta, self.executor, certificate_hash, CoordinatorProtocolError,
            monotonic_time=self.clock.monotonic_time)
        self.initializer = ImportChannel(self.context.deal_terms_commitment if self.context else '')
        self.control.session_factory = self.session
        self.ids = itertools.count(1)

    def session(self, scopes=ALL_AUTH_SCOPES):
        return CoordinatorSession(self.ta, self.receipts, runtime_lease=self.runtime,
            prc_executor=None, authorization_context_provider=self.control,
            terms_checker=AcceptTerms(), channel_initializer=self.initializer,
            coordinator_certificate_der_sha256=self.control.certificate_hash,
            allowed_auth_scopes=scopes, wall_time=self.clock.wall_time,
            monotonic_time=self.clock.monotonic_time, challenge_bytes=lambda n: b'B' * n)

    def request(self, op, lease_id=JOB_ID, generation=1, action_id=None, **fields):
        body = {'op': op, 'lease_id': lease_id, 'generation': generation, **fields}
        return {**body, 'action_id': action_id or format(next(self.ids), '032x'), 'input_digest': digest(body)}

    def activation(self, context=None, **overrides):
        context = context or self.context
        return {'authorization_context': context.to_dict(), 'allowed_scopes': list(ALL_AUTH_SCOPES),
            'terms_commitment': context.deal_terms_commitment, 'commitment_inputs': {'cell': 'cell'},
            'policy_bounds': {'min_escrow': 1, 'max_escrow': 100, 'min_transitions': 1,
                'max_transitions': 10, 'accepted_token_classes': ['0x' + 'ab' * 32], 'allowed_prc_scope_mask': 3}, **overrides}

    def activate(self, context=None, generation=1, **fields):
        context = context or self.context
        request = self.request('activate', context.job_id, generation, **self.activation(context, **fields))
        assert self.control.request(request)['ok']
        return request

    def authenticate(self, scopes=ALL_AUTH_SCOPES, requested=ALL_AUTH_SCOPES):
        session = self.session(scopes)
        _, _, auth = _authenticate(session, self.context, requested_scopes=requested)
        return session, auth['next_request_counter']

    def active_job(self):
        session, counter = self.authenticate()
        self.runtime.acquire(session._lease_owner, JOB_ID)
        job = self.runtime.job
        job.job_id_hex, job.client_pubkey_hex, job.channel_address = JOB_ID, AUTH_PUBLIC_KEY, CHANNEL_ADDRESS
        receipt = bytearray.fromhex(_receipt0_for(JOB_ID))
        receipt[270:334] = b's' * 64
        receipt = receipt.hex()
        job.receipt0_hex = job.latest_accepted_receipt = receipt
        job.receipt0_hash_hex = hashlib.sha256(bytes.fromhex(receipt)).hexdigest()
        job.receipt0_confirmed = True
        job.phase = SessionPhase.WAITING_FOR_OPEN
        self.receipts.append(JOB_ID, {'event': 'begin_job', 'receipt': _receipt0_for(JOB_ID),
                                      'client_pubkey': AUTH_PUBLIC_KEY})
        self.receipts.append(JOB_ID, {'event': 'confirm_state', 'receipt': receipt})
        self.ta.receipt = receipt
        return session, counter


@pytest.fixture
def env(tmp_path):
    return Environment(tmp_path)


class _Output(io.BytesIO):
    def close(self):
        pass


def _handler_reply(control, message, uid=None):
    class Connection:
        def __init__(self):
            self.input, self.output = io.BytesIO(message), _Output()
        def makefile(self, mode, *args):
            return self.input if mode == 'rb' else self.output
        def getsockopt(self, *args):
            return struct.pack('3i', 123, os.getuid() if uid is None else uid, 123)
        def settimeout(self, timeout):
            pass
        def sendall(self, data):
            self.output.write(data)
    connection = Connection()
    _ControlHandler(connection, None, SimpleNamespace(control=control))
    return connection.output.getvalue()


class _ClientConnection:
    def __init__(self, control):
        self.control, self.message, self.reply = control, b'', None
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass
    def settimeout(self, timeout):
        pass
    def connect(self, path):
        pass
    def sendall(self, message):
        self.message += message
    def recv(self, size):
        if self.reply is None:
            self.reply = _handler_reply(self.control, self.message)
        chunk, self.reply = self.reply[:size], self.reply[size:]
        return chunk


@contextmanager
def _client_and_server(control, monkeypatch):
    with tempfile.TemporaryDirectory(prefix='.s1sock-', dir='.') as directory:
        try:
            server = CoordinatorControlSocket(Path(directory) / 's', control)
        except PermissionError:
            with monkeypatch.context() as patch:
                patch.setattr(socket, 'socket', lambda *args, **kwargs: _ClientConnection(control))
                yield CoordinatorControlClient('handler'), None
            return
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield CoordinatorControlClient(str(server.path)), server
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)


@pytest.fixture
def socket_client(env, monkeypatch):
    with _client_and_server(env.control, monkeypatch) as pair:
        yield pair


def test_socket_permissions_peer_and_invalid_framing(env, socket_client):
    client, server = socket_client
    if server is not None:
        assert (server.path.parent.stat().st_mode & 0o777, server.path.stat().st_mode & 0o777) == (0o700, 0o600)
    assert client.observe(JOB_ID)['ta_lease_state'] == 'none'
    for message in (b'{bad}\n', b'{"op":"observe","op":"observe"}\n', b'a' * (1024 * 1024 + 1)):
        reply = decode_line(_handler_reply(env.control, message))
        assert reply['error']['code'] == 'invalid_request'
    assert _handler_reply(env.control, encode_line({'op': 'observe', 'lease_id': JOB_ID}), os.getuid() + 1) == b''


def test_idempotence_generations_and_restart(env, socket_client):
    client, _ = socket_client
    activate = env.request('activate', **env.activation())
    first = client.request(activate)
    assert first['ok'] and client.request(activate) == first
    mismatch = dict(activate, input_digest='ff' * 32)
    assert client.request(mismatch)['error']['code'] == 'digest_mismatch'
    stale = env.request('drain', generation=0)
    assert client.request(stale)['error']['code'] == 'stale_generation'
    assert client.request(stale)['error']['code'] == 'stale_generation'
    saved = env.control.data['leases'][JOB_ID]['activation']
    assert saved == env.activation()
    restarted = CoordinatorControl(env.control.directory, CoordinatorRuntimeLease(), env.receipts,
        env.ta, env.executor, CERTIFICATE_HASH, CoordinatorProtocolError)
    assert restarted.request(activate) == first
    observation = restarted.observe(JOB_ID)['result']
    assert 'restart' in observation['blocked_reason']
    assert restarted.request(env.request('drain'))['error']['code'] == 'blocked'
    with pytest.raises(ValueError, match='unavailable'):
        restarted.authorization_snapshot()


def _prc_request(counter):
    request = _begin_request(counter)
    policy = '33' * 32
    signed = (b'PRC-LEASE-AGREEMENT-V1\0' + bytes.fromhex(JOB_ID) + bytes.fromhex(AUTH_PUBLIC_KEY)
              + bytes.fromhex(policy) + b'\x01' + b's' * 64).hex()
    request['prc_signed_agreement'] = signed
    request['lease_terms']['prc'] = {'schema_version': 'prc_lease_terms_v1', 'signed_agreement_hex': signed,
        'policy_fingerprint_hex': policy, 'scope_mask': 1, 'original_rules_cid': '01', 'rules_cid': '01'}
    return request


class PrcHelper(PendingHelper):
    def __init__(self, ta):
        super().__init__()
        self.ta = ta

    def begin_job(self, agreement):
        return bytes.fromhex(self.ta.begin_job(JOB_ID, AUTH_PUBLIC_KEY))


def _terms_session(env, monkeypatch, response):
    env.activate()
    session, counter = env.authenticate()
    session._prc_executor = env.control.executor = SimpleNamespace(state='READY', helper=PrcHelper(env.ta))
    session._prc_policy_fingerprint = '33' * 32
    session._terms_checker = CommandTermsChecker(['actor', 'terms.ts'], workdir='.', timeout_seconds=1)
    calls = []
    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0, stdout=json.dumps(response), stderr='')
    monkeypatch.setattr('runtime.cell.coordinator.server.subprocess.run', run)
    env.ta.calls.clear()
    return session, counter, calls


@pytest.mark.parametrize('stage', ['T1', 'T2', 'T3'])
def test_terms_actor_refusal_precedes_import_and_ta(env, monkeypatch, stage):
    session, counter, calls = _terms_session(env, monkeypatch, {'ok': False, 'reason': f'{stage}: refused'})
    with pytest.raises(CoordinatorProtocolError, match='lease terms refused'):
        session.handle_request(_prc_request(counter))
    assert not env.initializer.calls and not env.ta.calls
    event = env.receipts.read_events(JOB_ID)[-1]
    assert event['result'] == 'not_invoked' and event['reason'].startswith(stage)
    assert env.control.observe(JOB_ID)['result']['last_refusal_reason'].startswith(stage)
    assert json.loads(calls[0][1]['input'])['lease_terms']['prc']['scope_mask'] == 1
    assert 'prc_signed_agreement' not in calls[0][0]


@pytest.mark.parametrize('change', ['scope', 'zero_scope', 'escrow', 'transitions'])
def test_terms_policy_refusal_precedes_import_and_ta(env, monkeypatch, change):
    session, counter, _ = _terms_session(env, monkeypatch, {'ok': True})
    request = _prc_request(counter)
    if change == 'scope':
        env.control.data['leases'][JOB_ID]['activation']['policy_bounds']['allowed_prc_scope_mask'] = 2
    elif change == 'zero_scope':
        request['lease_terms']['prc']['scope_mask'] = 0
    elif change == 'escrow':
        request['lease_terms']['escrow_amount'] = 'ff'
    elif change == 'transitions':
        request['lease_terms']['max_transitions'] = 'ff'
    with pytest.raises(CoordinatorProtocolError, match='lease terms refused'):
        session.handle_request(request)
    assert not env.initializer.calls and not env.ta.calls
    assert env.receipts.read_events(JOB_ID)[-1]['result'] == 'not_invoked'
    reason = env.control.observe(JOB_ID)['result']['last_refusal_reason']
    expected = {'scope': 'PRC scope', 'zero_scope': 'PRC scope', 'escrow': 'escrow',
                'transitions': 'maximum transitions'}
    assert reason == f'T4: {expected[change]} outside policy'


@pytest.mark.parametrize('commitment', [None, 'ff' * 32])
def test_channel_commitment_refusal_precedes_ta(env, monkeypatch, commitment):
    session, counter, _ = _terms_session(env, monkeypatch, {'ok': True})
    env.initializer.commitment = commitment
    with pytest.raises(CoordinatorProtocolError, match='lease terms refused'):
        session.handle_request(_prc_request(counter))
    assert len(env.initializer.calls) == 1 and not env.ta.calls
    assert env.receipts.read_events(JOB_ID)[-1]['result'] == 'not_invoked'
    assert env.control.observe(JOB_ID)['result']['last_refusal_reason'].startswith('T5:')


@pytest.mark.parametrize('token_class', [None, 'ff' * 32])
def test_token_class_refusal_precedes_ta(env, monkeypatch, token_class):
    session, counter, _ = _terms_session(env, monkeypatch, {'ok': True})
    env.initializer.token_class = token_class
    request = _prc_request(counter)
    with pytest.raises(CoordinatorProtocolError, match='lease terms refused'):
        session.handle_request(request)
    assert env.initializer.calls[0]['token_address'] == request['lease_terms']['token_address']
    assert not env.ta.calls
    assert env.receipts.read_events(JOB_ID)[-1]['result'] == 'not_invoked'
    assert env.control.observe(JOB_ID)['result']['last_refusal_reason'].startswith('T5: token contract class')


def test_prc_terms_required_when_executor_configured(env, monkeypatch):
    session, counter, calls = _terms_session(env, monkeypatch, {'ok': True})
    with pytest.raises(CoordinatorProtocolError, match='lease terms refused'):
        session.handle_request(_begin_request(counter))
    assert not calls and not env.initializer.calls and not env.ta.calls
    assert env.receipts.read_events(JOB_ID)[-1]['result'] == 'not_invoked'
    assert env.control.observe(JOB_ID)['result']['last_refusal_reason'].startswith('T1:')


def test_valid_terms_are_retained_before_begin(env, monkeypatch):
    session, counter, calls = _terms_session(env, monkeypatch, {'ok': True})
    request = _prc_request(counter)
    assert session.handle_request(request)['ok']
    assert len(env.initializer.calls) == 1 and env.ta.calls.count('begin_job') == 1
    stored = json.loads(env.control.path.read_text())['leases'][JOB_ID]
    assert stored['lease_terms'] == request['lease_terms']
    assert stored['channel_instance_hex'] == request['channel_instance_hex']
    assert stored['lease_terms_sha256'] == hashlib.sha256(json.dumps(request['lease_terms'], sort_keys=True,
        separators=(',', ':')).encode()).hexdigest()
    assert json.loads(calls[0][1]['input'])['policy_fingerprint'] == '33' * 32
    env.activate(generation=2)
    assert json.loads(env.control.path.read_text())['leases'][JOB_ID]['lease_terms'] == request['lease_terms']
    assert json.loads(env.control.path.read_text())['leases'][JOB_ID]['channel_instance_hex'] == request['channel_instance_hex']


def test_terms_retention_failure_precedes_ta(env, monkeypatch):
    session, counter, _ = _terms_session(env, monkeypatch, {'ok': True})
    def fail(*args):
        raise OSError('storage unavailable')
    monkeypatch.setattr(env.control, 'retain_terms', fail)
    with pytest.raises(CoordinatorProtocolError, match='lease terms refused'):
        session.handle_request(_prc_request(counter))
    assert len(env.initializer.calls) == 1 and not env.ta.calls
    assert env.receipts.read_events(JOB_ID)[-1]['result'] == 'not_invoked'
    assert 'retained' in env.control.observe(JOB_ID)['result']['last_refusal_reason']


def test_retained_channel_instance_cannot_change(env, monkeypatch):
    session, counter, _ = _terms_session(env, monkeypatch, {'ok': True})
    request = _prc_request(counter)
    assert session.handle_request(request)['ok']
    with pytest.raises(ValueError, match='channel instance differs'):
        env.control.retain_terms(JOB_ID, request['lease_terms'], '02')
    assert json.loads(env.control.path.read_text())['leases'][JOB_ID]['channel_instance_hex'] == request['channel_instance_hex']


def test_invalid_terms_actor_reply_refuses_before_import(env, monkeypatch):
    session, counter, _ = _terms_session(env, monkeypatch, {'unexpected': True})
    with pytest.raises(CoordinatorProtocolError, match='lease terms refused'):
        session.handle_request(_prc_request(counter))
    assert not env.initializer.calls and not env.ta.calls
    assert env.receipts.read_events(JOB_ID)[-1]['result'] == 'not_invoked'


def test_terms_actor_uses_launcher_without_wallet_lock():
    checker = build_terms_checker(SimpleNamespace(aztec_terms_check_script='terms.ts',
        aztec_open_status_command='bash run.sh --wallet-lock /wallet/lock',
        aztec_open_status_workdir='.', open_status_timeout=3))
    assert checker.command == ['bash', 'run.sh', 'terms.ts']


def test_competing_activation_and_scope_intersection(env):
    from protocol.opening.coordinator_auth import validate_authorization_context
    import json
    env.activate(allowed_scopes=['state.read', 'job.begin'])
    data = env.context.to_dict()
    data['deal_id'] = data['job_id'] = 'cd' * 32
    data.pop('context_hash')
    data['context_hash'] = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    other = validate_authorization_context(data)
    competing = env.request('activate', other.job_id, 2, **env.activation(other))
    assert env.control.request(competing)['error']['code'] == 'other_lease_active'
    session = env.session(scopes=('state.read', 'work.submit'))
    challenge = session.handle_request({'command': 'auth_challenge', 'requested_scopes': list(ALL_AUTH_SCOPES)})
    assert challenge['granted_scopes'] == ['state.read']
    assert env.control.data['current'] == JOB_ID


def test_stale_authenticated_generation_and_retired_access(env):
    env.activate()
    old, counter = env.authenticate()
    env.activate(generation=2, allowed_scopes=['state.read'])
    with pytest.raises(CoordinatorProtocolError, match='generation'):
        old.handle_request(_begin_request(counter))
    assert env.control.request(env.request('drain', generation=2))['result']['status'] == 'drained'
    assert env.control.request(env.request('retire', generation=2))['ok']
    with pytest.raises(CoordinatorProtocolError, match='generation|retired'):
        old.handle_request(_begin_request(counter + 1))
    with pytest.raises(CoordinatorProtocolError, match='generation|retired'):
        old.handle_request({'command': 'get_local_state', 'request_counter': counter + 2})


def test_reactivation_keeps_begin_history_and_fences_the_old_session(env):
    env.activate()
    first, counter = env.authenticate()
    assert first.handle_request(_begin_request(counter))['ok']
    env.activate(generation=2)
    assert env.control.observe(JOB_ID)['result']['begin_used']
    with pytest.raises(CoordinatorProtocolError, match='generation'):
        first.handle_request({'command': 'confirm_state', 'request_counter': counter + 1, 'client_cosig': '55' * 64})
    second, counter = env.authenticate()
    with pytest.raises(CoordinatorProtocolError):
        second.handle_request(_begin_request(counter))
    assert env.ta.calls.count('begin_job') == 1


def test_activation_fails_closed_when_the_ta_or_storage_is_unavailable(env, monkeypatch):
    env.ta.receipt = _receipt0_for('cd' * 32)
    request = env.request('activate', **env.activation())
    assert env.control.request(request)['error']['code'] == 'other_lease_active'
    assert env.control.data['current'] is None
    env.ta.receipt = None
    original = env.control._save
    calls = 0
    def fail_activation():
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError('disk full')
        original()
    monkeypatch.setattr(env.control, '_save', fail_activation)
    request = env.request('activate', **env.activation())
    assert env.control.request(request)['error']['code'] == 'blocked'
    assert env.control.request(request)['error']['code'] == 'blocked'
    assert env.control.observe(JOB_ID)['result']['blocked_reason']
    with pytest.raises(ValueError, match='unavailable'):
        env.control.authorization_snapshot()


def test_drain_fences_queued_begin_and_preserves_accepted_begin(env, monkeypatch):
    env.activate()
    session, counter = env.authenticate()
    env.ta.begin_entered, env.ta.begin_continue = threading.Event(), threading.Event()
    begin, outcome = _in_thread(session, _begin_request(counter))
    assert env.ta.begin_entered.wait(5)
    queued = threading.Event()
    original = env.runtime.operation_job
    def entering(owner, command):
        result = original(owner, command)
        if command == 'prc_begin_run':
            queued.set()
        return result
    monkeypatch.setattr(env.runtime, 'operation_job', entering)
    waiting, refused = _in_thread(session, {'command': 'prc_begin_run', 'request_counter': counter + 1, 'scenario': 'normal'})
    assert queued.wait(5)
    reads = env.ta.calls.count('get_state')
    observation = env.control.observe(JOB_ID)['result']
    assert observation['in_flight_operation'] == {'name': 'begin_job'}
    assert observation['ta_lease_state'] == 'unknown' and env.ta.calls.count('get_state') == reads
    assert env.control.request(env.request('drain'))['result']['status'] == 'pending'
    assert env.control.request(env.request('close'))['error']['code'] == 'refused'
    env.ta.begin_continue.set()
    begin.join(5)
    waiting.join(5)
    assert outcome['response']['ok']
    assert 'draining' in str(refused['error'])
    assert 'draining' in env.control.observe(JOB_ID)['result']['last_refusal_reason']
    assert env.receipts.read_events(JOB_ID)[-1]['event'] == 'begin_job'
    assert env.control.request(env.request('drain'))['result']['status'] == 'pending'


def test_drain_refuse_confirm_is_sticky_and_leaves_abort_open(env, monkeypatch):
    env.activate()
    session, counter = env.active_job()
    reached = []
    monkeypatch.setattr(session, '_handle_confirm_state', lambda request: reached.append('confirm') or {'ok': True})
    monkeypatch.setattr(session, '_handle_abort_pending_prc_receipt', lambda request: reached.append('abort') or {'ok': True})
    assert env.control.request(env.request('drain', refuse_confirm=True))['ok']
    # A later ordinary drain must not undo the fence.
    assert env.control.request(env.request('drain'))['ok']
    with pytest.raises(CoordinatorProtocolError, match='confirmation refused'):
        session.handle_request({'command': 'confirm_state', 'request_counter': counter, 'client_cosig': '55' * 64})
    assert session.handle_request({'command': 'abort_pending_prc_receipt', 'request_counter': counter + 1})['ok']
    assert reached == ['abort']


def test_ordinary_drain_keeps_confirm_and_abort_open(env, monkeypatch):
    env.activate()
    session, counter = env.active_job()
    reached = []
    monkeypatch.setattr(session, '_handle_confirm_state', lambda request: reached.append('confirm') or {'ok': True})
    monkeypatch.setattr(session, '_handle_abort_pending_prc_receipt', lambda request: reached.append('abort') or {'ok': True})
    assert env.control.request(env.request('drain', refuse_confirm=False))['ok']
    assert session.handle_request({'command': 'confirm_state', 'request_counter': counter, 'client_cosig': '55' * 64})['ok']
    assert session.handle_request({'command': 'abort_pending_prc_receipt', 'request_counter': counter + 1})['ok']
    assert reached == ['confirm', 'abort']


def test_drain_rejects_non_boolean_refuse_confirm(env):
    with pytest.raises(ControlContractError, match='refuse_confirm must be a boolean'):
        validate_request(env.request('drain', refuse_confirm=1))


def test_idle_clock_tracks_authenticated_requests_across_connections_and_refusals(env, monkeypatch):
    env.activate()
    first, counter = env.authenticate()
    assert env.control.observe(JOB_ID)['result']['customer_idle_seconds'] is None
    monkeypatch.setattr(first, '_handle_get_local_state', lambda request: {'ok': True})
    assert first.handle_request({'command': 'get_local_state', 'request_counter': counter})['ok']
    env.clock.advance(8)
    assert env.control.observe(JOB_ID)['result']['customer_idle_seconds'] == 8
    second, counter2 = env.authenticate()
    unauthenticated = env.session()
    with pytest.raises(CoordinatorProtocolError):
        unauthenticated.handle_request({'command': 'get_local_state', 'request_counter': 1})
    assert env.control.observe(JOB_ID)['result']['customer_idle_seconds'] == 8
    monkeypatch.setattr(second, '_handle_get_local_state', lambda request: (_ for _ in ()).throw(CoordinatorProtocolError('refused')))
    with pytest.raises(CoordinatorProtocolError, match='refused'):
        second.handle_request({'command': 'get_local_state', 'request_counter': counter2})
    assert env.control.observe(JOB_ID)['result']['customer_idle_seconds'] == 0
    env.clock.advance(3)
    assert env.control.observe(JOB_ID)['result']['customer_idle_seconds'] == 3


@pytest.mark.parametrize('status,name', [(3, 'pending'), (5, 'awaiting_customer'), (6, 'awaiting_abort')])
def test_observe_reads_named_protected_pending_state(env, status, name):
    env.activate()
    env.active_job()
    env.runtime.job.prc_job = True
    env.executor.helper.value = {'status': status, 'sequence': 7, 'job_id': JOB_ID}
    assert env.control.observe(JOB_ID)['result']['ta_pending'] == {'status': name, 'sequence': 7}
    env.executor.helper.value = None
    assert env.control.observe(JOB_ID)['result']['ta_pending'] is None
    env.executor.helper.value = {'status': status, 'sequence': 7, 'job_id': 'aa' * 32}
    assert env.control.observe(JOB_ID)['result']['ta_pending'] == 'unknown'
    env.runtime.job.lock.acquire()
    try:
        assert env.control.observe(JOB_ID)['result']['ta_pending'] == 'unknown'
    finally:
        env.runtime.job.lock.release()




class _ObservedLock:
    """The job lock, held by the test; signals when a request starts waiting for it."""
    def __init__(self):
        self.inner, self.waiting = threading.Lock(), threading.Event()

    def acquire(self, *args, **kwargs):
        self.waiting.set()
        return self.inner.acquire(*args, **kwargs)

    def release(self):
        return self.inner.release()

    def locked(self):
        return self.inner.locked()


def test_drain_refuses_confirm_queued_before_the_fence(env, monkeypatch):
    env.activate()
    session, counter = env.active_job()
    reached = []
    monkeypatch.setattr(session, '_handle_confirm_state', lambda request: reached.append(True))
    lock = _ObservedLock()
    lock.inner.acquire()
    env.runtime.job.lock = lock
    queued, outcome = _in_thread(session, {'command': 'confirm_state', 'request_counter': counter,
                                          'client_cosig': '55' * 64})
    assert lock.waiting.wait(5)
    assert env.control.request(env.request('drain', refuse_confirm=True))['result']['status'] == 'pending'
    lock.release()
    queued.join(5)
    assert not queued.is_alive()
    assert 'confirmation refused' in str(outcome.get('error'))
    assert reached == []


def _authenticated_near_expiry(env):
    env.activate()
    env.clock.advance(env.context.expires_at_epoch - env.clock.wall - 2)
    session, counter = env.authenticate()
    expiry = session._authorization.wall_expires_at
    env.clock.advance(expiry - env.clock.wall - 1)
    return session, counter, expiry


def test_request_that_waited_for_the_lock_past_expiry_is_refused(env):
    session, counter, expiry = _authenticated_near_expiry(env)
    lock = _ObservedLock()
    lock.inner.acquire()
    env.runtime.job.lock = lock
    queued, outcome = _in_thread(session, _begin_request(counter))
    assert lock.waiting.wait(5)
    env.clock.advance(2)
    assert env.clock.wall >= expiry and env.clock.wall >= env.context.expires_at_epoch
    lock.release()
    queued.join(5)
    assert 'expired' in str(outcome.get('error')), outcome
    assert 'begin_job' not in env.ta.calls


def test_operation_running_when_expiry_passes_records_its_outcome(env):
    session, counter, expiry = _authenticated_near_expiry(env)
    env.ta.begin_entered, env.ta.begin_continue = threading.Event(), threading.Event()
    running, outcome = _in_thread(session, _begin_request(counter))
    assert env.ta.begin_entered.wait(5)
    env.clock.advance(2)
    assert env.clock.wall >= expiry
    env.ta.begin_continue.set()
    running.join(5)
    assert outcome['response']['ok']
    assert env.receipts.read_events(JOB_ID)[-1]['event'] == 'begin_job'

def test_dispatch_outcome_retained_after_drain(env):
    env.activate()
    session, counter = env.active_job()
    job = env.runtime.job
    job.phase = SessionPhase.JOB_ACTIVE
    job.open_confirmation = CachedOpenConfirmation(JOB_ID, CHANNEL_ADDRESS, job.receipt0_hash_hex,
        format(int(job.receipt0_hash_hex, 16) % (21888242871839275222246405745257275088548364400416034343698204186575808495617), '064x'),
        'test', 'test', 'now')
    executor = PausedExecutor()
    executor.state, executor.helper = 'READY', PendingHelper()
    env.executor = env.control.executor = session._prc_executor = executor
    request = {'command': 'prc_dispatch', 'request_counter': counter, 'signed_intent': '00' * 402,
               'binding': 'a0', 'runtime': '7b7d', 'operation_index': 0}
    thread, outcome = _in_thread(session, request)
    assert executor.entered.wait(5)
    result = env.control.observe(JOB_ID)['result']
    execution_id = derive_execution_id(bytes(338)).hex()
    assert result['in_flight_operation'] == {'name': 'dispatch', 'execution_id': execution_id}
    assert result['ta_lease_state'] == 'unknown'
    assert env.control.request(env.request('drain'))['result']['status'] == 'pending'
    executor.proceed.set()
    thread.join(5)
    assert outcome['response']['status'] == 'AUTHENTICATED_NON_EARNING_PENDING'
    assert job.prc_results[execution_id]['status'] == 'AUTHENTICATED_NON_EARNING_PENDING'
    found = session.handle_request({'command': 'get_prc_result', 'request_counter': counter + 1,
                                    'execution_id': execution_id})
    assert found['status'] == outcome['response']['status']
    assert executor.dispatches == 1


def test_retire_waits_for_begin_and_refuses_begun(env):
    env.activate()
    session, counter = env.authenticate()
    env.ta.begin_entered, env.ta.begin_continue = threading.Event(), threading.Event()
    begin, outcome = _in_thread(session, _begin_request(counter))
    assert env.ta.begin_entered.wait(5)
    assert env.control.request(env.request('drain'))['result']['status'] == 'pending'
    entered = threading.Event()
    original = env.control._retire
    def retire(lease_id):
        entered.set()
        return original(lease_id)
    env.control._retire = retire
    result = {}
    thread = threading.Thread(target=lambda: result.update(env.control.request(env.request('retire'))))
    thread.start()
    assert entered.wait(5)
    env.ta.begin_continue.set()
    begin.join(5)
    thread.join(5)
    assert outcome['response']['ok']
    assert result['error']['code'] == 'begun'


def test_retire_rechecks_a_begin_that_became_uncertain(env):
    class UncertainTA(FakeTA):
        def get_state(self):
            if self.receipt == 'uncertain':
                raise TeeHelperError('getstate', 1, 'getstate failed: 0xffff0008')
            return super().get_state()
        def begin_job(self, job_id, client_pubkey):
            self.begin_entered.set()
            assert self.begin_continue.wait(5)
            self.receipt = 'uncertain'
            raise RuntimeError('TA reply lost')
    env.activate()
    env.ta = env.control.tee = UncertainTA()
    env.ta.begin_entered, env.ta.begin_continue = threading.Event(), threading.Event()
    session, counter = env.authenticate()
    begin, outcome = _in_thread(session, _begin_request(counter))
    assert env.ta.begin_entered.wait(5)
    assert env.control.request(env.request('drain'))['result']['status'] == 'pending'
    entered = threading.Event()
    original = env.control._retire
    def retire(lease_id):
        entered.set()
        return original(lease_id)
    env.control._retire = retire
    result = {}
    thread = threading.Thread(target=lambda: result.update(env.control.request(env.request('retire'))))
    thread.start()
    assert entered.wait(5)
    env.ta.begin_continue.set()
    begin.join(5)
    thread.join(5)
    assert 'TA reply lost' in str(outcome['error'])
    assert result['error']['code'] == 'blocked'
    assert env.control.data['leases'][JOB_ID]['status'] == 'draining'


def test_retire_wins_against_queued_authenticated_begin(env, monkeypatch):
    env.activate()
    session, counter = env.authenticate()
    assert env.control.request(env.request('drain'))['result']['status'] == 'drained'
    entered, proceed, queued = threading.Event(), threading.Event(), threading.Event()
    original_history = env.control._history
    def history(lease_id):
        entered.set()
        assert proceed.wait(5)
        return original_history(lease_id)
    monkeypatch.setattr(env.control, '_history', history)
    result = {}
    thread = threading.Thread(target=lambda: result.update(env.control.request(env.request('retire'))))
    thread.start()
    assert entered.wait(5)
    original_operation = env.runtime.operation_job
    def operation(owner, command):
        job = original_operation(owner, command)
        queued.set()
        return job
    monkeypatch.setattr(env.runtime, 'operation_job', operation)
    begin, outcome = _in_thread(session, _begin_request(counter))
    assert queued.wait(5)
    proceed.set()
    thread.join(5)
    begin.join(5)
    assert result['result']['retired']
    assert 'retired' in str(outcome['error'])
    assert 'begin_job' not in env.ta.calls


def test_provider_close_stores_evidence_before_freeing_job(env):
    env.activate()
    session, _ = env.active_job()
    assert env.control.request(env.request('drain'))['result']['status'] == 'drained'
    close = env.request('close')
    result = env.control.request(close)
    assert result['result']['terminal_receipt'] == env.ta.terminal
    assert env.receipts.read_events(JOB_ID)[-1]['receipt'] == env.ta.terminal
    assert env.runtime.job.phase == SessionPhase.IDLE
    assert env.control.request(close) == result
    restarted = CoordinatorControl(env.control.directory, CoordinatorRuntimeLease(), env.receipts,
        env.ta, env.executor, CERTIFICATE_HASH, CoordinatorProtocolError)
    assert restarted.request(close) == result
    assert restarted.observe(JOB_ID)['result']['blocked_reason'] is None
    assert env.control.request(env.request('close'))['result']['terminal_receipt'] == env.ta.terminal
    assert env.control.request(env.request('retire'))['result']['retired']
    assert env.control.observe(JOB_ID)['result']['begin_used']


@pytest.mark.parametrize('status', [3, 5, 6])
def test_provider_close_ends_pending_operation(env, status):
    env.activate()
    env.active_job()
    env.runtime.job.prc_job = True
    receipt_hash = hashlib.sha256(bytes.fromhex(env.ta.receipt)).hexdigest()
    env.executor.helper.value = {'status': status, 'sequence': 1, 'job_id': JOB_ID,
        'origin_hash': receipt_hash, 'previous_confirmed_receipt_hash': receipt_hash}
    assert env.control.request(env.request('drain'))['result']['status'] == 'pending'
    result = env.control.request(env.request('close'))
    assert result['result']['terminal_receipt'] == env.ta.terminal
    assert env.ta.calls.count('provider_end') == 1
    assert [e['event'] for e in env.receipts.read_events(JOB_ID)][-2:] == ['provider_end_intent', 'close_job']
    assert env.receipts.read_events(JOB_ID)[-1]['transition'] == 'provider_end'


@pytest.mark.parametrize('field,changed', [('status', 5), ('sequence', 2)])
def test_cleanup_close_refuses_changed_pending_state(env, field, changed):
    env.activate()
    env.active_job()
    env.runtime.job.prc_job = True
    receipt_hash = hashlib.sha256(bytes.fromhex(env.ta.receipt)).hexdigest()
    pending = {'status': 3, 'sequence': 1, 'job_id': JOB_ID,
               'origin_hash': receipt_hash, 'previous_confirmed_receipt_hash': receipt_hash}
    env.control._cleanup_block = 'operation_pending_at_restart'
    env.control._cleanup_pending = dict(pending)
    env.executor.helper.value = {**pending, field: changed}
    assert env.control.request(env.request('drain'))['error']['code'] == 'blocked'
    assert env.control.request(env.request('close'))['error']['code'] == 'blocked'
    assert 'provider_end' not in env.ta.calls
    env.executor.helper.value = pending
    assert env.control.request(env.request('close'))['ok']
    assert env.control._cleanup_block is None


def test_preconfirmation_provider_end_refuses_stale_begin_then_retires(env):
    env.activate()
    session, counter = env.authenticate()
    assert session.handle_request(_begin_request(counter))['ok']
    closed = env.control.request(env.request('close'))
    assert closed['result']['terminal_receipt'] == env.ta.terminal
    assert env.control._history(JOB_ID) == (True, True, env.ta.terminal)
    with pytest.raises(CoordinatorProtocolError, match='already consumed'):
        session.handle_request(_begin_request(counter + 1))
    assert env.runtime.job.blocked_reason is None
    assert env.control.request(env.request('drain'))['result']['status'] == 'drained'
    assert env.control.request(env.request('retire'))['result']['retired']


def test_provider_close_fails_closed_on_receipt_store_failure(env, monkeypatch):
    env.activate()
    env.active_job()
    monkeypatch.setattr(env.receipts, 'append', lambda *a, **kw: (_ for _ in ()).throw(OSError('disk full')))
    result = env.control.request(env.request('close'))
    assert result['error']['code'] == 'blocked'
    assert env.runtime.job.blocked_reason == 'terminal receipt could not be stored after TA close'
    assert env.runtime.job.phase != SessionPhase.IDLE


def test_provider_close_requires_the_last_accepted_receipt_in_the_store(env):
    env.activate()
    env.active_job()
    env.runtime.job.latest_accepted_receipt = 'ff' * 334
    result = env.control.request(env.request('close'))
    assert result['error']['code'] == 'blocked'
    assert env.runtime.job.blocked_reason == 'last accepted receipt is not in the receipt store'
    assert 'close_job' not in env.ta.calls


def test_provider_close_refuses_if_ta_receipt_differs_from_the_store(env):
    env.activate()
    env.active_job()
    receipt = bytearray.fromhex(env.ta.receipt)
    receipt[36] ^= 1
    env.ta.receipt = receipt.hex()
    result = env.control.request(env.request('close'))
    assert result['error']['code'] == 'blocked'
    assert env.runtime.job.blocked_reason == 'TA current receipt differs from the last stored accepted receipt'
    assert 'close_job' not in env.ta.calls


def test_invalid_stored_terminal_receipt_cannot_authorize_retirement(env):
    env.activate()
    env.receipts.append(JOB_ID, {'event': 'close_job', 'receipt': '00'})
    assert env.control.observe(JOB_ID)['result']['blocked_reason'] == 'receipt history unavailable'
    assert env.control.request(env.request('drain'))['error']['code'] == 'blocked'
    assert env.control.data['leases'][JOB_ID]['status'] == 'draining'


def test_unreadable_prc_pending_state_is_not_drained(env, monkeypatch):
    env.activate()
    env.active_job()
    env.runtime.job.prc_job = True
    helper = PrcLeaseHelper.__new__(PrcLeaseHelper)
    helper.binary, helper.timeout = Path('unused'), 1
    env.executor.helper = helper
    monkeypatch.setattr('runtime.cell.coordinator.control_socket.subprocess.run',
        lambda *a, **kw: SimpleNamespace(returncode=75, stderr=b'TA lock timed out'))
    assert env.control.request(env.request('drain'))['result']['status'] == 'pending'
    monkeypatch.setattr('runtime.cell.coordinator.control_socket.subprocess.run',
        lambda *a, **kw: SimpleNamespace(returncode=1, stderr=b'command 0xffff0007 origin 4; protected state may be pending\n'))
    assert env.control.request(env.request('drain'))['result']['status'] == 'drained'


def test_real_manager_client_admits_and_retires_never_begun_lease(tmp_path, monkeypatch):
    cert, package, authorization, notice, context = _materials()
    issued = IssuedPackage(package=package, expected_run_id=package['run_id'], expected_deal_id=package['deal_id'],
        expected_cell_comms_pubkey=private_key_to_public_key_hex(COMMS_CELL_KEY),
        expected_client_comms_pubkey=private_key_to_public_key_hex(COMMS_CLIENT_KEY),
        coordinator_certificate_pem=cert, cell_address='cell')
    env = Environment(tmp_path, context.coordinator_certificate_der_sha256)
    with _client_and_server(env.control, monkeypatch) as (client, _):
        with Store(tmp_path / 'provider') as store:
            manager = ProviderManager(store, client, Chain(), Policy.from_dict(policy_data()))
            admitted = manager.admit(issued, authorization, notice, current_block=1)
            assert admitted['status'] == 'admitted'
            assert env.control.data['leases'][issued.expected_deal_id]['activation']['terms_commitment'] == context.deal_terms_commitment
            assert manager.retire(issued.expected_deal_id, admitted['generation']) == {'status': 'retired'}
            assert store.slot() is None
            assert client.observe(issued.expected_deal_id)['job_phase'] == 'retired'


def test_real_unix_socket_serves_the_provider_client_with_private_modes(tmp_path):
    """The transport itself: a bound socket, its modes, and the manager's real client."""
    env = Environment(tmp_path)
    path = tmp_path / 'ctl' / 'control.sock'
    try:
        server = CoordinatorControlSocket(path, env.control)
    except PermissionError:
        pytest.skip('this sandbox does not allow binding a Unix socket')
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert (path.parent.stat().st_mode & 0o777, path.stat().st_mode & 0o777) == (0o700, 0o600)
        observed = CoordinatorControlClient(path).observe(JOB_ID)
        assert observed['job_phase'] == 'idle' and observed['begin_used'] is False
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
            raw.connect(str(path))
            raw.sendall(b'not json\n')
            reply = decode_line(raw.makefile('rb').readline())
        assert reply['ok'] is False and reply['error']['code'] == 'invalid_request'
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
    assert not path.exists()

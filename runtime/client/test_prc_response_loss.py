"""Host fakes for the lab response-loss closure (no coordinator, no TA)."""
import json
import os

import pytest

from runtime.client import prc_response_loss as L

INTENT, BINDING, RUNTIME = b'i' * 402, b'b' * 10, b'{}'
PENDING = {'status': 3, 'report_digest': L.ZERO32, 'pending_receipt_hash': L.ZERO32, 'sequence': 1}


class Conn:
    def __init__(self, *replies):
        self.replies, self.sent = list(replies), []

    def request(self, payload, **kwargs):
        self.sent.append(payload['command'])
        return self.replies.pop(0)


class Terminal:
    def to_bytes(self):
        return b'terminal'


class Client:
    def __init__(self, conn):
        self._conn, self._job_id = conn, b'j' * 32
        self._pending_confirmation = self._pending_prc_abort = None
        self.reasons = []

    def abort_pending_prc(self, *, evidence_rejected):
        self.reasons.append(evidence_rejected)
        self._conn.request({'command': 'get_prc_pending'})
        self._conn.request({'command': 'abort_pending_prc_receipt', 'abort_authorization_v1': 'ab' * 4})
        return Terminal()


@pytest.fixture
def journal(tmp_path):
    os.chmod(tmp_path, 0o700)
    return L.create_journal(tmp_path / 'journal')


def dispatch(client, journal):
    L.dispatch_expecting_loss(client, journal, signed_intent=INTENT, binding=BINDING, runtime=RUNTIME,
                              operation_index=0, request_timeout_seconds=1)


def test_loss_then_production_abort_journals_everything(journal):
    conn = Conn({'ok': False, 'error': L.LAB_WITHHELD_ERROR}, {'ok': True, 'pending': PENDING},
                {'ok': True, 'status': 'ABORTED_PENDING_AND_CLOSED'})
    client = Client(conn)
    dispatch(client, journal)
    (journal / L.GIVE_UP_FILE).touch()
    L.wait_for_give_up(journal, timeout_seconds=1)
    L.abort_after_loss(client, journal)
    assert conn.sent == ['prc_dispatch', 'get_prc_pending', 'abort_pending_prc_receipt']
    assert client.reasons == [False]
    assert client._conn is conn
    assert json.loads((journal / 'dispatch.json').read_text())['operation_index'] == 0
    assert (journal / 'abort-authorization.bin').read_bytes() == bytes.fromhex('ab' * 4)
    assert (journal / 'verified-terminal.bin').read_bytes() == b'terminal'


@pytest.mark.parametrize('reply', [{'ok': False, 'error': 'secure call failed'}, {'ok': True, 'report': 'aa'}])
def test_any_other_dispatch_outcome_stops_before_an_abort(journal, reply):
    with pytest.raises(RuntimeError, match='did not end in the lab response loss'):
        dispatch(Client(Conn(reply)), journal)
    assert not (journal / 'pending.json').exists()


def test_a_pending_state_with_a_report_is_never_aborted(journal):
    conn = Conn({'ok': True, 'pending': dict(PENDING, report_digest='11' * 32)})
    client = Client(conn)
    with pytest.raises(RuntimeError, match='not a fresh pre-report pending state'):
        L.abort_after_loss(client, journal)
    assert conn.sent == ['get_prc_pending']
    assert client._conn is conn


def test_no_give_up_signal_leaves_the_operation_pending(journal):
    with pytest.raises(RuntimeError, match='leaving the operation pending'):
        L.wait_for_give_up(journal, timeout_seconds=0.01, poll_seconds=0.005)


def test_journal_must_be_new_under_an_owner_only_parent(tmp_path):
    os.chmod(tmp_path, 0o755)
    with pytest.raises(ValueError, match='owner-only'):
        L.create_journal(tmp_path / 'j')
    os.chmod(tmp_path, 0o700)
    L.create_journal(tmp_path / 'j')
    with pytest.raises(FileExistsError):
        L.create_journal(tmp_path / 'j')


def test_reconnect_drops_the_stream_and_aborts_on_the_new_one(journal):
    old = Conn({'ok': False, 'error': L.LAB_WITHHELD_ERROR})
    old.closed = False
    old.close = lambda: setattr(old, 'closed', True)
    new = Conn({'ok': True, 'pending': PENDING}, {'ok': True, 'status': 'ABORTED_PENDING_AND_CLOSED'})
    client = Client(old)
    dispatch(client, journal)
    L.reconnect(client, journal, lambda: new)
    L.abort_after_loss(client, journal)
    assert old.closed and old.sent == ['prc_dispatch']
    assert new.sent == ['get_prc_pending', 'abort_pending_prc_receipt'] and client._conn is new
    assert (journal / 'reconnected.json').exists()

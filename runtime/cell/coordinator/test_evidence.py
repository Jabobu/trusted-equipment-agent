"""Evidence snapshots share the lock used by receipt-producing operations."""
import hashlib
import json
from pathlib import Path
import threading

import pytest

from protocol.coordinator_control import validate_reply
from runtime.cell.coordinator.test_auth_session import JOB_ID
from runtime.cell.coordinator.test_control_socket import Environment
from runtime.cell.coordinator.control_socket import CoordinatorControl
from runtime.cell.coordinator.server import CoordinatorProtocolError, CoordinatorRuntimeLease
from runtime.cell.coordinator.test_auth_session import CERTIFICATE_HASH


@pytest.mark.parametrize('count', [0, 1, 3])
def test_evidence_snapshot(tmp_path, count):
    env = Environment(tmp_path)
    env.activate()
    for number in range(count):
        env.receipts.append(JOB_ID, {'event': 'test', 'number': number})
    reply = env.control.request({'op': 'evidence', 'lease_id': JOB_ID})
    validate_reply(reply, 'evidence')
    result = reply['result']
    raw = Path(result['receipt_path']).read_bytes()
    assert result['activation'] == env.control.data['leases'][JOB_ID]
    assert result['receipt_events'] == [json.loads(line) for line in raw.splitlines()]
    assert len(result['receipt_events']) == count
    assert result['receipt_sha256'] == hashlib.sha256(raw).hexdigest()
    assert env.control.request({'op': 'evidence', 'lease_id': 'ff' * 32})['error']['code'] == 'refused'


def test_evidence_waits_for_receipt_append(tmp_path):
    env = Environment(tmp_path)
    env.activate()
    env.receipts.append(JOB_ID, {'event': 'old'})
    path = env.receipts.path_for(JOB_ID)
    append_started, finish_append, read_started, read_finished = (threading.Event() for _ in range(4))
    replies = []

    def append():
        with env.runtime.job.lock:
            with path.open('ab', buffering=0) as stream:
                stream.write(b'{"event":')
                append_started.set()
                assert finish_append.wait(5)
                stream.write(b'"new"}\n')

    def read():
        read_started.set()
        replies.append(env.control.request({'op': 'evidence', 'lease_id': JOB_ID}))
        read_finished.set()

    writer = threading.Thread(target=append)
    reader = threading.Thread(target=read)
    writer.start()
    try:
        assert append_started.wait(5)
        reader.start()
        assert read_started.wait(5)
        assert not read_finished.wait(0.1)
    finally:
        finish_append.set()
        writer.join(5)
        if reader.ident is not None:
            reader.join(5)
    assert not writer.is_alive() and not reader.is_alive()
    result = replies[0]['result']
    assert [event['event'] for event in result['receipt_events']] == ['old', 'new']
    assert result['receipt_sha256'] == hashlib.sha256(path.read_bytes()).hexdigest()


def test_evidence_refuses_malformed_history(tmp_path):
    env = Environment(tmp_path)
    env.activate()
    env.receipts.path_for(JOB_ID).write_text('{broken\n')
    reply = env.control.request({'op': 'evidence', 'lease_id': JOB_ID})
    assert reply['error']['code'] == 'blocked'


def test_empty_legacy_log_is_initialized_at_startup(tmp_path):
    env = Environment(tmp_path)
    env.activate()
    path = env.receipts.path_for(JOB_ID)
    path.unlink()
    control = CoordinatorControl(env.control.directory, CoordinatorRuntimeLease(), env.receipts,
                                 env.ta, env.executor, CERTIFICATE_HASH, CoordinatorProtocolError)
    assert path.read_bytes() == b''
    assert control.request({'op': 'evidence', 'lease_id': JOB_ID})['result']['receipt_events'] == []
    path.unlink()
    assert control.request({'op': 'evidence', 'lease_id': JOB_ID})['error']['code'] == 'blocked'
    assert not path.exists()

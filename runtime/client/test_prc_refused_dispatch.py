"""Host fakes for the lab refusal probes (no coordinator, no TA)."""
import json
import os

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from protocol.prc.lease import derive_operation_id, encode_intent, sign
from runtime.client import prc_refused_dispatch as R

OLD_JOB, NEW_JOB = b'\1' * 32, b'\2' * 32


def intent(job, *, scenario=0, operation_index=0):
    body = encode_intent(job_id=job, receipt0_hash=b'\3' * 32, customer_xy=b'\4' * 64, policy_fingerprint=b'\5' * 32,
                         agreement_hash=b'\6' * 32, receipt_sequence=1, operation_id=derive_operation_id(job, b'\3' * 32, 1), run_nonce=b'\10' * 16,
                         scenario=scenario, operation_index=operation_index, static_command_sha256=b'\11' * 32,
                         binding_sha256=b'\12' * 32, controller_seq_min=1, controller_seq_max=2, max_expiry_ns=3)
    return body + sign(body, ec.generate_private_key(ec.SECP256R1()))


class Client:
    def __init__(self, reply):
        self._job_id, self._pending_confirmation, self._pending_prc_abort = NEW_JOB, None, None
        self.reply, self.calls = reply, []
        self._conn = self

    def request(self, payload, **kwargs):
        self.calls.append(payload['command'])
        return self.reply

    def prc_begin_run(self, scenario):
        self.calls.append(('begin_run', scenario))
        return b'n' * 16


@pytest.fixture
def journal(tmp_path):
    os.chmod(tmp_path, 0o700)
    return R.create_journal(tmp_path / 'journal')


@pytest.fixture
def old(tmp_path):
    d = tmp_path / 'old'
    d.mkdir()
    (d / 'intent.bin').write_bytes(intent(OLD_JOB))
    (d / 'binding.cbor').write_bytes(b'binding')
    (d / 'runtime.json').write_bytes(b'{}')
    return d


def test_replay_begins_a_run_then_requires_the_secure_refusal(journal, old):
    client = Client({'ok': False, 'error': R.REFUSED_ERROR})
    R.replay_old_intent(client, journal, old)
    assert client.calls == [('begin_run', 'normal'), 'prc_dispatch']
    probe = json.loads((journal / 'probe.json').read_text())
    assert (probe['kind'], probe['job_id'], probe['intent_job_id']) == ('replay', NEW_JOB.hex(), OLD_JOB.hex())
    assert json.loads((journal / 'probe-response.json').read_text())['error'] == R.REFUSED_ERROR


@pytest.mark.parametrize('reply', [{'ok': True, 'report': 'aa'}, {'ok': False, 'error': 'PRC operation remains pending'}])
def test_anything_but_the_secure_refusal_stops(journal, old, reply):
    with pytest.raises(RuntimeError, match='was not refused by the secure call'):
        R.replay_old_intent(Client(reply), journal, old)


def test_an_intent_of_the_current_job_is_not_a_replay(journal, old):
    (old / 'intent.bin').write_bytes(intent(NEW_JOB))
    client = Client({'ok': False, 'error': R.REFUSED_ERROR})
    with pytest.raises(ValueError, match='another job'):
        R.replay_old_intent(client, journal, old)
    assert client.calls == []

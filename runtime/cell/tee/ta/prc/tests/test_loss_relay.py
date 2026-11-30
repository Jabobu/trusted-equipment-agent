"""Offline relay state tests; no ROS, TA, network or controller calls."""
import json
from pathlib import Path
import tempfile
import threading
import unittest

from runtime.cell.tee.ta.prc.tests.loss_relay import LossRelay, Withheld


class Protocol:
    values = {
        b'hello-request': {'type': 'HELLO'},
        b'hello-response': {'type': 'HELLO'},
        b'execute-request': {'type': 'EXECUTE'},
        b'evidence-response': {'type': 'EVIDENCE', 'evidence': b'signed-report'},
        b'rejected-response': {'type': 'REJECTED', 'reason': 'BUSY'},
    }

    @staticmethod
    def encode(value):
        return b'local-busy'

    @classmethod
    def strict_decode(cls, raw, ceiling):
        assert len(raw) <= ceiling
        return cls.values[raw]


class LossRelayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'new-evidence'
        self.calls = []

    def test_real_response_is_retained_but_not_returned_and_no_second_forward(self):
        def forward(raw):
            self.calls.append(raw)
            return {b'hello-request': b'hello-response', b'execute-request': b'evidence-response'}[raw]

        entered, release = threading.Event(), threading.Event()
        errors = []
        def hold():
            entered.set()
            if not release.wait(5):
                raise AssertionError('test synchronization timeout')
            raise Withheld('intentional test hold')

        relay = LossRelay(forward, Protocol, self.path, hold)
        self.assertEqual(relay.handle(b'hello-request'), b'hello-response')
        def call():
            try:
                relay.handle(b'execute-request')
                errors.append('unexpected return')
            except Withheld:
                pass
        worker = threading.Thread(target=call)
        worker.start()
        try:
            self.assertTrue(entered.wait(5))
            self.assertEqual(relay.handle(b'execute-request'), b'local-busy')
        finally:
            release.set()
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(relay.handle(b'execute-request'), b'local-busy')
        self.assertEqual(self.calls, [b'hello-request', b'execute-request'])
        self.assertEqual((self.path / '000002.request.cbor').read_bytes(), b'execute-request')
        self.assertEqual((self.path / '000002.response.cbor').read_bytes(), b'evidence-response')
        self.assertEqual((self.path / '000002.report.cbor').read_bytes(), b'signed-report')
        event = json.loads((self.path / '000002.withheld.json').read_text())
        self.assertEqual((event['accepted_count'], event['forwarded_count'], event['response_count'],
                          event['withheld_count']), (2, 2, 2, 1))

    def test_upstream_failure_latches_uncertainty_without_retry(self):
        def fail(raw):
            self.calls.append(raw)
            raise TimeoutError('outcome unknown')
        relay = LossRelay(fail, Protocol, self.path)
        with self.assertRaises(TimeoutError):
            relay.handle(b'execute-request')
        self.assertEqual(relay.handle(b'execute-request'), b'local-busy')
        self.assertEqual(self.calls, [b'execute-request'])
        self.assertTrue((self.path / '000001.upstream-unknown.json').exists())
        self.assertFalse((self.path / '000001.response.cbor').exists())

    def test_unsigned_rejection_is_forwarded_but_no_execution_retry(self):
        def reject(raw):
            self.calls.append(raw)
            return b'rejected-response'
        relay = LossRelay(reject, Protocol, self.path)
        self.assertEqual(relay.handle(b'execute-request'), b'rejected-response')
        self.assertEqual(relay.handle(b'execute-request'), b'local-busy')
        self.assertEqual(self.calls, [b'execute-request'])
        self.assertFalse((self.path / '000001.withheld.json').exists())


if __name__ == '__main__':
    unittest.main()

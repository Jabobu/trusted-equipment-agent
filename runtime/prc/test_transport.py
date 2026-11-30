"""Distinct normal-world transport failure requirements, without ROS/physics."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from .transport import ByteTransport


class Codec:
    @staticmethod
    def strict_decode(raw, bound):
        return json.loads(raw)


class TransportTests(unittest.TestCase):
    def test_unavailable_or_malformed_response_is_retained_and_blocks_new_call(self):
        for raw in (b'{"type":"UNAVAILABLE"}', b'not a frame'):
            with self.subTest(response=raw), TemporaryDirectory(prefix='prc-transport-test-') as temporary:
                directory = Path(temporary)
                calls = []
                future = SimpleNamespace(done=lambda: True, result=lambda: SimpleNamespace(response=raw))
                client = SimpleNamespace(call_async=lambda request: calls.append(request) or future)
                ros = SimpleNamespace(spin_until_future_complete=lambda *args, **kwargs: None)
                transport = ByteTransport(client, None, SimpleNamespace, ros, Codec, lambda *a, **k: None)
                with self.assertRaisesRegex(RuntimeError, 'UNKNOWN'):
                    transport.call(b'{"type":"EXECUTE"}', directory / 'request', directory / 'response')
                self.assertEqual((directory / 'response').read_bytes(), raw)
                with self.assertRaisesRegex(RuntimeError, 'blocked'):
                    transport.call(b'{"type":"HELLO"}', directory / 'retry', directory / 'retry-response')
                self.assertEqual(len(calls), 1)

    def test_missing_response_does_not_infer_rejection_or_resubmit(self):
        with TemporaryDirectory(prefix='prc-timeout-test-') as temporary:
            directory = Path(temporary)
            calls = []
            future = SimpleNamespace(done=lambda: False, result=lambda: None)
            client = SimpleNamespace(call_async=lambda request: calls.append(request) or future)
            ros = SimpleNamespace(spin_until_future_complete=lambda *args, **kwargs: None)
            transport = ByteTransport(client, None, SimpleNamespace, ros, Codec, lambda *a, **k: None)
            with self.assertRaisesRegex(RuntimeError, 'UNKNOWN'):
                transport.call(b'{"type":"EXECUTE"}', directory / 'request', directory / 'response')
            self.assertTrue(transport.pending)
            self.assertFalse((directory / 'response').exists())
            self.assertEqual(len(calls), 1)

    def test_lease_coordinator_defers_uncertainty_to_the_ta(self):
        # The coordinator's executor (defer_to_ta=True) still reports UNKNOWN and
        # retains the response, but the TA's PENDING state, not this flag, blocks work.
        with TemporaryDirectory(prefix='prc-defer-test-') as temporary:
            directory = Path(temporary)
            future = SimpleNamespace(done=lambda: True, result=lambda: SimpleNamespace(response=b'{"type":"UNAVAILABLE"}'))
            client = SimpleNamespace(call_async=lambda request: future)
            ros = SimpleNamespace(spin_until_future_complete=lambda *args, **kwargs: None)
            transport = ByteTransport(client, None, SimpleNamespace, ros, Codec, lambda *a, **k: None,
                                      defer_to_ta=True)
            with self.assertRaisesRegex(RuntimeError, 'UNKNOWN'):
                transport.call(b'{"type":"EXECUTE"}', directory / 'request', directory / 'response')
            self.assertFalse(transport.pending)
            with self.assertRaisesRegex(RuntimeError, 'HELLO failed; no work was dispatched'):
                transport.call(b'{"type":"HELLO"}', directory / 'hello', directory / 'hello-response')
            self.assertFalse(transport.pending)
            with self.assertRaisesRegex(ValueError, 'Unsupported controller request'):
                transport.call(b'{"type":"OTHER"}', directory / 'other', directory / 'other-response')


if __name__ == '__main__':
    unittest.main()

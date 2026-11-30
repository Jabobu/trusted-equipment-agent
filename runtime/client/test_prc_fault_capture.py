import json
from pathlib import Path
import tempfile
import unittest

from protocol.opening.coordinator_auth import SCOPE_STATE_READ, SCOPE_WORK_ABORT
from runtime.client.prc_fault_capture import PrcFaultRecorder, fault_scopes


class FaultCaptureTest(unittest.TestCase):
    def test_scopes_are_requested_upfront_without_duplicates(self):
        self.assertEqual(fault_scopes([SCOPE_STATE_READ]), [SCOPE_STATE_READ, SCOPE_WORK_ABORT])

    def test_pending_mismatch_stops_before_abort(self):
        class Fake:
            def __init__(self): self.calls = []
            def request(self, payload, **kw):
                self.calls.append(payload['command'])
                if payload['command'] == 'get_prc_pending':
                    return {'ok': True, 'pending': {'command_digest': 'wrong'}}
                raise AssertionError('unexpected call')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'run'; root.mkdir(mode=0o700)
            fake = Fake(); recorder = PrcFaultRecorder(fake, root)
            recorder.expected_pending = {'command_digest': 'correct'}
            with self.assertRaisesRegex(RuntimeError, 'pending state'):
                recorder.request({'command': 'get_prc_pending'})
            self.assertEqual(fake.calls, ['get_prc_pending'])
            self.assertEqual(json.loads((root/'non-earning-evidence/pending-statement.json').read_text()), {'command_digest':'wrong'})

    def test_timeout_does_not_create_response_or_retry(self):
        class Fake:
            calls = 0
            def request(self, payload, **kw):
                self.calls += 1
                raise TimeoutError('unread response')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'run'; root.mkdir(mode=0o700)
            fake = Fake(); recorder = PrcFaultRecorder(fake, root)
            with self.assertRaises(TimeoutError): recorder.request({'command':'prc_dispatch'})
            with self.assertRaisesRegex(RuntimeError, 'repeated'): recorder.request({'command':'prc_dispatch'})
            self.assertEqual(fake.calls, 1)
            self.assertTrue((root/'non-earning-evidence/prc_dispatch.request.json').is_file())
            self.assertFalse((root/'non-earning-evidence/prc_dispatch.response.json').exists())
            self.assertIsNone(recorder.last_dispatch_response)

    def test_authorization_is_durable_before_send_and_terminal_after_return(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'run'; root.mkdir(mode=0o700)
            class Fake:
                def request(self, payload, **kw):
                    self_path = root/'non-earning-evidence/abort-authorization.bin'
                    assert self_path.read_bytes() == b'authorization'
                    return {'ok':True, 'terminal_receipt':b'terminal'.hex(), 'q9_abort_ack_v1':b'ack'.hex()}
            recorder = PrcFaultRecorder(Fake(), root)
            recorder.request({'command':'abort_pending_prc_receipt', 'abort_authorization_v1':b'authorization'.hex()})
            self.assertEqual((root/'non-earning-evidence/terminal-receipt.bin').read_bytes(), b'terminal')
            self.assertEqual((root/'non-earning-evidence/abort-acknowledgement.bin').read_bytes(), b'ack')


if __name__ == '__main__': unittest.main()

"""teardown stops what a stopped run left running, in order, and records it."""
import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from lab.lease_acceptance import teardown as T


def entry(id, status, outputs=None):
    return {'id': id, 'status': status, 'tier': 'live', 'outputs': outputs or {}}


class FakeCoordinator:
    def __init__(self, calls):
        self.calls = calls

    def stop(self, run_id):
        self.calls.append(('coordinator', run_id))
        return {'container': 'c1'}


class FakeController:
    def __init__(self, calls):
        self.calls = calls

    def stop(self, pid):
        self.calls.append(('controller', pid))
        return True

    def running(self):
        return []


class FakeTee:
    def holders(self):
        return []

    def ta_job_state(self):
        return {'state': 'idle', 'detail': 'no job'}

    def coordinator_listening(self):
        return False


class TeardownTests(unittest.TestCase):
    def test_a_reused_pid_is_not_signalled(self):
        other = subprocess.Popen(['sleep', '30'])
        try:
            self.assertFalse(T.is_ours(other.pid, 'controller'))
            self.assertFalse(T.is_ours(other.pid, 'customer_session'))
        finally:
            other.kill()

    def test_stops_session_then_coordinator_then_controller_and_records(self):
        session = subprocess.Popen(['bash', '-c', 'exec -a runtime.client.customer.live_session sleep 60'], start_new_session=True)
        time.sleep(0.2)
        calls = []
        try:
            with tempfile.TemporaryDirectory() as tmp:
                run_dir = Path(tmp)
                index = {'run_id': 'r1', 'status': 'stopped', 'steps': [
                    entry('start_controller', 'passed', {'start_controller_process': {'pid': 999999}}),
                    entry('start_coordinator', 'passed', {'coordinator': {'directory': '/d'}}),
                    entry('start_customer_session', 'passed', {'customer_session': {'pid': session.pid, 'log': '/l'}}),
                    entry('confirm_open', 'stopped'),
                    entry('finish_customer_session', 'pending'), entry('stop_coordinator', 'pending'),
                    entry('stop_controller', 'pending')]}
                (run_dir / 'run-index.json').write_text(json.dumps(index))
                boundaries = {'coordinator': FakeCoordinator(calls), 'controller': FakeController(calls), 'tee': FakeTee()}
                record = T.teardown(run_dir, boundaries, by='test')
                saved = json.loads((run_dir / 'run-index.json').read_text())
            session.wait(timeout=5)
        finally:
            if session.poll() is None:
                session.kill()
        self.assertEqual([a['kind'] for a in record['actions']], ['customer_session', 'coordinator', 'controller'])
        self.assertIn('stopped', record['actions'][0]['result'])
        self.assertEqual(calls, [('coordinator', 'r1')])  # pid 999999 is not a controller: left alone
        self.assertEqual(record['actions'][2]['result'], 'already exited')
        self.assertEqual(saved['teardowns'][0]['by'], 'test')
        self.assertEqual([s['status'] for s in saved['steps']], [s['status'] for s in index['steps']])
        self.assertEqual(len(record['notes']), 1)  # the TA job may be open

    def test_nothing_to_do_after_a_complete_run(self):
        index = {'run_id': 'r', 'status': 'passed', 'steps': [
            entry('start_coordinator', 'passed', {'coordinator': {}}), entry('stop_coordinator', 'passed')]}
        self.assertEqual(T.open_resources(index), [])

    def test_refuses_while_the_run_is_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'run-index.json').write_text(json.dumps({'run_id': 'r', 'status': 'running', 'steps': []}))
            with self.assertRaisesRegex(RuntimeError, 'still running'):
                T.teardown(Path(tmp), {}, by='x')


if __name__ == '__main__':
    unittest.main()

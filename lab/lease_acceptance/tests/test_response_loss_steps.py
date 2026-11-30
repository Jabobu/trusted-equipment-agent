"""E4 steps: withheld-response evidence, pending with no resend, non-earning EVIDENCE_UNAVAILABLE abort."""
import hashlib
import json
import sys
import time
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from lab.lease_acceptance.model import RunContext, StepFailed, Tier
from lab.lease_acceptance.scenarios import load
from lab.lease_acceptance.steps import lease, session

JOB = '11' * 32
RECEIPT0 = bytes.fromhex(JOB) + bytes(302)          # 334 bytes; the TA names it by its sha256
ORIGIN = __import__('hashlib').sha256(RECEIPT0).hexdigest()


def receipt0_ready(directory):
    path = __import__('pathlib').Path(directory) / 'Receipt0Ready.json'
    path.write_text(__import__('json').dumps({'receipt_0_hex': RECEIPT0.hex()}))
    return {'artifact': str(path)}
Z = bytes(32)


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def write_controller(root: Path, *, extra_request=False):
    for i, (req, resp) in enumerate(((b'hello-req', b'hello-resp'), (b'execute-req', b'evidence-resp')), 1):
        d = root / f'request-{i:06d}'
        d.mkdir(parents=True)
        (d / 'request.cbor').write_bytes(req)
        (d / 'response.cbor').write_bytes(resp)
        (d / 'state.json').write_text('{}')
    (root / 'setup.json').write_text('{}')
    if extra_request:
        d = root / 'request-000003'
        d.mkdir()
        (d / 'request.cbor').write_bytes(b'execute-req')
        (d / 'response.cbor').write_bytes(b'again')


def archive_listing(*, report=False):
    files = {'hello-request.cbor': b'hello-req', 'hello.cbor': b'hello-resp', 'intent.bin': b'i', 'binding.cbor': b'b',
             'runtime.json': b'r', 'payload.cbor': b'p', 'command.cbor': b'signed-command', 'request.cbor': b'execute-req',
             'response.cbor': b'evidence-resp'}
    if report:
        files['report.cbor'] = b'report'
    return {f'operation-ab/{n}': sha(v) for n, v in files.items()}


def observer_listing(response=b'evidence-resp'):
    return {'intent.json': sha(b'{}'), 'withheld-response.cbor': sha(response), 'withheld-response.sha256': sha(b'x')}


INTENT = {'version': 1, 'purpose': 'fresh-lab-withhold', 'request_sha256': sha(b'execute-req')}
COMMAND = sha(b'signed-command')


def write_journal(root: Path, *, error=session.LAB_WITHHELD_ERROR, aborted=False, **abort_kw):
    root.mkdir(parents=True)
    (root / 'dispatch.json').write_text(json.dumps({'command': 'prc_dispatch', 'operation_index': 0}))
    (root / 'dispatch-response.json').write_text(json.dumps({'ok': False, 'error': error, 'state': 'job_active'}))
    if aborted:
        auth, reply, terminal = abort_evidence(**abort_kw)
        (root / 'pending.json').write_text(json.dumps(pending_statement()))
        (root / 'abort-authorization.bin').write_bytes(auth)
        (root / 'abort-response.json').write_text(json.dumps(reply))
        (root / 'verified-terminal.bin').write_bytes(terminal)


def pending_statement(**over):
    p = {'status': 3, 'sequence': 1, 'job_id': JOB, 'origin_hash': ORIGIN, 'previous_confirmed_receipt_hash': ORIGIN,
         'command_digest': COMMAND, 'report_digest': '00' * 32, 'pending_receipt_hash': '00' * 32}
    p.update(over)
    return p


def abort_evidence(*, reason=2, cosig=bytes(64), command=COMMAND, abandoned='00' * 32, ack_reason=None):
    job, origin = bytes.fromhex(JOB), bytes.fromhex(ORIGIN)
    body = struct.pack('<8sHHI32s32sIB3s32s32s32s32s32s32s32sQI32s', b'MFGQ9AB1', 1, 0, 356, job, origin, 1, 0,
                       bytes(3), origin, bytes.fromhex(command), Z, Z, Z, Z, b'n' * 32, 0, reason, b'k' * 32)
    auth = body + b's' * 64
    terminal = bytearray(334)
    terminal[0:32] = job
    struct.pack_into('<I', terminal, 32, 1)
    terminal[36:68] = origin
    terminal[174:206] = origin
    terminal[206:270] = b'j' * 64
    terminal[270:334] = cosig
    terminal = bytes(terminal)
    ack = struct.pack('<8sHHI32s32sII32s32s32s32s32sQ', b'MFGQ9AK1', 1, 0, 256, job, origin, 1,
                      reason if ack_reason is None else ack_reason, Z, bytes.fromhex(sha(terminal)), origin,
                      bytes.fromhex(sha(auth)), Z, 5) + b't' * 64
    reply = {'ok': True, 'status': 'ABORTED_PENDING_AND_CLOSED', 'terminal_receipt': terminal.hex(),
             'terminal_receipt_sha256': sha(terminal), 'q9_abort_ack_v1': ack.hex(), 'abandoned_receipt_sha256': abandoned}
    return auth, reply, terminal


class CheckTests(unittest.TestCase):
    def test_withheld_dispatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_journal(Path(tmp) / 'j')
            self.assertEqual(session.check_withheld_dispatch(Path(tmp) / 'j')['error'], session.LAB_WITHHELD_ERROR)

    def test_a_real_transport_failure_is_not_the_lab_loss(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_journal(Path(tmp) / 'j', error='UNKNOWN after possible dispatch; no retry or progression')
            with self.assertRaises(StepFailed) as e:
                session.check_withheld_dispatch(Path(tmp) / 'j')
            self.assertTrue(e.exception.side_effect)

    def test_an_abort_before_the_pending_record_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_journal(Path(tmp) / 'j', aborted=True)
            with self.assertRaisesRegex(StepFailed, 'moved on'):
                session.check_withheld_dispatch(Path(tmp) / 'j')

    def test_single_execute(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_controller(Path(tmp))
            got = session.check_single_execute(session._local_listing(Path(tmp)), archive_listing(), observer_listing(), INTENT)
        self.assertEqual((got['command_sha256'], got['withheld_response_sha256']), (COMMAND, sha(b'evidence-resp')))

    def test_resend_report_or_mismatch_is_refused(self):
        cases = {'resent': dict(extra=True), 'report reached the TA': dict(report=True),
                 'observer kept another response': dict(response=b'other'),
                 'observer saw another request': dict(intent={**INTENT, 'request_sha256': sha(b'other')})}
        for name, c in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                write_controller(Path(tmp), extra_request=c.get('extra', False))
                with self.assertRaises(StepFailed) as e:
                    session.check_single_execute(session._local_listing(Path(tmp)), archive_listing(report=c.get('report', False)),
                                                 observer_listing(c.get('response', b'evidence-resp')), c.get('intent', INTENT))
                self.assertTrue(e.exception.side_effect)

    def test_pending_statement(self):
        session.check_pending_statement(pending_statement(), job_id=JOB, origin_sha256=ORIGIN, command_sha256=COMMAND)
        for field, value in (('report_digest', '33' * 32), ('pending_receipt_hash', '33' * 32), ('status', 4),
                             ('sequence', 2), ('command_digest', '44' * 32)):
            with self.subTest(field), self.assertRaises(StepFailed):
                session.check_pending_statement(pending_statement(**{field: value}), job_id=JOB, origin_sha256=ORIGIN,
                                                command_sha256=COMMAND)

    def test_unavailable_abort(self):
        auth, reply, terminal = abort_evidence()
        got = session.check_unavailable_abort(auth=auth, reply=reply, terminal=terminal, job_id=JOB, origin_sha256=ORIGIN,
                                              command_sha256=COMMAND)
        self.assertEqual(got['reason'], 'EVIDENCE_UNAVAILABLE')

    def test_an_abort_that_could_earn_or_has_another_reason_is_refused(self):
        cases = {'evidence rejected reason': dict(reason=1), 'customer co-signature': dict(cosig=b'c' * 64),
                 'another command': dict(command='44' * 32), 'abandoned a proposal': dict(abandoned='55' * 32),
                 'ack reason differs': dict(ack_reason=1)}
        for name, kw in cases.items():
            with self.subTest(name):
                auth, reply, terminal = abort_evidence(**kw)
                with self.assertRaises(StepFailed) as e:
                    session.check_unavailable_abort(auth=auth, reply=reply, terminal=terminal, job_id=JOB,
                                                    origin_sha256=ORIGIN, command_sha256=COMMAND)
                self.assertTrue(e.exception.side_effect)


class FakeJetson:
    """Serves the coordinator archive and observer listings from dicts."""
    def __init__(self, archive, observer, ok=True):
        self.archive, self.observer, self.ok = archive, observer, ok

    reattached = 1

    def run(self, cmd, timeout=30, input=None):
        if isinstance(cmd, list) and cmd[0] == 'grep':   # the coordinator log's reattach line
            return SimpleNamespace(ok=self.reattached > 0, stdout=f'{self.reattached}\n', stderr='')
        if isinstance(cmd, list):
            return SimpleNamespace(ok=True, stdout=json.dumps(INTENT), stderr='')
        listing = self.archive if '/prc-archive' in cmd else self.observer
        return SimpleNamespace(ok=self.ok, stdout=''.join(f'{h}  ./{p}\n' for p, h in listing.items()), stderr='ssh failed')


class FakeCoordinator:
    def config(self, name):
        return {'prc_archive': f'/jetson/{name}/prc-archive'}


class StepTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.controller, self.journal = root / 'controller', root / 'journal'
        write_controller(self.controller)
        write_journal(self.journal)
        self.proc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)', 'runtime.client.customer.live_session'])
        from lab.lease_acceptance.teardown import is_ours
        for _ in range(200):   # /proc shows the parent's command line until exec
            if is_ours(self.proc.pid, 'customer_session'):
                break
            time.sleep(0.01)
        session.SESSIONS['run'] = self.proc
        self.jetson = FakeJetson(archive_listing(), observer_listing())
        self.outputs = {'customer_session': {'pid': self.proc.pid, 'log': '/dev/null'}, 'withhold_journal': str(self.journal),
                        'withhold_observer': '/jetson/observer', 'controller_service': {'output': str(self.controller)},
                        'coordinator_service': {'name': 'c1', 'directory': '/jetson/c1'}, 'job_id': JOB, 'receipt0_ready': receipt0_ready(self.tmp.name)}
        self.holders = ['123 docker-proxy coordinator']
        self.ta_state, self.ta_command = 'pending', COMMAND

    def tearDown(self):
        session.SESSIONS.pop('run', None)
        self.proc.kill()
        self.proc.wait()
        self.tmp.cleanup()

    def ctx(self, name):
        step = Path(self.tmp.name) / 'run' / name
        step.mkdir(parents=True)
        tee = SimpleNamespace(holders=lambda: self.holders,
                              ta_job_state=lambda: {'state': self.ta_state, 'detail': 'd', 'job_id': JOB,
                                                   'command_digest': self.ta_command})
        return RunContext(site=None, params={}, outputs=self.outputs, run_dir=Path(self.tmp.name) / 'run', step_dir=step,
                          boundaries={'jetson': self.jetson, 'coordinator': FakeCoordinator(), 'tee': tee}, dry_run=False)

    def run_step(self, step, name):
        out = step.perform(self.ctx(name))
        self.outputs.update(out)
        return out

    def test_withheld_pending_then_unavailable_abort(self):
        op = self.run_step(session.verify_withheld_operation(timeout=5), 'op')
        self.assertEqual(op['run_operations_accepted_sequence'], 0)
        pending = self.run_step(session.record_pending(settle_seconds=0), 'pending')['pending_state']
        self.assertEqual((pending['resent'], pending['report_verified'], pending['command_sha256']), (False, False, COMMAND))
        import threading

        def customer_session():   # writes the abort evidence only after the give-up decision
            for _ in range(500):
                if (self.journal / session.GIVE_UP_FILE).exists():
                    auth, reply, terminal = abort_evidence()
                    (self.journal / 'pending.json').write_text(json.dumps(pending_statement()))
                    (self.journal / 'abort-authorization.bin').write_bytes(auth)
                    (self.journal / 'abort-response.json').write_text(json.dumps(reply))
                    (self.journal / 'verified-terminal.bin').write_bytes(terminal)
                    return
                time.sleep(0.01)
        t = threading.Thread(target=customer_session)
        t.start()
        ab = self.run_step(session.verify_unavailable_abort(timeout=5), 'abort')
        t.join()
        self.assertEqual(ab['pending_abort_result']['reason'], 'EVIDENCE_UNAVAILABLE')
        self.assertEqual(ab['pending_abort_abandoned_receipt_sha256'], '00' * 32)

    def test_no_give_up_decision_after_the_customer_already_moved_on(self):
        (self.journal / 'pending.json').write_text('{}')
        with self.assertRaisesRegex(StepFailed, 'moved on before the pending state was recorded'):
            session.verify_unavailable_abort(timeout=1).perform(self.ctx('abort'))
        self.assertFalse((self.journal / session.GIVE_UP_FILE).exists())

    def abort_with_session(self, *, reconnected):
        import threading
        self.run_step(session.verify_withheld_operation(timeout=5), 'op')
        self.run_step(session.record_pending(settle_seconds=0), 'pending')

        def customer_session():
            for _ in range(500):
                if (self.journal / session.GIVE_UP_FILE).exists():
                    auth, reply, terminal = abort_evidence()
                    if reconnected:
                        (self.journal / 'reconnected.json').write_text('{}')
                    (self.journal / 'pending.json').write_text(json.dumps(pending_statement()))
                    (self.journal / 'abort-authorization.bin').write_bytes(auth)
                    (self.journal / 'abort-response.json').write_text(json.dumps(reply))
                    (self.journal / 'verified-terminal.bin').write_bytes(terminal)
                    return
                time.sleep(0.01)
        t = threading.Thread(target=customer_session)
        t.start()
        try:
            return session.verify_unavailable_abort(timeout=5, reconnect=True).perform(self.ctx('abort'))
        finally:
            t.join()

    def test_reconnect_variant_requires_the_new_connection_and_the_coordinators_reattach(self):
        self.assertTrue(self.abort_with_session(reconnected=True)['pending_abort_result']['reconnected'])

    def test_reconnect_variant_without_a_reconnect_fails(self):
        with self.assertRaisesRegex(StepFailed, 'did not reconnect'):
            self.abort_with_session(reconnected=False)

    def test_reconnect_variant_without_the_reattach_log_fails(self):
        self.jetson.reattached = 0
        with self.assertRaisesRegex(StepFailed, 'reattaching'):
            self.abort_with_session(reconnected=True)

    def test_a_resend_while_pending_is_caught(self):
        self.run_step(session.verify_withheld_operation(timeout=5), 'op')
        d = self.controller / 'request-000003'
        d.mkdir()
        (d / 'request.cbor').write_bytes(b'execute-req')
        (d / 'response.cbor').write_bytes(b'x')
        with self.assertRaises(StepFailed) as e:
            session.record_pending(settle_seconds=0).run(self.ctx('pending'))
        self.assertTrue(e.exception.side_effect)

    def test_a_closed_job_while_pending_is_caught(self):
        self.run_step(session.verify_withheld_operation(timeout=5), 'op')
        self.ta_state = 'active'
        with self.assertRaisesRegex(StepFailed, 'not PENDING for this job'):
            session.record_pending(settle_seconds=0).run(self.ctx('pending'))

    def test_session_exit_before_the_loss_is_a_side_effect(self):
        self.proc.kill()
        self.proc.wait()
        (self.journal / 'dispatch-response.json').unlink()
        with self.assertRaises(StepFailed) as e:
            session.verify_withheld_operation(timeout=5).perform(self.ctx('op'))
        self.assertTrue(e.exception.side_effect)

    def test_an_unreadable_jetson_listing_sends_nothing(self):
        self.jetson.ok = False
        with self.assertRaises(StepFailed) as e:
            session._jetson_listing(self.ctx('x'), '/jetson/observer')
        self.assertFalse(e.exception.side_effect)


class ScenarioTests(unittest.TestCase):
    def test_response_loss_routing_and_order(self):
        steps = load('response_loss_pending').steps
        by_id = {s.id: s for s in steps}
        ids = [s.id for s in steps]
        self.assertEqual({s.id for s in steps if not lease.implemented(s)}, set())
        self.assertIn('--prc-response-loss', by_id['start_customer_session'].describe(None)['uses'])
        for sid in ('run_operations', 'record_pending', 'pending_abort'):
            self.assertTrue(lease.implemented(by_id[sid]), sid)
        self.assertEqual([by_id[s].tier for s in ('run_operations', 'record_pending', 'pending_abort')],
                         [Tier.LIVE, Tier.LOCAL, Tier.LIVE])
        order = ['require_services', 'build_prc_work_spec', 'start_customer_session', 'confirm_open', 'run_operations',
                 'record_pending', 'pending_abort', 'finish_customer_session']
        self.assertEqual(sorted(order, key=ids.index), order)
        self.assertLess(ids.index('wait_provider_slot_clear'), ids.index('finalize_channel'))

    def test_e3_routing_is_unchanged(self):
        for name in ('deviated_evidence_abort', 'incomplete_evidence_abort'):
            self.assertTrue(all(lease.implemented(s) for s in load(name).steps), name)


if __name__ == '__main__':
    unittest.main()

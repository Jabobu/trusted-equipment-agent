"""E3 steps: the work spec has exactly prc_work's fields; fault evidence and abort checks."""
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from lab.lease_acceptance.model import RunContext, StepFailed
from lab.lease_acceptance.scenarios import load
from lab.lease_acceptance.steps import session

PRC_WORK_FIELDS = {'scene', 'manifest', 'policy', 'runtime_json', 'scenario', 'operations',
                   'controller_seq_min', 'controller_seq_max', 'max_expiry_ns', 'output'}


def evidence(root: Path, fault: str, *, verdict=None):
    want = session.FAULT_EXPECT[fault]
    op, ne = root / '00', root / 'non-earning-evidence'
    op.mkdir(parents=True)
    ne.mkdir()
    for n in ('intent.bin', 'binding.cbor'):
        (op / n).write_bytes(b'x')
    (op / 'response.json').write_text(json.dumps({'status': want['status']}))
    (ne / 'independent-assessment.json').write_text(json.dumps({
        'result': {'evidence_validation': 'VALID', 'motion_verdict': verdict or want['motion_verdict']},
        'terminal_state': want['terminal_state'], 'partial': want['partial']}))
    (ne / 'pending-statement.json').write_text('{}')
    if want['proposal']:
        (ne / 'pending-proposal.bin').write_bytes(b'p')
    terminal, ack = b'terminal', b'ack'
    (ne / 'terminal-receipt.bin').write_bytes(terminal)
    (ne / 'abort-acknowledgement.bin').write_bytes(ack)
    (ne / 'abort-authorization.bin').write_bytes(b'auth')
    (ne / 'abort_pending_prc_receipt.response.json').write_text(json.dumps({
        'ok': True, 'status': 'ABORTED_PENDING_AND_CLOSED', 'terminal_receipt_sha256': hashlib.sha256(terminal).hexdigest(),
        'q9_abort_ack_v1': ack.hex(), 'abandoned_receipt_sha256': '00' * 32}))


class FaultStepTests(unittest.TestCase):
    def ctx(self, tmp, outputs):
        d = Path(tmp) / 'step'
        d.mkdir(exist_ok=True)
        return RunContext(site=None, params={}, outputs=outputs, run_dir=Path(tmp), step_dir=d, boundaries={},
                          dry_run=False)

    def run_fault(self, fault, **kw):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'work-evidence'
            evidence(out, fault, **kw)
            done = subprocess.Popen(['true'])
            done.wait()
            session.SESSIONS['run'] = done
            step = Path(tmp) / 'step'
            step.mkdir()
            ctx = RunContext(site=None, params={}, outputs={'customer_session': {'pid': done.pid, 'log': '/dev/null'},
                                                            'prc_work_output': str(out)},
                             run_dir=Path(tmp) / 'run', step_dir=step, boundaries={}, dry_run=False)
            try:
                op = session.verify_fault_operation(fault=fault).perform(ctx)
                for k, v in op.items():
                    ctx._outputs[k] = v
                ab = session.verify_pending_abort(fault=fault).perform(ctx)
            finally:
                session.SESSIONS.pop('run', None)
            return op, ab

    def test_deviated_and_incomplete_evidence_pass(self):
        for fault in ('deviated', 'incomplete'):
            op, ab = self.run_fault(fault)
            self.assertEqual(op['run_operations_accepted_sequence'], 0)
            self.assertIn('terminal_receipt', ab)

    def test_wrong_verdict_stops_the_run(self):
        with self.assertRaises(StepFailed) as e:
            self.run_fault('deviated', verdict='CONFORMANT')
        self.assertTrue(e.exception.side_effect)

    def test_scenarios_dispatch_only_in_a_fresh_fault_scene(self):
        for name, scene, fault in (('deviated_evidence_abort', 'obstructed', 'deviated'),
                                   ('incomplete_evidence_abort', 'incomplete', 'incomplete')):
            steps = {s.id: s for s in load(name).steps}
            ids = list(steps)
            self.assertLess(ids.index('require_services'), ids.index('build_prc_work_spec'))
            self.assertLess(ids.index('confirm_open'), ids.index('run_operations'))
            self.assertLess(ids.index('run_operations'), ids.index('pending_abort'))
            self.assertLess(ids.index('pending_abort'), ids.index('finish_customer_session'))
            self.assertLess(ids.index('wait_provider_slot_clear'), ids.index('finalize_channel'))
            self.assertEqual(session.FAULT_SCENE[fault], scene)

    def test_work_spec_has_exactly_the_prc_work_fields(self):
        from lab.lease_acceptance.site import Site
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / 'f'
            f.write_text('x')
            sha = hashlib.sha256(b'x').hexdigest()
            site = Site(Path(tmp) / 's.json', {'customer': {'role_root': tmp}, 'chain': {'node_url': 'n'}, 'repository': tmp,
                                               'jetson': {}, 'controller': {
                'scene_checkout': tmp, 'prc_manifest': str(f), 'prc_manifest_sha256': sha, 'lease_policy': str(f),
                'lease_policy_sha256': sha, 'runtime_json': str(f)}})
            from lab.lease_acceptance.boundaries.actors import Actors
            from lab.lease_acceptance.boundaries.shell import Shell
            ctx = RunContext(site=site, params={}, outputs={}, run_dir=Path(tmp) / 'r1', step_dir=Path(tmp),
                             boundaries={'actors': Actors(site, Shell(), None)}, dry_run=False)
            out = session.build_prc_work_spec(scenario='obstructed').run(ctx)
            spec = json.loads(Path(out['prc_work_spec']['artifact']).read_text())
        self.assertEqual(set(spec), PRC_WORK_FIELDS)
        self.assertEqual((spec['operations'], spec['controller_seq_min'], spec['controller_seq_max']), ([0], 1, 1))
        self.assertFalse(os.path.exists(spec['output']))


if __name__ == '__main__':
    unittest.main()

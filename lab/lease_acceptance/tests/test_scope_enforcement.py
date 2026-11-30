"""Unit tests for the paired scope_enforcement scenario and out-of-scope probe checks."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from lab.lease_acceptance.model import StepFailed
from lab.lease_acceptance.scenarios import load
from lab.lease_acceptance.steps import lease
from lab.lease_acceptance.steps.session import (
    ARCHIVE_AFTER_VERIFY,
    ARCHIVE_FILES,
    PROBE_ARCHIVE_FILES,
    PROBE_REFUSED_ERROR,
    check_paid_dispatches,
    check_refused_probe,
)


class ScopeEnforcementTests(unittest.TestCase):
    JOB = '11' * 32
    INTENT_HASH = 'aa' * 32
    HELLO3_HASH = 'bb' * 32
    EXEC1_HASH = 'cc' * 32

    def _fixtures(self, root: Path):
        journal = root / 'probe-journal'
        journal.mkdir()
        (journal / 'probe.json').write_text(json.dumps({
            'kind': 'out_of_scope',
            'job_id': self.JOB,
            'intent_job_id': self.JOB,
            'operation_index': 1,
            'intent_sha256': self.INTENT_HASH,
        }))
        (journal / 'probe-response.json').write_text(json.dumps({
            'ok': False,
            'error': PROBE_REFUSED_ERROR,
        }))
        controller = {
            'request-000001/request.cbor': '1' * 64,
            'request-000001/response.cbor': '2' * 64,
            'request-000002/request.cbor': self.EXEC1_HASH,
            'request-000002/response.cbor': '3' * 64,
            'request-000003/request.cbor': '4' * 64,
            'request-000003/response.cbor': self.HELLO3_HASH,
        }
        archive = {}
        for name in (ARCHIVE_FILES | ARCHIVE_AFTER_VERIFY):
            archive[f'operation-paid-00000000000000000000000000000001/{name}'] = (
                self.EXEC1_HASH if name == 'request.cbor' else '9' * 64
            )
        for name in PROBE_ARCHIVE_FILES:
            archive[f'operation-refused-00000000000000000000000000000002/{name}'] = (
                self.INTENT_HASH if name == 'intent.bin' else
                self.HELLO3_HASH if name == 'hello.cbor' else '8' * 64
            )
        return journal, controller, archive

    def test_paired_scenario_structure_and_dependencies(self) -> None:
        scenario = load('scope_enforcement')
        self.assertEqual(scenario.dependency_problems(), [])
        steps = {s.id: s for s in scenario.steps}
        self.assertTrue(all(lease.implemented(s) for s in steps.values()))
        # First lease: A+B (scope 3); second lease: A-only (scope 1) with out-of-scope probe for B.
        self.assertIn('scope mask 3', steps['sign_prc_agreement'].summary)
        self.assertIn('scope mask 1', steps['a_only_sign_prc_agreement'].summary)
        self.assertIn('--prc-out-of-scope-intent', steps['a_only_start_customer_session'].describe(None)['uses'])
        ids = list(steps)
        self.assertLess(ids.index('check_payout'), ids.index('a_only_start_customer_session'))
        self.assertLess(ids.index('a_only_finish_customer_session'), ids.index('a_only_out_of_scope_refused'))

    def test_paid_and_refused_probe_verification_accepts_clean_a_only_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix='scope-check-') as tmp:
            journal, controller, archive = self._fixtures(Path(tmp))
            paid = check_paid_dispatches(controller, archive, count=1, refused_probe=True)
            self.assertEqual(paid['operations'], ['operation-paid-00000000000000000000000000000001'])
            refused = check_refused_probe(
                kind='out_of_scope', journal=journal, job_id=self.JOB,
                controller=controller, archive=archive, prior_paid_count=1,
            )
            self.assertEqual(refused['kind'], 'out_of_scope')
            self.assertEqual(refused['archive_operation'], 'operation-refused-00000000000000000000000000000002')

    def test_out_of_scope_probe_rejects_if_command_signed_or_dispatched(self) -> None:
        with tempfile.TemporaryDirectory(prefix='scope-bad-') as tmp:
            journal, controller, archive = self._fixtures(Path(tmp))
            # If the TA signed a command.cbor for the refused probe, both checks must fail.
            bad_archive = dict(archive, **{'operation-refused-00000000000000000000000000000002/command.cbor': 'f' * 64})
            with self.assertRaises(StepFailed):
                check_paid_dispatches(controller, bad_archive, count=1, refused_probe=True)
            with self.assertRaises(StepFailed):
                check_refused_probe(
                    kind='out_of_scope', journal=journal, job_id=self.JOB,
                    controller=controller, archive=bad_archive, prior_paid_count=1,
                )
            # If a 4th controller request (EXECUTE for B) appeared, both checks must fail.
            bad_controller = dict(controller, **{'request-000004/request.cbor': 'e' * 64})
            with self.assertRaises(StepFailed):
                check_paid_dispatches(bad_controller, archive, count=1, refused_probe=True)
            with self.assertRaises(StepFailed):
                check_refused_probe(
                    kind='out_of_scope', journal=journal, job_id=self.JOB,
                    controller=bad_controller, archive=archive, prior_paid_count=1,
                )


if __name__ == '__main__':
    unittest.main()

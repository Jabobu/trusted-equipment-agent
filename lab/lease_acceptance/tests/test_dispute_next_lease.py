"""E5 harness side: accepted work, paid close and finalize, both disputes, the
pre-final release gate, the next lease's namespace and the old-settlement check."""
import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lab.lease_acceptance import runner as R
from lab.lease_acceptance.model import RunContext, Step, StepFailed, Tier
from lab.lease_acceptance.scenarios import load
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.steps import lease, namespaced, run_id, session, settlement

JOB = 'aa' * 32
RECEIPT0 = bytes.fromhex(JOB) + bytes(302)          # 334 bytes; the TA names it by its sha256
ORIGIN = __import__('hashlib').sha256(RECEIPT0).hexdigest()


def receipt0_ready(directory):
    path = __import__('pathlib').Path(directory) / 'Receipt0Ready.json'
    path.write_text(__import__('json').dumps({'receipt_0_hex': RECEIPT0.hex()}))
    return {'artifact': str(path)}
DM1 = settlement.DM1


def receipt(seq, *, job=JOB, origin=ORIGIN, prev=ORIGIN, cosig=True):
    raw = bytearray(334)
    raw[0:32] = bytes.fromhex(job)
    raw[32:36] = seq.to_bytes(4, 'little')
    raw[36:68] = bytes.fromhex(prev)
    raw[68:100] = b'\x01' * 32
    raw[101:133] = b'\x02' * 32
    raw[174:206] = bytes.fromhex(origin)
    if cosig:
        raw[270:334] = b'\x03' * 64
    return bytes(raw)


class FakeActors:
    """Cell actors run 'locally': ``write`` puts the actor's output files in its work directory."""
    def __init__(self, root: Path, write):
        self.root, self.write, self.specs = root, write, []

    def cell_workdir(self, run_id, step):
        d = self.root / 'cell' / step
        d.mkdir(parents=True, exist_ok=True)
        return str(d)

    def release_matches_checkout(self, path, args=()):
        return None

    def run_cell(self, spec, *, run_id, workdir, timeout, container, lease_id=None):
        self.specs.append(spec)
        self.write(Path(workdir), spec)
        return {'ok': True, 'sent': ['0x' + '11' * 32] * spec['transactions']}

    def fetch_cell_public(self, workdir, local_dir, names):
        for n in names:
            shutil.copyfile(Path(workdir) / n, Path(local_dir) / n)


class FakeChain:
    def __init__(self, blocks):
        self.blocks = blocks

    def node(self, method, tx):
        return {'executionResult': 'success', 'blockNumber': self.blocks[tx]}


def site(tmp):
    return Site(Path(tmp) / 's.json', {'repository': str(tmp), 'results_root': str(tmp), 'chain': {'node_url': 'n'},
                                       'jetson': {'release_dir': '/opt/r'},
                                       'cell': {'private_state': '/cell/private.json', 'account': {'alias': 'cell', 'address': '0xC'}},
                                       'customer': {'role_root': str(tmp), 'account': {'alias': 'cust', 'address': '0xA'}}})


def ctx(tmp, outputs, boundaries, params=None, name='run-1'):
    step = Path(tmp) / name / 'step'
    step.mkdir(parents=True, exist_ok=True)
    return RunContext(site=site(tmp), params=params or {}, outputs=outputs, run_dir=Path(tmp) / name, step_dir=step,
                      boundaries=boundaries, dry_run=False)


class ReceiptAndDispatchTests(unittest.TestCase):
    def test_confirmed_receipt(self):
        h = session.check_confirmed_receipt(receipt(1), job_id=JOB, origin_sha256=ORIGIN, sequence=1, prev=ORIGIN)
        self.assertEqual(h, hashlib.sha256(receipt(1)).hexdigest())
        bad = {'wrong job': receipt(1, job='cc' * 32), 'wrong sequence': receipt(2), 'no co-signature': receipt(1, cosig=False),
               'other origin': receipt(1, origin='cc' * 32), 'other predecessor': receipt(1, prev='cc' * 32)}
        for name, raw in bad.items():
            with self.subTest(name), self.assertRaises(StepFailed) as e:
                session.check_confirmed_receipt(raw, job_id=JOB, origin_sha256=ORIGIN, sequence=1, prev=ORIGIN)
            self.assertTrue(e.exception.side_effect)

    def listings(self, count=2):
        controller, archive = {}, {}
        for i in range(1, count + 1):
            controller.update({f'request-{2 * i - 1:06d}/request.cbor': f'h{i}', f'request-{2 * i - 1:06d}/response.cbor': f'hr{i}',
                               f'request-{2 * i:06d}/request.cbor': f'e{i}', f'request-{2 * i:06d}/response.cbor': f'er{i}'})
            op = f'operation-{i:032x}'
            archive.update({f'{op}/{n}': f'{n}{i}' for n in session.ARCHIVE_FILES | session.ARCHIVE_AFTER_VERIFY})
            archive[f'{op}/request.cbor'] = f'e{i}'
        return controller, archive

    def test_each_operation_dispatched_once_and_verified_by_the_ta(self):
        controller, archive = self.listings()
        self.assertEqual(len(session.check_paid_dispatches(controller, archive, 2)['operations']), 2)

    def test_resend_or_unverified_report_is_refused(self):
        controller, archive = self.listings()
        controller['request-000005/request.cbor'] = 'e9'
        with self.assertRaises(StepFailed):
            session.check_paid_dispatches(controller, archive, 2)
        controller, archive = self.listings()
        del archive[next(k for k in archive if k.endswith('/ta-result.bin'))]
        with self.assertRaises(StepFailed):
            session.check_paid_dispatches(controller, archive, 2)


class FakeCustomer:
    """Customer actors: ``write`` puts the actor's outputs in its work directory."""
    def __init__(self, root: Path, write):
        self.root, self.write, self.specs = root, write, []
        self.customer_root = root

    def customer_workdir(self, run_id, step):
        d = self.root / 'customer' / step
        (d / 'capture').mkdir(parents=True, exist_ok=True)
        return d

    def run_customer(self, spec, *, run_id, workdir, timeout):
        self.specs.append(spec)
        self.write(Path(workdir), spec)
        return {'ok': True, 'sent': ['0x' + '22' * 32] * spec['transactions']}


class CustomerSettlementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        m = self.root / 'm.json'
        m.write_text('{}')
        self.manifest = R.artifact(m)
        def fake_stage(ctx, *, step, actor, args, transactions, account, anchor, seed_capture, timeout, run_id,
                       actor_only=False, proof_purpose=None):
            actors = ctx.boundary('actors')
            wd = actors.customer_root / 'lease-acceptance' / 'runtime-stages' / hashlib.sha256(run_id.encode()).hexdigest() / step
            (wd / 'capture').mkdir(parents=True, exist_ok=True)
            spec = {'actor': actor, 'args': list(args(ctx, wd)), 'transactions': transactions}
            return wd, actors.run_customer(spec, run_id=run_id, workdir=wd, timeout=timeout)
        self.stage_patch = patch('lab.lease_acceptance.steps.customer_runtime.run_customer_stage', side_effect=fake_stage)
        self.stage_patch.start()

    def tearDown(self):
        self.stage_patch.stop()
        self.tmp.cleanup()

    def test_paid_close_records_the_close_at_its_sequence(self):
        def write(wd, spec):
            (wd / 'manifest.close-pending.json').write_text(json.dumps({
                'status': 'CLOSE_PENDING', 'settlement': {'settled_sequence': '1', 'close_tx_hash': '0xc',
                                                          'premature_finalize_rejection': {'post_status': '2'}},
                'aztec_transactions': [{'label': 'close_channel_live', 'block_number': '70'}]}))
        actors = FakeCustomer(self.root, write)
        out = settlement.close_paid(sequence_from='seq', proof_from='proof').perform(
            ctx(self.root, {'open_manifest': self.manifest, 'proof': '/p.json'}, {'actors': actors}, params={'seq': 1}))
        self.assertEqual((out['close_channel_block'], out['close_channel_tx_hash'], out['close_channel_sequence']), (70, '0xc', 1))
        self.assertEqual(actors.specs[0]['transactions'], 1)
        self.assertIn('--close-only', actors.specs[0]['args'])

    def test_finalize_after_the_dispute_continues_from_it(self):
        def write(wd, spec):
            (wd / 'manifest.finalized.json').write_text(json.dumps({
                'status': 'FINALIZED', 'settlement': {'settled_sequence': '2', 'finalize_tx_hash': '0x' + '22' * 32},
                'aztec_transactions': [{'label': 'finalize_live', 'block_number': '95'}]}))
        actors = FakeCustomer(self.root, write)
        out = settlement.finalize_paid(proof_from='final_proof', after='dispute', predecessor_from='dispute_higher').perform(
            ctx(self.root, {'close_pending_manifest': self.manifest, 'final_proof': '/p.json', 'final_proof_sequence': 2,
                            'dispute_higher_tx_hash': '0xd'}, {'actors': actors, 'chain': FakeChain({'0xd': 90})}, params={'challenge_window': 10}))
        args = actors.specs[0]['args']
        self.assertIn('--finalize-only', args)
        self.assertNotIn('--continue-disputed', args)
        self.assertEqual(actors.specs[0]['transactions'], 1)
        self.assertEqual((out['settled_sequence'], out['finalize_channel_block']), (2, 95))

    def test_customer_proof_sends_nothing_and_opens_no_wallet(self):
        step = settlement.prove_settlement('p', sequence_from='seq')
        d = step.describe(None)
        self.assertEqual((step.tier, d['transactions'], d['opens_wallet']), (Tier.LOCAL, 0, False))
        cell = settlement.prove_settlement('p', sequence_from='seq', role='cell')
        self.assertIn('cell_live_receipts', cell.needs)

class DisputeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def state(label, seq, final='00'):
        return {'status': {'CLOSE_PENDING': '2', 'DISPUTED': '3'}[label], 'status_label': label, 'settled_sequence': str(seq),
                'latest_receipt_hash': '0x' + ORIGIN, 'final_receipt_hash': '0x' + final * 32, 'challenge_window': '10',
                'current_block': '70'}

    def run_dispute(self, expect, report):
        actors = FakeActors(self.root, lambda wd, spec: (wd / 'dispute-report.json').write_text(json.dumps(report)))
        outputs = {'cell_open_manifest': '/cell/open.json', 'proof': '/cell/proof.json', 'close_channel_sequence': 1}
        step = settlement.dispute('d', sequence_from='seq', proof_from='proof', expect=expect)
        out = step.perform(ctx(self.root, outputs, {'actors': actors, 'chain': FakeChain({'0xd': 71})},
                           params={'seq': 1 if expect == 'reject' else 2}))
        return step, out, actors.specs[0]

    def test_equal_dispute_is_simulated_and_must_hit_dm1(self):
        before = self.state('CLOSE_PENDING', 1, 'c1')
        step, out, spec = self.run_dispute('reject', {'outcome': 'EXPECTED_REJECTION', 'rejection': f'... {DM1} ...',
                                                      'before': before, 'after': before})
        self.assertIs(step.tier, Tier.LOCAL)
        self.assertEqual(spec['transactions'], 0)
        self.assertIn('--expect-revert-pattern', spec['args'])
        self.assertNotIn('--manifest-out', spec['args'])
        self.assertEqual(out['d_outcome'], 'rejected')

    def test_a_rejection_for_another_reason_is_not_the_dm1_outcome(self):
        before = self.state('CLOSE_PENDING', 1, 'c1')
        with self.assertRaises(StepFailed):
            self.run_dispute('reject', {'outcome': 'EXPECTED_REJECTION', 'rejection': 'Challenge window expired',
                                        'before': before, 'after': before})

    def test_higher_dispute_sends_one_transaction_and_leaves_disputed(self):
        step, out, spec = self.run_dispute('accept', {'outcome': 'DISPUTED', 'dispute_tx_hash': '0xd',
                                                      'before': self.state('CLOSE_PENDING', 1, 'c1'),
                                                      'after': self.state('DISPUTED', 2, 'c2')})
        self.assertIs(step.tier, Tier.LIVE)
        self.assertEqual(spec['transactions'], 1)
        self.assertEqual((out['d_outcome'], out['d_block'], out['d_sequence']), ('accepted', 71, 2))

    def test_higher_dispute_that_did_not_take_is_a_side_effect(self):
        with self.assertRaises(StepFailed) as e:
            self.run_dispute('accept', {'outcome': 'DISPUTED', 'dispute_tx_hash': '0xd',
                                        'before': self.state('CLOSE_PENDING', 1), 'after': self.state('CLOSE_PENDING', 1)})
        self.assertTrue(e.exception.side_effect)


class NamespaceTests(unittest.TestCase):
    def test_the_next_lease_reads_only_its_own_outputs(self):
        seen = {}

        def first(c):
            return {'job_id': 'new'}

        def second(c):
            seen.update(job=c.get('job_id'), escrow=c.get('escrow_amount'), old=c.get('old_only'), run=run_id(c))
            return {'done': True}

        steps = namespaced('next', [Step('a', Tier.LOCAL, 'local', 'a', first, provides=('job_id',)),
                                    Step('b', Tier.LOCAL, 'local', 'b', second, needs=('job_id', 'old_only'),
                                         provides=('done',))])
        self.assertEqual([s.id for s in steps], ['next_a', 'next_b'])
        self.assertEqual(steps[1].needs, ('next_job_id', 'old_only'))
        with tempfile.TemporaryDirectory() as tmp:
            c = ctx(tmp, {'job_id': 'old', 'old_only': 1}, {}, params={'escrow_amount': 1000})
            self.assertEqual(steps[0].run(c), {'next_job_id': 'new'})
            with self.assertRaises(KeyError):   # before the next lease has a job, the old job is not visible
                steps[1].run(c)
            c = ctx(tmp, {'job_id': 'old', 'next_job_id': 'new', 'old_only': 1}, {}, params={'escrow_amount': 1000})
            self.assertEqual(steps[1].run(c), {'next_done': True})
        self.assertEqual(seen, {'job': 'new', 'escrow': 1000, 'old': 1, 'run': 'run-1-next'})

    def test_planned_steps_stay_planned_inside_a_namespace(self):
        steps = namespaced('next', [lease.planned_step('p', tier=Tier.LIVE, boundary='actors', summary='s', uses=[],
                                                       planned_for='E5')])
        self.assertEqual(lease.planned_for(steps[0]), 'E5')
        self.assertEqual(steps[0].describe(None)['implemented'], 'no')

    def test_step_directories_match_exactly(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'steps'
            for d in ('07-handoff_to_cell', '52-next_handoff_to_cell', '101-x'):
                (root / d).mkdir(parents=True)
            self.assertEqual([d.name for d in R.step_dirs(Path(tmp), 'handoff_to_cell')], ['07-handoff_to_cell'])
            self.assertEqual([d.name for d in R.step_dirs(Path(tmp), 'x')], ['101-x'])


class PaidOperationsTests(unittest.TestCase):
    def test_two_accepted_operations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out, ctl = root / 'work', root / 'controller'
            for i in range(2):
                op = out / f'{i:02d}'
                op.mkdir(parents=True)
                for n in ('intent.bin', 'binding.cbor'):
                    (op / n).write_bytes(b'x')
                (op / 'response.json').write_text(json.dumps({'status': session.PAID_STATUS, 'receipt': 'r'}))
                (op / 'confirmed-receipt.bin').write_bytes(receipt(i + 1, prev=ORIGIN if i == 0 else 'cc' * 32))
            archive = {}
            for i in range(1, 3):
                for kind, n in (('hello', 2 * i - 1), ('exec', 2 * i)):
                    d = ctl / f'request-{n:06d}'
                    d.mkdir(parents=True)
                    (d / 'request.cbor').write_bytes(f'{kind}{i}'.encode())
                    (d / 'response.cbor').write_bytes(b'r')
                op = f'operation-{i:032x}'
                archive.update({f'{op}/{n}': 'x' for n in session.ARCHIVE_FILES | session.ARCHIVE_AFTER_VERIFY})
                archive[f'{op}/request.cbor'] = hashlib.sha256(f'exec{i}'.encode()).hexdigest()
            jetson = SimpleNamespace(run=lambda cmd, timeout=30: SimpleNamespace(
                ok=True, stderr='', stdout=''.join(f'{h}  ./{p}\n' for p, h in archive.items())))
            coord = SimpleNamespace(config=lambda name: {'prc_archive': '/jetson/prc-archive'})
            done = subprocess.Popen(['true'])
            done.wait()
            session.SESSIONS['run-1'] = done
            try:
                result = session.verify_paid_operations().perform(ctx(tmp, {
                    'customer_session': {'pid': done.pid, 'log': '/dev/null'}, 'prc_work_output': str(out),
                    'job_id': JOB, 'receipt0_ready': receipt0_ready(tmp), 'controller_service': {'output': str(ctl)},
                    'coordinator_service': {'name': 'c'}}, {'jetson': jetson, 'coordinator': coord}))
            finally:
                session.SESSIONS.pop('run-1', None)
        self.assertEqual(result['run_operations_accepted_sequence'], 2)
        self.assertEqual(len(result['run_operations_receipts']), 2)
        self.assertEqual(len(result['run_operations_archive']['operations']), 2)

class ScenarioTests(unittest.TestCase):
    def setUp(self):
        self.s = load('dispute_release_next_lease')
        self.ids = [st.id for st in self.s.steps]

    def before(self, *ids):
        for a, b in zip(ids, ids[1:]):
            self.assertLess(self.ids.index(a), self.ids.index(b), f'{a} must precede {b}')

    def test_workplan_order(self):
        self.before('configure_manager', 'run_operations', 'finish_customer_session', 'close_channel',
                    'wait_dispute_gate', 'dispute_equal_proof', 'dispute_equal', 'dispute_higher',
                    'wait_release_recorded', 'probe_after_release', 'next_cell_records', 'next_confirm_open',
                    'reject_old_evidence', 'finalize_channel', 'check_old_settlement',
                    'next_close_channel', 'next_wait_release_recorded', 'restore_manager')
        self.assertEqual(self.ids.index('dispute_equal') + 1, self.ids.index('dispute_higher'))

    def test_customer_proofs_are_ready_before_the_close(self):
        for proof in ('close_proof', 'final_proof'):
            self.before('finish_customer_session', proof, 'close_channel')

    def test_no_cell_wallet_actor_runs_while_the_next_session_is_live(self):
        start, end = self.ids.index('next_start_customer_session'), self.ids.index('next_finish_customer_session')
        for st in self.s.steps[start + 1:end]:
            d = st.describe(None) if st.describe else {}
            self.assertFalse(d.get('opens_wallet') and d.get('role') == 'cell', st.id)
        self.before('next_finish_customer_session', 'cell_balance_after_settlement')

    def test_the_next_lease_needs_nothing_from_the_old_one_but_the_old_operation(self):
        internal = {p for st in self.s.steps if st.id.startswith('next_') for p in st.provides}
        allowed = set(self.s.params) | {'prc_work_output'}
        for st in self.s.steps:
            if st.id.startswith('next_'):
                for n in st.needs:
                    with self.subTest(st.id, need=n):
                        self.assertTrue(n in internal or n in allowed)

    def test_remaining_planned_steps_are_the_protocol_gaps(self):
        todo = {st.id: lease.planned_for(st) for st in self.s.steps if not lease.implemented(st)}
        self.assertEqual(todo, {})   # the E5-1 release is installed

    def test_normal_paid_lifecycle_dispatches_on_a_fresh_controller(self):
        steps = {st.id: st for st in load('normal_paid_lifecycle').steps}
        self.assertTrue(all(lease.implemented(st) for st in steps.values()))
        self.assertTrue(steps['require_services'].describe(None)['fresh_controller_required'])
        self.assertIn('--prc-work-spec', steps['start_customer_session'].describe(None)['uses'])
        ids = list(steps)
        self.assertLess(ids.index('settlement_proof'), ids.index('close_channel'))


class OldSettlementTests(unittest.TestCase):
    def run_check(self, **over):
        outputs = {'next_open_tx_hash': '0xo', 'finalize_channel_block': 90, 'finalize_channel_final_receipt_hash': '0x' + 'f' * 64,
                   'settled_sequence': 2, 'dispute_higher_final_receipt_hash': '0x' + 'f' * 64, 'dispute_higher_sequence': 2,
                   'terminal_release_onchain': {'status': '3', 'final_receipt_hash': '0x' + 'f' * 64,
                                                'proof_prev_receipt_hash': '0x' + 'f' * 64}}
        outputs.update(over)
        with tempfile.TemporaryDirectory() as tmp:
            return settlement.check_old_settlement().run(ctx(tmp, outputs, {'chain': FakeChain({'0xo': 80})}))

    def test_settled_after_the_next_open_at_the_released_boundary(self):
        self.assertTrue(self.run_check()['old_settled_after_next_open'])

    def test_failures(self):
        cases = {'finalized first': {'finalize_channel_block': 79},
                 'released after finalization': {'terminal_release_onchain': {'status': '4', 'final_receipt_hash': '0x' + 'f' * 64,
                                                                              'proof_prev_receipt_hash': '0x' + 'f' * 64}},
                 'boundary moved': {'finalize_channel_final_receipt_hash': '0x' + 'e' * 64}}
        for name, over in cases.items():
            with self.subTest(name), self.assertRaises(StepFailed):
                self.run_check(**over)


if __name__ == '__main__':
    unittest.main()


class RefusedProbeTests(unittest.TestCase):
    JOB, OLD_JOB = 'aa' * 32, 'bb' * 32

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.journal = Path(self.tmp.name)
        self.controller = {'request-000001/request.cbor': 'h1', 'request-000001/response.cbor': 'h2', 'setup.json': 's'}
        self.archive = {f'operation-1/{n}': 'x' for n in session.PROBE_ARCHIVE_FILES}
        self.archive.update({'operation-1/intent.bin': 'i' * 64, 'operation-1/hello.cbor': 'h2'})

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, kind, intent_job, reply_error=session.PROBE_REFUSED_ERROR):
        import json
        (self.journal / 'probe.json').write_text(json.dumps({'kind': kind, 'job_id': self.JOB, 'intent_job_id': intent_job,
                                                             'intent_sha256': 'i' * 64}))
        (self.journal / 'probe-response.json').write_text(json.dumps({'ok': False, 'error': reply_error}))

    def check(self, kind='replay', **over):
        args = dict(kind=kind, journal=self.journal, job_id=self.JOB, controller=self.controller, archive=self.archive,
                    old_intent_sha256='i' * 64)
        args.update(over)
        return session.check_refused_probe(**args)

    def test_clean_replay_and_forged_refusals(self):
        self.write('replay', self.OLD_JOB)
        self.assertEqual(self.check()['archive_operation'], 'operation-1')
        self.write('forged', self.JOB)
        self.assertEqual(self.check('forged', old_intent_sha256=None)['kind'], 'forged')

    def test_a_signed_command_or_an_execute_is_not_a_refusal(self):
        self.write('replay', self.OLD_JOB)
        with self.assertRaisesRegex(StepFailed, 'no command.cbor'):
            self.check(archive={**self.archive, 'operation-1/command.cbor': 'c'})
        with self.assertRaisesRegex(StepFailed, 'one HELLO and nothing else'):
            self.check(controller={**self.controller, 'request-000002/request.cbor': 'e'})

    def test_other_errors_and_other_intents_fail(self):
        self.write('replay', self.OLD_JOB, reply_error='PRC operation remains pending')
        with self.assertRaisesRegex(StepFailed, 'secure-call refusal'):
            self.check()
        self.write('replay', self.JOB)
        with self.assertRaisesRegex(StepFailed, 'names the expected job'):
            self.check()
        self.write('replay', self.OLD_JOB)
        with self.assertRaisesRegex(StepFailed, "old lease's signed operation"):
            self.check(old_intent_sha256='o' * 64)

    def test_forged_probe_scenario_is_fully_implemented(self):
        steps = {st.id: st for st in load('forged_intent_refused').steps}
        self.assertTrue(all(lease.implemented(st) for st in steps.values()))
        self.assertIn('--prc-forged-intent', steps['start_customer_session'].describe(None)['uses'])
        self.assertTrue(steps['require_services'].describe(None)['fresh_controller_required'])
        ids = list(steps)
        self.assertLess(ids.index('finish_customer_session'), ids.index('forged_intent_refused'))
        self.assertNotIn('restore_controller', ids)   # E5-4: a refusal leaves the coordinator usable

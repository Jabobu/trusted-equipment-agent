"""Runner rules: plan dependencies, local-only runs, approvals, one-shot live steps, resume, replay."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from lab.lease_acceptance import runner as R
from lab.lease_acceptance.model import Outcome, Scenario, Step, StepFailed, Tier
from lab.lease_acceptance.site import Site


def make_site(root: Path, repo: Path) -> Site:
    return Site(root / 'site.json', {'results_root': str(root / 'runs'), 'repository': str(repo),
                                     'workstation': {}, 'jetson': {}, 'chain': {}, 'controller': {}})


def git_repo(path: Path) -> Path:
    path.mkdir()
    for args in (['init', '-q'], ['config', 'user.email', 't@t'], ['config', 'user.name', 't']):
        subprocess.run(['git', '-C', str(path), *args], check=True)
    (path / 'f').write_text('x')
    subprocess.run(['git', '-C', str(path), 'add', 'f'], check=True)
    subprocess.run(['git', '-C', str(path), 'commit', '-qm', 'c'], check=True)
    return path


class Recorder:
    def __init__(self):
        self.calls = []

    def step(self, id, tier=Tier.LOCAL, provides=(), needs=(), fail=None):
        def run(ctx):
            self.calls.append(id)
            if fail:
                raise fail
            return {p: f'{id}:{p}' for p in provides}
        return Step(id, tier, 'test', id, run, tuple(needs), tuple(provides))


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.repo = git_repo(root / 'repo')
        self.site = make_site(root, self.repo)
        self.rec = Recorder()

    def tearDown(self):
        self.tmp.cleanup()

    def scenario(self, *steps, outcome=None, params=None):
        return Scenario('demo', 'demo', tuple(steps), Outcome(outcome or {}), params or {})

    def test_plan_reports_missing_inputs(self):
        s = self.scenario(self.rec.step('a', needs=('x',)), self.rec.step('b', provides=('x',)))
        problems = R.plan(s, self.site)['problems']
        self.assertIn("step a needs 'x', which no earlier step provides", problems)

    def test_plan_accepts_parameters_and_earlier_outputs(self):
        s = self.scenario(self.rec.step('a', provides=('x',)), self.rec.step('b', needs=('x', 'p')), params={'p': 1})
        self.assertEqual(R.plan(s, self.site)['problems'], [])

    def test_local_run_stops_before_first_live_step(self):
        s = self.scenario(self.rec.step('a', provides=('x',)), self.rec.step('b', Tier.LIVE), self.rec.step('c'))
        run = R.Run.create(s, self.site)
        index = run.execute({}, live=False)
        self.assertEqual(index['status'], 'waiting_for_live')
        self.assertEqual(index['next_step'], 'b')
        self.assertEqual(self.rec.calls, ['a'])

    def test_a_failed_live_step_clears_the_waiting_next_step(self):
        s = self.scenario(self.rec.step('a', Tier.LIVE), self.rec.step('b', Tier.LIVE, fail=StepFailed('nope')))
        run = R.Run.create(s, self.site)
        self.assertEqual(run.execute({}, live=False)['next_step'], 'a')
        self.approve(s)
        index = R.Run.load(s, self.site, run.run_dir).execute({}, live=True)
        self.assertEqual(index['status'], 'failed')
        self.assertNotIn('next_step', index)

    def test_live_run_needs_approval_for_this_commit(self):
        s = self.scenario(self.rec.step('b', Tier.LIVE))
        run = R.Run.create(s, self.site)
        with self.assertRaisesRegex(R.RunRefused, 'needs an approval'):
            run.execute({}, live=True)
        R.write_approval(self.site, s, reviewer='me', commit='0' * 40)
        with self.assertRaisesRegex(R.RunRefused, 'approval is for commit'):
            run.execute({}, live=True)
        head = R.source_revision(self.repo)['commit']
        R.write_approval(self.site, s, reviewer='me', commit=head)
        self.assertEqual(run.execute({}, live=True)['status'], 'passed')

    def test_live_run_refuses_dirty_worktree(self):
        s = self.scenario(self.rec.step('b', Tier.LIVE))
        R.write_approval(self.site, s, reviewer='me', commit=R.source_revision(self.repo)['commit'])
        (self.repo / 'f').write_text('changed')
        with self.assertRaisesRegex(R.RunRefused, 'clean worktree'):
            R.Run.create(s, self.site).execute({}, live=True)

    def approve(self, s):
        R.write_approval(self.site, s, reviewer='me', commit=R.source_revision(self.repo)['commit'])

    def test_live_failure_after_side_effect_stops_the_run_for_good(self):
        s = self.scenario(self.rec.step('b', Tier.LIVE, fail=StepFailed('boom', side_effect=True)), self.rec.step('c'))
        self.approve(s)
        run = R.Run.create(s, self.site)
        self.assertEqual(run.execute({}, live=True)['status'], 'stopped')
        with self.assertRaisesRegex(R.RunRefused, 'cannot continue'):
            R.Run.load(s, self.site, run.run_dir).execute({}, live=True)
        self.assertEqual(self.rec.calls, ['b'])

    def test_unexpected_exception_in_live_step_counts_as_side_effect(self):
        s = self.scenario(self.rec.step('b', Tier.LIVE, fail=RuntimeError('crash')))
        self.approve(s)
        run = R.Run.create(s, self.site)
        self.assertEqual(run.execute({}, live=True)['status'], 'stopped')

    def test_local_failure_can_be_retried_and_passed_steps_are_not_repeated(self):
        flaky = {'n': 0}

        def run_b(ctx):
            flaky['n'] += 1
            if flaky['n'] == 1:
                raise StepFailed('not yet')
            return {}
        s = self.scenario(self.rec.step('a', provides=('x',)), Step('b', Tier.LOCAL, 't', 'b', run_b, ('x',)))
        run = R.Run.create(s, self.site)
        self.assertEqual(run.execute({})['status'], 'failed')
        self.assertEqual(R.Run.load(s, self.site, run.run_dir).execute({})['status'], 'passed')
        self.assertEqual(self.rec.calls, ['a'])
        self.assertEqual(flaky['n'], 2)

    def test_interrupted_live_step_is_uncertain_until_resolved(self):
        s = self.scenario(self.rec.step('b', Tier.LIVE, provides=('y',)))
        self.approve(s)
        run = R.Run.create(s, self.site)
        # Simulate a crash after the intent was written: status left as running.
        entry = run.index['steps'][0]
        step_dir = run.run_dir / 'steps' / '01-b'
        step_dir.mkdir(parents=True)
        (step_dir / 'intent.json').write_text('{}')
        entry['status'] = 'running'
        run._save()
        with self.assertRaisesRegex(R.RunRefused, 'resolve'):
            R.Run.load(s, self.site, run.run_dir).execute({}, live=True)
        loaded = R.Run.load(s, self.site, run.run_dir)
        self.assertEqual(loaded.index['steps'][0]['status'], 'uncertain')
        with self.assertRaisesRegex(R.RunRefused, 'must record'):
            loaded.resolve('b', by='me', resolution='completed', outputs={})
        loaded.resolve('b', by='me', resolution='not_executed')
        self.assertEqual(R.Run.load(s, self.site, run.run_dir).execute({}, live=True)['status'], 'passed')
        self.assertEqual(self.rec.calls, ['b'])

    def test_a_stopped_live_step_cannot_be_resolved(self):
        s = self.scenario(self.rec.step('b', Tier.LIVE, provides=('y',)))
        self.approve(s)
        run = R.Run.create(s, self.site)
        run.index['steps'][0].update(status='stopped', error='act failed after a possible side effect')
        run._save()
        with self.assertRaisesRegex(R.RunRefused, 'cannot continue'):
            R.Run.load(s, self.site, run.run_dir).execute({}, live=True)
        with self.assertRaisesRegex(R.RunRefused, 'not uncertain'):
            R.Run.load(s, self.site, run.run_dir).resolve('b', by='me', resolution='completed', outputs={'y': 1})

    def checked_step(self, verdicts):
        """A LIVE step whose act records evidence and whose check returns verdicts in turn."""
        acts, checks = [], []

        def act(ctx):
            acts.append(1)
            return {'seen': 'evidence'}

        def check(ctx, evidence):
            checks.append(evidence)
            verdict = verdicts[len(checks) - 1]
            if verdict is not None:
                raise StepFailed(verdict)
            return {'y': evidence['seen']}
        return Step('b', Tier.LIVE, 'test', 'b', act, (), ('y',), None, check), acts, checks

    def test_a_failed_check_keeps_the_evidence_and_a_recheck_never_repeats_the_act(self):
        step, acts, checks = self.checked_step(['wrong expectation in the check', None])
        s = self.scenario(step, self.rec.step('c', Tier.LIVE))
        self.approve(s)
        run = R.Run.create(s, self.site)
        index = run.execute({}, live=True)
        entry = index['steps'][0]
        self.assertEqual((index['status'], entry['status'], entry['evidence']),
                         ('check_failed', 'check_failed', {'seen': 'evidence'}))
        # a harness fix: new commit, approved again, resumed with --harness-change
        f = self.repo / 'lab/lease_acceptance/steps/fix.py'
        f.parent.mkdir(parents=True)
        f.write_text('fix')
        subprocess.run(['git', '-C', str(self.repo), 'add', '.'], check=True)
        subprocess.run(['git', '-C', str(self.repo), 'commit', '-qm', 'fix'], check=True)
        self.approve(s)
        index = R.Run.load(s, self.site, run.run_dir).execute({}, live=True, harness_change='check fix')
        entry = index['steps'][0]
        self.assertEqual((index['status'], entry['status'], entry['outputs']), ('passed', 'passed', {'y': 'evidence'}))
        self.assertEqual(len(acts), 1)
        self.assertEqual([c['result'] for c in entry['checks']], ['wrong expectation in the check', 'passed'])
        self.assertEqual(self.rec.calls, ['c'])

    def test_live_step_writes_intent_once(self):
        s = self.scenario(self.rec.step('b', Tier.LIVE))
        self.approve(s)
        run = R.Run.create(s, self.site)
        run.execute({}, live=True)
        self.assertTrue((run.run_dir / 'steps' / '01-b' / 'intent.json').exists())

    def test_outcome_is_checked(self):
        s = self.scenario(self.rec.step('a', provides=('x',)), outcome={'x': 'something else'})
        index = R.Run.create(s, self.site).execute({})
        self.assertEqual(index['status'], 'outcome_mismatch')
        self.assertTrue(index['outcome']['problems'])

    def test_replay_detects_changed_artifacts(self):
        target = Path(self.tmp.name) / 'evidence.json'
        target.write_text('{}')
        s = self.scenario(Step('a', Tier.LOCAL, 't', 'a', lambda ctx: {'e': R.artifact(target)}, (), ('e',)))
        run = R.Run.create(s, self.site)
        run.execute({})
        self.assertEqual(R.replay(run.run_dir), [])
        target.write_text('{"changed": 1}')
        self.assertTrue(any('changed' in p for p in R.replay(run.run_dir)))

    def test_run_index_is_the_only_status_file_and_is_json(self):
        s = self.scenario(self.rec.step('a'))
        run = R.Run.create(s, self.site)
        run.execute({})
        index = json.loads((run.run_dir / 'run-index.json').read_text())
        self.assertEqual(index['schema'], R.INDEX_SCHEMA)
        self.assertEqual(index['source']['commit'], R.source_revision(self.repo)['commit'])



class RunLeaseIdTests(unittest.TestCase):
    def test_lease_ids_cover_namespaced_leases_evidence_and_work_runs(self):
        index = {'run_id': 'dispute_release_next_lease-1', 'steps': [
            {'id': 'prepare_customer', 'status': 'passed', 'outputs': {'deal_id': 'aa' * 32}},
            {'id': 'fund_channel', 'status': 'passed', 'outputs': {'channel_address': '0x' + '12' * 32}},
            {'id': 'next_prepare_customer', 'status': 'passed', 'outputs': {'next_deal_id': 'bb' * 32}},
            # A step that acted but whose check failed still names its lease in evidence.
            {'id': 'next_fund_channel', 'status': 'check_failed',
             'evidence': {'result': {'manifest': {'deal_id': 'cc' * 32}}}},
        ]}
        run = R.Run(None, None, None, index)
        ids = run.lease_ids()
        self.assertEqual(ids['lease_ids'], ['aa' * 32, 'bb' * 32, 'cc' * 32])
        self.assertEqual(ids['channel_addresses'], ['0x' + '12' * 32])
        self.assertEqual(ids['run_ids'], ['dispute_release_next_lease-1', 'dispute_release_next_lease-1-next'])

if __name__ == '__main__':
    unittest.main()

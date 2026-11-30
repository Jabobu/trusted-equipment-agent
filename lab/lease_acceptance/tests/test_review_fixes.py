"""Regression tests for the E0 independent review findings.

1  side effects judged from capture evidence, not the actor's own `sent`
2  orphaned intents are UNCERTAIN; a live step that failed without a side effect may run again
3  untracked files make the worktree dirty
4  approvals bind the Jetson release pins
5  a timeout stops the whole process group
6  one harness process per results root
7  the customer wrapper runs from the mounted Aztec source tree
8  a run that went live is pinned to its commit
"""
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from lab.lease_acceptance import runner as R
from lab.lease_acceptance.boundaries.actors import ActorError, Actors
from lab.lease_acceptance.boundaries.shell import Result, Shell
from lab.lease_acceptance.model import Outcome, RunContext, Scenario, StepFailed, Tier
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.steps import actor_step
from lab.lease_acceptance.tests.test_runner import Recorder, git_repo, make_site

RELEASE = {'release_dir': '/opt/r', 'release_source_manifest_sha256': 'a' * 64,
           'release_dependency_manifest_sha256': 'b' * 64}


class FakeActors:
    def __init__(self, forwarded, error=True):
        self._forwarded = forwarded
        self.error = error

    def customer_workdir(self, run_id, step):
        return Path('/nonexistent')

    def run_customer(self, spec, **kw):
        if self.error:
            raise ActorError('reply lost', {'sent': []})
        return {'ok': True, 'sent': []}

    def forwarded(self, role, wd):
        return self._forwarded


def run_step(step, actors, tmp):
    ctx = RunContext(site=Site(Path(tmp) / 's.json', {'customer': {}, 'chain': {}}), params={}, outputs={},
                     run_dir=Path(tmp), step_dir=Path(tmp), boundaries={'actors': actors}, dry_run=False)
    return step.run(ctx)


class SideEffectEvidenceTests(unittest.TestCase):
    def step(self, n, tier=Tier.LIVE, **kw):
        return actor_step(id='s', role='customer', actor='apps/x.ts', summary='s', args=lambda c, w: [],
                          transactions=n, collect=lambda c, w, r: {}, tier=tier, **kw)

    def failure(self, step, actors):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(StepFailed) as e:
            run_step(step, actors, tmp)
        return e.exception

    def test_forward_record_with_lost_reply_is_a_side_effect(self):
        self.assertTrue(self.failure(self.step(1), FakeActors(['tx-01-forward-1.json'])).side_effect)

    def test_unreadable_capture_is_a_side_effect(self):
        self.assertTrue(self.failure(self.step(1), FakeActors(None)).side_effect)

    def test_no_forward_record_is_not_a_side_effect(self):
        self.assertFalse(self.failure(self.step(2), FakeActors([])).side_effect)

    def test_live_step_without_transactions_counts_as_a_side_effect(self):
        self.assertTrue(self.failure(self.step(0), FakeActors([])).side_effect)
        self.assertFalse(self.failure(self.step(0, effect_without_tx=False), FakeActors([])).side_effect)

    def test_local_step_never_has_a_side_effect(self):
        self.assertFalse(self.failure(self.step(0, tier=Tier.LOCAL), FakeActors(['x'])).side_effect)


class RunnerFixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.repo = git_repo(root / 'repo')
        self.site = make_site(root, self.repo)
        self.site.data['jetson'] = {'release_dir': RELEASE['release_dir'],
                                    'release_source_manifest_sha256': RELEASE['release_source_manifest_sha256'],
                                    'release_dependency_manifest_sha256': RELEASE['release_dependency_manifest_sha256']}
        self.rec = Recorder()

    def tearDown(self):
        self.tmp.cleanup()

    def approve(self, s):
        R.write_approval(self.site, s, reviewer='me', commit=R.source_revision(self.repo)['commit'])

    def test_live_failure_without_side_effect_can_run_again(self):
        attempts = []

        def flaky(ctx):
            attempts.append(1)
            if len(attempts) == 1:
                raise StepFailed('container did not start', side_effect=False)
            return {}
        from lab.lease_acceptance.model import Step
        s = Scenario('demo', 'demo', (Step('b', Tier.LIVE, 'test', 'b', flaky),), Outcome({}), {})
        self.approve(s)
        run = R.Run.create(s, self.site)
        self.assertEqual(run.execute({}, live=True)['status'], 'failed')
        d = run.run_dir / 'steps' / '01-b'
        self.assertFalse((d / 'intent.json').exists())
        self.assertTrue((d / 'intent.failed-1.json').exists())
        self.assertEqual(R.Run.load(s, self.site, run.run_dir).execute({}, live=True)['status'], 'passed')

    def test_orphaned_intent_is_uncertain(self):
        s = Scenario('demo', 'demo', (self.rec.step('b', Tier.LIVE),), Outcome({}), {})
        self.approve(s)
        run = R.Run.create(s, self.site)
        d = run.run_dir / 'steps' / '01-b'
        d.mkdir(parents=True)
        (d / 'intent.json').write_text('{}')  # crash after the intent, before the index said running
        with self.assertRaisesRegex(R.RunRefused, 'has no result'):
            run.execute({}, live=True)
        self.assertEqual(json.loads((run.run_dir / 'run-index.json').read_text())['steps'][0]['status'], 'uncertain')
        self.assertEqual(self.rec.calls, [])

    def test_untracked_file_makes_the_worktree_dirty(self):
        self.assertFalse(R.source_revision(self.repo)['dirty'])
        (self.repo / 'new_module.py').write_text('x')
        self.assertTrue(R.source_revision(self.repo)['dirty'])

    def test_approval_binds_the_release_pins(self):
        s = Scenario('demo', 'demo', (self.rec.step('b', Tier.LIVE),), Outcome({}), {})
        self.approve(s)
        self.site.data['jetson']['release_source_manifest_sha256'] = 'c' * 64
        with self.assertRaisesRegex(R.RunRefused, 'Jetson release'):
            R.Run.create(s, self.site).execute({}, live=True)

    def test_approval_binds_the_full_candidate_identity(self):
        s = Scenario('demo', 'demo', (self.rec.step('b', Tier.LIVE),), Outcome({}), {})
        self.site.data['jetson']['coordinator'] = {'image_id': 'sha256:' + '1' * 64, 'image_platform': 'linux/arm64'}
        self.site.data['chain'] = {'generation_id': 'gen-1'}
        self.site.data['provider'] = {'registry_address': '0x' + '2' * 64}
        self.approve(s)
        cand = json.loads(R.approval_path(self.site, s).read_text())['candidate']
        self.assertEqual(cand['candidate_identity'], R.release_identity('a' * 64, 'b' * 64))
        self.assertEqual((cand['image']['image_id'], cand['chain']), ('sha256:' + '1' * 64,
                         {'generation_id': 'gen-1', 'registry_address': '0x' + '2' * 64}))
        self.assertEqual(cand['tree'], R.source_revision(self.repo)['tree'])
        for i, (change, field) in enumerate(((lambda d: d['jetson']['coordinator'].update(image_id='sha256:' + '3' * 64), 'image'),
                              (lambda d: d['jetson']['coordinator'].update(image_platform='linux/amd64'), 'image'),
                              (lambda d: d['chain'].update(generation_id='gen-2'), 'chain'),
                              (lambda d: d['provider'].update(registry_address='0x' + '4' * 64), 'chain'),
                              (lambda d: d['controller'].update(policy_fingerprint='x'), 'site_sha256'))):
            saved = json.loads(json.dumps(self.site.data))
            change(self.site.data)
            with self.assertRaisesRegex(R.RunRefused, field):
                R.Run.create(s, self.site, f'change-{i}').execute({}, live=True)
            self.site.data.clear(); self.site.data.update(saved)
        self.assertEqual(self.rec.calls, [])
        legacy = json.loads(R.approval_path(self.site, s).read_text())
        legacy.pop('candidate')
        R.approval_path(self.site, s).write_text(json.dumps(legacy))
        with self.assertRaisesRegex(R.RunRefused, 'candidate'):
            R.Run.create(s, self.site, 'legacy').execute({}, live=True)

    def test_a_run_that_went_live_is_pinned_to_its_candidate(self):
        s = Scenario('demo', 'demo', (self.rec.step('b', Tier.LIVE),), Outcome({}), {})
        self.approve(s)
        run = R.Run.create(s, self.site)
        self.assertEqual(run.execute({}, live=True)['status'], 'passed')
        self.assertEqual(run.index['live_candidate']['candidate_identity'], R.release_identity('a' * 64, 'b' * 64))
        self.site.data['jetson']['release_source_manifest_sha256'] = 'c' * 64
        self.approve(s)   # even with a fresh approval for the new candidate
        with self.assertRaisesRegex(R.RunRefused, 'different candidate.*release'):
            R.Run.load(s, self.site, run.run_dir)

    def test_second_harness_process_is_refused(self):
        with R.RunLock(self.site):
            with self.assertRaisesRegex(R.RunRefused, 'another harness run'):
                with R.RunLock(self.site):
                    pass
        with R.RunLock(self.site):
            pass

    def test_live_run_is_pinned_to_its_commit(self):
        s = Scenario('demo', 'demo', (self.rec.step('a', Tier.LIVE), self.rec.step('b', Tier.LIVE, fail=StepFailed('x'))),
                     Outcome({}), {})
        self.approve(s)
        run = R.Run.create(s, self.site)
        run.execute({}, live=True)
        (self.repo / 'f').write_text('y')
        subprocess.run(['git', '-C', str(self.repo), 'commit', '-qam', 'd'], check=True)
        self.approve(s)
        with self.assertRaisesRegex(R.RunRefused, 'went live at commit'):
            R.Run.load(s, self.site, run.run_dir).execute({}, live=True)


class HarnessChangeTests(RunnerFixTests):
    """A live run may continue on a newer commit only when it changes harness code alone."""
    def go_live_then_change(self, path):
        s = Scenario('demo', 'demo', (self.rec.step('a', Tier.LIVE), self.rec.step('b', Tier.LIVE, fail=StepFailed('x'))),
                     Outcome({}), {})
        self.approve(s)
        run = R.Run.create(s, self.site)
        run.execute({}, live=True)
        f = self.repo / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text('fix')
        subprocess.run(['git', '-C', str(self.repo), 'add', '.'], check=True)
        subprocess.run(['git', '-C', str(self.repo), 'commit', '-qm', 'fix'], check=True)
        self.approve(s)
        return s, run

    def test_harness_only_change_is_allowed_and_recorded(self):
        s, run = self.go_live_then_change('lab/lease_acceptance/steps/x.py')
        index = R.Run.load(s, self.site, run.run_dir).execute({}, live=True, harness_change='circuit path')
        change = index['live_source_changes'][0]
        self.assertEqual((change['reason'], change['files']), ('circuit path', ['lab/lease_acceptance/steps/x.py']))

    def test_protocol_change_still_needs_a_new_run(self):
        s, run = self.go_live_then_change('aztec/apps/x.ts')
        with self.assertRaisesRegex(R.RunRefused, 'outside lab/lease_acceptance'):
            R.Run.load(s, self.site, run.run_dir).execute({}, live=True, harness_change='sneaky')


    def test_a_change_to_the_signing_and_sending_actors_still_needs_a_new_run(self):
        s, run = self.go_live_then_change('lab/lease_acceptance/actors/customer_protocol.py')
        with self.assertRaisesRegex(R.RunRefused, 'actors/customer_protocol.py'):
            R.Run.load(s, self.site, run.run_dir).execute({}, live=True, harness_change='looks harmless')

class ProcessAndStagingTests(unittest.TestCase):
    def test_timeout_stops_the_process_group(self):
        marker = f'sleep {int(time.time()) % 1000 + 1000}'
        r = Shell().run(['bash', '-c', f'{marker} & {marker}; wait'], timeout=1)
        self.assertTrue(r.timed_out)
        time.sleep(0.5)
        left = subprocess.run(['pgrep', '-fx', marker], capture_output=True, text=True).stdout
        self.assertEqual(left.strip(), '')

    def test_customer_wrapper_runs_from_the_mounted_source_tree(self):
        class RecordingShell:
            def run(self, argv, **kwargs):
                self.argv = argv
                Path(result_path).write_text('{"ok": true}')
                return Result(argv, 0, '', '')

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site = Site(root / 's.json', {'repository': tmp, 'chain': {'node_url': 'http://n'},
                                          'customer': {'role_root': tmp}, 'jetson': {}})
            shell = RecordingShell()
            actors = Actors(site, shell, None)
            actors._customer_env = lambda run_id: {}
            result_path = str(root / 'result.json')
            actors.run_customer({'args': [], 'result_out': result_path}, run_id='r', workdir=root)
            self.assertEqual(shell.argv, [
                'bash', str(root / 'aztec/scripts/run_native_actor.sh'), '--node', 'http://n', '--',
                'node', str(root / 'aztec/scripts/actor_runtime/run_actor.mjs'),
                str(root / 'actor-spec.json'), 'http://n'])


if __name__ == '__main__':
    unittest.main()


class CustomerMountTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name) / 'repo'
        workstation = Path(tmp.name) / 'workstation'
        self.root = workstation / 'data/customer'
        self.wallet = self.root / 'aztec_runtime_state'
        self.wallet.mkdir(parents=True)
        self.key = workstation / 'keys/customer/comms-key.json'
        self.key.parent.mkdir(parents=True)
        self.key.write_text('{}')
        self.site = Site(Path(tmp.name) / 's.json', {
            'repository': str(self.repo), 'chain': {'node_url': 'http://n', 'l1_url': 'http://chain'},
            'customer': {'role_root': str(self.root), 'comms_private_key': str(self.key)},
            'workstation': {'toolchain': {'node': '/bin/node', 'noir_execute': '/bin/noir',
                                          'bb': '/bin/bb', 'crs_dir': '/crs'}},
        })
        self.actors = Actors(self.site, Shell(), None)

    def test_paths_outside_the_role_root_are_refused_before_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'role'
            root.mkdir()
            site = Site(Path(tmp) / 's.json', {'repository': tmp, 'chain': {'node_url': 'http://n'},
                                              'customer': {'role_root': str(root)}, 'jetson': {}})
            actors = Actors(site, Shell(), None)
            self.assertEqual(actors.outside_customer_mounts(['--x', str(root / 'a.json'), f'{tmp}/aztec/b']), [])
            self.assertEqual(actors.outside_customer_mounts([f'{tmp}/runs/c.json']), [f'{tmp}/runs/c.json'])
            with self.assertRaisesRegex(ActorError, 'outside the container mounts'):
                actors.run_customer({'args': [f'{tmp}/runs/c.json']}, run_id='r', workdir=root)

    def test_v1_sibling_key_is_allowed_only_as_the_configured_comms_key(self):
        key = str(self.key)
        other = self.key.with_name('another-key.json')
        other.write_text('{}')
        outside = self.actors.outside_customer_mounts
        self.assertEqual(outside(['--comms-private-key', key]), [])
        for flag in ('--manifest', '--out'):
            self.assertEqual(outside([flag, key]), [key])
        for path in (str(other), '/' + key, os.path.relpath(self.key, self.wallet)):
            self.assertEqual(outside(['--comms-private-key', path]), [path])
        self.assertTrue(outside(['--comms-private-key', key, '--comms-private-key', key]))
        self.assertTrue(outside(['--comms-private-key']))

    def test_v1_sibling_key_must_be_a_canonical_regular_file(self):
        args = ['--comms-private-key', str(self.key)]
        self.key.unlink()
        self.assertEqual(self.actors.outside_customer_mounts(args), args[1:])
        self.key.mkdir()
        self.assertEqual(self.actors.outside_customer_mounts(args), args[1:])
        self.key.rmdir()
        target = self.key.with_name('target.json')
        target.write_text('{}')
        self.key.symlink_to(target)
        self.assertEqual(self.actors.outside_customer_mounts(args), args[1:])
        self.key.unlink()
        self.key.write_text('{}')
        ancestor = self.key.parents[1]
        relocated = ancestor.rename(ancestor.with_name('real-keys'))
        ancestor.symlink_to(relocated, target_is_directory=True)
        self.assertEqual(self.actors.outside_customer_mounts(args), args[1:])

    def test_relative_file_flags_use_actor_workdir_and_scalars_still_work(self):
        outside = self.actors.outside_customer_mounts
        self.assertEqual(outside([
            '--manifest', str(self.root / 'prepared.json'), '--out', str(self.root / 'new-output.json'),
            '--comms-private-key', str(self.root / 'legacy-key.json'),
            '--vk-whitelist', '../vk_whitelist.json',
            '--node', 'http://n:8080/path', '--backend', 'native-unix-socket',
            '--actor-role', 'client', '--threads', '2', '--wallet-alias', 'alice', '--channel', '0x123',
        ]), [])
        self.assertEqual(outside(['--manifest', '../prepared.json']), ['../prepared.json'])
        self.assertEqual(outside(['--out', 'new-output.json']), ['new-output.json'])
        self.assertEqual(outside(['--vk-whitelist', '../../escape.json']), ['../../escape.json'])
        self.assertEqual(outside(['../../escape.json']), ['../../escape.json'])
        (self.wallet / 'relative-key.json').symlink_to(self.key)
        self.assertEqual(outside(['--vk-whitelist', 'relative-key.json']), ['relative-key.json'])
        subdir = self.root / 'other/nested'
        subdir.mkdir(parents=True)
        (self.wallet / 'directory-link').symlink_to(subdir, target_is_directory=True)
        path = 'directory-link/../relative-key.json'
        self.assertEqual(outside(['--vk-whitelist', path]), [path])

    def test_customer_mount_preflight_rejects_duplicate_host_flags(self):
        for flag in ('--private-state', '--prc-signed-agreement'):
            with self.subTest(flag=flag):
                args = [flag, str(self.root / 'first.json'), flag, str(self.root / 'second.json')]
                self.assertEqual(self.actors.outside_customer_mounts(args), [flag])

    def test_customer_mount_preflight_rejects_host_paths_with_two_resolutions(self):
        nested = self.root / 'other/nested'
        nested.mkdir(parents=True)
        (self.root / 'directory-link').symlink_to(nested, target_is_directory=True)
        (self.root / 'private.json').write_text('{}')
        (nested.parent / 'private.json').write_text('{}')
        path = str(self.root / 'directory-link/../private.json')
        self.assertEqual(self.actors.outside_customer_mounts(['--private-state', path]), [path])

    def test_customer_mount_preflight_rejects_symlinks_in_configured_roots(self):
        root_link = self.root.with_name('customer-alias')
        root_link.symlink_to(self.root, target_is_directory=True)
        parent_link = self.root.parent.with_name('data-alias')
        parent_link.symlink_to(self.root.parent, target_is_directory=True)
        self.repo.mkdir()
        repo_link = self.repo.with_name('repo-alias')
        repo_link.symlink_to(self.repo, target_is_directory=True)
        repo_loop = self.repo.with_name('repo-loop')
        repo_loop.symlink_to(repo_loop, target_is_directory=True)
        for attr, link, name in (
            ('customer_root', root_link, 'role_root'),
            ('customer_root', parent_link / self.root.name, 'role_root'),
            ('repo', repo_link, 'aztec_dir'),
            ('repo', repo_loop, 'aztec_dir'),
        ):
            with self.subTest(path=link), patch.object(self.actors, attr, link):
                self.assertEqual(self.actors.outside_customer_mounts([]), [f'{name} must be a canonical absolute path'])

        (self.repo / 'aztec').symlink_to(self.repo / 'missing-aztec', target_is_directory=True)
        self.assertEqual(self.actors.outside_customer_mounts([]), ['aztec_dir must be a canonical absolute path'])

    def test_direct_customer_launch_scopes_the_action_directory_to_authorize(self):
        workdir = self.root / 'authorize'
        workdir.mkdir()
        result = workdir / 'result.json'
        result.write_text('{"ok": true}')
        spec = {'actor': 'apps/client/distributed_client_authorize_open.ts',
                'args': ['--comms-private-key', str(self.key)], 'result_out': str(result)}
        inherited = {'AZTEC_TSX_ACTION_DIR': '/inherited', 'AZTEC_VK_WHITELIST_PATH': '/inherited/vks.json'}
        with patch.dict(os.environ, inherited), patch.object(self.actors.shell, 'run') as launch:
            launch.return_value = Result([], 0, '', '')
            self.actors.run_customer(spec, run_id='r', workdir=workdir)
            self.assertEqual(launch.call_args.kwargs['env']['AZTEC_TSX_ACTION_DIR'], str(workdir))
            self.assertNotIn('AZTEC_VK_WHITELIST_PATH', launch.call_args.kwargs['env'])
            self.assertEqual((workdir / 'actor-spec.json').stat().st_mode & 0o777, 0o600)
            local_workdir = self.root / 'authorize-local'
            local_workdir.mkdir()
            self.actors.run_customer({**spec, 'args': ['--comms-private-key', str(self.root / 'local-key.json')]},
                                     run_id='r', workdir=local_workdir)
            self.assertNotIn('AZTEC_TSX_ACTION_DIR', launch.call_args.kwargs['env'])
            self.assertNotIn('AZTEC_VK_WHITELIST_PATH', launch.call_args.kwargs['env'])

        alias = self.root / 'alias'
        alias.symlink_to(workdir, target_is_directory=True)
        for invalid in (alias, self.key.parent):
            with self.assertRaisesRegex(ActorError, 'action directory must be canonical'):
                self.actors.run_customer(spec, run_id='r', workdir=invalid)
        with self.assertRaisesRegex(ActorError, 'outside the container mounts'):
            self.actors.run_customer({**spec, 'actor': 'apps/client/distributed_client_confirm_open.ts'},
                                     run_id='r', workdir=workdir)

    def test_direct_customer_launch_rejects_staged_outputs_by_presence(self):
        for name, outputs in (('override', {'--out': str(self.key)}), ('empty', {}), ('null', None)):
            with self.subTest(outputs=outputs), patch.object(self.actors.shell, 'run') as launch:
                workdir = self.root / name
                workdir.mkdir()
                spec = {'actor': 'apps/client/distributed_client_authorize_open.ts', 'args': [],
                        'result_out': str(workdir / 'result.json'), 'staged_outputs': outputs}
                with self.assertRaisesRegex(ActorError, 'cannot override staged_outputs'):
                    self.actors.run_customer(spec, run_id='r', workdir=workdir)
                launch.assert_not_called()
                self.assertFalse((workdir / 'actor-spec.json').exists())

    def test_direct_customer_launch_refuses_an_existing_spec_without_writing_to_it(self):
        for symlink in (False, True):
            with self.subTest(symlink=symlink), patch.object(self.actors.shell, 'run') as launch:
                workdir = self.root / f'authorize-{symlink}'
                workdir.mkdir()
                spec_path = workdir / 'actor-spec.json'
                existing = self.key.with_name('untouched.json') if symlink else spec_path
                existing.write_text('original content')
                existing.chmod(0o640)
                if symlink:
                    spec_path.symlink_to(existing)
                spec = {'actor': 'apps/client/distributed_client_authorize_open.ts',
                        'args': ['--comms-private-key', str(self.key)], 'result_out': str(workdir / 'result.json')}
                with self.assertRaisesRegex(ActorError, 'cannot create staged customer actor spec'):
                    self.actors.run_customer(spec, run_id='r', workdir=workdir)
                launch.assert_not_called()
                self.assertEqual(existing.read_text(), 'original content')
                self.assertEqual(existing.stat().st_mode & 0o777, 0o640)
                self.assertEqual(spec_path.is_symlink(), symlink)

    def test_customer_input_copies_and_rehashes(self):
        from lab.lease_acceptance.runner import artifact
        from lab.lease_acceptance.steps import customer_input
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'm.json'
            src.write_text('{}')
            wd = Path(tmp) / 'wd'
            wd.mkdir()
            ctx = RunContext(site=None, params={}, outputs={'m': artifact(src)}, run_dir=Path(tmp), step_dir=Path(tmp),
                             boundaries={}, dry_run=False)
            path = customer_input(ctx, wd, 'm')
            self.assertTrue(path.startswith(str(wd)))
            src.write_text('{"changed": 1}')
            with self.assertRaisesRegex(StepFailed, 'changed'):
                customer_input(ctx, wd, 'm')


class ReleaseDifferenceTests(unittest.TestCase):
    """A cell actor may run a recorded earlier release copy, but not with the newer flags."""
    def setUp(self):
        from lab.lease_acceptance.boundaries import actors as A
        self.A = A
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.repo = git_repo(root / 'repo')
        f = self.repo / 'aztec' / 'x.ts'
        f.parent.mkdir(parents=True)
        f.write_text('old\n')
        subprocess.run(['git', '-C', str(self.repo), 'add', '.'], check=True)
        subprocess.run(['git', '-C', str(self.repo), 'commit', '-qm', 'old'], check=True)
        self.old_commit = subprocess.run(['git', '-C', str(self.repo), 'rev-parse', 'HEAD'], capture_output=True,
                                         text=True, check=True).stdout.strip()
        f.write_text('old\nnew flag\n')
        subprocess.run(['git', '-C', str(self.repo), 'commit', '-qam', 'new'], check=True)
        import hashlib
        self.old_sha = hashlib.sha256(b'old\n').hexdigest()
        site = Site(root / 's.json', {'repository': str(self.repo), 'chain': {'node_url': 'http://n'},
                                      'customer': {'role_root': str(root)}, 'jetson': {}})
        self.actors = Actors(site, Shell(), None)
        self.actors._release_manifest = {'aztec/x.ts': self.old_sha}
        self.saved = dict(A.RELEASE_ACCEPTED_DIFFERENCES)

    def tearDown(self):
        self.A.RELEASE_ACCEPTED_DIFFERENCES.clear()
        self.A.RELEASE_ACCEPTED_DIFFERENCES.update(self.saved)
        self.tmp.cleanup()

    def record(self, sha=None, commit=None):
        self.A.RELEASE_ACCEPTED_DIFFERENCES['aztec/x.ts'] = {
            'release_sha256': sha or self.old_sha, 'commit': commit or self.old_commit,
            'unavailable_flags': ('--new',), 'reason': 'test'}

    def test_unrecorded_difference_refuses(self):
        self.assertIn('rebuild', self.actors.release_matches_checkout('aztec/x.ts'))

    def test_recorded_difference_runs_without_the_new_flag(self):
        self.record()
        self.assertIsNone(self.actors.release_matches_checkout('aztec/x.ts', ['--other']))
        self.assertIn('--new', self.actors.release_matches_checkout('aztec/x.ts', ['--new']))

    def test_record_must_match_the_named_commit(self):
        self.record(commit='HEAD')
        self.assertIn('not the file at', self.actors.release_matches_checkout('aztec/x.ts'))

    def test_record_must_match_the_release_copy(self):
        self.record(sha='0' * 64)
        self.assertIn('rebuild', self.actors.release_matches_checkout('aztec/x.ts'))


class CleanMachineApprovalTests(unittest.TestCase):
    """PLAN-v2 §5.1: approve and run original_suites_chain from the normal CLI with no Jetson."""

    def setUp(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        from lab.lease_acceptance import cli
        from lab.lease_acceptance.boundaries import Check
        from lab.lease_acceptance.model import Step
        self.cli, self.mock, self.io, self.redirect = cli, mock, io, redirect_stdout
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.repo = git_repo(root / 'repo')
        self.site_path = root / 'site.json'
        self.freeze = root / 'freeze.json'
        revision = R.source_revision(self.repo)
        source, dependencies = '1' * 64, '2' * 64
        self.frozen = {'schema': R.FREEZE_RECEIPT_SCHEMA, 'source_tree': revision['tree'],
                       'commit': revision['commit'], 'source_manifest_sha256': source,
                       'dependency_manifest_sha256': dependencies,
                       'release_id': R.release_identity(source, dependencies), 'recipe_sha256': '3' * 64}
        self.freeze.write_text(json.dumps(self.frozen))
        self.site_path.write_text(json.dumps({'results_root': str(root / 'runs'), 'repository': str(self.repo),
                                              'workstation': {}, 'jetson': {}, 'chain': {}, 'controller': {},
                                              'candidate': {'frozen_receipt': str(self.freeze)},
                                              'suites': {'env': {'PYTHON': '/env/bin/python'}}}))
        self.ran = []
        suite = Step('aztec_chain', Tier.LIVE, 'suites', 'chain suite',
                     lambda ctx: self.ran.append('aztec_chain') or {'suite_aztec_chain_passed': True},
                     provides=('suite_aztec_chain_passed',))
        self.scenario = Scenario('original_suites_chain', 'clean machine', (suite,),
                                 Outcome({'suite_aztec_chain_passed': True}), {})
        self.pins_ok, self.env_ok = True, True
        ok = lambda: [{'name': 'integration manifest', 'ok': self.pins_ok, 'detail': ['stale'] if not self.pins_ok else []}]
        env = lambda site: [Check('suites', 'suites environment', self.env_ok, 'locked' if self.env_ok else 'differs')]
        no_jetson = mock.Mock(side_effect=AssertionError('the Jetson must not be contacted'))
        for patch in (mock.patch.object(cli, 'load', lambda name: self.scenario if name == 'original_suites_chain'
                                        else __import__('lab.lease_acceptance.scenarios', fromlist=['load']).load(name)),
                      mock.patch('lab.lease_acceptance.pins.check', lambda site, timeout=180: ok()),
                      mock.patch('lab.lease_acceptance.suite_envs.status', env),
                      mock.patch.object(cli, 'build_boundaries', no_jetson),
                      mock.patch('lab.lease_acceptance.boundaries.jetson.Jetson.run', no_jetson)):
            patch.start()
            self.addCleanup(patch.stop)

    def main(self, *argv):
        out = self.io.StringIO()
        with self.redirect(out):
            code = self.cli.main(['--site', str(self.site_path), *argv])
        return code, out.getvalue()

    def approval(self):
        return Path(self.tmp.name) / 'runs/approvals/original_suites_chain.json'

    def test_the_real_chain_scenario_is_suites_only(self):
        from lab.lease_acceptance.scenarios import load
        self.assertTrue(R.suites_only(load('original_suites_chain')))
        self.assertFalse(R.suites_only(load('zero_work_close_release')))

    def test_approve_and_live_run_without_any_jetson(self):
        code, out = self.main('approve', 'original_suites_chain', '--reviewer', 'owner')
        self.assertEqual(code, 0, out)
        approval = json.loads(self.approval().read_text())
        rev = R.source_revision(self.repo)
        cand = approval['candidate']
        self.assertEqual((cand['kind'], cand['commit'], cand['tree'], cand['suites']),
                         ('suites', rev['commit'], rev['tree'], ['aztec_chain']))
        self.assertIsNone(approval['release'])
        self.assertTrue(cand['suite_environment_sha256'] and cand['site_sha256'])
        code, out = self.main('run', 'original_suites_chain', '--live', '--run-id', 'r1')
        self.assertEqual(code, 0, out)
        self.assertEqual(self.ran, ['aztec_chain'])
        index = json.loads((Path(self.tmp.name) / 'runs/original_suites_chain/r1/run-index.json').read_text())
        self.assertEqual((index['status'], index['live_tree'], index['live_candidate']['kind']), ('passed', rev['tree'], 'suites'))

    def test_stale_pins_or_environment_refuse_approval_and_run(self):
        self.pins_ok = False
        self.assertEqual(self.main('approve', 'original_suites_chain', '--reviewer', 'o')[0], 1)
        self.assertFalse(self.approval().exists())
        self.pins_ok, self.env_ok = True, False
        code, out = self.main('approve', 'original_suites_chain', '--reviewer', 'o')
        self.assertEqual(code, 1)
        self.assertIn('not as locked', out)
        self.env_ok = True
        self.assertEqual(self.main('approve', 'original_suites_chain', '--reviewer', 'o')[0], 0)
        self.env_ok = False
        code, out = self.main('run', 'original_suites_chain', '--live', '--run-id', 'w3')
        self.assertEqual(code, 1)
        self.assertIn('doctor checks failed', out)
        self.env_ok = True
        with self.mock.patch('lab.lease_acceptance.suite_envs.environment_digest', lambda site: '0' * 64):
            code, out = self.main('run', 'original_suites_chain', '--live', '--run-id', 'w4')
        self.assertEqual(code, 1)
        self.assertIn('suite_environment_sha256', out)
        self.assertEqual(self.ran, [])

    def test_missing_approval_dirty_tree_or_wrong_tree_refuse(self):
        code, out = self.main('run', 'original_suites_chain', '--live', '--run-id', 'w1')
        self.assertEqual(code, 1)
        self.assertIn('needs an approval', out)
        self.assertEqual(self.main('approve', 'original_suites_chain', '--reviewer', 'o')[0], 0)
        approval = json.loads(self.approval().read_text())
        approval['candidate']['tree'] = '0' * 40
        self.approval().write_text(json.dumps(approval))
        code, out = self.main('run', 'original_suites_chain', '--live', '--run-id', 'w2')
        self.assertEqual(code, 1)
        self.assertIn('tree', out)
        (self.repo / 'new.py').write_text('x')
        self.assertEqual(self.main('approve', 'original_suites_chain', '--reviewer', 'o')[0], 1)
        self.assertEqual(self.ran, [])

    def test_a_frozen_receipt_for_another_tree_refuses(self):
        self.freeze.write_text(json.dumps({**self.frozen, 'source_tree': '1' * 40}))
        code, out = self.main('approve', 'original_suites_chain', '--reviewer', 'o')
        self.assertEqual(code, 1)
        self.assertIn('frozen receipt source_tree differs', out)
        self.freeze.write_text(json.dumps(self.frozen))
        self.assertEqual(self.main('approve', 'original_suites_chain', '--reviewer', 'o')[0], 0)
        cand = json.loads(self.approval().read_text())['candidate']
        self.assertEqual(cand['frozen_receipt']['sha256'], R.sha256_file(self.freeze))

    def test_a_device_scenario_still_needs_the_release_pins(self):
        code, out = self.main('approve', 'zero_work_close_release', '--reviewer', 'o')
        self.assertEqual(code, 1)
        self.assertIn('must pin jetson.release_dir', out)

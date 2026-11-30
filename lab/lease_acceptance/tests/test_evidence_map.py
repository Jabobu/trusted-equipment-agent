"""E6: the Gate E evidence map and the original-suite steps."""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from lab.lease_acceptance import cli
from lab.lease_acceptance import evidence_map as E
from lab.lease_acceptance import runner as R
from lab.lease_acceptance.model import RunContext, StepFailed, Tier
from lab.lease_acceptance.scenarios import NAMES, SUITE_NAMES, all_scenarios, load
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.steps import lease
from lab.lease_acceptance.steps.suites import original_suite

ROOT = Path(__file__).resolve().parents[3]


def site_for(tmp: Path, repo: Path, **extra) -> Site:
    data = {'results_root': str(tmp / 'results'), 'repository': str(repo), 'workstation': {}, 'jetson': {},
            'chain': {}, 'controller': {}, **extra}
    return Site(tmp / 'site.json', data)


def ctx_for(site: Site, tmp: Path) -> RunContext:
    step_dir = tmp / 'run' / 'steps' / '01-s'
    step_dir.mkdir(parents=True, exist_ok=True)
    return RunContext(site=site, params={}, outputs={}, run_dir=tmp / 'run', step_dir=step_dir,
                      boundaries={}, dry_run=False)


class TableTests(unittest.TestCase):
    def test_table_is_consistent_and_every_path_exists(self):
        table = E.load_table()
        for r in table['requirements']:
            for p in r['sources']:
                self.assertTrue((ROOT / p).exists(), f'{r["id"]}: {p}')
            for c in r['evidence']:
                for key in ('record', 'review'):
                    if key in c:
                        self.assertTrue((ROOT / c[key]).exists(), f'{r["id"]}: {c[key]}')

    def test_every_lease_scenario_and_suite_is_claimed_somewhere(self):
        table = E.load_table()
        claimed = {c.get('scenario') or c.get('suite') for r in table['requirements'] for c in r['evidence']}
        self.assertEqual(set(NAMES) - claimed, set())
        self.assertEqual({s['id'] for s in table['suites']} - claimed, set())
        from lab.lease_acceptance.scenarios import CHECK_NAMES
        self.assertEqual(set(CHECK_NAMES) - claimed, set())

    def test_check_table_rejects_unknown_names(self):
        table = E.load_table()
        bad = json.loads(json.dumps(table))
        bad['requirements'][0]['evidence'].append({'scenario': 'zero_work_close_release', 'kinds': ['real_device'],
                                                   'steps': ['no_such_step']})
        bad['requirements'][1]['evidence'].append({'suite': 'nope'})
        bad['requirements'][2]['evidence'].append({'record': 'x', 'review': 'y'})
        with self.assertRaises(E.MapError) as e:
            E.check_table(bad)
        for text in ('no_such_step', 'unknown suite nope', 'exactly one'):
            self.assertIn(text, str(e.exception))


class SuiteScenarioTests(unittest.TestCase):
    def test_each_suite_is_in_exactly_one_scenario_with_the_right_tier(self):
        table = E.load_table()
        seen = {}
        halves = ('original_suites_chain', 'original_suites_controller')
        self.assertEqual([st.id for st in load('original_suites_lab').steps],
                         [st.id for h in halves for st in load(h).steps])
        for name in [n for n in SUITE_NAMES if n not in halves]:
            s = load(name)
            self.assertEqual(R.plan(s, None)['problems'], [])
            for st in s.steps:
                self.assertNotIn(st.id, seen)
                seen[st.id] = st
        specs = {s['id']: s for s in table['suites']}
        self.assertEqual(set(seen), set(specs))
        for sid, st in seen.items():
            spec = specs[sid]
            self.assertIs(st.tier, Tier.LOCAL if spec['needs'] == 'host' else Tier.LIVE, sid)
            self.assertEqual(lease.planned_for(st), spec.get('planned_for'), sid)

    def test_host_suites_need_no_approval_and_no_suite_needs_the_device(self):
        self.assertFalse(load('original_suites_host').live)
        self.assertTrue(load('original_suites_lab').live)
        self.assertFalse([s['id'] for s in json.loads(E.TABLE.read_text())['suites'] if s['needs'] == 'device'])

    def test_suite_scenarios_are_not_lease_scenarios(self):
        self.assertFalse(set(SUITE_NAMES) & {s.name for s in all_scenarios()})


class SuiteStepTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(self.tmp.name)
        # The locked environments are tested in test_suite_envs; here every check passes.
        import unittest.mock as m
        from lab.lease_acceptance import suite_envs
        for name, value in (('status', []), ('record', {'stub': True})):
            patcher = m.patch.object(suite_envs, name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def spec(self, code, **kw):
        return {'id': 'demo', 'needs': 'host', 'kinds': ['host_test'], 'title': 'demo',
                'commands': [['{PYTHON}', '-c', code]], 'env': ['DEMO_DIR'], **kw}

    def run_step(self, spec, env=None, **site_extra):
        site = site_for(self.t, self.t, suites={'env': {'PYTHON': sys.executable, **(env or {})}}, **site_extra)
        return original_suite(spec).run(ctx_for(site, self.t))

    def test_records_pass_fail_exit_codes_and_log(self):
        ok = self.run_step(self.spec("import os; print(os.environ['DEMO_DIR'])"), {'DEMO_DIR': '/scene'})
        self.assertTrue(ok['suite_demo_passed'])
        rec = ok['suite_demo']
        self.assertEqual(rec['commands'][0]['exit_code'], 0)
        self.assertIn('/scene', Path(rec['log']['artifact']).read_text())
        self.assertEqual(rec['log']['sha256'], R.sha256_file(rec['log']['artifact']))
        bad = self.run_step(self.spec('raise SystemExit(3)'), {'DEMO_DIR': '/scene'})
        self.assertFalse(bad['suite_demo_passed'])
        self.assertEqual(bad['suite_demo']['commands'][0]['exit_code'], 3)

    def test_missing_prerequisites_fail_before_anything_runs(self):
        with self.assertRaises(StepFailed) as e:
            self.run_step(self.spec('open("ran", "w")'))
        self.assertIn('suites.env.DEMO_DIR', str(e.exception))
        self.assertFalse(e.exception.side_effect)
        self.assertFalse((self.t / 'ran').exists())

    def test_a_launcher_is_required_when_named_and_prefixes_the_command(self):
        spec = self.spec('import sys; print("ARGS", sys.argv[1:])', launcher='controller', env=[],
                         fixed_env={'ROS_DOMAIN_ID': '94'})
        with self.assertRaises(StepFailed):
            self.run_step(spec)
        wrapper = self.t / 'wrap.sh'
        wrapper.write_text('#!/bin/sh\necho "WRAPPED domain=$ROS_DOMAIN_ID"\nexec "$@"\n')
        wrapper.chmod(0o755)
        site =site_for(self.t, self.t, suites={'env': {'PYTHON': sys.executable},
                                                'launchers': {'controller': [str(wrapper)]}})
        out = original_suite(spec).run(ctx_for(site, self.t))
        self.assertTrue(out['suite_demo_passed'])
        self.assertIn('WRAPPED domain=94', Path(out['suite_demo']['log']['artifact']).read_text())

    def test_the_jetson_password_never_reaches_a_suite(self):
        os.environ['JETSON_SSH_PASSWORD'] = 'x'
        os.environ['OTHER_PASSWORD_ENV'] = 'y'
        try:
            code = ("import os,sys; sys.exit(1 if {'JETSON_SSH_PASSWORD','OTHER_PASSWORD_ENV'} & set(os.environ) else 0)")
            out = self.run_step(self.spec(code, env=[]), jetson={'password_env': 'OTHER_PASSWORD_ENV'})
            self.assertTrue(out['suite_demo_passed'])
        finally:
            del os.environ['JETSON_SSH_PASSWORD'], os.environ['OTHER_PASSWORD_ENV']

    def test_the_chain_suite_refuses_the_lab_node(self):
        spec = next(s for s in E.load_table()['suites'] if s['id'] == 'aztec_chain')
        spec = {**spec, 'commands': [['{PYTHON}', '-c', 'open("ran", "w")']], 'cwd': '.'}
        with self.assertRaises(StepFailed) as e:
            self.run_step(spec, {'AZTEC_NODE_URL': 'http://lab:18080/', 'AZTEC_CHAIN_GENERATION_ID': 'g',
                                 'NATIVE_NOIR_EXECUTE': '/n', 'NATIVE_PXE_THREADS': '1'},
                          chain={'node_url': 'http://lab:18080'})
        self.assertIn('disposable', str(e.exception))
        self.assertFalse((self.t / 'ran').exists())
        out = self.run_step(spec, {'AZTEC_NODE_URL': 'http://127.0.0.1:28080', 'AZTEC_CHAIN_GENERATION_ID': 'g',
                                   'NATIVE_NOIR_EXECUTE': '/n', 'NATIVE_PXE_THREADS': '1'},
                            chain={'node_url': 'http://lab:18080'})
        self.assertTrue(out['suite_aztec_chain_passed'])
        self.assertEqual(out['suite_aztec_chain']['env']['AZTEC_CHAIN_GENERATION_ID'], 'g')

    def test_a_timeout_is_recorded_as_a_failed_suite(self):
        out = self.run_step(self.spec('import time; time.sleep(30)', env=[], timeout_s=1))
        self.assertFalse(out['suite_demo_passed'])
        self.assertEqual(out['suite_demo']['commands'][0]['timeout_s'], 1)


def git(repo, *args):
    return subprocess.run(['git', '-C', str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


class EvidenceMapTests(unittest.TestCase):
    """A small results root and git repository, read back by the map."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(self.tmp.name)
        self.repo = self.t / 'repo'
        (self.repo / 'src').mkdir(parents=True)
        git(self.repo, 'init', '-q')
        (self.repo / 'src' / 'a.py').write_text('1\n')
        (self.repo / 'src' / 'b.py').write_text('1\n')
        git(self.repo, '-c', 'user.name=t', '-c', 'user.email=t@t', 'add', '.')
        git(self.repo, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'one')
        self.c1 = git(self.repo, 'rev-parse', 'HEAD')
        (self.repo / 'src' / 'b.py').write_text('2\n')
        git(self.repo, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qam', 'two')
        self.results = self.t / 'results'
        self.table = {
            'suites': [{'id': 'unit', 'needs': 'host', 'kinds': ['host_test'], 'title': 'u', 'commands': [], 'env': []},
                       {'id': 'chainy', 'needs': 'chain', 'kinds': ['local_chain'], 'title': 'c', 'commands': [], 'env': []},
                       {'id': 'tee', 'needs': 'device', 'kinds': ['real_device'], 'title': 't', 'commands': [],
                        'env': [], 'planned_for': 'E6-1'}],
            'requirements': [
                {'id': 'R-A', 'group': 'baseline', 'stage': 'A', 'title': 'a', 'ref': '', 'sources': ['src/a.py'],
                 'evidence': [{'scenario': 'zero_work_close_release', 'kinds': ['real_device'], 'steps': ['close_channel']},
                              {'suite': 'unit'}]},
                {'id': 'R-B', 'group': 'prc', 'stage': 'E', 'title': 'b', 'ref': '', 'sources': ['src/b.py'],
                 'evidence': [{'scenario': 'zero_work_close_release', 'kinds': ['real_device']}, {'suite': 'chainy'}]},
                {'id': 'R-C', 'group': 'prc', 'stage': 'E', 'title': 'c', 'ref': '', 'sources': [],
                 'evidence': [{'scenario': 'dispute_release_next_lease', 'kinds': ['real_device']}, {'suite': 'tee'},
                              {'record': 'docs/x.md', 'commit': self.c1, 'kinds': ['local_chain']}]},
                {'id': 'R-D', 'group': 'prc', 'stage': 'E', 'title': 'd', 'ref': '', 'sources': [],
                 'evidence': [{'scenario': 'normal_paid_lifecycle', 'kinds': ['real_device']}]},
            ]}

    def tearDown(self):
        self.tmp.cleanup()

    def index(self, scenario, run_id, status, created, steps, commit=None, **extra):
        d = self.results / scenario / run_id
        d.mkdir(parents=True)
        data = {'schema': R.INDEX_SCHEMA, 'scenario': scenario, 'run_id': run_id, 'status': status, 'created': created,
                'source': {'commit': commit or self.c1, 'dirty': False}, 'steps': steps, **extra}
        (d / 'run-index.json').write_text(json.dumps(data))
        return d

    def build(self):
        return E.build(self.table, self.results, self.repo)

    def test_nothing_run_means_every_tested_claim_is_missing(self):
        import unittest.mock as mock
        # No lease scenario has planned steps since the E5-1 release; pretend one does.
        with mock.patch.object(E, '_planned_owners', side_effect=lambda name: ['E5'] if name == 'dispute_release_next_lease' else []):
            m = self.build()
        status = {r['id']: r['status'] for r in m['rows']}
        self.assertEqual(status, {'R-A': 'missing', 'R-B': 'missing', 'R-C': 'recorded', 'R-D': 'missing'})
        reasons = {(x['requirement'], x.get('scenario') or x.get('suite')): x['reason'] for x in m['missing']}
        self.assertEqual(reasons[('R-C', 'dispute_release_next_lease')], 'steps planned for E5')
        self.assertEqual(reasons[('R-C', 'tee')], 'planned for E6-1')
        self.assertEqual(reasons[('R-D', 'normal_paid_lifecycle')], 'no passed run')
        self.assertEqual(reasons[('R-A', 'unit')], 'not run')

    def test_newest_passed_run_with_its_live_commit_release_and_stale_sources(self):
        steps = [{'id': 'close_channel', 'status': 'passed'}]
        self.index('zero_work_close_release', 'zw-old', 'passed', '2026-11-07T10:00:00', steps)
        self.index('zero_work_close_release', 'zw-new', 'passed', '2026-11-08T10:00:00', steps, live_source=self.c1,
                   approval={'release': {'source_manifest_sha256': 'abc'},
                             'release_differs_from_commit': ['aztec/x.ts']},
                   live_source_changes=[{'reason': 'harness fix'}])
        self.index('zero_work_close_release', 'zw-stopped', 'stopped', '2026-11-09T10:00:00', steps)
        m = self.build()
        rows = {r['id']: r for r in m['rows']}
        a = next(c for c in rows['R-A']['claims'] if c['claim'] == 'scenario')
        self.assertEqual((a['status'], a['run_id'], a['commit']), ('observed', 'zw-new', self.c1))
        self.assertEqual(a['jetson_release'], 'abc')
        self.assertEqual(a['release_differs_from_commit'], ['aztec/x.ts'])
        self.assertEqual(a['harness_changes_during_run'], ['harness fix'])
        self.assertIn('replay', a['replay'])
        self.assertEqual(a['sources_changed_since'], [])                # src/a.py unchanged since c1
        b = next(c for c in rows['R-B']['claims'] if c['claim'] == 'scenario')
        self.assertEqual(b['sources_changed_since'], ['src/b.py'])     # changed after the run
        self.assertEqual(rows['R-B']['stale_sources'], ['src/b.py'])
        self.assertEqual(rows['R-A']['status'], 'partial')              # suite still missing
        self.assertEqual(rows['R-A']['observed_kinds'], ['real_device'])

    def test_a_named_step_that_did_not_pass_leaves_the_claim_missing(self):
        self.index('zero_work_close_release', 'zw', 'passed', '2026-11-08T10:00:00', [{'id': 'close_channel', 'status': 'failed'}])
        claim = self.build()['rows'][0]['claims'][0]
        self.assertEqual(claim['status'], 'missing')
        self.assertIn('close_channel', claim['reason'])

    def test_suite_results_come_from_suite_runs_newest_first(self):
        def suite_step(sid, passed):
            return {'id': sid, 'status': 'passed', 'outputs': {f'suite_{sid}': {'passed': passed, 'commands': []}}}
        self.index('original_suites_host', 'h1', 'outcome_mismatch', '2026-11-08T10:00:00', [suite_step('unit', False)])
        self.index('original_suites_lab', 'l1', 'outcome_mismatch', '2026-11-08T11:00:00', [suite_step('chainy', False)])
        self.index('original_suites_host', 'h2', 'passed', '2026-11-09T10:00:00', [suite_step('unit', True)])
        self.index('zero_work_close_release', 'zw', 'passed', '2026-11-08T10:00:00', [{'id': 'close_channel', 'status': 'passed'}])
        m = self.build()
        rows = {r['id']: r for r in m['rows']}
        self.assertEqual(rows['R-A']['status'], 'covered')
        self.assertEqual(rows['R-A']['observed_kinds'], ['host_test', 'real_device'])
        chainy = next(c for c in rows['R-B']['claims'] if c['claim'] == 'suite')
        self.assertEqual((chainy['status'], chainy['run_id']), ('failed', 'l1'))
        self.assertEqual(rows['R-B']['status'], 'partial')
        self.assertEqual(m['suites']['unit']['result'], 'passed')
        self.assertEqual(m['summary']['all'], {'covered': 1, 'partial': 1, 'recorded': 1, 'missing': 1})
        self.assertTrue(E.render(m))

    def test_unreadable_and_foreign_indexes_are_skipped(self):
        d = self.results / 'harness_smoke' / 'x'
        d.mkdir(parents=True)
        (d / 'run-index.json').write_text('{not json')
        e = self.results / 'other' / 'y'
        e.mkdir(parents=True)
        (e / 'run-index.json').write_text(json.dumps({'schema': 'something else'}))
        self.assertEqual(self.build()['runs_read'], 0)

    def test_cli_prints_the_map_from_the_site_file(self):
        site = self.t / 'site.json'
        site.write_text(json.dumps({'results_root': str(self.results), 'repository': str(self.repo),
                                    'workstation': {}, 'jetson': {}, 'chain': {}, 'controller': {}}))
        self.results.mkdir()
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(['--site', str(site), 'evidence', '--json'])
        self.assertEqual(code, 0)
        m = json.loads(out.getvalue())
        self.assertEqual(len(m['rows']), len(E.load_table()['requirements']))
        out = io.StringIO()
        with redirect_stdout(out):
            cli.main(['--site', str(site), 'evidence', '--missing'])
        self.assertIn('summary', out.getvalue())


SRC, DEP = 'a' * 64, 'b' * 64


class StrictCandidateTests(unittest.TestCase):
    """PLAN-v2 §7: evidence --strict fails on any missing, stale, mismatched, unapproved or non-passing row."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.t = Path(self.tmp.name)
        self.repo = self.t / 'repo'
        (self.repo / 'src').mkdir(parents=True)
        git(self.repo, 'init', '-q')
        (self.repo / 'src' / 'a.py').write_text('1\n')
        git(self.repo, '-c', 'user.name=t', '-c', 'user.email=t@t', 'add', '.')
        git(self.repo, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'one')
        self.results = self.t / 'results'
        self.results.mkdir()
        self.site_path = self.t / 'site.json'
        self.site_data = {'results_root': str(self.results), 'repository': str(self.repo), 'workstation': {},
                          'jetson': {'release_dir': '/opt/manufacturing-cell/releases/release-' + R.release_identity(SRC, DEP),
                                     'release_source_manifest_sha256': SRC, 'release_dependency_manifest_sha256': DEP,
                                     'coordinator': {'image_id': 'sha256:' + '1' * 64, 'image_platform': 'linux/arm64'}},
                          'chain': {'generation_id': 'gen-1'}, 'provider': {'registry_address': '0x' + '2' * 64},
                          'controller': {}, 'candidate': {'recipe_sha256': 'c' * 64}}
        self.write_site()
        self.table = {
            'suites': [{'id': 'unit', 'needs': 'host', 'kinds': ['host_test'], 'title': 'u', 'commands': [], 'env': []}],
            'requirements': [{'id': 'R-A', 'group': 'prc', 'stage': 'E', 'title': 'a', 'ref': '', 'sources': ['src/a.py'],
                              'evidence': [{'scenario': 'zero_work_close_release', 'kinds': ['real_device']},
                                           {'suite': 'unit'}]}]}
        self.rev = R.source_revision(self.repo)

    def write_site(self):
        self.site_path.write_text(json.dumps(self.site_data))

    def candidate(self):
        from lab.lease_acceptance.site import load_site
        return R.candidate_identity(load_site(self.site_path), self.rev, None)

    def index(self, scenario, run_id, created, steps, **extra):
        d = self.results / scenario / run_id
        d.mkdir(parents=True)
        (d / 'run-index.json').write_text(json.dumps({
            'schema': R.INDEX_SCHEMA, 'scenario': scenario, 'run_id': run_id, 'status': 'passed', 'created': created,
            'source': {'commit': self.rev['commit'], 'tree': self.rev['tree'], 'dirty': False}, 'steps': steps, **extra}))

    def good_runs(self, *, approval=True, candidate=None, suite_passed=True, suite_tree=None):
        self.index('zero_work_close_release', 'zw', '2026-11-23T10:00:00', [],
                   live_source=self.rev['commit'], live_tree=self.rev['tree'],
                   live_candidate=candidate or self.candidate(),
                   approval={'reviewer': 'owner', 'release': R.release_pins(Site(self.site_path, self.site_data))}
                   if approval else None)
        self.index('original_suites_host', 'h', '2026-11-23T09:00:00',
                   [{'id': 'unit', 'status': 'passed', 'outputs': {'suite_unit': {'passed': suite_passed, 'commands': []}}}],
                   candidate={'tree': suite_tree or self.rev['tree']})

    def strict(self, *extra):
        import unittest.mock as mock
        out = io.StringIO()
        with mock.patch.object(E, 'load_table', return_value=self.table), redirect_stdout(out):
            code = cli.main(['--site', str(self.site_path), 'evidence', '--strict', *extra])
        return code, out.getvalue()

    def test_strict_passes_only_when_every_row_is_this_candidate(self):
        self.good_runs()
        code, out = self.strict()
        self.assertEqual(code, 0, out)
        self.assertIn('every required row is covered', out)

    def test_without_strict_gaps_still_exit_zero(self):
        import unittest.mock as mock
        with mock.patch.object(E, 'load_table', return_value=self.table), redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(['--site', str(self.site_path), 'evidence', '--missing']), 0)
        code, out = self.strict()
        self.assertEqual(code, 1)
        self.assertIn('R-A scenario zero_work_close_release: missing', out)

    def test_each_candidate_field_mismatch_fails(self):
        cases = {'image': lambda d: d['jetson']['coordinator'].update(image_id='sha256:' + '3' * 64),
                 'chain': lambda d: d['provider'].update(registry_address='0x' + '4' * 64),
                 'release': lambda d: d['jetson'].update(release_source_manifest_sha256='c' * 64),
                 'site_sha256': lambda d: d['controller'].update(policy_fingerprint='x')}
        for field, change in cases.items():
            with self.subTest(field):
                import shutil
                shutil.rmtree(self.results); self.results.mkdir()
                saved = json.loads(json.dumps(self.site_data))
                self.good_runs()
                change(self.site_data); self.write_site()
                code, out = self.strict()
                self.assertEqual(code, 1)
                self.assertIn('different candidate', out)
                self.assertIn(field, out)
                self.site_data = saved; self.write_site()

    def test_unapproved_non_passing_wrong_tree_and_stale_rows_fail(self):
        self.good_runs(approval=False, suite_passed=False)
        code, out = self.strict()
        self.assertEqual(code, 1)
        self.assertIn('has no approval', out)
        self.assertIn('suite unit: failed', out)
        import shutil
        shutil.rmtree(self.results); self.results.mkdir()
        self.good_runs(suite_tree='f' * 40)
        code, out = self.strict()
        self.assertEqual(code, 1)
        self.assertIn('is for tree ' + 'f' * 40, out)
        shutil.rmtree(self.results); self.results.mkdir()
        self.good_runs()
        (self.repo / 'src' / 'a.py').write_text('2\n')
        git(self.repo, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qam', 'two')
        code, out = self.strict()
        self.assertEqual(code, 1)
        self.assertIn('stale, sources changed', out)

    def test_a_required_step3_import_must_be_present(self):
        self.good_runs()
        code, out = self.strict('--require-step3')
        self.assertEqual(code, 1)
        self.assertIn('no clean-machine Step 3 receipt', out)


def step3_receipt(tree, **changes):
    table = E.load_table()
    rows = E.step3_expected_rows(table)
    receipt = {'schema': E.STEP3_SCHEMA,
               'candidate': {'source_tree': tree, 'commit': 'a' * 40, 'release_id': R.release_identity(SRC, DEP),
                             'source_manifest_sha256': SRC, 'dependency_manifest_sha256': DEP,
                             'recipe_sha256': 'c' * 64, 'group_ids': [name + '-1' for name in rows]},
               'worktree': {'dirty': False},
               'parity': {k: 'passed' for k in E.STEP3_PARITY},
               'clean_machine': {'site_sha256': 'd' * 64, 'local_images': {'aztec': 'sha256:' + 'e' * 64},
                                 'chain': {'throwaway': True, 'generation_id': 'clean-gen'}},
               'scenarios': {name: {'run_id': name + '-1', 'status': 'passed', 'expected_rows': r, 'passed_rows': r}
                             for name, r in rows.items()}}
    receipt['scenarios']['original_suites_chain']['chain_generation_id'] = 'clean-gen'
    receipt['scenarios']['original_suites_chain']['approval'] = {
        'schema': R.APPROVAL_SCHEMA, 'scenario': 'original_suites_chain', 'commit': 'a' * 40,
        'reviewer': 'owner', 'tree': tree, 'candidate': {
            'kind': 'suites', 'commit': 'a' * 40, 'tree': tree, 'suites': rows['original_suites_chain'],
            'frozen_receipt': {key: receipt['candidate'][key] for key in ('source_tree', 'release_id', 'recipe_sha256')}}}
    for path, value in changes.items():
        node = receipt
        *parents, last = path.split('.')
        for part in parents:
            node = node[part]
        node[last] = value
    receipt['content_sha256'] = E.receipt_content_sha256(receipt)
    return receipt


class Step3ImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.t = Path(self.tmp.name)
        self.tree = '9' * 40
        self.expected = {'tree': self.tree, 'release_id': R.release_identity(SRC, DEP), 'source_manifest_sha256': SRC,
                         'dependency_manifest_sha256': DEP, 'recipe_sha256': 'c' * 64}

    def importing(self, receipt):
        path = self.t / 'receipt.json'
        path.write_text(json.dumps(receipt))
        return E.import_step3(path, self.t / 'results', E.load_table(), self.expected)

    def test_a_valid_receipt_satisfies_host_and_chain_suites_and_keeps_its_own_identity(self):
        target = self.importing(step3_receipt(self.tree))
        self.assertEqual(oct(target.stat().st_mode & 0o777), '0o600')
        imported = E.step3_results(self.t / 'results', E.load_table(), expected=self.expected)
        self.assertEqual(set(imported), {sid for r in E.step3_expected_rows(E.load_table()).values() for sid in r})
        row = imported['aztec_chain'][0]
        self.assertEqual((row['tree'], row['clean_machine']['chain']['generation_id']), (self.tree, 'clean-gen'))
        self.assertEqual({key: row['candidate'][key] for key in self.expected}, self.expected)
        self.assertNotIn('ros_expiry', imported)                     # a controller suite is never imported
        m = E.build(E.load_table(), self.t / 'results', ROOT, expected=self.expected)
        suites = [c for r in m['rows'] for c in r['claims'] if c['claim'] == 'suite' and c['suite'] == 'aztec_chain']
        self.assertTrue(suites and all(c['status'] == 'observed' and c.get('imported') for c in suites))
        devices = [c for r in m['rows'] for c in r['claims'] if c['claim'] == 'scenario']
        self.assertTrue(all(c['status'] == 'missing' for c in devices))   # never a real_device claim
        with self.assertRaises(FileExistsError):
            self.importing(step3_receipt(self.tree))                  # imported once

    def test_dirty_tampered_failing_or_foreign_receipts_are_refused(self):
        tampered = step3_receipt(self.tree)
        tampered['scenarios']['original_suites_chain']['status'] = 'failed'
        cases = [
            (step3_receipt(self.tree, **{'worktree.dirty': True}), 'clean worktree'),
            (tampered, 'tampered'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.status': 'failed'}), 'not passed'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.passed_rows': []}), 'not every expected row'),
            (step3_receipt('8' * 40), 'not the frozen tree'),
            (step3_receipt(self.tree, **{'candidate.source_manifest_sha256': 'f' * 64}), 'payload'),
            (step3_receipt(self.tree, **{'candidate.release_id': 'f' * 64}), 'payload release_id'),
            (step3_receipt(self.tree, **{'candidate.recipe_sha256': 'f' * 64}), 'recipe'),
            (step3_receipt(self.tree, **{'parity.vk': 'failed'}), 'parity'),
            (step3_receipt(self.tree, **{'clean_machine.chain.throwaway': 1}), 'throwaway'),
            (step3_receipt(self.tree, **{'clean_machine.chain.generation_id': ''}), 'generation_id'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_host.run_id': ''}), 'run_id'),
            (step3_receipt(self.tree, **{'candidate.group_ids': ['wrong']}), 'group_ids'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.approval.reviewer': ''}), 'reviewer'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.approval.tree': '1' * 40}), 'frozen tree'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.approval.candidate.frozen_receipt.release_id':
                                       'f' * 64}), 'approval frozen receipt'),
            (step3_receipt(self.tree, **{'scenarios.zero_work_close_release': {'status': 'passed'}}), 'never imported'),
            # Finding 2: approval schema and scenario, and the chain generation the run recorded.
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.approval.scenario': 'original_suites_lab'}),
             'not a lease_acceptance_approval/v1 approval for original_suites_chain'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.approval.schema': 'approval/v0'}),
             'not a lease_acceptance_approval/v1'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.approval.candidate': 'shaped-like-one'}),
             'expected object structure'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.approval.candidate.kind': 'device'}),
             'suites-only identity'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.approval.commit': ''}), 'candidate commit'),
            # Gate 3 recheck: a valid commit ID on the receipt, equal across all three commit fields.
            (step3_receipt(self.tree, **{'candidate.commit': None}), 'full Git commit ID'),
            (step3_receipt(self.tree, **{'candidate.commit': 'not-a-git-commit',
                                         'scenarios.original_suites_chain.approval.commit': 'not-a-git-commit',
                                         'scenarios.original_suites_chain.approval.candidate.commit':
                                             'not-a-git-commit'}), 'full Git commit ID'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.approval.commit': 'b' * 40}),
             'candidate commit'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.approval.candidate.commit': 'b' * 40}),
             'suites-only identity'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.approval.candidate.suites': []}),
             'expected chain rows'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.chain_generation_id': 'other-gen'}),
             'differs from the generation recorded by the chain run'),
            (step3_receipt(self.tree, **{'scenarios.original_suites_chain.chain_generation_id': None}),
             'differs from the generation recorded by the chain run'),
        ]
        for receipt, why in cases:
            with self.subTest(why), self.assertRaisesRegex(E.Step3Error, why):
                self.importing(receipt)
        self.assertFalse((self.t / 'results/step3').exists() and any((self.t / 'results/step3').iterdir()))

    def test_cli_imports_and_rechecks_current_payload_and_recipe_on_every_read(self):
        repo = self.t / 'repo'
        repo.mkdir()
        git(repo, 'init', '-q')
        (repo / 'f').write_text('x')
        git(repo, '-c', 'user.name=t', '-c', 'user.email=t@t', 'add', '.')
        git(repo, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'c')
        revision = R.source_revision(repo)
        receipt = step3_receipt(revision['tree'], **{
            'candidate.commit': revision['commit'],
            'scenarios.original_suites_chain.approval.commit': revision['commit'],
            'scenarios.original_suites_chain.approval.candidate.commit': revision['commit']})
        site = self.t / 'site.json'
        data = {'results_root': str(self.t / 'results'), 'repository': str(repo), 'workstation': {},
                'jetson': {'release_source_manifest_sha256': SRC, 'release_dependency_manifest_sha256': DEP},
                'chain': {}, 'controller': {}, 'candidate': {'recipe_sha256': 'c' * 64}}
        site.write_text(json.dumps(data))
        path = self.t / 'r.json'
        for value, code in ((step3_receipt('7' * 40), 1), (receipt, 0)):
            path.write_text(json.dumps(value))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(['--site', str(site), 'evidence', '--import-step3', str(path)]), code)

        target, = (self.t / 'results/step3').glob('*.json')
        target.rename(target.with_name('renamed.json'))
        table = E.load_table()
        table['requirements'] = [{'id': 'R', 'group': 'g', 'stage': 's', 'title': 'chain suite',
                                  'ref': '', 'sources': ['f'], 'evidence': [{'suite': 'aztec_chain'}]}]
        for overrides, code in (({}, 0), ({'candidate': {'recipe_sha256': '1' * 64}}, 1),
                                ({'jetson': {**data['jetson'], 'release_source_manifest_sha256': '1' * 64}}, 1)):
            site.write_text(json.dumps({**data, **overrides}))
            with mock.patch.object(E, 'load_table', return_value=table), redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(['--site', str(site), 'evidence', '--strict', '--require-step3']), code)
                if code:
                    self.assertIn('no clean-machine Step 3 receipt', out.getvalue())
                    self.assertIn('suite aztec_chain: missing', out.getvalue())
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(['--site', str(site), 'evidence', '--json']), 0)
                self.assertEqual(bool(json.loads(out.getvalue())['step3_imported']), code == 0)

        for overrides, reason in (({'candidate': {}}, 'recipe_sha256'), ({'jetson': {}}, 'release_id')):
            site.write_text(json.dumps({**data, **overrides}))
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(['--site', str(site), 'evidence', '--import-step3', str(path)]), 1)
                self.assertIn(reason, out.getvalue())


class FrozenSuiteCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / 'repo'
        pins = self.repo / 'integration/prc/dependencies.json'
        pins.parent.mkdir(parents=True)
        pins.write_text('{}')
        git(self.repo, 'init', '-q')
        git(self.repo, 'add', '.')
        git(self.repo, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'candidate')
        self.rev = R.source_revision(self.repo)
        self.site = self.root / 'site.json'
        self.freeze = self.root / 'freeze.json'
        self.data = {'results_root': str(self.root / 'results'), 'repository': str(self.repo), 'workstation': {},
                     'jetson': {}, 'chain': {}, 'controller': {}, 'candidate': {'frozen_receipt': str(self.freeze)}}
        self.receipt = {'schema': R.FREEZE_RECEIPT_SCHEMA, 'source_tree': self.rev['tree'],
                        'commit': self.rev['commit'], 'release_id': R.release_identity(SRC, DEP),
                        'source_manifest_sha256': SRC, 'dependency_manifest_sha256': DEP,
                        'recipe_sha256': R.sha256_file(pins)}
        self.write_site(self.receipt)
        for target, attr, value in (('lab.lease_acceptance.pins', 'check', []),
                                    ('lab.lease_acceptance.pins', 'doctor_check', mock.Mock(ok=True)),
                                    ('lab.lease_acceptance.suite_envs', 'status', []),
                                    ('lab.lease_acceptance.suite_envs', 'environment_digest', 'e' * 64)):
            patch = mock.patch(f'{target}.{attr}', return_value=value)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(cli, 'build_boundaries', side_effect=AssertionError('constructed Jetson boundary'))
        patch.start()
        self.addCleanup(patch.stop)

    def write_site(self, receipt):
        candidate = self.data['candidate'] if receipt is not None else {}
        self.site.write_text(json.dumps({**self.data, 'candidate': candidate}))
        if receipt is not None:
            self.freeze.write_text(json.dumps(receipt))

    def invoke(self, *args, code=0, reason=''):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(['--site', str(self.site), *args]), code, out.getvalue())
        self.assertIn(reason, out.getvalue())

    def approve(self, **kw):
        self.invoke('approve', 'original_suites_chain', '--reviewer', 'owner', **kw)

    def test_approval_and_live_run_require_the_same_valid_freeze(self):
        self.approve()
        for key, value, reason in (('schema', 'old', 'schema'), ('source_tree', '9' * 40, 'source_tree'),
                                   ('source_manifest_sha256', '9' * 64, 'release_id'),
                                   ('recipe_sha256', '9' * 64, 'pinned recipe'),
                                   ('commit', '9' * 40, 'commit'), (None, None, 'is required')):
            with self.subTest(key=key):
                self.write_site({**self.receipt, key: value} if key else None)
                self.approve(code=1, reason=reason)
                self.invoke('run', 'original_suites_chain', '--live', code=1, reason=reason)

        self.write_site(self.receipt)
        real = self.freeze.rename(self.freeze.with_name('real.json'))
        self.freeze.symlink_to(real)
        self.approve(code=1, reason='non-symlink')
        self.invoke('run', 'original_suites_chain', '--live', code=1, reason='non-symlink')

    recorded_generation = 'local-test-generation'

    def test_cli_exports_passed_suite_indexes_and_actual_approval(self):
        self.approve()
        def suite_outputs(run, _n, step, entry, boundaries):
            self.assertEqual(set(boundaries), {'shell'})
            env = {'AZTEC_CHAIN_GENERATION_ID': self.recorded_generation} if step.id == 'aztec_chain' else {}
            entry.update(status='passed', outputs={f'suite_{step.id}': {'passed': True, 'env': env},
                                                  f'suite_{step.id}_passed': True})
            run._save()

        with mock.patch.object(R.Run, '_run_step', suite_outputs):
            self.invoke('run', 'original_suites_host', '--run-id', 'host-test')
            self.invoke('run', 'original_suites_chain', '--live', '--run-id', 'chain-test')
        parity = self.root / 'parity.json'
        parity.write_text(json.dumps(dict.fromkeys(E.STEP3_PARITY, 'passed')))
        chain = self.root / 'chain.json'
        chain.write_text(json.dumps({'throwaway': True, 'generation_id': 'local-test-generation'}))
        out = self.root / 'export.json'
        export = ('evidence', '--export-step3', str(out), '--step3-parity', str(parity),
                  '--step3-clean-chain', str(chain))
        self.invoke(*export)
        receipt = json.loads(out.read_text())
        chain_result = receipt['scenarios']['original_suites_chain']
        self.assertEqual(chain_result['chain_generation_id'], 'local-test-generation')
        self.assertEqual(receipt['candidate']['group_ids'], ['host-test', 'chain-test'])
        self.assertEqual(chain_result['passed_rows'], ['aztec_chain'])
        approval_path = self.root / 'results/approvals/original_suites_chain.json'
        self.assertEqual(chain_result['approval'], json.loads(approval_path.read_text()))
        self.invoke('evidence', '--import-step3', str(out))
        self.invoke(*export, code=1, reason='File exists')
        out.unlink()
        chain_index = self.root / 'results/original_suites_chain/chain-test/run-index.json'
        index = json.loads(chain_index.read_text())
        index['steps'][0]['outputs']['suite_aztec_chain']['passed'] = False
        chain_index.write_text(json.dumps(index))
        self.invoke(*export, code=1, reason='not every expected row passed')
        # The caller-supplied generation must be the one the chain run recorded.
        index['steps'][0]['outputs']['suite_aztec_chain']['passed'] = True
        chain_index.write_text(json.dumps(index))
        chain.write_text(json.dumps({'throwaway': True, 'generation_id': 'another-generation'}))
        self.invoke(*export, code=1, reason="differs from 'local-test-generation' recorded by run chain-test")
        del index['steps'][0]['outputs']['suite_aztec_chain']['env']['AZTEC_CHAIN_GENERATION_ID']
        chain_index.write_text(json.dumps(index))
        self.invoke(*export, code=1, reason='records no AZTEC_CHAIN_GENERATION_ID')


if __name__ == '__main__':
    unittest.main()

"""Lab block advancement uses the guarded customer actor and an exact count."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from lab.lease_acceptance.boundaries.actors import Actors
from lab.lease_acceptance.model import RunContext, StepFailed
from lab.lease_acceptance.runner import artifact
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.steps.chain import advance_l2_blocks


class FakeActors:
    def __init__(self, root, *, ending=None):
        self.root = root
        self.ending = ending
        self.calls = []

    def customer_workdir(self, rid, step):
        path = self.root / 'work'
        (path / 'capture').mkdir(parents=True, exist_ok=True)
        return path

    def run_customer(self, spec, **kwargs):
        self.calls.append(spec)
        n = spec['transactions']
        ending = self.ending if self.ending is not None else 20 + n
        (self.root / 'work' / 'l2-advance.json').write_text(json.dumps({
            'schema': 'lease_acceptance_l2_advance/v1', 'count': n, 'start_block': 20, 'end_block': ending}))
        return {'ok': True, 'sent': [f'tx-{i}' for i in range(n)]}


def context(root, n, actors):
    registration = root / 'registration.json'
    registration.write_text('{}')
    site = Site(root / 'site.json', {'chain': {}, 'customer': {'account': {'alias': 'customer', 'address': '0x' + '11' * 32}}})
    return RunContext(site=site, params={'count': n}, outputs={'registration_input': artifact(registration)},
                      run_dir=root, step_dir=root, boundaries={'actors': actors}, dry_run=False)


class AdvanceTests(unittest.TestCase):
    def test_customer_actor_count_and_observed_heads(self):
        for n in (0, 3, 16):
            with self.subTest(n=n), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                actors = FakeActors(root)
                out = advance_l2_blocks('advance', count_from='count').perform(context(root, n, actors))
                self.assertEqual((out['advance_start_block'], out['advance_end_block']), (20, 20 + n))
                self.assertEqual(actors.calls[0]['transactions'], n)
                self.assertEqual(actors.calls[0]['actor'], 'lab_customer:advance_l2_blocks.mjs')
                self.assertEqual(actors.calls[0]['account']['alias'], 'customer')

    def test_expected_head_is_passed_only_when_named(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            actors = FakeActors(root)
            advance_l2_blocks('advance', count_from='count').perform(context(root, 2, actors))
            self.assertNotIn('--expected-head', actors.calls[0]['args'])
            ctx = context(root, 2, actors)
            ctx._outputs['head'] = 1284
            step = advance_l2_blocks('advance', count_from='count', head_from='head')
            self.assertIn('head', step.needs)
            step.perform(ctx)
            args = actors.calls[1]['args']
            self.assertEqual(args[args.index('--expected-head') + 1], '1284')

    def test_invalid_count_is_refused_before_actor(self):
        for n in (-1, 17, True, 1.5):
            with self.subTest(n=n), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                actors = FakeActors(root)
                with self.assertRaisesRegex(StepFailed, 'integer in 0..16'):
                    advance_l2_blocks('advance', count_from='count').perform(context(root, n, actors))
                self.assertEqual(actors.calls, [])

    def test_insufficient_head_advance_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with self.assertRaisesRegex(StepFailed, 'does not establish') as error:
                advance_l2_blocks('advance', count_from='count').perform(context(root, 2, FakeActors(root, ending=21)))
            self.assertTrue(error.exception.side_effect)

    def test_actor_logic_without_network(self):
        repo = Path(__file__).resolve().parents[3]
        result = subprocess.run(['node', '--test', str(repo / 'lab/lease_acceptance/tests/test_l2_advance.mjs')],
                                cwd=repo, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_lab_actor_is_staged_in_the_mounted_customer_workdir(self):
        repo = Path(__file__).resolve().parents[3]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workdir = root / 'work'
            workdir.mkdir()
            result_path = workdir / 'result.json'
            class Shell:
                def run(self, argv, **kwargs):
                    result_path.write_text('{"ok":true}')
                    return SimpleNamespace(ok=True, timed_out=False, stdout='', stderr='')
            site = Site(root / 'site.json', {'repository': str(repo), 'chain': {'node_url': 'http://n'},
                'customer': {'role_root': str(root)}, 'jetson': {}})
            actors = Actors(site, Shell(), None)
            actors._customer_env = lambda run_id: {}
            actors.run_customer({'actor': 'lab_customer:advance_l2_blocks.mjs', 'args': [],
                                 'result_out': str(result_path)}, run_id='r', workdir=workdir)
            staged = workdir / 'advance_l2_blocks.mjs'
            self.assertEqual(staged.read_bytes(), (repo / 'lab/lease_acceptance/actors/advance_l2_blocks.mjs').read_bytes())
            spec = json.loads((workdir / 'actor-spec.json').read_text())
            self.assertEqual((repo / 'aztec' / spec['actor']).resolve(), staged)

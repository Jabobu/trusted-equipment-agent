"""Timing report from run indexes."""
import json
import tempfile
import unittest
from pathlib import Path

from lab.lease_acceptance import timings as T


def index(run_id, status='passed', steps=()):
    return {'scenario': run_id.rsplit('-', 1)[0], 'run_id': run_id, 'status': status, 'live_source': 'abc',
            'steps': [{'id': i, 'boundary': b, 'tier': 'live', 'status': 'passed',
                       'started': f'2026-11-10T10:{a}+00:00', 'finished': f'2026-11-10T10:{z}+00:00'}
                      for i, b, a, z in steps]}


class TimingTests(unittest.TestCase):
    def test_wall_steps_idle_and_boundaries(self):
        r = T.run(index('s-20261110T100000Z', steps=[('a', 'actors', '00:00', '00:10'),
                                                     ('b', 'jetson', '05:00', '06:30'),
                                                     ('c', 'actors', '06:30', '06:35')]))
        self.assertEqual((r['wall_seconds'], r['step_seconds'], r['idle_seconds']), (395, 105, 290))
        self.assertEqual(r['by_boundary'], {'jetson': 90, 'actors': 15})
        self.assertIn('wall 6:35', T.render(r)[0])

    def test_latest_passed_per_scenario_with_since(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for run_id, status in (('s-20261109T100000Z', 'passed'), ('s-20261111T100000Z', 'failed'),
                                   ('s-20261110T100000Z', 'passed')):
                d = root / 's' / run_id
                d.mkdir(parents=True)
                (d / 'run-index.json').write_text(json.dumps(index(run_id, status)))
            self.assertEqual(T.latest(root, ['s'])['s'].name, 's-20261110T100000Z')
            self.assertEqual(T.latest(root, ['s'], since='20261111'), {})

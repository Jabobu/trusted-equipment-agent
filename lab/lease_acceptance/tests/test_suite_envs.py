"""Locked suite environments: lock parsing, site wiring, and a drifted environment fails."""
import json
import tempfile
import unittest
import unittest.mock as m
from pathlib import Path

from lab.lease_acceptance import suite_envs as E
from lab.lease_acceptance.site import Site


class SuiteEnvTests(unittest.TestCase):
    def test_locks_pin_exact_versions_with_hashes(self):
        for name, info in E.ENVS.items():
            text = info['lock'].read_text()
            pins = E.lock_pins(name)
            self.assertTrue(pins, name)
            self.assertTrue(all('==' in p and '>=' not in p for p in pins), name)
            self.assertGreaterEqual(text.count('--hash=sha256:'), len(pins), name)
        self.assertIn('pytest==8.3.5', E.lock_pins('suites'))
        self.assertIn('pytest==9.1.1', E.lock_pins('scene'))

    def test_setup_points_the_site_file_at_the_locked_environments(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'site.json'
            path.write_text(json.dumps({'results_root': tmp, 'suites': {
                'env': {'PYTHON': '/old/suite-venv/bin/python'},
                'path_prepend': ['/old/suite-venv/bin', '/tool/node/bin']}}))
            site = Site(path, json.loads(path.read_text()))
            root = Path(tmp) / 'suite-envs'
            E._point_site(site, root, root / 'scene-env.sh')
            s = json.loads(path.read_text())['suites']
            self.assertEqual(s['env']['PYTHON'], str(root / 'suites/bin/python'))
            self.assertEqual(s['path_prepend'], [str(root / 'suites/bin'), '/tool/node/bin'])
            self.assertEqual(s['launchers']['scene'], [str(root / 'scene-env.sh')])
            self.assertTrue((Path(tmp) / 'site.json.bak-before-suites-env').exists())

    def test_setup_refuses_an_old_python3_before_touching_anything(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Site(Path(tmp) / 's.json', {'results_root': tmp, 'suites': {'env': {}}})
            old = m.Mock(returncode=0, stdout='3.10\n')
            with m.patch.object(E.subprocess, 'run', return_value=old) as run:
                with self.assertRaisesRegex(RuntimeError, r'3\.11 or newer.*found 3\.10'):
                    E.setup(site)
            self.assertEqual(run.call_count, 1)
            self.assertFalse(E.env_root(site).exists())
            with m.patch.object(E.subprocess, 'run', return_value=m.Mock(returncode=0, stdout='3.11\n')):
                E.check_python()

    def test_controller_launcher_runs_isaac_python_in_the_native_ros_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site = Site(root / 's.json', {'results_root': tmp, 'controller': {
                'isaac_python': '/isaac/python.sh', 'prc_ros_prefix': '/ros/prc_interfaces', 'python_path': '/deps'},
                'suites': {'env': {'PRC_SCENE_DIR': '/scene'}}})
            text = E.write_controller_launcher(site, root).read_text()
            self.assertIn('/ros/prc_interfaces/lib/python3.12/site-packages:/isaac/exts/isaacsim.ros2.core/jazzy/rclpy'
                          ':/scene:/deps', text)
            self.assertIn('ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST', text)
            self.assertTrue(text.rstrip().endswith('exec /isaac/python.sh "$@"'))
            self.assertIsNone(E.write_controller_launcher(Site(root / 't.json', {'results_root': tmp}), root))

    def test_an_environment_that_drifted_from_its_lock_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Site(Path(tmp) / 's.json', {'results_root': tmp, 'suites': {'env': {}}})
            for name in E.ENVS:
                py = E.python_of(site, name)
                py.parent.mkdir(parents=True)
                py.write_text('')
            drifted = lambda python: E.lock_pins('scene' if 'scene' in str(python) else 'suites')[1:] + ['numpy==9.9.9']
            with m.patch.object(E, '_freeze', side_effect=drifted), \
                    m.patch.object(E, 'tool_versions', return_value={'node': None, 'noir-execute': None}), \
                    m.patch.object(E.subprocess, 'run', return_value=m.Mock(returncode=1, stdout='')):
                checks = {c.name: c for c in E.status(site)}
            self.assertFalse(checks['suites environment'].ok)
            self.assertIn('numpy==9.9.9', checks['suites environment'].detail)


class SuiteGateTests(unittest.TestCase):
    def test_a_suite_does_not_run_on_a_broken_environment(self):
        from lab.lease_acceptance.boundaries import Check
        from lab.lease_acceptance.model import RunContext, StepFailed
        from lab.lease_acceptance.steps.suites import original_suite
        with tempfile.TemporaryDirectory() as tmp:
            site = Site(Path(tmp) / 's.json', {'results_root': tmp, 'repository': tmp, 'suites': {'env': {}}})
            step = original_suite({'id': 'x', 'needs': 'host', 'kinds': ['host_test'], 'title': 't',
                                   'commands': [['true']], 'env': []})
            ctx = RunContext(site=site, params={}, outputs={}, run_dir=Path(tmp), step_dir=Path(tmp), boundaries={},
                             dry_run=False)
            with m.patch.object(E, 'status', return_value=[Check('suites', 'scene environment', False, 'differs')]):
                with self.assertRaisesRegex(StepFailed, 'not as locked; nothing ran'):
                    step.run(ctx)


class LiveGateTests(unittest.TestCase):
    def test_suite_scenarios_gate_on_pins_and_environments_and_leases_on_doctor(self):
        from lab.lease_acceptance import cli
        from lab.lease_acceptance.boundaries import Check
        from lab.lease_acceptance.scenarios import load
        bad_env = [Check('suites', 'scene environment', False, 'differs')]
        with m.patch.object(cli, '_doctor', return_value=[Check('chain', 'node reachable', False, 'down')]) as doctor, \
                m.patch('lab.lease_acceptance.pins.doctor_check', return_value=Check('local', 'source pins', True)), \
                m.patch.object(E, 'status', return_value=bad_env):
            suites = cli.live_gate(None, load('original_suites_lab'), {})
            self.assertEqual([c.name for c in suites if not c.ok], ['scene environment'])   # a hard failure here
            doctor.assert_not_called()
            lease = cli.live_gate(None, load('zero_work_close_release'), {})
            self.assertEqual([c.name for c in lease if not c.ok], ['node reachable'])

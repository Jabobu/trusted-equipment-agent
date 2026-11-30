"""Deployment checks judge recorded fake Jetson observations, never a real device."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lab.lease_acceptance.model import RunContext, StepFailed, Tier
from lab.lease_acceptance.scenarios import load
from lab.lease_acceptance.steps import deployment_acceptance as D

AZTEC = Path(__file__).resolve().parents[3] / 'aztec'
REAL_STOP_MANAGER = D.services.stop_manager


class Result:
    def __init__(self, value, ok=True):
        self.ok = ok
        self.stdout = json.dumps(value)
        self.stderr = ''


class Jetson:
    def __init__(self):
        self.slot = None
        self.calls = []
        self.previous = 'old-instance'
        self.ta = {'host_holds': {'exit': 75, 'seconds': 10.1},
                   'container_holds': {'exit': 75, 'seconds': 10.1},
                   'free_host': {'exit': 0}, 'free_container': {'exit': 0}}
        self.wallet = {'launcher_exit': -9, 'first_container_after_kill': True,
                       'second_waited': True, 'first_exited': True,
                       'second_waiter': {'pid': 123, 'argv': ['/usr/bin/flock', '-F', '/run/work/aztec_runtime_state/.wallet.lock'],
                                         'wait_channel': 'locks_lock_inode_wait'},
                       'second_wait_seconds': 3.1,
                       'second_opened_after_exit': True, 'second_exit': 0}
        self.observe = {'job_phase': 'idle', 'in_flight_operation': None, 'blocked_reason': None,
                        'executor_state': 'ready', 'ta_lease_state': 'closed', 'ta_pending': 'unknown'}
        self.database = {'mount_checked': True, 'run_root': '/run', 'version': '3.37.2',
                         'package_version': '3.37.2-2ubuntu0.8', 'package_version_reason': 'dpkg-query',
                         'journal_mode': 'truncate', 'synchronous': 2, 'foreign_keys': 1,
                         'busy_timeout': 10000, 'schema_version': 1}

    def run(self, command, **kwargs):
        self.calls.append(command)
        if isinstance(command, list):
            script = command[2]
            if script == D._SLOT:
                return Result(self.slot)
            if script == D._PREVIOUS_INSTANCE:
                return Result(self.previous)
            if script == D._TA_PROBE:
                return Result(self.ta)
            if script == D._WALLET_PROBE:
                return Result(self.wallet)
            if script == D._DATABASE_PROBE:
                return Result(self.database)
        if isinstance(command, str) and 'CoordinatorControlClient' in command:
            return Result(self.observe)
        raise AssertionError(command)


class DeploymentAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.jetson = Jetson()
        self.site = SimpleNamespace()
        self.cfg = {'store_dir': '/run/store', 'release_dir': '/release', 'cell_run_dir': '/run',
                    'db_path': '/run/provider/state/provider.sqlite',
                    'docker_socket': '/socket', 'crs_dir': '/crs', 'node_url': 'http://node',
                    'poll_seconds': 5, 'control_socket': '/run/control.sock',
                    'wallet_state_dir': '/run/work/aztec_runtime_state'}
        self.modes = {'lab_settlement_gate': False, 'short_idle': False}
        self.ctx = RunContext(site=self.site, params={}, outputs={'manager_modes': self.modes}, run_dir=None,
                              step_dir=None, boundaries={'jetson': self.jetson}, dry_run=False)
        self.patches = [
            patch.object(D.services, 'manager_config', return_value=self.cfg),
            patch.object(D.services, 'load_state', return_value={}),
            patch.object(D.services, 'stop_manager', return_value='stopped on SIGTERM'),
            patch.object(D.services, 'coordinator_status', return_value={'up': True, 'container': 'coordinator'}),
            patch.object(D.services, 'start_manager', return_value={'started': '2026-11-12T00:00:00Z',
                                                                   'availability': {'action': 'bootstrapped'}}),
            patch.object(D.services, 'manager_status', return_value={'up': True, 'fresh': True,
                         'status': {'instance_id': 'new-instance', 'started_at': '2026-11-12T00:00:01Z',
                                    'availability_source': {'type': 'bootstrap', 'epoch': '1'}}}),
        ]
        self.mocks = [p.start() for p in self.patches]
        self.addCleanup(lambda: [p.stop() for p in reversed(self.patches)])

    def test_plan_names_the_three_live_checks(self):
        scenario = load('deployment_acceptance')
        self.assertEqual([s.id for s in scenario.steps], ['ta_lock', 'wallet_lock', 'provider_readiness'])
        self.assertEqual(scenario.dependency_problems(), [])
        self.assertTrue(all(s.tier is Tier.LIVE and s.check is not None for s in scenario.steps))

    def test_ta_pass_and_failure_records_observation(self):
        step = D.ta_lock()
        evidence = step.run(self.ctx)
        self.assertEqual(step.check(self.ctx, evidence)['ta_lock_accepted'], True)
        self.jetson.ta['host_holds']['exit'] = 0
        evidence = step.run(self.ctx)
        with self.assertRaises(StepFailed) as caught:
            step.check(self.ctx, evidence)
        self.assertEqual(caught.exception.observed['probe']['host_holds']['exit'], 0)
        self.jetson.ta['host_holds'] = {'exit': 75, 'seconds': 1}
        with self.assertRaises(StepFailed):
            step.perform(self.ctx)
        self.jetson.ta['host_holds'] = {'exit': 75, 'seconds': 'ten'}
        with self.assertRaises(StepFailed):
            step.perform(self.ctx)

    def test_held_slot_refuses_before_stop_or_probe(self):
        self.jetson.slot = 'abc'
        evidence = D.ta_lock().run(self.ctx)
        self.assertIn('slot held', evidence['error'])
        self.mocks[2].assert_not_called()
        self.assertEqual(len(self.jetson.calls), 1)
        with self.assertRaises(StepFailed):
            D.ta_lock().check(self.ctx, evidence)

    def test_slot_rechecked_after_stop(self):
        original = self.jetson.run
        seen = []
        def run(command, **kwargs):
            if isinstance(command, list) and command[2] == D._SLOT:
                seen.append(1)
                self.jetson.slot = 'abc' if len(seen) == 2 else None
            return original(command, **kwargs)
        self.jetson.run = run
        evidence = D.ta_lock().run(self.ctx)
        self.assertIn('slot held', evidence['error'])
        self.assertEqual(len(self.jetson.calls), 2)

    def test_manager_modes_preserved_and_mismatched_store_refused(self):
        record = {'config': {**self.cfg, 'lab_settlement_gate': True}, 'short_idle': True}
        self.mocks[1].return_value = {'manager': record}
        evidence = D.ta_lock().run(self.ctx)
        self.assertEqual(evidence['manager_modes'], {'lab_settlement_gate': True, 'short_idle': True})
        record['config']['store_dir'] = '/other/store'
        self.assertIn('store_dir differs', D.ta_lock().run(self.ctx)['error'])

    def test_wallet_pass_and_failure_records_observation(self):
        step = D.wallet_lock()
        self.cfg['wallet_state_dir'] = '/run/custom-wallet'
        self.assertTrue(step.perform(self.ctx)['wallet_lock_accepted'])
        command = next(call for call in self.jetson.calls if call[2] == D._WALLET_PROBE)
        self.assertEqual(command[3:6], ['/release', '/run', '/run/custom-wallet'])
        self.jetson.wallet['second_waited'] = False
        evidence = step.run(self.ctx)
        with self.assertRaises(StepFailed) as caught:
            step.check(self.ctx, evidence)
        self.assertFalse(caught.exception.observed['probe']['second_waited'])
        self.jetson.wallet['second_waited'] = True
        self.jetson.wallet['second_waiter']['wait_channel'] = '0'
        with self.assertRaises(StepFailed):
            step.perform(self.ctx)

    def test_measurement_mode_survives_deployment_acceptance(self):
        # N1: from a measured existing manager, and for a first-start manager when
        # the run or its measured coordinator measures; manager_config never sees it.
        for state, run_measures in (({'manager': {'measure': True, 'config': dict(self.cfg)}}, False),
                                    ({}, True),
                                    ({'coordinator': {'measure': True}}, False)):
            with self.subTest(state=state, run_measures=run_measures):
                self.mocks[1].return_value = state
                ctx = RunContext(site=self.site, params={}, outputs={}, run_dir=None, step_dir=None,
                                 boundaries={'jetson': self.jetson}, dry_run=False, measure=run_measures)
                with patch.object(D, '_slot'):
                    evidence = D.ta_lock().run(ctx)
                self.assertNotIn('error', evidence)
                self.assertTrue(evidence['manager_measure'])
                outputs = {'manager_modes': self.modes, 'manager_measure': evidence['manager_measure'],
                           'wallet_lock_accepted': True}
                ready = RunContext(site=self.site, params={}, outputs=outputs, run_dir=None, step_dir=None,
                                   boundaries={'jetson': self.jetson}, dry_run=False)
                self.mocks[1].return_value = {}
                D.readiness().perform(ready)
                self.mocks[4].assert_called_with(self.site, ready.boundaries, **self.modes, measure=True)
                for call in self.mocks[0].call_args_list:
                    self.assertNotIn('measure', call.kwargs)

    def test_unmeasured_deployment_starts_an_unmeasured_manager(self):
        with patch.object(D, '_slot'):
            evidence = D.ta_lock().run(self.ctx)
        self.assertFalse(evidence['manager_measure'])

    def test_readiness_pass_and_failure_records_observation(self):
        step = D.readiness()
        self.assertTrue(step.perform(self.ctx)['provider_ready'])
        self.mocks[4].assert_called_with(self.site, self.ctx.boundaries, **self.modes, measure=False)
        self.jetson.observe['executor_state'] = 'executing'
        evidence = step.run(self.ctx)
        with self.assertRaises(StepFailed) as caught:
            step.check(self.ctx, evidence)
        self.assertEqual(caught.exception.observed['observe']['executor_state'], 'executing')

    def test_missing_or_stale_availability_fails(self):
        step = D.readiness()
        evidence = {'manager_is_current': True, 'manager': {'up': True, 'fresh': False,
                    'status': {'availability_source': {'type': 'bootstrap', 'epoch': '1'}}},
                    'observe': self.jetson.observe}
        with self.assertRaises(StepFailed):
            step.check(self.ctx, evidence)
        evidence['manager']['fresh'] = True
        evidence['manager']['status']['availability_source'] = None
        with self.assertRaises(StepFailed):
            step.check(self.ctx, evidence)

    def test_fresh_previous_instance_is_not_accepted(self):
        self.jetson.previous = 'new-instance'
        with patch.object(D.time, 'monotonic', side_effect=[0, 121]):
            evidence = D.readiness().run(self.ctx)
        self.assertFalse(evidence['manager_is_current'])
        with self.assertRaises(StepFailed):
            D.readiness().check(self.ctx, evidence)

    def test_remote_scripts_compile(self):
        for script in (D._SLOT, D._TA_PROBE, D._WALLET_PROBE, D._PREVIOUS_INSTANCE, D._DATABASE_PROBE):
            compile(script, '<remote probe>', 'exec')

    def test_database_probe_runs_before_start_and_records_runtime_facts(self):
        self.assertIn('check_mount(os.path.dirname(dbpath), mounts)', D._DATABASE_PROBE)
        evidence = D.readiness().run(self.ctx)
        self.assertEqual(evidence['database'], self.jetson.database)
        self.assertTrue(D.readiness().check(self.ctx, evidence)['provider_ready'])
        command = next(cmd for cmd in self.jetson.calls if isinstance(cmd, list) and cmd[2] == D._DATABASE_PROBE)
        self.assertEqual(command[3:], ['/release', '/run', '/run/provider/state/provider.sqlite'])

    def test_database_failure_refuses_manager_start(self):
        self.jetson.database = {'error': 'provider database requires ext4 with barriers'}
        evidence = D.readiness().run(self.ctx)
        self.assertIn('database deployment check failed', evidence['error'])
        self.mocks[4].assert_not_called()
        with self.assertRaises(StepFailed):
            D.readiness().check(self.ctx, evidence)

    def test_database_runtime_mismatches_refuse(self):
        for field, value in (('journal_mode', 'wal'), ('synchronous', 1),
                             ('foreign_keys', 0), ('busy_timeout', 0), ('mount_checked', False)):
            with self.subTest(field=field):
                with self.assertRaises(RuntimeError):
                    D._check_database({**self.jetson.database, field: value})

    def test_mount_options_for_run_root_fail_closed(self):
        from runtime.cell.provider.store import StoreError, check_mount
        for option in ('nobarrier', 'barrier=0', 'data=writeback'):
            with self.subTest(option=option), self.assertRaises(StoreError):
                check_mount('/run/cell', f'/dev/root / ext4 rw,relatime 0 0\n/dev/data /run ext4 rw,{option} 0 0\n')
        self.assertTrue(check_mount('/run/cell', '/dev/data /run ext4 rw,relatime,data=ordered 0 0\n'))

    def test_acceptance_from_documented_cutover_state(self):
        """After `services up --without-manager`: coordinator up, no manager record."""
        outputs, evidence = {}, []
        with patch.object(D.services, 'stop_manager', REAL_STOP_MANAGER):
            for step in load('deployment_acceptance').steps:
                ctx = RunContext(site=self.site, params={}, outputs=dict(outputs), run_dir=None, step_dir=None,
                                 boundaries={'jetson': self.jetson}, dry_run=False)
                observed = step.run(ctx)
                evidence.append(observed)
                outputs.update(step.check(ctx, observed))
        self.assertEqual(evidence[0]['manager_stopped'], 'not running')
        self.assertEqual(outputs['manager_modes'], self.modes)
        self.assertTrue(outputs['provider_ready'])
        self.mocks[4].assert_called_once_with(self.site, {'jetson': self.jetson}, **self.modes, measure=False)

    def test_wallet_probe_launches_through_the_actor_proxy(self):
        # The proxy (PID 1 in the container) replaces NODE_OPTIONS with the
        # actor loader before running `node`; the probe must not bypass it.
        self.assertIn("'--wallet-lock', lock,\n            '--', 'node', script, az, marker, done]", D._WALLET_PROBE)
        self.assertIn("az+'/scripts/run_native_actor.sh'", D._WALLET_PROBE)
        self.assertIn('AZTEC_TSX_ACTION_DIR=tmp', D._WALLET_PROBE)
        proxy = (AZTEC / 'scripts/lib/native_actor_proxy.mjs').read_text()
        self.assertIn("'./disable_wasm.mjs'", proxy)
        self.assertIn('NODE_OPTIONS: `--import=${guard} --import=${native}`', proxy)

    @unittest.skipUnless(shutil.which('node') and (AZTEC / 'node_modules/typescript').is_dir(), 'needs node and aztec deps')
    def test_wallet_probe_imports_resolve_under_the_actor_loader(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / 'probe.mjs'
            script.write_text(D._WALLET_ACTOR)
            argv = ['node', str(script), str(AZTEC), f'{tmp}/opened', f'{tmp}/release']
            env = {'PATH': '/usr/bin:/bin:' + str(Path(shutil.which('node')).parent),
                   'AZTEC_NODE_URL': 'http://127.0.0.1:9'}
            loader = {**env, 'NODE_OPTIONS': f'--import={AZTEC}/scripts/lib/disable_wasm.mjs'}
            ok = subprocess.run(argv, env=loader, capture_output=True, text=True, timeout=120)
            plain = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=120)
        # Every import resolves; outside a container the wallet refuses to open.
        self.assertNotIn('ERR_MODULE_NOT_FOUND', ok.stderr)
        self.assertIn('isolated role-owned native actor container', ok.stderr)
        self.assertIn('ERR_MODULE_NOT_FOUND', plain.stderr)
        self.assertFalse((Path(tmp) / 'opened').exists())

    def test_retired_coordinator_is_ready(self):
        self.jetson.observe['job_phase'] = 'retired'
        self.assertTrue(D.readiness().perform(self.ctx)['provider_ready'])


if __name__ == '__main__':
    unittest.main()

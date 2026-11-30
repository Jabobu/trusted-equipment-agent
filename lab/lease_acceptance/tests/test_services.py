"""Provider services: status, staleness, doctor attribution."""
import tempfile
import unittest
from pathlib import Path

from lab.lease_acceptance import services as S
from lab.lease_acceptance.boundaries import Check
from lab.lease_acceptance.boundaries.coordinator import Coordinator
from lab.lease_acceptance.model import RunContext
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.steps import lease

REPO = Path(__file__).resolve().parents[3]


def make_site(tmp):
    return Site(Path(tmp) / 's.json', {
        'results_root': tmp, 'repository': str(REPO), 'chain': {'node_url': 'http://n'},
        'jetson': {'release_dir': '/opt/r', 'run_dir': '/home/j/run', 'coordinator_tls_port': 9443, 'crs_dir': '/c',
                   # v8: the release is pinned by both manifests and the image/platform are the site's.
                   'release_source_manifest_sha256': 'd' * 64, 'release_dependency_manifest_sha256': 'e' * 64,
                   'docker_socket': '/d.sock', 'coordinator': {'scene': '/s', 'tls_key': '/k', 'policy': '/p',
                                                               'prc_manifest': '/m', 'prc_manifest_sha256': 'a' * 64, 'policy_sha256': 'b' * 64,
                                                               'libteec': '/l', 'image_id': 'sha256:' + '9' * 64,
                                                               'image_platform': 'linux/arm64'}},
        'tee': {'client_uid': 1000},
        'cell': {'coordinator_tls_cert': '/c.pem', 'account': {'alias': 'cell'}},
        'controller': {'policy_fingerprint': 'f'},
        'ros_link': {'jetson_dds_profile': '/dds', 'jetson_dds_profile_sha256': 'c' * 64, 'jetson_ipv4': '1.2.3.4', 'ros_domain_id': 76}})


class FakeCoordinator(Coordinator):
    def __init__(self, site, container='cid'):
        super().__init__(site, None, None)
        self._container = container

    def container(self, name):
        return self._container


class FakeTee:
    def __init__(self, listening=True):
        self.listening = listening

    def coordinator_listening(self):
        return self.listening

    def holders(self):
        return []

    def ta_job_state(self):
        return getattr(self, 'ta', {'state': 'idle', 'detail': 'no job'})


class ServicesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.site = make_site(self.tmp.name)
        self.coord = FakeCoordinator(self.site)
        self.b = {'coordinator': self.coord, 'tee': FakeTee()}
        # These fixtures carry no generated controller files; test_controller_files covers the preflight.
        import unittest.mock as m
        preflight = m.patch.object(S, 'controller_preflight')
        preflight.start(); self.addCleanup(preflight.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def record(self, **over):
        import hashlib
        name = 'services/coordinator-x'
        rec = {'name': name, 'directory': self.coord.directory(name), 'container': 'cid', 'log': '/l',
               'started': 't', 'source_commit': 'c',
               'launcher_sha256': hashlib.sha256((REPO / 'runtime/cell/installer/jetson_package_coordinator.py')
                                                 .read_bytes()).hexdigest(),
               'config': self.coord.config(name), **over}
        S.save_state(self.site, {'coordinator': rec})

    def test_up_and_current(self):
        self.record()
        st = S.coordinator_status(self.site, self.b)
        self.assertTrue(st['up'])
        self.assertEqual(st['stale'], [])

    def test_live_container_wins_over_the_recorded_one(self):
        self.record(container=None)
        st = S.coordinator_status(self.site, self.b)
        self.assertTrue(st['up'])
        self.assertEqual(st['container'], 'cid')
        self.assertEqual(st['stale'], [])

    def test_changed_configuration_is_stale(self):
        self.record(config={'port': 1})
        self.assertEqual(S.coordinator_status(self.site, self.b)['stale'], ['config'])

    def test_missing_container_is_down(self):
        self.record()
        self.coord._container = None
        self.assertFalse(S.coordinator_status(self.site, self.b)['up'])

    def test_unreachable_docker_reports_down_instead_of_crashing(self):
        self.record()
        def broken(name):
            raise RuntimeError('Cannot connect to the Docker daemon')
        self.coord.container = broken
        st = S.coordinator_status(self.site, self.b)
        self.assertFalse(st['up'])
        self.assertIn('Docker daemon', st['detail'])

    def test_doctor_attributes_the_port_only_to_our_service(self):
        bad = [Check('tee', 'coordinator idle', False, 'port 9443 has a listener')]
        self.record()
        out = S.doctor_checks(self.site, self.b, bad)
        self.assertTrue(out[0].ok)
        self.coord._container = None
        out = S.doctor_checks(self.site, self.b, bad)
        self.assertFalse(out[0].ok)

    def test_service_directories_stay_inside_the_run_root_and_socket_fits(self):
        from lab.lease_acceptance.boundaries import coordinator as C
        name = 'services/coordinator-20261107T150000Z'
        cfg = self.coord.config(name)
        # Per-instance paths are in the instance's state/ (its only writable instance mount);
        # receipts, activations and the control socket are the cell's shared directories.
        state = '/home/j/run/lease-acceptance/services/coordinator-20261107T150000Z/coordinator/state'
        self.assertEqual(self.coord.state_dir(name), state)
        self.assertTrue(all(cfg[k].startswith(state + '/') for k in ('prc_archive', 'pxe_queue')))
        self.assertEqual((cfg['receipt_dir'], cfg['activation_dir'], cfg['control_socket']),
                         ('/home/j/run/provider/receipts', '/home/j/run/provider/activations',
                          '/home/j/run/provider/control/control.sock'))
        self.assertEqual((cfg['work_root'], cfg['tmp_dir']), ('/home/j/run/work', '/home/j/run/work/tmp'))
        self.assertNotIn('run_root', cfg)
        real = '/home/operator/lease-cell/runs/cell-run-000000000000000000000/work/tmp'
        self.assertLessEqual(len(real) + C.RELAY_SOCKET_SUFFIX, C.MAX_SOCKET_PATH)


    # --- lab withhold mode (change request E4-1)
    def test_withhold_config_adds_only_a_new_observer_in_the_instance_directory(self):
        name = 'services/coordinator-x'
        plain, lab = self.coord.config(name), self.coord.config(name, withhold_response=True)
        self.assertEqual({k: v for k, v in lab.items() if k != 'lab_withhold_observer'}, plain)
        self.assertEqual(lab['lab_withhold_observer'], self.coord.state_dir(name) + '/withhold-observer')

    def test_status_reports_the_withhold_mode_and_is_not_stale(self):
        self.record(config=self.coord.config('services/coordinator-x', withhold_response=True))
        st = S.coordinator_status(self.site, self.b)
        self.assertEqual((st['stale'], st['lab_withhold_response']), ([], True))
        self.assertIn('withholds', st['detail'])
        self.record()
        self.assertFalse(S.coordinator_status(self.site, self.b)['lab_withhold_response'])

    def test_up_refuses_a_running_coordinator_in_the_other_mode(self):
        self.record(config=self.coord.config('services/coordinator-x', withhold_response=True))
        S.save_state(self.site, {**S.load_state(self.site), 'controller': {'pid': 1, 'scenario': 'normal'}})
        import unittest.mock as m
        ros = m.Mock(); ros.service_visible.return_value = (True, 'seen')
        with m.patch.object(S, 'controller_status', return_value={'up': True}), \
                m.patch.object(S, 'manager_status', return_value={'up': True, 'config': {'lab_settlement_gate': False}}), \
                m.patch.object(S, '_check_release_schema'):
            with self.assertRaisesRegex(S.ServiceError, 'other withhold mode'):
                S.up(self.site, {**self.b, 'ros_link': ros})
            self.assertEqual(S.up(self.site, {**self.b, 'ros_link': ros}, withhold_response=True), {'discovery': 'seen'})

    def _require(self, step, restart_sets):
        import unittest.mock as m
        ctl = {'up': True, 'scenario': 'normal', 'pid': 1, 'output': '/o', 'detail': 'c'}
        calls = []

        def restart(site, b, *, controller_scenario, withhold_response=False):
            calls.append(withhold_response)
            self.record(config=self.coord.config('services/coordinator-x', withhold_response=withhold_response))

        ros = m.Mock(); ros.service_visible.return_value = (True, 'seen')
        jetson = m.Mock(); jetson.run.return_value = m.Mock(ok=True)
        b = {**self.b, 'ros_link': ros, 'jetson': jetson}
        ctx = RunContext(site=self.site, params={}, outputs={}, run_dir=Path(self.tmp.name),
                         step_dir=Path(self.tmp.name), boundaries=b, dry_run=False)
        with m.patch.object(S, 'controller_status', return_value=ctl), m.patch.object(S, 'restart', restart), \
                m.patch.object(S, 'controller_identity', return_value=(True, 'expected')):
            out = step.run(ctx)
        self.assertEqual(calls, restart_sets)
        return out, jetson

    def test_provider_state_transitions(self):
        import unittest.mock as m
        ctl = {'up': True, 'scenario': 'normal', 'detail': 'c'}
        with m.patch.object(S, 'controller_status', return_value=ctl):
            ps = lambda **kw: S.provider_state(self.site, self.b, **{'controller_scenario': 'normal',
                                                                    'withhold_response': False, **kw})['state']
            self.assertEqual(ps(), S.DOWN)                       # nothing recorded yet
            self.record()
            self.assertEqual(ps(), S.READY)
            self.assertEqual(ps(controller_scenario='obstructed'), S.WRONG_MODE)
            self.assertEqual(ps(withhold_response=True), S.WRONG_MODE)
            self.record(config={'port': 1})
            self.assertEqual(ps(), S.STALE)

    def test_a_dispatching_lease_always_restarts_and_a_zero_work_lease_uses_ready_services(self):
        self.record()
        self._require(lease.require_services(dispatches=True), [False])
        self.record()
        out, _ = self._require(lease.require_services(), [])
        self.assertIsNone(out['services_restarted'])

    def test_require_services_restarts_into_the_withhold_mode_and_provides_the_new_observer(self):
        self.record()
        out, jetson = self._require(lease.require_services(dispatches=True, withhold_response=True), [True])
        self.assertEqual(out['withhold_observer'], self.coord.state_dir('services/coordinator-x') + '/withhold-observer')
        cmd = jetson.run.call_args.args[0]
        self.assertIn(f"test -d {out['withhold_observer']}", cmd)
        self.assertIn('ls -A', cmd)

    def test_an_ordinary_lease_never_runs_against_a_withholding_coordinator(self):
        self.record(config=self.coord.config('services/coordinator-x', withhold_response=True))
        out, _ = self._require(lease.require_services(), [False])   # even a zero-work lease restarts it
        self.assertNotIn('withhold_observer', out)
        self.assertIn('withhold True', out['services_restarted'])


class TaJobStateTests(unittest.TestCase):
    """tee_helper getstate: exit 0 = a job is open; 0xffff0007 = idle; anything else is unknown."""
    def tee(self, holders, rc, out, pending=None):
        from lab.lease_acceptance.boundaries.shell import Result
        from lab.lease_acceptance.boundaries.tee import Tee

        class J:
            def run(self, cmd, timeout=30, input=None):
                if 'getstate' in cmd:
                    return Result(('x',), rc, out, '')
                if 'prc_lease_helper pending' in cmd:   # refuses unless the TA status is 3, 5 or 6
                    return Result(('x',), 0 if pending else 1, pending.hex() if pending else '', '')
                return Result(('x',), 0, ''.join(h + '\n' for h in holders), '')
        t = Tee(Site(Path('/s.json'), {'jetson': {'release_dir': '/opt/r'}}), J())
        return t.ta_job_state()

    @staticmethod
    def receipt(seq, digests):
        job, prev = bytes(range(32)), b'\x0d' * 32
        body = job + seq.to_bytes(4, 'little') + prev + (b'\x11' * 32 if digests else bytes(32)) + b'\x01' \
            + (b'\x22' * 32 if digests else bytes(32))
        return (body + bytes(270 - len(body))).hex()

    def test_never_leased_is_idle(self):
        self.assertEqual(self.tee([], 1, 'tee_helper: getstate: 0xffff0007')['state'], 'idle')

    def test_closed_lease_terminal_receipt_is_idle(self):
        st = self.tee([], 0, self.receipt(1, digests=False))
        self.assertEqual((st['state'], st['sequence']), ('idle', 1))

    def test_receipt0_or_accepted_receipt_is_an_open_lease(self):
        self.assertEqual(self.tee([], 0, self.receipt(0, digests=True))['state'], 'active')
        self.assertEqual(self.tee([], 0, self.receipt(2, digests=True))['state'], 'active')

    def test_the_pending_read_gives_the_tas_own_status(self):
        def statement(status):
            return status.to_bytes(4, 'little') + (1).to_bytes(4, 'little') + bytes(96) + b'\xcc' * 32 + bytes(64)
        st = self.tee([], 0, self.receipt(0, digests=True), pending=statement(3))
        self.assertEqual((st['state'], st['command_digest'], st['pending_sequence']), ('pending', 'cc' * 32, 1))
        self.assertEqual(self.tee([], 0, self.receipt(1, digests=True), pending=statement(5))['state'], 'awaiting_customer')
        self.assertEqual(self.tee([], 0, self.receipt(1, digests=True), pending=statement(6))['state'], 'awaiting_abort')
        self.assertEqual(self.tee([], 0, self.receipt(1, digests=True), pending=statement(9))['state'], 'unknown')

    def test_unopenable_tee_is_unknown_not_idle(self):
        self.assertEqual(self.tee([], 1, 'tee_helper: TEEC_InitializeContext: 0xffff0008')['state'], 'unknown')

    def test_not_read_while_held(self):
        self.assertEqual(self.tee(['123 python3 -m coordinator.server'], 0, 'x')['state'], 'busy')


class TaDoctorTests(ServicesTests):
    def test_doctor_fails_on_an_open_job(self):
        self.record()
        self.b['tee'].ta = {'state': 'active', 'detail': 'a job is open'}
        ta = [c for c in S.doctor_checks(self.site, self.b, []) if c.name == 'TA job state'][0]
        self.assertFalse(ta.ok)
        self.b['tee'].ta = {'state': 'idle', 'detail': 'closed'}
        ta = [c for c in S.doctor_checks(self.site, self.b, []) if c.name == 'TA job state'][0]
        self.assertTrue(ta.ok)


if __name__ == '__main__':
    unittest.main()

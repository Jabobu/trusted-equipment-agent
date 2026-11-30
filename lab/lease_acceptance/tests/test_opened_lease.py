"""Host tests for the opened-lease steps (E2): provider API posts, coordinator
configuration, payout rule, release projection custody, planned-step routing."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lab.lease_acceptance.boundaries.coordinator import Coordinator
from lab.lease_acceptance.model import RunContext, StepFailed
from lab.lease_acceptance.runner import artifact
from lab.lease_acceptance.scenarios import load
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.steps import lease, session, settlement


def ctx_with(tmp, outputs, boundaries=None, site=None, name='run-1'):
    run_dir = Path(tmp) / name
    run_dir.mkdir(exist_ok=True)
    return RunContext(site=site, params={}, outputs=outputs, run_dir=run_dir, step_dir=run_dir,
                      boundaries=boundaries or {}, dry_run=False)


class FakeProvider:
    def __init__(self, fail=False):
        self.fail = fail
        self.posted = []

    def post(self, message):
        if self.fail:
            raise OSError('connection reset')
        self.posted.append(message)
        return '7'


class PostMessageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.msg = Path(self.tmp.name) / 'm.json'
        self.msg.write_text(json.dumps({'message_type': 'InitDepositNotice', 'from_role': 'client', 'run_id': 'run-1', 'deal_id': '11' * 32}))
        self.step = session.post_message('post', name='notice', message_type='InitDepositNotice', from_role='client')

    def tearDown(self):
        self.tmp.cleanup()

    def test_posts_once_and_records_the_id(self):
        box = FakeProvider()
        with patch('lab.lease_acceptance.steps.customer_runtime.call_customer_api', side_effect=lambda *a, **kw: {'request_id': box.post(json.loads(Path(kw['message_path']).read_text()))}):
            out = self.step.run(ctx_with(self.tmp.name, {'notice': artifact(self.msg)}, {}))
        self.assertEqual(out, {'post_request_id': '7'})
        self.assertEqual(len(box.posted), 1)

    def test_wrong_message_or_run_is_refused_before_posting(self):
        box = FakeProvider()
        with self.assertRaises(StepFailed) as e:
            self.step.run(ctx_with(self.tmp.name, {'notice': artifact(self.msg)}, {}, name='run-2'))
        self.assertFalse(e.exception.side_effect)
        self.assertEqual(box.posted, [])

    def test_failed_post_may_have_reached_the_provider(self):
        with patch('lab.lease_acceptance.steps.customer_runtime.call_customer_api', side_effect=StepFailed('connection reset', side_effect=True)):
            with self.assertRaises(StepFailed) as e:
                self.step.run(ctx_with(self.tmp.name, {'notice': artifact(self.msg)}, {}))
        self.assertTrue(e.exception.side_effect)


class CoordinatorConfigTests(unittest.TestCase):
    def test_runtime_paths_are_new_per_lease_and_inside_the_run_root(self):
        site = Site(Path('/x/s.json'), {
            'repository': '/repo', 'chain': {'node_url': 'http://n'},
            'jetson': {'release_dir': '/opt/r', 'run_dir': '/home/j/run', 'coordinator_tls_port': 9443, 'crs_dir': '/c',
                       'release_source_manifest_sha256': 'd' * 64, 'release_dependency_manifest_sha256': 'e' * 64,
                       'docker_socket': '/d.sock', 'coordinator': {'scene': '/s', 'tls_key': '/home/j/run/private/k',
                                                                   'policy': '/p', 'prc_manifest': '/m',
                                                                   'prc_manifest_sha256': 'a' * 64, 'policy_sha256': 'b' * 64, 'libteec': '/l',
                                                                   'image_id': 'sha256:' + '9' * 64, 'image_platform': 'linux/arm64'}},
            'tee': {'client_uid': 1000},
            'cell': {'coordinator_tls_cert': '/home/j/run/public/c.pem', 'account': {'alias': 'cell'}},
            'controller': {'policy_fingerprint': 'f'}, 'ros_link': {'jetson_dds_profile': '/dds', 'jetson_dds_profile_sha256': 'c' * 64, 'jetson_ipv4': '1.2.3.4',
                                                                   'ros_domain_id': 76}})
        c = Coordinator(site, None, None).config('run-1')
        d = '/home/j/run/lease-acceptance/run-1/coordinator/state'
        for key in ('prc_archive', 'pxe_queue'):
            self.assertTrue(c[key].startswith(d + '/'), key)
        self.assertEqual(c['state_dir'], d)
        self.assertEqual(c['wallet_workdir'], '/home/j/run/work/aztec_runtime_state')
        self.assertEqual(c['tmp_dir'], '/home/j/run/work/tmp')
        self.assertNotEqual(Coordinator(site, None, None).config('run-2')['prc_archive'], c['prc_archive'])
        self.assertEqual(Coordinator(site, None, None).config('run-2')['receipt_dir'], c['receipt_dir'])  # shared store

    def test_real_site_relay_socket_path_fits(self):
        from lab.lease_acceptance.boundaries import coordinator as C
        real_run_root = '/home/operator/lease-cell/runs/cell-run-000000000000000000000'  # same length as the lab's run root
        self.assertLessEqual(len(f'{real_run_root}/work/tmp') + C.RELAY_SOCKET_SUFFIX, C.MAX_SOCKET_PATH)
        self.assertGreater(len(f'{real_run_root}/lease-acceptance/zero_work_close_release-20261107T140623Z'
                               '/coordinator/tmp') + C.RELAY_SOCKET_SUFFIX, C.MAX_SOCKET_PATH)


class PayoutTests(unittest.TestCase):
    def run_payout(self, seq, cell, customer):
        out = {'escrow_amount': 1000, 'max_transitions': 100, 'settled_sequence': seq, 'balance_after_fund': 0,
               'balance_after_settlement': customer, 'cell_balance_after_settlement': cell}
        with tempfile.TemporaryDirectory() as tmp:
            return settlement.check_payout().run(ctx_with(tmp, out))

    def test_zero_work_refunds_everything(self):
        self.assertEqual(self.run_payout(0, 0, 1000), {'cell_payout': 0, 'customer_refund': 1000})

    def test_two_operations_pay_two_percent(self):
        self.assertEqual(self.run_payout(2, 20, 980), {'cell_payout': 20, 'customer_refund': 980})

    def test_wrong_split_fails(self):
        with self.assertRaises(StepFailed):
            self.run_payout(0, 1, 999)


class FieldTests(unittest.TestCase):
    def test_manifest_field_forms(self):
        from lab.lease_acceptance.steps.opening import _field
        from lab.lease_acceptance.steps.availability import _norm
        self.assertEqual(_field('0' * 62 + '10'), 16)
        self.assertEqual(_field('0x10'), 16)
        self.assertEqual(_field('10'), 10)
        self.assertEqual(_field(10), 10)
        self.assertEqual(_norm(10), '0' * 63 + 'a')


class RoutingTests(unittest.TestCase):
    def test_customer_and_observation_steps_are_implemented(self):
        self.assertTrue(all(lease.implemented(s) for s in load('zero_work_close_release').steps))
        normal = {s.id: s for s in load('normal_paid_lifecycle').steps}
        self.assertTrue(lease.implemented(normal['close_channel']))
        self.assertTrue(lease.implemented(normal['wait_release_recorded']))

    def test_session_follows_admission_and_release_is_observed(self):
        ids = [s.id for s in load('zero_work_close_release').steps]
        self.assertLess(ids.index('require_services'), ids.index('post_opening_request'))
        self.assertLess(ids.index('wait_lease_admitted'), ids.index('start_customer_session'))
        self.assertLess(ids.index('confirm_open'), ids.index('finish_customer_session'))
        self.assertLess(ids.index('finish_customer_session'), ids.index('close_channel'))
        self.assertLess(ids.index('wait_release_recorded'), ids.index('finalize_channel'))
        self.assertLess(ids.index('wait_provider_slot_clear'), ids.index('finalize_channel'))

    def test_no_scenario_restores_services_at_the_end(self):
        # the next lease's require_services restarts them when it dispatches or needs another mode
        from lab.lease_acceptance.scenarios import NAMES
        for name in NAMES:
            self.assertNotIn('restore_controller', {s.id for s in load(name).steps}, name)

    def test_opened_lease_window_leaves_room_for_the_open_preflight(self):
        self.assertGreaterEqual(load('zero_work_close_release').params['acceptance_window'], 42 + 10)


if __name__ == '__main__':
    unittest.main()


class ActorWorkdirTypeTests(unittest.TestCase):
    """The check gets the work directory in the type the act used: local Path for the customer, Jetson str for the cell."""
    def test_cell_and_customer_workdirs(self):
        from lab.lease_acceptance.steps import actor_step
        seen = {}
        for role in ('cell', 'customer'):
            step = actor_step(id='x', role=role, actor='a.ts', summary='s', args=lambda c, w: [], transactions=0,
                              collect=lambda ctx, wd, result, role=role: seen.setdefault(role, wd) and {})
            step.check(None, {'workdir': '/somewhere/x.1', 'result': {'sent': []}})
        self.assertIsInstance(seen['cell'], str)
        self.assertIsInstance(seen['customer'], Path)

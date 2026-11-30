"""Coordinator boundary: container discovery and the receipt path after S2.

The v8 launcher passes receipts, activations and the control socket in the
cell's shared directories (legacy ``<run_dir>/provider/``); the PRC archive in
the instance's ``state/`` is the only per-instance path in the container command.
"""
import shlex
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from lab.lease_acceptance import services as S
from lab.lease_acceptance.boundaries.coordinator import Coordinator, CoordinatorError
from lab.lease_acceptance.tests.test_services import make_site
from runtime.cell.coordinator.receipt_store import ReceiptStore

REPO = Path(__file__).resolve().parents[3]
JOB = 'AB' * 32


class Jetson:
    def __init__(self, lines):
        self.lines = lines

    def run(self, command, **kwargs):
        assert ' ps --no-trunc ' in command
        return SimpleNamespace(ok=True, stdout=''.join(l + '\n' for l in self.lines), stderr='')


def coordinator_line(cid, run, instance):
    """`docker ps` Command of a coordinator as the S2 launcher starts it."""
    d = f'{run}/lease-acceptance/{instance}/coordinator/state'
    argv = ['/opt/prc/bin/python', '-m', 'coordinator.server', '--host', '192.0.2.2', '--port', '9443',
            '--prc-archive', f'{d}/prc-archive', '--receipt-dir', f'{run}/provider/receipts',
            '--pxe-queue', f'{d}/pxe_queue.jsonl', '--control-socket', f'{run}/provider/control/control.sock',
            '--activation-dir', f'{run}/provider/activations',
            '--aztec-open-status-command', shlex.join(['bash', '/r/run_tsx_aztec_runtime.sh', '--wallet-lock',
                                                       f'{run}/work/aztec_runtime_state/.wallet.lock'])]
    return f'{cid} "{" ".join(argv)}"'


class CoordinatorBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.site = make_site(self.tmp.name)
        self.run_dir = self.site.require('jetson.run_dir')

    def boundary(self, *lines):
        return Coordinator(self.site, Jetson(lines), None)

    def test_running_s2_coordinator_is_found_by_its_archive(self):
        name = 'services/coordinator-20261112T164920Z'
        c = self.boundary('aaaa111 "node /r/native_actor_proxy.mjs /run/native-pxe -- node probe.mjs"',
                          coordinator_line('cccc333', self.run_dir, name))
        self.assertEqual(c.container(name), 'cccc333')

    def test_old_receipt_marker_is_absent_from_the_s2_command(self):
        name = 'services/coordinator-x'
        line = coordinator_line('cccc333', self.run_dir, name)
        self.assertNotIn(f'{Coordinator(self.site, None, None).directory(name)}/receipts', line)

    def test_other_instances_are_not_matched(self):
        c = self.boundary(coordinator_line('dddd444', self.run_dir, 'services/coordinator-20261112T164920Z1'),
                          coordinator_line('eeee555', self.run_dir, 'services/coordinator-older'))
        self.assertIsNone(c.container('services/coordinator-20261112T164920Z'))

    def test_archive_path_must_follow_the_flag(self):
        name = 'services/coordinator-x'
        archive = Coordinator(self.site, None, None).config(name)['prc_archive']
        c = self.boundary(f'ffff666 "/bin/sh -c ls {archive}"')
        self.assertIsNone(c.container(name))

    def test_two_containers_for_one_instance_are_refused(self):
        name = 'services/coordinator-x'
        c = self.boundary(coordinator_line('a1', self.run_dir, name), coordinator_line('b2', self.run_dir, name))
        with self.assertRaisesRegex(CoordinatorError, '2 containers'):
            c.container(name)

    def test_receipt_store_is_the_shared_provider_store(self):
        c = Coordinator(self.site, None, None)
        path = c.receipt_store('services/coordinator-x', '0x' + JOB)
        self.assertEqual(path, f'{self.run_dir}/provider/receipts/{JOB.lower()}.jsonl')
        self.assertEqual(path, c.receipt_store('services/coordinator-y', JOB))
        # Same file name rule as the coordinator's own store.
        self.assertEqual(Path(path).name, ReceiptStore(Path(self.tmp.name) / 'receipts').path_for(JOB).name)
        with self.assertRaises(CoordinatorError):
            c.receipt_store('services/coordinator-x', '0x1234')

    def test_receipt_dir_matches_the_launcher_and_the_manager(self):
        launcher = (REPO / 'runtime/cell/installer/jetson_package_coordinator.py').read_text()
        self.assertIn("receipts=owner_only_dir(rolepath('receipt_dir',exists=False),'receipt directory',create=True)", launcher)
        self.assertIn("'--receipt-dir',str(receipts)", launcher)
        self.assertIn("'--prc-archive',str(archive)", launcher)
        self.assertIn("'--control-socket',str(control_socket)", launcher)
        self.assertNotIn("(run,False)", launcher)   # the role/run root is never mounted
        c = Coordinator(self.site, None, None)
        cfg = c.config('services/coordinator-x')
        self.assertNotIn('provider_dir', cfg)
        self.assertEqual(cfg['receipt_dir'], c.receipt_dir())
        manager_site = make_site(self.tmp.name)
        manager_site.data.update({'chain': {'node_url': 'http://n'},
                                  'cell': {**manager_site.data['cell'], 'account': {'alias': 'cell', 'address': '0x' + 'a' * 64},
                                           'private_state': '/p', 'comms_private_key': '/k', 'comms_public_key': 'b' * 128},
                                  'provider': {'registry_address': '0x' + 'c' * 64, 'cell_commitment': 'd' * 64,
                                               'policy_file': '/policy', 'opening_manifest': '/m', 'registration_bundle': '/b',
                                               'package_lifetime_blocks': 100}})
        self.assertEqual(S.manager_config(manager_site)['receipt_store_dir'], c.receipt_dir())


if __name__ == '__main__':
    unittest.main()

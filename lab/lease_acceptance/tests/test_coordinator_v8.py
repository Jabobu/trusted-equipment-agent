"""v8 coordinator configuration and ROS discovery from the effective site (image, platform, role UID/GID)."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from lab.lease_acceptance.boundaries.coordinator import Coordinator, CoordinatorError
from lab.lease_acceptance.boundaries.ros_link import RosLink
from lab.lease_acceptance.site import Site, SiteError
from lab.lease_acceptance.tests.test_services import make_site
from lab.lease_acceptance.tests.test_site_layout import CELL, cell_ready_site

REPO = Path(__file__).resolve().parents[3]
IMAGE = 'sha256:' + '5' * 64


class Jetson:
    def __init__(self):
        self.commands = []

    def run(self, command, **kwargs):
        self.commands.append(command)
        return SimpleNamespace(ok=True, stdout='SERVICE_VISIBLE\n', stderr='')


def with_values(site, **values):
    for dotted, value in values.items():
        node = site.data
        *parents, last = dotted.split('.')
        for part in parents:
            node = node.setdefault(part, {})
        if value is None:
            node.pop(last, None)
        else:
            node[last] = value
    return site


class CoordinatorV8Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_config_carries_the_sites_image_platform_role_and_release_pins(self):
        site = with_values(make_site(self.tmp.name), **{'jetson.coordinator.image_id': IMAGE,
                                                        'jetson.coordinator.image_platform': 'linux/arm64',
                                                        'tee.client_uid': 1234, 'tee.client_gid': 2345})
        cfg = Coordinator(site, None, None).config('services/coordinator-x')
        self.assertEqual(cfg['schema_version'], 'lease_coordinator_config/v8')
        self.assertEqual((cfg['image_id'], cfg['image_platform'], cfg['client_uid'], cfg['client_gid']),
                         (IMAGE, 'linux/arm64', 1234, 2345))
        self.assertEqual((cfg['release_source_manifest_sha256'], cfg['release_dependency_manifest_sha256']),
                         ('d' * 64, 'e' * 64))

    def test_missing_or_malformed_selection_is_refused(self):
        for key, value in (('jetson.coordinator.image_id', None), ('jetson.coordinator.image_platform', None),
                           ('jetson.coordinator.image_id', 'sha256:xyz'),
                           ('jetson.coordinator.image_platform', 'arm64'),
                           ('jetson.release_source_manifest_sha256', None)):
            site = with_values(make_site(self.tmp.name), **{key: value})
            with self.assertRaises(SiteError, msg=key):
                Coordinator(site, None, None).config('x')
        site = with_values(make_site(self.tmp.name), **{'tee.client_uid': None})
        with self.assertRaisesRegex(CoordinatorError, 'role UID/GID'):
            Coordinator(site, None, None).config('x')
        site = with_values(make_site(self.tmp.name), **{'tee.client_uid': 0})
        with self.assertRaisesRegex(CoordinatorError, 'unprivileged'):
            Coordinator(site, None, None).config('x')

    def test_role_layout_uses_narrow_cell_directories(self):
        site = with_values(cell_ready_site(), **{'jetson.coordinator.image_id': IMAGE,
                                                 'jetson.coordinator.image_platform': 'linux/arm64',
                                                 'jetson.coordinator.libteec': '/usr/lib/libteec.so.2.0.0',
                                                 'jetson.coordinator.prc_manifest_sha256': 'a' * 64,
                                                 'ros_link.jetson_dds_profile_sha256': 'c' * 64, 'ros_link.ros_domain_id': 7})
        c = Coordinator(site, None, None)
        cfg = c.config('services/coordinator-x')
        self.assertEqual(cfg['role_root'], CELL)
        self.assertEqual(c.directory('services/coordinator-x'), f'{CELL}/data/coordinator/instances/services/coordinator-x')
        self.assertEqual((cfg['work_root'], cfg['receipt_dir'], cfg['control_socket']),
                         (f'{CELL}/data/aztec', f'{CELL}/data/coordinator/receipts',
                          f'{CELL}/data/coordinator/control/control.sock'))
        self.assertEqual(cfg['tls_key'], f'{CELL}/keys/tls-key.pem')
        self.assertEqual((cfg['client_uid'], cfg['client_gid']), (1001, 1001))
        self.assertTrue(cfg['prc_archive'].startswith(c.state_dir('services/coordinator-x') + '/'))


class RosDiscoveryTests(unittest.TestCase):
    def link(self, **values):
        with tempfile.TemporaryDirectory() as tmp:
            site = with_values(make_site(tmp), **{'ros_link.workstation_interface': 'eth9',
                                                  'ros_link.workstation_ipv4': '1.2.3.5', 'ros_link.jetson_interface': 'eth0',
                                                  'jetson.coordinator.image_id': IMAGE, **values})
        jetson = Jetson()
        return RosLink(site, None, jetson), jetson

    def test_discovery_uses_the_sites_image_platform_and_role(self):
        link, jetson = self.link(**{'tee.client_uid': 1234, 'tee.client_gid': 2345,
                                    'jetson.coordinator.image_platform': 'linux/arm64/v8'})
        self.assertEqual(link.service_visible()[0], True)
        cmd = jetson.commands[0]
        self.assertIn('--user 1234:2345', cmd)
        self.assertNotIn('1000:1000', cmd)
        self.assertIn('--platform linux/arm64/v8', cmd)
        self.assertIn(f"{IMAGE} -c", cmd)
        self.assertIn(f"= '{IMAGE} linux/arm64'", cmd)          # checked with docker image inspect first
        self.assertIn('src=/dds,dst=/dds,readonly', cmd)        # only the profile file

    def test_discovery_refuses_a_missing_or_malformed_selection(self):
        for values in ({'jetson.coordinator.image_id': None}, {'jetson.coordinator.image_platform': None},
                       {'tee.client_uid': None}, {'jetson.coordinator.image_id': 'd777'}):
            link, jetson = self.link(**values)
            with self.assertRaises(SiteError):
                link.service_visible()
            self.assertEqual(jetson.commands, [])

    def test_no_source_scraping_or_literal_role(self):
        text = (REPO / 'lab/lease_acceptance/boundaries/ros_link.py').read_text()
        self.assertNotIn('jetson_package_coordinator', text)
        self.assertNotIn('re.search', text)
        self.assertNotIn('1000:1000', text)


if __name__ == '__main__':
    unittest.main()

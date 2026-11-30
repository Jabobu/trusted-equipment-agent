"""Explicit deployment network and DDS whitelist checks; no network traffic."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from .network import _inspect_interface, physical_network


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='prc-network-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        template = Path(__file__).resolve().parents[2] / 'integration/prc/fastdds.jetson.xml'
        self.profile = self.root / 'profile.xml'
        tree = ET.fromstring(template.read_bytes())
        address = tree.find('.//{http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles}interfaceWhiteList/'
                            '{http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles}address')
        address.text = '192.0.2.7'
        self.profile.write_bytes(ET.tostring(tree, encoding='utf-8'))
        self.settings = {'interface': 'eth9', 'mac': '02:00:00:00:00:09', 'ipv4': '192.0.2.7'}
        self.pins = {'runtime': {'physical_ethernet': {'jetson': self.settings},
                                'dds_profile_sha256': {'jetson': hashlib.sha256(self.profile.read_bytes()).hexdigest()}}}
        self.manifest = self.root / 'manifest.json'

    def write_manifest(self):
        self.manifest.write_text(json.dumps(self.pins))

    def test_only_explicit_matching_physical_interface_and_profile_pass(self):
        self.write_manifest()
        with patch('runtime.prc.network._inspect_interface', return_value=('02:00:00:00:00:09', '192.0.2.7')):
            self.assertEqual(physical_network(self.manifest, 'jetson', self.profile), self.settings)
        with patch('runtime.prc.network._inspect_interface', return_value=('02:00:00:00:00:08', '192.0.2.7')):
            with self.assertRaisesRegex(ValueError, 'identity or IPv4'):
                physical_network(self.manifest, 'jetson', self.profile)
        with patch('runtime.prc.network._inspect_interface', return_value=('02:00:00:00:00:09', '192.0.2.8')):
            with self.assertRaisesRegex(ValueError, 'identity or IPv4'):
                physical_network(self.manifest, 'jetson', self.profile)

    def test_missing_config_or_wrong_whitelist_fails_closed(self):
        self.settings['interface'] = None; self.write_manifest()
        with self.assertRaisesRegex(ValueError, 'Invalid physical Ethernet'):
            physical_network(self.manifest, 'jetson', self.profile)
        self.settings['interface'] = 'eth9'
        changed = self.profile.read_bytes().replace(b'192.0.2.7', b'192.0.2.8')
        self.profile.write_bytes(changed)
        self.pins['runtime']['dds_profile_sha256']['jetson'] = hashlib.sha256(changed).hexdigest()
        self.write_manifest()
        with self.assertRaisesRegex(ValueError, 'whitelist exactly'):
            physical_network(self.manifest, 'jetson', self.profile)

    def test_usb_device_is_rejected_before_binding(self):
        sysroot = self.root / 'net'; interface = sysroot / 'eth9'
        interface.mkdir(parents=True)
        usb = self.root / 'devices/usb1/1-1'; usb.mkdir(parents=True)
        (interface / 'device').symlink_to(usb, target_is_directory=True)
        actual_path = Path
        with patch('runtime.prc.network.Path', side_effect=lambda p: sysroot if str(p) == '/sys/class/net' else actual_path(p)):
            with self.assertRaisesRegex(ValueError, 'USB interfaces'):
                _inspect_interface('eth9')


if __name__ == '__main__':
    unittest.main()

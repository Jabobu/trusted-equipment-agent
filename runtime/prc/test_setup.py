"""Preflight pin mismatches must stop before any Docker/physics launch."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from .common import MANIFEST


class SetupTests(unittest.TestCase):
    def test_public_private_and_profile_mismatches_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix='prc-setup-test-') as temporary:
            directory = Path(temporary)
            keys = directory / 'keys'
            keys.mkdir()
            pins = json.loads(Path(os.environ.get('PRC_TEST_MANIFEST') or MANIFEST).read_bytes())
            source = os.environ['PRC_SCENE_DIR']
            for name in ('original', 'other', 'authority'):
                subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt',
                    'ec_paramgen_curve:P-256', '-out', str(directory / (name + '.pem'))],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            public = subprocess.check_output(['openssl', 'pkey', '-in', str(directory / 'original.pem'),
                                               '-pubout', '-outform', 'DER'])
            authority = subprocess.check_output(['openssl', 'pkey', '-in', str(directory / 'authority.pem'),
                                                  '-pubout', '-outform', 'DER'])
            pins['integration_trusted_setup']['controller_evidence_public_der_sha256'] = hashlib.sha256(public).hexdigest()
            pins['integration_trusted_setup']['ta_command_public_der_sha256'] = hashlib.sha256(authority).hexdigest()
            manifest = directory / 'manifest.json'
            manifest.write_text(json.dumps(pins))
            profile = directory / 'profile.xml'
            original_profile = (MANIFEST.parent / 'fastdds.workstation.xml').read_bytes()
            command = [sys.executable, '-B', '-m', 'runtime.prc.setup', '--scene', source,
                       '--keys', str(keys), '--profile', str(profile), '--manifest', str(manifest)]
            for case in ('valid_v3', 'historical_v2', 'unsupported_binding', 'authority', 'profile', 'private', 'unconfigured'):
                with self.subTest(case=case):
                    pins['binding_contract']['selected_version'] = {'historical_v2': 2, 'unsupported_binding': 4}.get(case, 3)
                    pins['integration_trusted_setup']['ta_command_public_der_sha256'] = (
                        None if case == 'unconfigured' else hashlib.sha256(authority).hexdigest())
                    manifest.write_text(json.dumps(pins))
                    (keys / 'authority.der').write_bytes(authority if case != 'authority' else public)
                    (keys / 'evidence.der').write_bytes(public)
                    shutil.copyfile(directory / ('other.pem' if case == 'private' else 'original.pem'), keys / 'evidence.pem')
                    (keys / 'evidence.pem').chmod(0o600)
                    profile.write_bytes(original_profile + (b'\n' if case == 'profile' else b''))
                    result = subprocess.run(command, capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, case.startswith('valid_'), result.stderr)
                    self.assertEqual('PINNED_CONTROLLER_SETUP_OK' in result.stdout, case.startswith('valid_'))
                    if case == 'unconfigured':
                        self.assertIn('Trusted public identity pin not configured', result.stderr)
                    if case in ('historical_v2', 'unsupported_binding'):
                        self.assertIn('Explicit v3 binding selection is required', result.stderr)


if __name__ == '__main__':
    unittest.main()

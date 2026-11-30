"""Offline v3 policy generation from the pinned public scene."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[2]
SCENE = os.environ.get('PRC_SCENE_DIR')

@unittest.skipUnless(SCENE, 'PRC_SCENE_DIR must identify the separately pinned published scene')
class LeasePolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='prc-v3-profile-')
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        for n, name in ((71, 'evidence'), (72, 'command')):
            public = ec.derive_private_key(n, ec.SECP256R1()).public_key()
            (self.dir / (name + '.der')).write_bytes(public.public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))

    def generate(self, output, command='command', manifest=None):
        return subprocess.run([sys.executable, '-B', '-m', 'runtime.prc.lease_policy', '--scene', SCENE,
            '--controller-public-der', str(self.dir / 'evidence.der'), '--command-public-der',
            str(self.dir / (command + '.der')), '--output', str(self.dir / output),
            '--manifest', str(manifest or ROOT / 'integration/prc/dependencies.json')], cwd=ROOT,
            capture_output=True, text=True)

    def test_published_scene_projection_and_two_distinct_pins(self):
        result = self.generate('out')
        self.assertEqual(result.returncode, 0, result.stderr)
        header = (self.dir / 'out/prc_policy.h').read_text()
        provenance = json.loads((self.dir / 'out/release-provenance.json').read_text())
        vector = json.loads((ROOT / 'integration/prc-lease-scope/scene-v3-vector.json').read_text())
        digest = bytes.fromhex(vector['static_binding_sha256'])
        self.assertIn(','.join('0x%02x' % x for x in digest), header)
        self.assertIn('#define PRC_POLICY_BINDING_VERSION 3', header)
        self.assertIn('PRC_POLICY_COMMAND_XY', header)
        self.assertEqual(provenance['binding_version'], 3)
        self.assertEqual(provenance['scene_commit'], 'def2dfcffed402d544969be35442a4e795e08523')
        policy = json.loads((self.dir / 'out/policy.json').read_text())
        self.assertEqual(hashlib.sha256(bytes.fromhex(policy['descriptor_cbor_hex'])).hexdigest(),
                         policy['policy_fingerprint_sha256'])

    def test_reader_rejects_untrusted_keys_and_modified_descriptor(self):
        result = self.generate('reviewed')
        self.assertEqual(result.returncode, 0, result.stderr)
        # A fresh process lets the source pin verifier control all scene imports.
        script = r"""
import hashlib, json, sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from runtime.prc.common import pinned_scene, modules
from runtime.cell.coordinator.prc_lease import require_lease_policy
scene_path, policy_path = sys.argv[1:]
pinned_scene(scene_path)
p, _, fixture, scene, _, _ = modules()
path = Path(policy_path)
document = json.loads(path.read_text())
raw = bytes.fromhex(document['descriptor_cbor_hex'])
descriptor = p.strict_decode(raw, 262144)
sha = lambda value: hashlib.sha256(value).hexdigest()
pins = {'controller_evidence_public_der_sha256': sha(descriptor['controller_evidence_public_der']),
        'ta_command_public_der_sha256': sha(descriptor['ta_command_public_der'])}
fingerprint = sha(raw)
require_lease_policy(path, p, fixture, scene, fingerprint, pins)
def rejected(value, expected, candidate_pins):
    try: require_lease_policy(value, p, fixture, scene, expected, candidate_pins)
    except (ValueError, TypeError): return
    raise AssertionError('untrusted profile was accepted')
rejected(path, '00' * 32, pins)
rejected(path, fingerprint, dict(pins, ta_command_public_der_sha256='00' * 32))
def encode(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
for candidate in (descriptor['controller_evidence_public_der'],
    encode(ec.generate_private_key(ec.SECP384R1()).public_key()),
    encode(rsa.generate_private_key(public_exponent=65537,key_size=2048).public_key()),
    descriptor['ta_command_public_der'] + b'\0'):
    changed = dict(descriptor, ta_command_public_der=candidate, ta_command_key_id=hashlib.sha256(candidate).digest())
    candidate_raw = p.encode(changed)
    altered = path.with_name('altered.json')
    altered.write_text(json.dumps({'descriptor_cbor_hex':candidate_raw.hex(), 'policy_fingerprint_sha256':sha(candidate_raw)}))
    rejected(altered, sha(candidate_raw), dict(pins, ta_command_public_der_sha256=sha(candidate)))
changed = dict(descriptor, ta_uuid='untrusted')
changed_raw = p.encode(changed)
altered.write_text(json.dumps({'descriptor_cbor_hex':changed_raw.hex(), 'policy_fingerprint_sha256':sha(changed_raw)}))
rejected(altered, sha(changed_raw), pins)
"""
        checked = subprocess.run([sys.executable, '-B', '-c', script, SCENE,
                                  str(self.dir / 'reviewed/policy.json')], cwd=ROOT,
                                 capture_output=True, text=True)
        self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_reject_reused_key_and_unselected_v3(self):
        result = self.generate('same', command='evidence')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.dir / 'same').exists())
        manifest = json.loads((ROOT / 'integration/prc/dependencies.json').read_text())
        manifest['binding_contract']['selected_version'] = 2
        path = self.dir / 'v2-manifest.json'; path.write_text(json.dumps(manifest))
        result = self.generate('v2', manifest=path)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.dir / 'v2').exists())

if __name__ == '__main__': unittest.main()

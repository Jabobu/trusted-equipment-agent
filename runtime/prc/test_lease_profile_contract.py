"""The v3 lease profile follows the scene's security inputs, not its cosmetics."""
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

from .common import MANIFEST

ROOT = Path(__file__).resolve().parents[2]
SCENE = os.environ.get('PRC_SCENE_DIR')


def der(number):
    return ec.derive_private_key(number, ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


@unittest.skipUnless(SCENE, 'PRC_SCENE_DIR must identify the separately pinned published scene')
class LeaseProfileContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='prc-lease-contract-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = Path(SCENE)
        self.trusted = json.loads(Path(os.environ.get('PRC_TEST_MANIFEST') or MANIFEST).read_bytes())
        (self.root / 'evidence.der').write_bytes(der(71))
        (self.root / 'command.der').write_bytes(der(72))

    def checkout(self, name):
        target = self.root / name
        subprocess.run(['git', 'clone', '--quiet', '--shared', str(self.source), str(target)], check=True)
        return target

    def approve(self, scene, name):
        pin = json.loads(json.dumps(self.trusted))
        pin['controller_dependency']['commit'] = subprocess.check_output(
            ['git', '-C', str(scene), 'rev-parse', 'HEAD'], text=True).strip()
        pin['controller_dependency']['git_tree'] = subprocess.check_output(
            ['git', '-C', str(scene), 'rev-parse', 'HEAD^{tree}'], text=True).strip()
        checks = pin['controller_dependency']['sha256']
        for relative in list(checks):
            if relative.startswith('ros2/prc_interfaces/') and not (scene / relative).exists():
                del checks[relative]
                continue
            checks[relative] = hashlib.sha256((scene / relative).read_bytes()).hexdigest()
        manifest = self.root / (name + '.json')
        manifest.write_text(json.dumps(pin))
        return manifest

    def commit(self, scene):
        subprocess.run(['git', '-C', str(scene), 'add', '.'], check=True)
        subprocess.run(['git', '-C', str(scene), '-c', 'user.name=PRC test',
                        '-c', 'user.email=prc-test@invalid', 'commit', '-qm', 'test release'], check=True)

    def generate(self, scene, manifest, name, evidence=None):
        output = self.root / name
        result = subprocess.run([sys.executable, '-B', '-m', 'runtime.prc.lease_policy',
            '--scene', str(scene), '--manifest', str(manifest),
            '--controller-public-der', str(evidence or self.root / 'evidence.der'),
            '--command-public-der', str(self.root / 'command.der'), '--output', str(output)],
            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return output, json.loads((output / 'policy.json').read_bytes())['policy_fingerprint_sha256']

    def check_old_profile_rejected(self, scene, manifest, old_profile, old_fingerprint):
        # The coordinator's reader rebuilds the profile from the changed scene.
        program = ('import hashlib, sys\n'
                   'from runtime.prc.common import pinned_scene, modules\n'
                   'from runtime.cell.coordinator.prc_lease import require_lease_policy\n'
                   'scene, manifest, policy, fingerprint, evidence, command = sys.argv[1:]\n'
                   'pinned_scene(scene, manifest)\n'
                   'p, _, fixture, scene_module, _, _ = modules()\n'
                   'pins = {"controller_evidence_public_der_sha256": hashlib.sha256(open(evidence, "rb").read()).hexdigest(),\n'
                   '        "ta_command_public_der_sha256": hashlib.sha256(open(command, "rb").read()).hexdigest()}\n'
                   'require_lease_policy(policy, p, fixture, scene_module, fingerprint, pins)\n')
        result = subprocess.run([sys.executable, '-B', '-c', program, str(scene), str(manifest), str(old_profile),
                                 old_fingerprint, str(self.root / 'evidence.der'), str(self.root / 'command.der')],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Lease descriptor differs from trusted scene reconstruction', result.stderr)

    def test_docs_history_and_public_name_changes_preserve_the_profile(self):
        base = self.checkout('base')
        _, first = self.generate(base, self.approve(base, 'base-manifest'), 'profile-base')
        changed = self.checkout('cosmetic')
        (changed / 'docs/prc-release-note.md').write_text('A new public release note.\n')
        (changed / 'ros2/prc_interfaces').rename(changed / 'ros2/display_interfaces')
        self.commit(changed)
        changed_manifest = self.approve(changed, 'cosmetic-manifest')
        _, second = self.generate(changed, changed_manifest, 'profile-cosmetic')
        self.assertNotEqual(json.loads((self.root / 'base-manifest.json').read_bytes())['controller_dependency']['commit'],
                            json.loads(changed_manifest.read_bytes())['controller_dependency']['commit'])
        self.assertEqual(first, second)

    def test_security_input_and_exact_command_changes_invalidate_the_old_profile(self):
        base = self.checkout('base')
        base_manifest = self.approve(base, 'base-manifest')
        original, old_hash = self.generate(base, base_manifest, 'profile-base')
        for kind in ('assessment', 'trajectory', 'limits', 'model'):
            with self.subTest(kind=kind):
                changed = self.checkout(kind)
                if kind in ('assessment', 'trajectory'):
                    relative = ('scenes/manipulation/evidence_policy.json' if kind == 'assessment'
                                else 'scenes/manipulation/trajectories.json')
                    path = changed / relative
                    value = json.loads(path.read_bytes())
                    if kind == 'assessment': value['motion']['tracking_tolerance'][0] += 1
                    else: value['operations'][0]['phases'][0]['target'][0] += 1
                    path.write_text(json.dumps(value, indent=2) + '\n')
                elif kind == 'limits':
                    path = changed / 'protected_robot_controller/limits.py'
                    before = path.read_text()
                    after = before.replace('VELOCITY = (500_000,)', 'VELOCITY = (499_999,)')
                    self.assertNotEqual(before, after)
                    path.write_text(after)
                else:
                    path = changed / 'artifacts/model_manifest.json'
                    old_model = hashlib.sha256(path.read_bytes()).hexdigest()
                    path.write_bytes(path.read_bytes() + b'\n')
                    new_model = hashlib.sha256(path.read_bytes()).hexdigest()
                    for relative in ('scenes/manipulation/profile.json',
                                     'protected_robot_controller/limits.py'):
                        source = changed / relative
                        before = source.read_text()
                        after = before.replace(old_model, new_model)
                        self.assertNotEqual(before, after)
                        source.write_text(after)
                self.commit(changed)
                manifest = self.approve(changed, kind + '-manifest')
                _, new_hash = self.generate(changed, manifest, 'profile-' + kind)
                self.assertNotEqual(old_hash, new_hash)
                self.check_old_profile_rejected(changed, manifest, original / 'policy.json', old_hash)
        other = self.root / 'other.der'
        other.write_bytes(der(73))
        _, key_hash = self.generate(base, base_manifest, 'profile-other-key', other)
        self.assertNotEqual(old_hash, key_hash)

    def test_unapproved_self_consistent_release_cannot_replace_trusted_pin(self):
        base = self.checkout('unapproved')
        (base / 'docs/unapproved.md').write_text('unapproved\n')
        self.commit(base)
        self.approve(base, 'attacker-manifest')  # Deliberately not the trusted manifest.
        trusted = os.environ.get('PRC_TEST_MANIFEST') or str(MANIFEST)
        script = ('from runtime.prc.common import pinned_scene\n'
                  f'pinned_scene({str(base)!r},{trusted!r})\n')
        result = subprocess.run([sys.executable, '-B', '-c', script], cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('not the pinned commit', result.stderr)


if __name__ == '__main__':
    unittest.main()

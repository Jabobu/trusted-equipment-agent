"""Commissioned deployment manifest: generation from public inputs and the consumer check."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import deployment_manifest as D
from .common import trusted_identity_pins
from .network import _check_profile, physical_network

ROOT = Path(__file__).resolve().parents[2]
TA_UUID = '877663a7-e7d8-4e3d-82f9-0c1b078f3075'


def der(n):
    return ec.derive_private_key(n, ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def descriptor(evidence, authority, ta_uuid=TA_UUID):
    """A small canonical CBOR map with the three fields the checker binds by role."""
    return (b'\xa3' + D._cbor_field('controller_evidence_public_der', evidence)
            + D._cbor_field('ta_command_public_der', authority) + D._cbor_field('ta_uuid', ta_uuid))


def policy_bytes(raw):
    return D.json_bytes({'descriptor_cbor_hex': raw.hex(), 'policy_fingerprint_sha256': hashlib.sha256(raw).hexdigest()})


RUNTIME = {
    'isaac_version': ['6.0.0', 'rc.59', '6', '0', '0', 'rc', '59', 'release.1.test'],
    'protocol_runtime': {'cbor2_module': '/opt/test/prc-dependencies/cbor2/__init__.py',
                         'packages_at_import': {'cbor2': '6.1.5', 'cryptography': '46.0.7', 'pycose': '1.1.0'},
                         'protocol_modified': False, 'strict_decode_probe': 'OK'},
    'python': '3.12.13',
    'runtime_identity': {'identity_source': 'local_process', 'image_id': None, 'kind': 'native',
                         'python_executable': '/opt/test/isaac-6.0.0/kit/python/bin/python3', 'schema_version': 1},
    'runtime_image': None}


class Fixture:
    """Synthetic public inputs written under a fresh directory."""

    def __init__(self, root: Path):
        self.root = root
        self.authority, self.evidence = der(72), der(71)
        self.write('authority.der', self.authority)
        self.write('evidence.der', self.evidence)
        self.write('policy.json', policy_bytes(descriptor(self.evidence, self.authority)))
        for role in ('workstation', 'jetson'):
            self.write(f'fastdds.{role}.xml', (ROOT / f'integration/prc/fastdds.{role}.xml').read_bytes())
        self.write('runtime.json', D.json_bytes(RUNTIME))
        values = json.loads((ROOT / 'integration/prc/commissioning.example.json').read_bytes())
        values['jetson_coordinator_image_id'] = 'sha256:' + 'ab' * 32
        values['ta_binary_sha256'] = '11' * 32
        values['receipt_issuer_certification'] = {
            'certificate_sha256': '22' * 32, 'measurement_policy_sha256': '33' * 32,
            'preserved_receipt_xy_sha256': '44' * 32}
        self.values = values
        self.write_values()

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def write_values(self, **changes):
        self.write('commissioning.json', json.dumps({**self.values, **changes}, indent=2).encode())

    def common(self):
        return {'authority_der': self.root / 'authority.der', 'evidence_der': self.root / 'evidence.der',
                'policy': self.root / 'policy.json',
                'workstation_dds_profile': self.root / 'fastdds.workstation.xml',
                'jetson_dds_profile': self.root / 'fastdds.jetson.xml'}

    def generate(self, output='out.json', source=ROOT / 'integration/prc/dependencies.json'):
        return D.generate(source_manifest=source, runtime_json=self.root / 'runtime.json',
                          commissioning=self.root / 'commissioning.json', output=self.root / output, **self.common())

    def verify(self, manifest='out.json', runtime=True, **kw):
        return D.verify_deployment_manifest(self.root / manifest, runtime_json=self.root / 'runtime.json' if runtime else None,
                                            **self.common(), **kw)

    def cli(self, *argv):
        return subprocess.run([sys.executable, '-B', '-m', 'runtime.prc.deployment_manifest', *map(str, argv)],
                              cwd=ROOT, capture_output=True, text=True,
                              env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})

    def check_args(self, manifest='out.json', runtime=True):
        c = self.common()
        args = ['--check', self.root / manifest, '--authority-der', c['authority_der'], '--evidence-der', c['evidence_der'],
                '--policy', c['policy'], '--workstation-dds-profile', c['workstation_dds_profile'],
                '--jetson-dds-profile', c['jetson_dds_profile']]
        return args + (['--runtime-json', self.root / 'runtime.json'] if runtime else [])


class DeploymentManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='prc-deployment-manifest-')
        self.addCleanup(self.tmp.cleanup)
        self.f = Fixture(Path(self.tmp.name))

    def refused(self, pattern, fn=None):
        with self.assertRaisesRegex(D.ManifestError, pattern):
            (fn or self.f.generate)()
        self.assertFalse((self.f.root / 'out.json').exists())

    def test_golden_generation_passes_the_runtime_consumers(self):
        sha = self.f.generate()
        out = self.f.root / 'out.json'
        raw = out.read_bytes()
        self.assertEqual(sha, hashlib.sha256(raw).hexdigest())
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o644)
        doc = json.loads(raw)
        self.assertEqual(raw, D.json_bytes(doc))
        # Lab-only history never appears; provenance records every input.
        self.assertFalse([k for k in doc if k.startswith(('historical_', 'stage_'))])
        self.assertEqual(set(doc['deployment_provenance']), D.PROVENANCE_KEYS)
        self.assertEqual(doc['deployment_provenance']['source_manifest_sha256'],
                         hashlib.sha256((ROOT / 'integration/prc/dependencies.json').read_bytes()).hexdigest())
        self.assertEqual(doc['controller_dependency'],
                         json.loads((ROOT / 'integration/prc/dependencies.json').read_bytes())['controller_dependency'])
        self.assertEqual(trusted_identity_pins(out), {
            'ta_command_public_der_sha256': hashlib.sha256(self.f.authority).hexdigest(),
            'controller_evidence_public_der_sha256': hashlib.sha256(self.f.evidence).hexdigest()})
        trusted = doc['integration_trusted_setup']
        self.assertIs(trusted['commissioned'], True)
        self.assertEqual(trusted['ta_binary_sha256'], '11' * 32)
        self.assertEqual(trusted['policy_fingerprint_sha256'],
                         json.loads((self.f.root / 'policy.json').read_bytes())['policy_fingerprint_sha256'])
        runtime = doc['runtime']
        self.assertEqual(runtime['native_runtime_identity'], RUNTIME['runtime_identity'])
        self.assertEqual(runtime['normal_world_images']['jetson'], 'sha256:' + 'ab' * 32)
        for role, ip in (('workstation', '192.0.2.1'), ('jetson', '192.0.2.2')):
            profile = self.f.root / f'fastdds.{role}.xml'
            _check_profile(profile.read_bytes(), runtime['physical_ethernet'][role]['ipv4'])
            settings = runtime['physical_ethernet'][role]
            with patch('runtime.prc.network._inspect_interface', return_value=(settings['mac'], ip)):
                self.assertEqual(physical_network(out, role, profile), settings)
        result = self.f.verify()
        self.assertEqual(result['sha256'], sha)
        self.assertEqual(self.f.verify(runtime=False, expected_sha256=sha)['sha256'], sha)
        # Deterministic: the same inputs give the same bytes.
        self.f.generate('again.json')
        self.assertEqual((self.f.root / 'again.json').read_bytes(), raw)

    def test_cli_generate_and_check(self):
        c = self.f.common()
        result = self.f.cli('generate', '--authority-der', c['authority_der'], '--evidence-der', c['evidence_der'],
                            '--policy', c['policy'], '--workstation-dds-profile', c['workstation_dds_profile'],
                            '--jetson-dds-profile', c['jetson_dds_profile'], '--runtime-json', self.f.root / 'runtime.json',
                            '--commissioning', self.f.root / 'commissioning.json', '--output', self.f.root / 'out.json')
        self.assertEqual(result.returncode, 0, result.stderr)
        sha = hashlib.sha256((self.f.root / 'out.json').read_bytes()).hexdigest()
        self.assertEqual(result.stdout.strip(), sha)
        check = self.f.cli(*self.f.check_args())
        self.assertEqual((check.returncode, check.stdout.strip()), (0, 'PRC_DEPLOYMENT_MANIFEST_OK ' + sha), check.stderr)
        self.assertEqual(self.f.cli(*self.f.check_args(runtime=False)).returncode, 0)

    def test_check_detects_a_one_byte_change(self):
        self.f.generate()
        out = self.f.root / 'out.json'
        raw = bytearray(out.read_bytes())
        # A different digit inside the TA command key pin, and separately in a prose field.
        regenerate = ['--source-manifest', ROOT / 'integration/prc/dependencies.json',
                      '--commissioning', self.f.root / 'commissioning.json']
        self.assertEqual(self.f.cli(*self.f.check_args(), *regenerate).returncode, 0)
        pin = raw.index(hashlib.sha256(self.f.authority).hexdigest().encode())
        prose = raw.index(b'Positive leased work')
        for offset, structural in ((pin, True), (prose, False)):
            tampered = bytearray(raw)
            tampered[offset] = ord('0') if tampered[offset] != ord('0') else ord('1')
            self.f.write('tampered.json', bytes(tampered))
            result = self.f.cli(*self.f.check_args('tampered.json'))
            self.assertEqual(result.returncode != 0, structural, result.stderr)
            for extra, message in ((['--expected-sha256', hashlib.sha256(raw).hexdigest()], 'differs from the pin'),
                                   (regenerate, 'differs from its regeneration' if not structural else 'ERROR')):
                check = self.f.cli(*self.f.check_args('tampered.json'), *extra)
                self.assertNotEqual(check.returncode, 0)
                self.assertNotIn('PRC_DEPLOYMENT_MANIFEST_OK', check.stdout)
                self.assertIn(message, check.stderr)
        # A changed input (DDS profile, runtime JSON) is detected too.
        profile = self.f.root / 'fastdds.jetson.xml'
        original = profile.read_bytes()
        profile.write_bytes(original.replace(b'</profiles>', b'</profiles>\n'))
        self.assertIn('jetson DDS profile differs', self.f.cli(*self.f.check_args()).stderr)
        profile.write_bytes(original)
        runtime = dict(RUNTIME, python='3.12.14')
        self.f.write('runtime.json', D.json_bytes(runtime))
        self.assertIn('different runtime JSON', self.f.cli(*self.f.check_args()).stderr)
        runtime = dict(RUNTIME, runtime_identity={**RUNTIME['runtime_identity'], 'python_executable': '/elsewhere'})
        self.f.write('runtime.json', D.json_bytes(runtime))
        self.assertIn('native_runtime_identity differs', self.f.cli(*self.f.check_args()).stderr)

    def test_unedited_example_is_refused(self):
        values = json.loads((ROOT / 'integration/prc/commissioning.example.json').read_bytes())
        self.f.write('commissioning.json', json.dumps(values).encode())
        self.refused('placeholder')

    def test_refuses_an_already_commissioned_source(self):
        self.f.generate('commissioned.json')
        self.refused('already commissioned|unexpected or missing',
                     lambda: self.f.generate(source=self.f.root / 'commissioned.json'))
        source = json.loads((ROOT / 'integration/prc/dependencies.json').read_bytes())
        source['integration_trusted_setup']['ta_command_public_der_sha256'] = 'aa' * 32
        self.f.write('pinned-source.json', json.dumps(source).encode())
        self.refused('already carries identity pins', lambda: self.f.generate(source=self.f.root / 'pinned-source.json'))
        source = json.loads((ROOT / 'integration/prc/dependencies.json').read_bytes())
        source['historical_evidence'] = {'candidate_base': 'x'}
        self.f.write('lab-source.json', json.dumps(source).encode())
        self.refused('uncommissioned template', lambda: self.f.generate(source=self.f.root / 'lab-source.json'))
        source = json.loads((ROOT / 'integration/prc/dependencies.json').read_bytes())
        source['sources']['package1'] = {'branch': 'lab'}
        self.f.write('lab-sources.json', json.dumps(source).encode())
        self.refused('non-public source', lambda: self.f.generate(source=self.f.root / 'lab-sources.json'))

    def test_refuses_equal_ders(self):
        self.f.write('evidence.der', self.f.authority)
        self.refused('must differ')

    def test_refuses_a_der_missing_from_the_policy_or_in_the_wrong_role(self):
        self.f.write('policy.json', policy_bytes(descriptor(der(73), self.f.authority)))
        self.refused('evidence.der')
        self.f.write('policy.json', policy_bytes(descriptor(self.f.authority, self.f.evidence)))
        self.refused('TA command key')
        self.f.write('policy.json', policy_bytes(descriptor(self.f.evidence, self.f.authority,
                                                            '00000000-0000-0000-0000-000000000000')))
        self.refused('TA UUID')
        doc = json.loads(policy_bytes(descriptor(self.f.evidence, self.f.authority)))
        doc['policy_fingerprint_sha256'] = 'cd' * 32
        self.f.write('policy.json', D.json_bytes(doc))
        self.refused('fingerprint does not match')
        self.f.write('policy.json', D.json_bytes({**doc, 'extra': 1}))
        self.refused('exactly descriptor_cbor_hex')

    def test_refuses_a_dds_whitelist_that_differs_from_the_ipv4(self):
        ethernet = json.loads(json.dumps(self.f.values['ethernet']))
        ethernet['jetson']['ipv4'] = '192.0.2.9'
        self.f.write_values(ethernet=ethernet)
        self.refused('jetson DDS profile')
        self.f.write_values()
        profile = self.f.root / 'fastdds.workstation.xml'
        profile.write_bytes(profile.read_bytes().replace(b'<useBuiltinTransports>false', b'<useBuiltinTransports>true'))
        self.refused('workstation DDS profile')

    def test_refuses_malformed_ethernet_values(self):
        cases = ((('workstation', 'mac', '02:00:00:00:00:0A'), 'MAC'),
                 (('jetson', 'ipv4', '127.0.0.1'), 'unicast'),
                 (('jetson', 'ipv4', '224.0.0.1'), 'unicast'),
                 (('jetson', 'ipv4', '0.0.0.0'), 'unicast'),
                 (('jetson', 'interface', 'eth0; rm'), 'interface'),
                 (('jetson', 'mac', '02:00:00:00:00:01'), 'distinct MACs'))
        for (role, field, value), pattern in cases:
            with self.subTest(field=field, value=value):
                ethernet = json.loads(json.dumps(self.f.values['ethernet']))
                ethernet[role][field] = value
                self.f.write_values(ethernet=ethernet)
                self.refused(pattern)
        ethernet = json.loads(json.dumps(self.f.values['ethernet']))
        ethernet['jetson']['vlan'] = 3
        self.f.write_values(ethernet=ethernet)
        self.refused('exactly interface, mac and ipv4')

    def test_refuses_malformed_commissioning_values(self):
        cases = (({'jetson_coordinator_image_id': 'd777126a'}, 'sha256:'),
                 ({'jetson_coordinator_image_platform': 'linux/amd64'}, 'linux/arm64'),
                 ({'ta_binary_sha256': 'AB' * 32}, 'lowercase hex'),
                 ({'ta_uuid': '00000000-0000-0000-0000-000000000000'}, 'source manifest Lease Execution TA'),
                 ({'unknown': 1}, 'unknown keys'),
                 ({'schema': 'v0'}, 'schema'),
                 ({'registration': {'registry_address': '0x12'}}, 'registry_address'),
                 ({'registration': {'note': 'x'}}, 'unknown keys'))
        for change, pattern in cases:
            with self.subTest(change=change):
                self.f.write_values(**change)
                self.refused(pattern)
        values = dict(self.f.values)
        del values['receipt_issuer_certification']
        self.f.write('commissioning.json', json.dumps(values).encode())
        self.refused('lack: receipt_issuer_certification')
        registration = {'registry_address': '0x' + '12' * 32, 'canonical_block': 8}
        self.f.write_values(registration=registration)
        self.f.generate()
        self.assertEqual(json.loads((self.f.root / 'out.json').read_bytes())['site_registration'], registration)
        self.f.verify()

    def test_refuses_a_non_native_or_unexpected_runtime(self):
        cases = ((dict(RUNTIME, runtime_image='sha256:' + 'ab' * 32), 'runtime_image'),
                 (dict(RUNTIME, runtime_identity={**RUNTIME['runtime_identity'], 'kind': 'container'}), 'native'),
                 (dict(RUNTIME, isaac_version=['5.1.0']), '6.0.0'),
                 (dict(RUNTIME, python='3.11.9'), '3.12'),
                 (dict(RUNTIME, protocol_runtime={**RUNTIME['protocol_runtime'], 'protocol_modified': True}), 'modified'),
                 (dict(RUNTIME, extra=1), 'exactly the keys'))
        for runtime, pattern in cases:
            with self.subTest(pattern=pattern):
                self.f.write('runtime.json', D.json_bytes(runtime))
                self.refused(pattern)

    def test_refuses_an_existing_output(self):
        out = self.f.write('out.json', b'earlier')
        with self.assertRaisesRegex(D.ManifestError, 'already exists'):
            self.f.generate()
        self.assertEqual(out.read_bytes(), b'earlier')
        out.unlink()
        out.symlink_to(self.f.root / 'missing-target')
        with self.assertRaisesRegex(D.ManifestError, 'already exists'):
            self.f.generate()
        self.assertFalse((self.f.root / 'missing-target').exists())

    def test_check_refuses_the_uncommissioned_source_and_duplicate_keys(self):
        with self.assertRaisesRegex(D.ManifestError, 'missing top-level keys|not commissioned'):
            D.verify_deployment_manifest(ROOT / 'integration/prc/dependencies.json', **self.f.common())
        self.f.generate()
        raw = (self.f.root / 'out.json').read_bytes()
        self.f.write('dup.json', raw.replace(b'{\n', b'{\n  "schema_version": 3,\n', 1))
        with self.assertRaisesRegex(D.ManifestError, 'duplicate JSON key'):
            self.f.verify('dup.json')
        self.f.write('policy.json', policy_bytes(descriptor(self.f.evidence, self.f.authority, TA_UUID) + b'\x00'))
        with self.assertRaisesRegex(D.ManifestError, 'policy_fingerprint_sha256 differs'):
            self.f.verify()


if __name__ == '__main__':
    unittest.main()

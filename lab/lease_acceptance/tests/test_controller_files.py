"""Generated controller files: doctor and service preflight before any lease funding,
and the first-install `controller-runtime --write PATH` command."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from lab.lease_acceptance import cli
from lab.lease_acceptance import controller_runtime as C
from lab.lease_acceptance import services as S
from lab.lease_acceptance import runner as R
from lab.lease_acceptance.boundaries import Check
from lab.lease_acceptance.boundaries.controller import MAX_CONTROLLER_FILE_BYTES, Controller, controller_file_checks
from lab.lease_acceptance.boundaries.shell import Result, Shell
from lab.lease_acceptance.model import Outcome, RunContext, Scenario, Step, StepFailed, Tier
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.steps import lease, session
from runtime.prc.deployment_manifest import _cbor_field, json_bytes
from runtime.prc.test_deployment_manifest import RUNTIME, Fixture, der, descriptor, policy_bytes

SCENE_COMMIT = 'def2dfcffed402d544969be35442a4e795e08523'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class ControllerFiles:
    """A complete, consistent set of controller files and the site that pins them."""

    def __init__(self, root: Path):
        self.root = root
        self.inputs = root / 'inputs'
        self.inputs.mkdir()
        self.f = Fixture(self.inputs)
        isaac = root / 'isaac-6.0.0'
        isaac.mkdir()
        (isaac / 'python.sh').write_text('#!/bin/sh\n')
        self.isaac_python = isaac / 'python.sh'
        self.runtime = dict(RUNTIME, runtime_identity={
            **RUNTIME['runtime_identity'], 'python_executable': str(Path(os.path.realpath(isaac)) / 'kit/python/bin/python3')})
        self.f.write('runtime.json', json_bytes(self.runtime))
        self.f.generate('deployment-final.json')
        self.keys = root / 'keys'
        self.keys.mkdir()
        (self.keys / 'authority.der').write_bytes(self.f.authority)
        (self.keys / 'evidence.der').write_bytes(self.f.evidence)
        (self.keys / 'evidence.pem').write_text('not read by these checks\n')
        self.fingerprint = json.loads((self.inputs / 'policy.json').read_bytes())['policy_fingerprint_sha256']
        self.data = {
            'results_root': str(root / 'results'), 'repository': str(root),
            'workstation': {}, 'chain': {'node_url': 'http://n'},
            'jetson': {'coordinator': {'policy_sha256': sha(self.inputs / 'policy.json'),
                                       'prc_manifest_sha256': sha(self.inputs / 'deployment-final.json')}},
            'ros_link': {'workstation_interface': 'eth0', 'workstation_ipv4': '192.0.2.1',
                         'jetson_interface': 'eth0', 'jetson_ipv4': '192.0.2.2',
                         'workstation_dds_profile': str(self.inputs / 'fastdds.workstation.xml'),
                         'jetson_dds_profile': '/on/the/jetson/fastdds.jetson.xml',
                         'jetson_dds_profile_sha256': sha(self.inputs / 'fastdds.jetson.xml')},
            'controller': {'scene_checkout': str(root / 'scene'), 'scene_commit': SCENE_COMMIT,
                           'isaac_python': str(self.isaac_python), 'key_dir': str(self.keys),
                           'policy_fingerprint': self.fingerprint,
                           'lease_policy': str(self.inputs / 'policy.json'),
                           'lease_policy_sha256': sha(self.inputs / 'policy.json'),
                           'prc_manifest': str(self.inputs / 'deployment-final.json'),
                           'prc_manifest_sha256': sha(self.inputs / 'deployment-final.json'),
                           'runtime_json': str(self.inputs / 'runtime.json'),
                           'runtime_json_sha256': sha(self.inputs / 'runtime.json')}}

    def site(self):
        return Site(self.root / 'site.json', json.loads(json.dumps(self.data)))

    def set(self, dotted, value):
        node = self.data
        *parents, leaf = dotted.split('.')
        for part in parents:
            node = node.setdefault(part, {})
        if value is None:
            node.pop(leaf, None)
        else:
            node[leaf] = value

    def repin(self, key, name):
        self.set(f'controller.{key}_sha256', sha(self.inputs / name))


class FakeShell(Shell):
    def __init__(self):
        super().__init__(self._run)

    def _run(self, argv, **kw):
        line = ' '.join(argv)
        if 'rev-parse' in line:
            return Result(argv, 0, SCENE_COMMIT + '\n', '')
        if 'status --porcelain' in line:
            return Result(argv, 0, '', '')
        return Result(argv, 1, '', '')


class ControllerFileChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='controller-files-')
        self.addCleanup(self.tmp.cleanup)
        self.c = ControllerFiles(Path(self.tmp.name))

    def results(self):
        return {c.name: c for c in controller_file_checks(self.c.site())}

    def assert_fails(self, name, pattern):
        checks = self.results()
        self.assertIn(name, checks)
        self.assertFalse(checks[name].ok, checks[name].detail)
        self.assertRegex(checks[name].detail, pattern)
        with self.assertRaisesRegex(S.ServiceError, 'controller files fail the preflight'):
            S.controller_preflight(self.c.site())
        doctor = {c.name: c for c in Controller(self.c.site(), FakeShell()).checks()}
        self.assertFalse(doctor[name].ok)

    def test_a_consistent_set_passes_doctor_and_the_preflight(self):
        checks = self.results()
        self.assertEqual({n for n, c in checks.items() if not c.ok}, set(), [c.detail for c in checks.values()])
        self.assertEqual(set(checks), {'file lease_policy', 'file prc_manifest', 'file runtime_json',
                                       'pin lease_policy jetson', 'pin prc_manifest jetson',
                                       'lease policy', 'runtime json', 'prc manifest'})
        S.controller_preflight(self.c.site())
        doctor = Controller(self.c.site(), FakeShell()).checks()
        self.assertEqual([c.name for c in doctor if not c.ok], [])
        self.assertIn('key evidence.der', {c.name for c in doctor})

    def test_every_missing_key_fails(self):
        for key in ('lease_policy', 'lease_policy_sha256', 'prc_manifest', 'prc_manifest_sha256',
                    'runtime_json', 'runtime_json_sha256'):
            with self.subTest(key=key):
                saved = self.c.data['controller'][key]
                self.c.set(f'controller.{key}', None)
                self.assert_fails('file ' + key.removesuffix('_sha256'), 'must be set')
                self.c.set(f'controller.{key}', saved)

    def test_a_missing_symlinked_or_oversized_file_fails(self):
        policy = self.c.inputs / 'policy.json'
        moved = self.c.inputs / 'policy.real.json'
        policy.rename(moved)
        self.assert_fails('file lease_policy', 'No such file')
        policy.symlink_to(moved)
        self.assert_fails('file lease_policy', 'Too many levels|symbolic link|ELOOP|not a regular')
        policy.unlink()
        policy.write_bytes(b' ' * (MAX_CONTROLLER_FILE_BYTES + 1))
        self.c.repin('lease_policy', 'policy.json')
        self.assert_fails('file lease_policy', 'larger than 1048576')
        self.assert_fails('lease policy', 'not checked')

    def test_a_wrong_file_hash_fails(self):
        for key, name in (('lease_policy', 'policy.json'), ('prc_manifest', 'deployment-final.json'),
                          ('runtime_json', 'runtime.json')):
            with self.subTest(key=key):
                path = self.c.inputs / name
                original = path.read_bytes()
                path.write_bytes(original + b'\n')
                self.assert_fails('file ' + key, 'SHA-256')
                path.write_bytes(original)
        self.c.set('controller.prc_manifest_sha256', 'AB' * 32)
        self.assert_fails('file prc_manifest', 'lowercase hex')

    def test_workstation_and_jetson_pins_must_be_equal(self):
        self.c.set('jetson.coordinator.policy_sha256', 'ab' * 32)
        self.assert_fails('pin lease_policy jetson', 'differ')
        self.c.set('jetson.coordinator.policy_sha256', self.c.data['controller']['lease_policy_sha256'])
        self.c.set('jetson.coordinator.prc_manifest_sha256', None)
        self.assert_fails('pin prc_manifest jetson', 'differ')

    def test_policy_fingerprint_and_shape(self):
        self.c.set('controller.policy_fingerprint', 'ab' * 32)
        self.assert_fails('lease policy', 'differs from controller.policy_fingerprint')
        self.c.set('controller.policy_fingerprint', self.c.fingerprint)
        doc = json.loads((self.c.inputs / 'policy.json').read_bytes())
        self.c.f.write('policy.json', json_bytes({**doc, 'note': 'x'}))
        self.c.repin('lease_policy', 'policy.json')
        self.c.set('jetson.coordinator.policy_sha256', self.c.data['controller']['lease_policy_sha256'])
        self.assert_fails('lease policy', 'exactly descriptor_cbor_hex')
        self.c.f.write('policy.json', json_bytes({**doc, 'descriptor_cbor_hex': doc['descriptor_cbor_hex'] + '00'}))
        self.c.repin('lease_policy', 'policy.json')
        self.c.set('jetson.coordinator.policy_sha256', self.c.data['controller']['lease_policy_sha256'])
        self.assert_fails('lease policy', 'does not match its descriptor')

    def test_a_manifest_for_other_keys_fails(self):
        (self.c.keys / 'authority.der').write_bytes(der(90))
        self.assert_fails('prc manifest', 'authority.der')
        (self.c.keys / 'authority.der').write_bytes(self.c.f.authority)
        (self.c.keys / 'evidence.der').unlink()
        self.assert_fails('prc manifest', 'evidence.der')

    def test_a_manifest_for_another_policy_fails(self):
        self.c.f.write('policy.json', policy_bytes(descriptor(self.c.f.evidence, self.c.f.authority) + b'\x00'))
        self.c.repin('lease_policy', 'policy.json')
        self.c.set('jetson.coordinator.policy_sha256', self.c.data['controller']['lease_policy_sha256'])
        self.c.set('controller.policy_fingerprint',
                   json.loads((self.c.inputs / 'policy.json').read_bytes())['policy_fingerprint_sha256'])
        self.assert_fails('prc manifest', 'policy_fingerprint_sha256 differs')

    def test_dds_profiles_and_ethernet_must_match_the_ros_link(self):
        profile = self.c.inputs / 'fastdds.workstation.xml'
        original = profile.read_bytes()
        profile.write_bytes(original + b'\n')
        self.assert_fails('prc manifest', 'workstation DDS profile differs')
        profile.write_bytes(original)
        self.c.set('ros_link.jetson_dds_profile_sha256', 'ab' * 32)
        self.assert_fails('prc manifest', 'jetson DDS profile pin differs')
        self.c.set('ros_link.jetson_dds_profile_sha256', sha(self.c.inputs / 'fastdds.jetson.xml'))
        for key, value in (('ros_link.workstation_ipv4', '192.0.2.9'), ('ros_link.jetson_interface', 'eth1')):
            with self.subTest(key=key):
                saved = self.c.site().get(key)
                self.c.set(key, value)
                self.assert_fails('prc manifest', 'differs from ' + key)
                self.c.set(key, saved)

    def test_runtime_json_schema_and_interpreter(self):
        cases = ((dict(self.c.runtime, extra=1), 'exactly the keys'),
                 (dict(self.c.runtime, runtime_identity={**self.c.runtime['runtime_identity'], 'kind': 'container'}),
                  'native'),
                 (dict(self.c.runtime, runtime_image='sha256:' + 'ab' * 32), 'runtime_image'),
                 (dict(self.c.runtime, isaac_version=['5.1.0']), '6.0.0'),
                 (dict(self.c.runtime, python='3.11.2'), '3.12'),
                 (dict(self.c.runtime, protocol_runtime={**self.c.runtime['protocol_runtime'],
                                                         'strict_decode_probe': 'FAILED'}), 'strict_decode_probe'),
                 (dict(self.c.runtime, protocol_runtime={**self.c.runtime['protocol_runtime'],
                                                         'packages_at_import': {'cbor2': '5.6.0'}}), 'cbor2'))
        for runtime, pattern in cases:
            with self.subTest(pattern=pattern):
                self.c.f.write('runtime.json', json_bytes(runtime))
                self.c.repin('runtime_json', 'runtime.json')
                self.assert_fails('runtime json', pattern)
        self.c.f.write('runtime.json', json_bytes(self.c.runtime))
        self.c.repin('runtime_json', 'runtime.json')
        other = self.c.root / 'other-isaac'
        other.mkdir()
        self.c.set('controller.isaac_python', str(other / 'python.sh'))
        self.assert_fails('runtime json', 'python_executable')

    def test_manifest_runtime_identity_must_equal_the_runtime_json(self):
        # A valid runtime JSON regenerated elsewhere no longer matches the manifest it was not built from.
        runtime = dict(self.c.runtime, python='3.12.14')
        self.c.f.write('runtime.json', json_bytes(runtime))
        self.c.repin('runtime_json', 'runtime.json')
        self.assert_fails('prc manifest', 'different runtime JSON')
        runtime = dict(self.c.runtime, runtime_identity={**self.c.runtime['runtime_identity'], 'schema_version': 2})
        self.c.f.write('runtime.json', json_bytes(runtime))
        self.c.repin('runtime_json', 'runtime.json')
        self.assert_fails('prc manifest', 'native_runtime_identity differs')

    def test_controller_identity_compares_identity_isaac_and_python(self):
        out = self.c.root / 'controller-out'
        out.mkdir()
        setup = {'fault': {'scenario': 'normal'}, 'runtime_identity': self.c.runtime['runtime_identity'],
                 'isaac_version': self.c.runtime['isaac_version'], 'python_version': '3.12.13 (main) [GCC]'}
        rec = {'output': str(out), 'scenario': 'normal'}

        def identity(**changes):
            (out / 'setup.json').write_text(json.dumps({**setup, **changes}))
            return S.controller_identity(self.c.site(), rec)

        self.assertEqual(identity()[0], True)
        self.assertEqual(identity(isaac_version=['6.0.0', 'rc.60']), (False, mock.ANY))
        self.assertIn('Isaac', identity(isaac_version=['6.0.0', 'rc.60'])[1])
        self.assertIn('Python', identity(python_version='3.12.14 (main)')[1])
        self.assertIn('runtime identity', identity(runtime_identity={'kind': 'native'})[1])
        (self.c.inputs / 'runtime.json').write_bytes(b'{}\n')
        self.assertIn('runtime_json_sha256', identity()[1])
        self.c.set('controller.runtime_json', str(self.c.root / 'missing.json'))
        self.assertIn('cannot read', identity()[1])
        self.c.set('controller.runtime_json', None)
        self.assertEqual(identity(), (False, 'controller.runtime_json is not set'))


class DeployedControllerChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.c = ControllerFiles(Path(tmp.name))
        self.deployed = self.c.root / 'deployed'
        self.deployed.mkdir()
        self.scene = self.deployed / 'scene'
        self.scene.mkdir()
        self.image = self.c.f.values['jetson_coordinator_image_id']
        self.platform = self.c.f.values['jetson_coordinator_image_platform']
        os_name, architecture = self.platform.split('/')
        self.image_inspect_output = json.dumps({'Id': self.image, 'Os': os_name, 'Architecture': architecture})
        self.active_image = self.image
        self.container_view = {}
        self.calls = []
        for key, name in (('jetson.coordinator.policy', 'policy.json'),
                          ('jetson.coordinator.prc_manifest', 'deployment-final.json'),
                          ('ros_link.jetson_dds_profile', 'fastdds.jetson.xml')):
            self.c.set(key, str(shutil.copyfile(self.c.inputs / name, self.deployed / name)))
        for key, value in (('jetson.coordinator.scene', self.scene),
                           ('jetson.coordinator.image_id', self.image),
                           ('jetson.coordinator.image_platform', self.platform),
                           ('jetson.release_dir', self.deployed / 'release'),
                           ('jetson.docker_socket', self.deployed / 'docker.sock')):
            self.c.set(key, str(value))
        self.site = self.c.site()
        self.site.results_root.mkdir()
        S.save_state(self.site, {'coordinator': {'name': 'running'}})
        self.coordinator = mock.Mock()
        self.coordinator.container.return_value = 'container-id'
        self.boundaries = {'jetson': mock.Mock(run=self.remote_run), 'coordinator': self.coordinator}

    def remote_run(self, argv, *, timeout, input=None):
        self.calls.append(argv)
        if argv[:2] == ['python3', '-c']:
            proc = subprocess.run([sys.executable, '-I', *argv[1:]], input=input, capture_output=True,
                                  text=True, timeout=timeout)
            return Result(argv, proc.returncode, proc.stdout, proc.stderr)
        if argv[3:5] == ['image', 'inspect']:
            self.assertEqual(argv[5:], [self.image, '--format', '{{json .}}'])
            return Result(argv, 0, self.image_inspect_output + '\n', '')
        if argv[3] == 'exec':
            # The running container's view: by default the same bytes as the host paths;
            # ``container_view`` maps a host path to the stale bytes the container still sees.
            self.assertEqual(argv[4:9], ['-i', 'container-id', '/opt/prc/bin/python', '-I', '-c'])
            request = json.loads(input)
            request['files'] = {k: str(self.container_view.get(v, v)) for k, v in request['files'].items()}
            proc = subprocess.run([sys.executable, '-I', '-c', argv[9]], input=json.dumps(request),
                                  capture_output=True, text=True, timeout=timeout)
            return Result(argv, proc.returncode, proc.stdout, proc.stderr)
        self.assertEqual(argv[3:], ['container', 'inspect', '--format', '{{.Image}}', 'container-id'])
        return Result(argv, 0, self.active_image, '')

    def test_commissioned_size_policy_passes_workstation_jetson_and_container_checks(self):
        f = self.c.f
        # Extend the fixture's CBOR map to the approximate commissioned descriptor size.
        raw = b'\xa4' + descriptor(f.evidence, f.authority)[1:] + _cbor_field('test_payload', bytes(116_000))
        policy = f.write('policy.json', policy_bytes(raw))
        self.assertGreater(policy.stat().st_size, 64 * 1024)
        self.c.set('controller.policy_fingerprint', hashlib.sha256(raw).hexdigest())
        (self.c.inputs / 'deployment-final.json').unlink()
        f.generate('deployment-final.json')
        for key, name, remote_pin in (('lease_policy', 'policy.json', 'policy_sha256'),
                                      ('prc_manifest', 'deployment-final.json', 'prc_manifest_sha256')):
            self.c.repin(key, name)
            deployed = shutil.copyfile(self.c.inputs / name, self.deployed / name)
            self.c.set(f'jetson.coordinator.{remote_pin}', sha(deployed))

        S.controller_preflight(self.c.site(), self.boundaries)
        self.assertEqual(self.calls[-1][3:6], ['exec', '-i', 'container-id'])

    def test_deployed_bytes_scene_platform_and_active_container_are_checked(self):
        S.controller_preflight(self.site, self.boundaries)
        self.coordinator.container.assert_called_once_with('running')
        self.assertEqual(self.calls[-2][3:5], ['container', 'inspect'])
        self.assertEqual(self.calls[-1][3:6], ['exec', '-i', 'container-id'])
        self.active_image = 'sha256:' + 'f' * 64
        with self.assertRaisesRegex(S.ServiceError, 'running coordinator image ID'):
            S.controller_preflight(self.site, self.boundaries)
        self.active_image = self.image
        self.c.set('jetson.coordinator.image_platform', 'linux/amd64')
        with self.assertRaisesRegex(S.ServiceError, 'platform differs from the PRC manifest'):
            S.controller_preflight(self.c.site(), self.boundaries)
        actual_scene = self.scene.rename(self.deployed / 'scene-real')
        self.scene.symlink_to(actual_scene, target_is_directory=True)
        with self.assertRaisesRegex(S.ServiceError, 'scene must be a non-symlink directory'):
            S.controller_preflight(self.site, self.boundaries)

    def test_deployed_image_inspect_accepts_optional_variants(self):
        image = json.loads(self.image_inspect_output)
        for variant in ({}, {'Variant': ''}, {'Variant': 'v8'}):
            with self.subTest(variant=variant):
                self.image_inspect_output = json.dumps({**image, **variant})
                S.controller_preflight(self.site, self.boundaries)

    def test_deployed_image_inspect_rejects_malformed_or_mismatched_output(self):
        image = json.loads(self.image_inspect_output)
        for output, message in (
            ('{', 'PRC image identity mismatch'),
            (json.dumps({**image, 'Id': 'sha256:' + 'f' * 64}), 'PRC image identity mismatch'),
            (json.dumps({**image, 'Architecture': 'amd64'}), 'PRC image platform mismatch'),
        ):
            with self.subTest(output=output), self.assertRaisesRegex(S.ServiceError, message):
                self.image_inspect_output = output
                S.controller_preflight(self.site, self.boundaries)

    def test_each_remote_file_rejects_symlinks_and_changed_bytes(self):
        for name, reason in (('policy.json', 'policy'), ('deployment-final.json', 'prc_manifest'),
                             ('fastdds.jetson.xml', 'DDS profile')):
            with self.subTest(name=name):
                path = self.deployed / name
                original = path.read_bytes()
                path.write_bytes(original + b'\n')
                with self.assertRaisesRegex(S.ServiceError, f'{reason} SHA-256'):
                    S.controller_preflight(self.site, self.boundaries)
                path.unlink()
                path.symlink_to(self.c.inputs / name)
                with self.assertRaisesRegex(S.ServiceError, f'{reason}:'):
                    S.controller_preflight(self.site, self.boundaries)
                path.unlink()
                path.write_bytes(original)

    def test_reuse_refuses_a_container_still_seeing_replaced_inputs(self):
        # The host file matches its pin, but the running container's bind mount
        # still holds the inode from before an atomic replacement.
        for name, key in (('policy.json', 'policy'), ('deployment-final.json', 'prc_manifest')):
            with self.subTest(name=name):
                host = self.deployed / name
                stale = self.deployed / f'stale-{name}'
                stale.write_bytes(host.read_bytes() + b'\n')
                self.container_view = {str(host): stale}
                with self.assertRaisesRegex(S.ServiceError, f'running coordinator {key} SHA-256 inside its container'):
                    S.controller_preflight(self.site, self.boundaries)
                running = {'up': True, 'lab_withhold_response': False}
                with mock.patch.object(S, 'status', return_value={
                        'controller': running, 'coordinator': running, 'manager': {'up': False}}):
                    with self.assertRaisesRegex(S.ServiceError, 'refusing to reuse'):
                        S.up(self.site, self.boundaries)
                self.container_view = {}
                S.controller_preflight(self.site, self.boundaries)
        # Without a running container there is nothing to reuse and nothing exec'd.
        self.coordinator.container.return_value = None
        self.calls.clear()
        S.controller_preflight(self.site, self.boundaries)
        self.assertFalse(any(len(c) > 3 and c[3] == 'exec' for c in self.calls))

    def test_reuse_refuses_stale_remote_policy_before_funding(self):
        S.controller_preflight(self.site, self.boundaries)
        (self.deployed / 'policy.json').write_text('{}')
        fund = mock.Mock(return_value={'funded': True})
        funding = Step('fund_channel', Tier.LIVE, 'actors', 'fund the channel', fund, provides=('funded',))
        scenario = Scenario('test_funding', 'check pre-funding ordering',
                            (lease.require_services(), funding), Outcome({'funded': True}))
        with mock.patch.object(S, 'provider_state', return_value={'state': S.READY}) as state, \
                mock.patch.object(S, 'restart') as restart, \
                mock.patch.object(R, 'check_approval', return_value={'reviewer': 'test'}):
            run = R.Run.create(scenario, self.site)
            index = run.execute(self.boundaries, live=True)
        self.assertEqual(index['status'], 'failed')
        self.assertIn('deployed Jetson policy SHA-256', index['steps'][0]['error'])
        self.assertEqual(index['steps'][1]['status'], 'pending')
        state.assert_not_called()
        restart.assert_not_called()
        fund.assert_not_called()
        down = {'up': False}
        running = {'up': True, 'lab_withhold_response': False}
        with mock.patch.object(S, 'status', return_value={'controller': running, 'coordinator': running, 'manager': down}):
            with self.assertRaisesRegex(S.ServiceError, 'deployed Jetson policy SHA-256'):
                S.up(self.site, self.boundaries)

        with mock.patch.object(cli, 'doctor', return_value=[]), mock.patch.object(S, 'doctor_checks', return_value=[]), \
                mock.patch('lab.lease_acceptance.pins.doctor_check', return_value=Check('pins', 'pins', True)), \
                mock.patch('lab.lease_acceptance.suite_envs.status', return_value=[]):
            checks = cli._doctor(self.site, self.boundaries)
        deployed = next(c for c in checks if c.name == 'deployed controller inputs')
        self.assertFalse(deployed.ok)
        self.assertIn('deployed Jetson policy SHA-256', deployed.detail)


class PreflightOrdering(unittest.TestCase):
    """A broken controller file stops doctor, `services up` and the lease's service step
    before anything starts and before any lease is funded."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='controller-preflight-')
        self.addCleanup(self.tmp.cleanup)
        self.c = ControllerFiles(Path(self.tmp.name))
        self.c.set('controller.runtime_json_sha256', 'ab' * 32)

    def test_services_up_refuses_before_starting_anything(self):
        boundaries = {'controller': mock.Mock(), 'coordinator': mock.Mock(), 'ros_link': mock.Mock(),
                      'jetson': mock.Mock(), 'tee': mock.Mock()}
        down = {'up': False, 'detail': 'not started'}
        with mock.patch.object(S, 'status', return_value={'controller': down, 'coordinator': down, 'manager': down}), \
                mock.patch.object(S, '_check_release_schema') as schema, \
                mock.patch.object(S, 'start_controller') as start, mock.patch.object(S, 'start_manager') as manager:
            with self.assertRaisesRegex(S.ServiceError, 'file runtime_json'):
                S.up(self.c.site(), boundaries)
        for called in (schema, start, manager, boundaries['ros_link'].service_visible,
                       boundaries['coordinator'].prepare, boundaries['coordinator'].start):
            called.assert_not_called()

    def test_require_services_fails_before_inspecting_or_restarting_services(self):
        ctx = RunContext(site=self.c.site(), params={}, outputs={}, run_dir=self.c.root, step_dir=self.c.root,
                         boundaries={}, dry_run=False)
        with mock.patch.object(S, 'provider_state') as state, mock.patch.object(S, 'restart') as restart:
            with self.assertRaisesRegex(StepFailed, 'controller files fail the preflight'):
                lease.require_services(dispatches=True).run(ctx)
        state.assert_not_called()
        restart.assert_not_called()

    def test_every_lease_checks_services_before_funding(self):
        from lab.lease_acceptance.scenarios import NAMES, load
        checked = 0
        for name in NAMES:
            ids = [s.id for s in load(name).steps]
            funding = [i for i, step in enumerate(ids) if step in ('fund_channel', 'prepare_customer')]
            if not funding:
                continue
            services = [i for i, step in enumerate(ids) if step == 'require_services']
            self.assertTrue(services and services[0] < funding[0], name)
            checked += 1
        self.assertGreater(checked, 5)

    def test_a_live_run_is_refused_by_doctor_before_the_run_is_created(self):
        site_path = self.c.root / 'site.json'
        site_path.write_text(json.dumps(self.c.data))
        args = argparse.Namespace(site=str(site_path), scenario='zero_work_close_release', param=[], live=True,
                                  resume=None, run_id=None, measure=False, harness_change=None)
        ok = Check('pins', 'source pins', True)
        with mock.patch.object(cli, 'build_boundaries', lambda site: {'controller': Controller(site, FakeShell())}), \
                mock.patch.object(S, 'doctor_checks', lambda site, b, checks: checks), \
                mock.patch('lab.lease_acceptance.pins.doctor_check', return_value=ok), \
                mock.patch('lab.lease_acceptance.suite_envs.status', return_value=[]), \
                mock.patch.object(cli.R.Run, 'create') as create, mock.patch('builtins.print') as printed:
            self.assertEqual(cli.cmd_run(args), 1)
        create.assert_not_called()
        lines = ' '.join(str(c.args[0]) for c in printed.call_args_list if c.args)
        self.assertIn('file runtime_json', lines)
        self.assertIn('refusing a live run', lines)

    def test_work_spec_also_checks_the_runtime_json_pin(self):
        from lab.lease_acceptance.boundaries.actors import Actors
        self.c.set('customer.role_root', str(self.c.root))
        ctx = RunContext(site=self.c.site(), params={}, outputs={}, run_dir=self.c.root / 'r1', step_dir=self.c.root,
                         boundaries={'actors': Actors(self.c.site(), Shell(), None)}, dry_run=False)
        with self.assertRaisesRegex(StepFailed, 'runtime_json does not match'):
            session.build_prc_work_spec(scenario='normal').run(ctx)
        self.c.repin('runtime_json', 'runtime.json')
        ctx = RunContext(site=self.c.site(), params={}, outputs={}, run_dir=self.c.root / 'r1', step_dir=self.c.root,
                         boundaries={'actors': Actors(self.c.site(), Shell(), None)}, dry_run=False)
        self.assertIn('prc_work_spec', session.build_prc_work_spec(scenario='normal').run(ctx))


# ------------------------------------------------------------------ controller-runtime --write

PROBE = {'protocol_runtime': RUNTIME['protocol_runtime'], 'runtime_identity': RUNTIME['runtime_identity'],
         'python': '3.12.13'}
SETUP = {'fault': {'scenario': 'normal'}, 'isaac_version': RUNTIME['isaac_version'],
         'python_version': '3.12.13 (main, Jan 1 2026) [GCC 11]', 'runtime_identity': RUNTIME['runtime_identity']}


class FakeController:
    def __init__(self, root: Path, running=()):
        self.root, self._running, self.started, self.stopped = root, list(running), [], []

    def running(self):
        return list(self._running)

    def start(self, scenario, output_parent, run_name):
        out = output_parent / run_name
        out.mkdir(parents=True)
        (out / 'setup.json').write_text(json.dumps(SETUP))
        self.started.append(scenario)
        return {'pid': 4242, 'scenario': scenario, 'output': str(out), 'log': str(output_parent / 'c.log')}

    def stop(self, pid, timeout=30):
        self.stopped.append(pid)
        return True


class ControllerRuntimeCommand(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='controller-runtime-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'results').mkdir()
        self.public = self.root / 'public'
        self.public.mkdir(mode=0o700)
        self.site = Site(self.root / 'site.json', {
            'results_root': str(self.root / 'results'), 'repository': str(self.root), 'workstation': {},
            'jetson': {}, 'chain': {},
            'controller': {'scene_checkout': str(self.root / 'scene'), 'isaac_python': '/opt/isaac/python.sh',
                           'prc_ros_prefix': '/opt/prc/install/prc_interfaces', 'python_path': '/opt/prc-deps',
                           'key_dir': '/k'}})
        self.controller = FakeController(self.root)
        self.boundaries = {'controller': self.controller}
        self.probes = []
        for target, value in ((S, '_commit'), (S, 'is_ours')):
            p = mock.patch.object(target, value, return_value='abc' if value == '_commit' else True)
            p.start(); self.addCleanup(p.stop)

    def probe(self, site):
        self.probes.append(site)
        return json.loads(json.dumps(PROBE))

    def write(self, name='runtime-normal.json', **kw):
        return C.write_runtime_json(self.site, self.boundaries, self.public / name, probe=self.probe,
                                    echo=lambda *_: None, **kw)

    def test_starts_only_the_normal_controller_writes_exact_bytes_and_stops_it(self):
        with mock.patch.object(S, 'start_manager') as manager, mock.patch.object(S, 'up') as up:
            result = self.write()
        manager.assert_not_called()
        up.assert_not_called()
        path = self.public / 'runtime-normal.json'
        expected = (json.dumps({'isaac_version': SETUP['isaac_version'], 'protocol_runtime': PROBE['protocol_runtime'],
                                'python': '3.12.13', 'runtime_identity': SETUP['runtime_identity'],
                                'runtime_image': None}, indent=2, sort_keys=True) + '\n').encode()
        self.assertEqual(path.read_bytes(), expected)
        self.assertEqual(path.read_bytes(), json_bytes(RUNTIME))
        self.assertEqual(result, {'path': str(path), 'sha256': hashlib.sha256(expected).hexdigest(),
                                  'controller': 'started and stopped'})
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        self.assertEqual((self.controller.started, self.controller.stopped), (['normal'], [4242]))
        self.assertNotIn('controller', S.load_state(self.site))

    def test_reuses_a_running_normal_controller_without_stopping_it(self):
        out = self.root / 'results/services/controller-x'
        out.mkdir(parents=True)
        (out / 'setup.json').write_text(json.dumps(SETUP))
        rec = {'pid': 7, 'scenario': 'normal', 'output': str(out), 'log': '/l', 'started': 't', 'source_commit': 'abc'}
        S.save_state(self.site, {'controller': rec})
        result = self.write()
        self.assertEqual(result['controller'], 'reused')
        self.assertEqual((self.controller.started, self.controller.stopped), ([], []))
        self.assertEqual(S.load_state(self.site)['controller'], rec)
        rec['scenario'] = 'obstructed'
        S.save_state(self.site, {'controller': rec})
        with self.assertRaisesRegex(C.ControllerRuntimeError, "'obstructed' scene"):
            self.write('other.json')
        self.assertEqual(self.controller.stopped, [])

    def test_refuses_an_existing_or_symlinked_target_before_starting(self):
        existing = self.public / 'runtime-normal.json'
        existing.write_bytes(b'earlier')
        with self.assertRaisesRegex(C.ControllerRuntimeError, 'already exists'):
            self.write()
        self.assertEqual(existing.read_bytes(), b'earlier')
        (self.public / 'link.json').symlink_to(self.root / 'elsewhere.json')
        with self.assertRaisesRegex(C.ControllerRuntimeError, 'already exists'):
            self.write('link.json')
        self.assertFalse((self.root / 'elsewhere.json').exists())
        os.chmod(self.public, 0o777)
        try:
            with self.assertRaisesRegex(C.ControllerRuntimeError, 'world-writable'):
                self.write('fresh.json')
        finally:
            os.chmod(self.public, 0o700)
        with self.assertRaisesRegex(C.ControllerRuntimeError, 'output directory'):
            C.write_runtime_json(self.site, self.boundaries, self.root / 'missing/x.json', probe=self.probe,
                                 echo=lambda *_: None)
        self.assertEqual((self.controller.started, self.probes), ([], []))

    def test_stops_the_controller_it_started_when_the_probe_fails(self):
        def failing(site):
            raise C.ControllerRuntimeError('probe exited 1')
        with self.assertRaisesRegex(C.ControllerRuntimeError, 'probe exited 1'):
            C.write_runtime_json(self.site, self.boundaries, self.public / 'r.json', probe=failing, echo=lambda *_: None)
        self.assertEqual(self.controller.stopped, [4242])
        self.assertFalse((self.public / 'r.json').exists())

    def test_refuses_a_probe_from_another_runtime_and_an_unrecorded_controller(self):
        bad = dict(PROBE, runtime_identity={**PROBE['runtime_identity'], 'python_executable': '/other/python3'})
        with self.assertRaisesRegex(C.ControllerRuntimeError, 'different runtime identity'):
            C.write_runtime_json(self.site, self.boundaries, self.public / 'r.json', probe=lambda s: bad,
                                 echo=lambda *_: None)
        self.assertEqual(self.controller.stopped, [4242])
        self.controller._running = ['123 python -m tools.ros2_server']
        with self.assertRaisesRegex(C.ControllerRuntimeError, 'not started by the services'):
            self.write()

    def test_probe_runs_in_the_controller_environment(self):
        with mock.patch.dict(os.environ, {'SSHPASS': 'secret', 'JETSON_SSH_PASSWORD': 'secret'}):
            argv, env, cwd = C.probe_invocation(self.site)
        self.assertEqual(argv[:3], [os.path.realpath('/opt/isaac/python.sh'), '-B', '-c'])
        self.assertIn('tools.scene_fixture', argv[3])
        self.assertEqual(cwd, str(self.root / 'scene'))
        for key, value in (('PYTHONDONTWRITEBYTECODE', '1'), ('OMNICLIENT_HUB_MODE', 'disabled'),
                           ('PRC_RUNTIME_KIND', 'native')):
            self.assertEqual(env[key], value)
        self.assertNotIn('SSHPASS', env)
        self.assertNotIn('JETSON_SSH_PASSWORD', env)
        prefix = os.path.realpath('/opt/prc/install/prc_interfaces')
        isaac = os.path.dirname(os.path.realpath('/opt/isaac/python.sh'))
        self.assertEqual(env['PYTHONPATH'].split(':'), [
            f'{prefix}/lib/python3.12/site-packages', f'{isaac}/exts/isaacsim.ros2.core/jazzy/rclpy',
            str(self.root / 'scene'), '/opt/prc-deps'])

        def runner(argv, **kw):
            return subprocess.CompletedProcess(argv, 0, 'Kit banner\n' + C.PROBE_MARKER + json.dumps(PROBE) + '\n', '')
        self.assertEqual(C.run_probe(self.site, runner=runner), PROBE)
        with self.assertRaisesRegex(C.ControllerRuntimeError, 'no single result'):
            C.run_probe(self.site, runner=lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{}\n', ''))
        with self.assertRaisesRegex(C.ControllerRuntimeError, 'exited 3'):
            C.run_probe(self.site, runner=lambda argv, **kw: subprocess.CompletedProcess(argv, 3, '', 'boom\n'))

    def test_cli_prints_the_hash_to_pin(self):
        site_path = self.root / 'site.json'
        site_path.write_text(json.dumps(self.site.data))
        with mock.patch.object(cli, 'build_boundaries', lambda site: self.boundaries), \
                mock.patch.object(C, 'run_probe', self.probe), mock.patch('builtins.print') as printed:
            code = cli.main(['--site', str(site_path), 'controller-runtime', '--write', str(self.public / 'cli.json')])
            again = cli.main(['--site', str(site_path), 'controller-runtime', '--write', str(self.public / 'cli.json')])
        self.assertEqual((code, again), (0, 1))
        lines = [str(c.args[0]) for c in printed.call_args_list if c.args]
        digest = hashlib.sha256((self.public / 'cli.json').read_bytes()).hexdigest()
        self.assertTrue(any(digest in line and 'runtime_json_sha256' in line for line in lines), lines)
        self.assertTrue(any(line.startswith('refused:') and 'already exists' in line for line in lines), lines)


if __name__ == '__main__':
    unittest.main()

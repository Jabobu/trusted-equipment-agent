"""Protect trusted-template generation from executable checkout poisoning."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from .common import MANIFEST

# The in-tree manifest is the default; PRC_TEST_MANIFEST selects another approved one.
TEST_MANIFEST = Path(os.environ.get('PRC_TEST_MANIFEST') or str(MANIFEST))
SOURCE = Path(os.environ['PRC_SCENE_DIR']) if os.environ.get('PRC_SCENE_DIR') else None


class DependencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if SOURCE is None:
            raise RuntimeError('PRC_SCENE_DIR is required')

    def test_context_stager_verifies_pinned_ros_interfaces(self):
        from docker.stage_prc_context import verify_scene

        interfaces, revision = verify_scene(SOURCE, TEST_MANIFEST)
        pins = json.loads(TEST_MANIFEST.read_bytes())['controller_dependency']
        self.assertEqual(revision['commit'], pins['commit'])
        self.assertEqual(revision['git_tree'], pins['git_tree'])
        self.assertEqual(set(interfaces), {path for path in pins['sha256'] if path.startswith('ros2/')})

    def test_compatibility_must_be_explicitly_approved_before_scene_import(self):
        with tempfile.TemporaryDirectory(prefix='prc-compatibility-test-') as temporary:
            directory = Path(temporary)
            checkout = directory / 'scene'
            subprocess.run(['git', 'clone', '--quiet', '--shared', str(SOURCE), str(checkout)], check=True)
            marker = directory / 'executed'
            (checkout / 'tools/__init__.py').write_text(
                f'from pathlib import Path\nPath({str(marker)!r}).touch()\n')
            for case in ('missing', 'missing_approval', 'pending', 'wrong_enforcement', 'wrong_assessment'):
                with self.subTest(case=case):
                    document = json.loads(TEST_MANIFEST.read_bytes())
                    pin = document['controller_dependency']
                    if case == 'missing':
                        del pin['compatibility']
                    elif case == 'missing_approval':
                        del pin['compatibility']['approval']
                    elif case == 'pending':
                        pin['compatibility']['approval'] = 'pending'
                    elif case == 'wrong_enforcement':
                        pin['compatibility']['enforcement_id'] = 'unreviewed'
                    else:
                        pin['compatibility']['assessment_id'] = 'unreviewed'
                    manifest = directory / (case + '.json')
                    manifest.write_text(json.dumps(document))
                    script = ('from runtime.prc.common import pinned_scene\n'
                              f'pinned_scene({str(checkout)!r}, {str(manifest)!r})\n')
                    result = subprocess.run([sys.executable, '-B', '-c', script], text=True, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('compatibility is missing, pending or mismatched', result.stderr)
                    self.assertFalse(marker.exists())

    def test_nested_directory_cannot_inherit_parent_git_identity(self):
        script = ('from runtime.prc.common import pinned_scene\n'
                  f'pinned_scene({str(SOURCE / "tools")!r}, {str(TEST_MANIFEST)!r})\n')
        result = subprocess.run([sys.executable, '-B', '-c', script], text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('not the root of its own checkout', result.stderr)

    def test_selected_scene_source_check_is_independent_of_deployment(self):
        result = subprocess.run([sys.executable, '-B', '-m', 'runtime.prc.setup',
            '--scene', str(SOURCE), '--manifest', str(TEST_MANIFEST), '--source-only'],
            text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PINNED_SCENE_SOURCE_OK', result.stdout)
        self.assertNotIn('PINNED_CONTROLLER_SETUP_OK', result.stdout)

    def test_changed_helpers_build_inputs_and_data_fail_even_when_git_diff_hides_them(self):
        # A user index flag can hide worktree changes from git diff. Full blob
        # validation must still cover helpers, build locks, data and source docs.
        for relative in ('tools/source_inventory.py', 'tools/runtime_provenance.py',
                         'docker/requirements.lock', 'docker/ROS2.Dockerfile',
                         'scenes/manipulation/presentation.json', 'README.md'):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory(prefix='prc-input-test-') as temporary:
                checkout = Path(temporary) / 'scene'
                subprocess.run(['git', 'clone', '--quiet', '--shared', str(SOURCE), str(checkout)], check=True)
                subprocess.run(['git', '-C', str(checkout), 'update-index', '--assume-unchanged', relative], check=True)
                path = checkout / relative
                path.write_bytes(path.read_bytes() + b'\n# changed\n')
                result = subprocess.run([sys.executable, '-B', '-m', 'runtime.prc.setup',
                    '--scene', str(checkout), '--manifest', str(TEST_MANIFEST), '--source-only'],
                    text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('differs from pin: ' + relative, result.stderr)
                self.assertNotIn('PINNED_SCENE_SOURCE_OK', result.stdout)

    def test_selected_v3_requires_trusted_setup(self):
        # Setup must reject unset identity pins before key access, and no CLI
        # accepts a historical compatibility bypass.
        command = [sys.executable, '-B', '-m', 'runtime.prc.setup', '--scene', str(SOURCE),
                   '--manifest', str(TEST_MANIFEST), '--keys', '/unused', '--profile', '/unused']
        result = subprocess.run(command, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Trusted public identity pin not configured', result.stderr)
        for module, arguments in (('setup', []), ('lease_policy', [
                '--controller-public-der', '/unused', '--command-public-der', '/unused', '--output', '/unused'])):
            with self.subTest(module=module):
                bypass = subprocess.run([sys.executable, '-B', '-m', 'runtime.prc.' + module, '--scene', str(SOURCE),
                                         '--manifest', str(TEST_MANIFEST), *arguments, '--historical-v2'],
                                        text=True, capture_output=True)
                self.assertNotEqual(bypass.returncode, 0)
                self.assertIn('unrecognized arguments: --historical-v2', bypass.stderr)

    def test_manifest_must_select_v3_explicitly(self):
        with tempfile.TemporaryDirectory(prefix='prc-selection-test-') as temporary:
            for selected in (None, {}, {'selected_version': None}, {'selected_version': True},
                             {'selected_version': 1}, {'selected_version': 2}, {'selected_version': '3'}):
                with self.subTest(selected=selected):
                    document = json.loads(TEST_MANIFEST.read_bytes())
                    document['binding_contract'] = selected
                    manifest = Path(temporary) / 'manifest.json'
                    manifest.write_text(json.dumps(document))
                    script = ('import json\nfrom runtime.prc.common import binding_version\n'
                              f'binding_version(json.load(open({str(manifest)!r})))\n')
                    result = subprocess.run([sys.executable, '-B', '-c', script], text=True, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('Explicit v3 binding selection is required', result.stderr)
            for schema in (None, 2, '3', True):
                with self.subTest(schema=schema):
                    document = json.loads(TEST_MANIFEST.read_bytes())
                    document['schema_version'] = schema
                    manifest = Path(temporary) / 'schema.json'
                    manifest.write_text(json.dumps(document))
                    script = ('from runtime.prc.common import pinned_scene\n'
                              f'pinned_scene({str(SOURCE)!r}, {str(manifest)!r})\n')
                    result = subprocess.run([sys.executable, '-B', '-c', script], text=True, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('Unsupported dependency manifest schema', result.stderr)

    def test_root_test_hooks_and_configuration_are_rejected_before_delegation(self):
        for relative in ('conftest.py', 'pytest.ini', '.cache/poison.py'):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory(prefix='prc-root-poison-') as temporary:
                checkout = Path(temporary) / 'scene'
                subprocess.run(['git', 'clone', '--quiet', '--shared', str(SOURCE), str(checkout)], check=True)
                path = checkout / relative
                path.parent.mkdir(exist_ok=True)
                path.write_text('unapproved test input\n')
                result = subprocess.run([sys.executable, '-B', '-m', 'runtime.prc.setup',
                    '--scene', str(checkout), '--manifest', str(TEST_MANIFEST), '--source-only'],
                    text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Unexpected importable scene file', result.stderr)

    def test_integration_hash_printer_rejects_absolute_and_parent_paths(self):
        with tempfile.TemporaryDirectory(prefix='prc-manifest-path-') as temporary:
            manifest = Path(temporary) / 'manifest.json'
            for relative in ('/etc/passwd', '../outside.py', 'runtime/../../outside.py'):
                with self.subTest(relative=relative):
                    manifest.write_text(json.dumps({'integration_source_inputs': {'sha256': {relative: '00' * 32}}}))
                    result = subprocess.run([sys.executable, '-B', 'scripts/check_prc_manifest.py',
                        '--manifest', str(manifest), '--print-source-hashes'], text=True, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('must be repository-relative without parent traversal', result.stderr)
                    self.assertEqual(result.stdout, '')

    def test_git_environment_cannot_redirect_revision_check(self):
        with tempfile.TemporaryDirectory(prefix='prc-git-env-test-') as temporary:
            checkout = Path(temporary) / 'scene'
            subprocess.run(['git', 'clone', '--quiet', '--shared', str(SOURCE), str(checkout)], check=True)
            (checkout / 'docs/unapproved.md').write_text('unapproved\n')
            subprocess.run(['git', '-C', str(checkout), 'add', 'docs/unapproved.md'], check=True)
            subprocess.run(['git', '-C', str(checkout), '-c', 'user.name=PRC test',
                            '-c', 'user.email=prc-test@invalid', 'commit', '-qm', 'unapproved'], check=True)
            script = ('from runtime.prc.common import pinned_scene\n'
                      f'pinned_scene({str(checkout)!r}, {str(TEST_MANIFEST)!r})\n')
            env = dict(os.environ, GIT_DIR=str(SOURCE / '.git'), GIT_WORK_TREE=str(SOURCE))
            result = subprocess.run([sys.executable, '-B', '-c', script], text=True, capture_output=True, env=env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('not the pinned commit', result.stderr)

    def test_untracked_package_is_rejected_before_execution(self):
        """A clean HEAD must not authorize an untracked package initializer."""
        with tempfile.TemporaryDirectory(prefix='prc-poison-test-') as temporary:
            directory = Path(temporary)
            checkout = directory / 'scene'
            subprocess.run(['git', 'clone', '--quiet', '--shared', str(SOURCE), str(checkout)], check=True)
            marker = directory / 'executed'
            (checkout / 'tools/__init__.py').write_text(
                f'from pathlib import Path\nPath({str(marker)!r}).touch()\n')
            script = ('from runtime.prc.common import pinned_scene\n'
                      f'pinned_scene({str(checkout)!r}, {str(TEST_MANIFEST)!r})\n')
            result = subprocess.run([sys.executable, '-B', '-c', script], text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Unexpected importable', result.stderr)
            self.assertFalse(marker.exists())

    def test_preloaded_scene_submodule_is_rejected(self):
        """An injected sys.modules entry must fail before filesystem imports."""
        script = ('import sys, types\nfrom runtime.prc.common import pinned_scene\n'
                  "sys.modules['tools.scene_fixture'] = types.ModuleType('tools.scene_fixture')\n"
                  f'pinned_scene({str(SOURCE)!r}, {str(TEST_MANIFEST)!r})\n')
        result = subprocess.run([sys.executable, '-B', '-c', script], text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('already loaded', result.stderr)

    def test_namespace_cannot_resolve_foreign_or_root_shadow(self):
        """A later regular package or tools.py must never run during binding."""
        with tempfile.TemporaryDirectory(prefix='prc-shadow-test-') as temporary:
            directory = Path(temporary)
            foreign = directory / 'foreign'
            (foreign / 'tools').mkdir(parents=True)
            marker = directory / 'executed'
            (foreign / 'tools/__init__.py').write_text(
                f'from pathlib import Path\nPath({str(marker)!r}).touch()\n')
            (foreign / 'tools.py').write_text(
                f'from pathlib import Path\nPath({str(marker)!r}).touch()\n')
            script = ('import sys\nfrom runtime.prc.common import pinned_scene\n'
                      f'sys.path.insert(0, {str(foreign)!r})\n'
                      f'pinned_scene({str(SOURCE)!r}, {str(TEST_MANIFEST)!r})\n'
                      f'import tools\nassert tools.__path__ == [{str(SOURCE / "tools")!r}]\n')
            result = subprocess.run([sys.executable, '-B', '-c', script], text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(marker.exists())


if __name__ == '__main__':
    unittest.main()

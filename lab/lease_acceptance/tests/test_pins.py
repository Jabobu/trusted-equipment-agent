"""Source pins: a stale pin fails doctor and approve, with what failed."""
import sys
import tempfile
import unittest
from pathlib import Path

from lab.lease_acceptance import pins
from lab.lease_acceptance.site import Site


class PinTests(unittest.TestCase):
    def repo(self, tmp, manifest_ok):
        root = Path(tmp)
        (root / 'scripts').mkdir(parents=True)
        (root / 'tests' / 'source_guards').mkdir(parents=True)
        (root / 'tests' / 'source_guards' / 'test_x.py').write_text('def test_x():\n    assert True\n')
        (root / 'scripts' / 'check_prc_manifest.py').write_text(
            'print("INTEGRATION_SOURCE_INPUTS_OK 1")' if manifest_ok else
            'raise SystemExit("Integration input differs from recorded source: runtime/x.py")')
        return Site(root / 's.json', {'repository': str(root), 'suites': {'env': {'PYTHON': sys.executable}}})

    def test_stale_manifest_pin_fails_with_the_file_named(self):
        try:
            import pytest  # noqa: F401
        except ImportError:
            self.skipTest('pytest is not installed for this interpreter')
        with tempfile.TemporaryDirectory() as tmp:
            ok = pins.doctor_check(self.repo(tmp + '/a', True))
            self.assertTrue(ok.ok, ok.detail)
            bad = pins.doctor_check(self.repo(tmp + '/b', False))
            self.assertFalse(bad.ok)
            self.assertIn('runtime/x.py', bad.detail)

    def test_missing_interpreter_is_a_failure_not_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Site(Path(tmp) / 's.json', {'repository': tmp, 'suites': {'env': {'PYTHON': '/nonexistent/python'}}})
            self.assertFalse(any(r['ok'] for r in pins.check(site)))

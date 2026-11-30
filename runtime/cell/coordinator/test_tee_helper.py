from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    from . import tee_helper as tee_helper_module
    from .tee_helper import TeeHelper, TeeHelperError
except ImportError:
    import tee_helper as tee_helper_module
    from tee_helper import TeeHelper, TeeHelperError


class TeeHelperTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.binary = Path(self.tempdir.name) / "tee_helper"
        self.binary.write_text("#!/bin/sh\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tempdir.cleanup()

    @patch.object(tee_helper_module.subprocess, "run")
    def test_provider_end_normalizes_receipt(self, run_mock) -> None:
        run_mock.return_value = subprocess.CompletedProcess(
            args=[str(self.binary), "providerend"], returncode=0,
            stdout="AB" * (tee_helper_module.MFG_RECEIPT_HEX_LEN // 2) + "\n", stderr="")
        self.assertEqual(TeeHelper(self.binary).provider_end(),
                         "ab" * (tee_helper_module.MFG_RECEIPT_HEX_LEN // 2))
        self.assertEqual(run_mock.call_args.args[0], [str(self.binary), "providerend"])

    @patch.object(tee_helper_module.subprocess, "run")
    def test_get_pubkey_parses_hex_output(self, run_mock) -> None:
        run_mock.return_value = subprocess.CompletedProcess(
            args=[str(self.binary), "getpubkey"],
            returncode=0,
            stdout=("aa" * 64) + "\n",
            stderr="",
        )

        helper = TeeHelper(self.binary)
        self.assertEqual(helper.get_pubkey(), "aa" * 64)

    @patch.object(tee_helper_module.subprocess, "run")
    def test_command_prefix_precedes_helper_binary(self, run_mock) -> None:
        run_mock.return_value = subprocess.CompletedProcess(
            args=["sudo", "-n", str(self.binary), "getpubkey"],
            returncode=0,
            stdout=("aa" * 64) + "\n",
            stderr="",
        )

        helper = TeeHelper(self.binary, command_prefix=["sudo", "-n"])
        self.assertEqual(helper.get_pubkey(), "aa" * 64)
        run_mock.assert_called_once_with(
            ["sudo", "-n", str(self.binary), "getpubkey"],
            capture_output=True,
            text=True,
            check=False,
            timeout=900.0,
        )

    @patch.object(tee_helper_module.subprocess, "run")
    def test_attest_parses_hex_output(self, run_mock) -> None:
        # Atomic evidence is 442 bytes / 884 hex chars.
        run_mock.return_value = subprocess.CompletedProcess(
            args=[str(self.binary), "attest", "opening", "ff" * 32],
            returncode=0,
            stdout=("ab" * 442) + "\n",
            stderr="",
        )

        helper = TeeHelper(self.binary)
        self.assertEqual(helper.attest("opening", "ff" * 32), "ab" * 442)

    @patch.object(tee_helper_module.subprocess, "run")
    def test_begin_job_failure_raises_helper_error(self, run_mock) -> None:
        run_mock.return_value = subprocess.CompletedProcess(
            args=[str(self.binary), "beginjob", "aa" * 32, "bb" * 64],
            returncode=1,
            stdout="",
            stderr="beginjob failed: 0xffff000a\n",
        )

        helper = TeeHelper(self.binary)
        with self.assertRaises(TeeHelperError) as raised:
            helper.begin_job("aa" * 32, "bb" * 64)
        self.assertEqual(raised.exception.command, "beginjob")
        self.assertEqual(raised.exception.returncode, 1)
        self.assertEqual(run_mock.call_count, 1)

    @patch.object(tee_helper_module.subprocess, "run")
    def test_nonzero_exit_raises(self, run_mock) -> None:
        run_mock.return_value = subprocess.CompletedProcess(
            args=[str(self.binary), "getpubkey"],
            returncode=1,
            stdout="",
            stderr="boom",
        )

        helper = TeeHelper(self.binary)
        with self.assertRaises(TeeHelperError):
            helper.get_pubkey()


if __name__ == "__main__":
    unittest.main()

import json
from pathlib import Path
import subprocess
import sys

import pytest


HERE = Path(__file__).parent
GENERATOR = HERE / "generate-install-ta.py"


def parameters():
    return {
        "boot_id": "19c329f6-6449-4ff2-985f-0856337a8ce6",
        "hostname": "cell-jetson-01",
        "stage_dir": "/var/lib/lease-device-authority",
        "transaction_id": "ta-install-001",
        "old_ta_sha256": "1" * 64,
        "new_ta_sha256": "2" * 64,
        "archive_sha256": "3" * 64,
        "key_identity_sha256": "4" * 64,
        "installer_sha256": "5" * 64,
        "state_result_sha256": "6" * 64,
        "helper_sha256": "7" * 64,
    }


def run_generator(tmp_path, params):
    source = tmp_path / "params.json"
    source.write_text(json.dumps(params), encoding="utf-8")
    output = tmp_path / "install-ta.sh"
    result = subprocess.run([sys.executable, str(GENERATOR), str(source), str(output)], capture_output=True, text=True)
    return result, output


def test_generated_script_contains_reviewed_values_and_guards(tmp_path):
    params = parameters()
    result, output = run_generator(tmp_path, params)
    assert result.returncode == 0, result.stderr
    script = output.read_text(encoding="utf-8")
    assert all(value in script for value in params.values())
    assert "@@boot_id@@" not in script
    assert output.stat().st_mode & 0o777 == 0o700
    subprocess.run(["bash", "-n", str(output)], check=True)
    for guard in (
        "unexpected boot", "legacy service unmasked", "legacy service active",
        "dedicated TA returned", "previous TA mismatch", "installer mismatch",
        "state result mismatch", "key identity mismatch", "TEE client or scan error",
        "production transaction already attempted", "archive mismatch", "unexpected archive entries",
        "unsafe TA", "unsafe helper", "production TA mismatch", "helper mismatch",
        "--action activate", "--action inspect", "planned reboot",
    ):
        assert guard in script
    assert not any(line.lstrip().startswith('"$dir/tee_helper"') for line in script.splitlines())
    result = subprocess.run([sys.executable, str(GENERATOR), str(tmp_path / "params.json"), str(output)], capture_output=True, text=True)
    assert result.returncode != 0
    assert output.read_text(encoding="utf-8") == script


@pytest.mark.parametrize("field,value", [
    ("boot_id", "$(touch bad)"),
    ("hostname", "bad host; rm -rf /"),
    ("stage_dir", "relative/path"),
    ("stage_dir", "/var/lib/../etc"),
    ("transaction_id", "short"),
    ("transaction_id", "../escape"),
    ("transaction_id", "install'; touch bad; #"),
    ("archive_sha256", "a" * 63),
    ("key_identity_sha256", "A" * 64),
    ("new_ta_sha256", "1" * 64),
])
def test_invalid_parameters_never_create_script(tmp_path, field, value):
    params = parameters()
    params[field] = value
    result, output = run_generator(tmp_path, params)
    assert result.returncode != 0
    assert not output.exists()


def test_missing_extra_and_duplicate_fields_are_rejected(tmp_path):
    params = parameters()
    del params["helper_sha256"]
    result, output = run_generator(tmp_path, params)
    assert result.returncode != 0 and not output.exists()
    params = parameters()
    params["extra"] = "value"
    result, output = run_generator(tmp_path, params)
    assert result.returncode != 0 and not output.exists()
    source = tmp_path / "params.json"
    source.write_text('{"boot_id":"x","boot_id":"y"}', encoding="utf-8")
    result = subprocess.run([sys.executable, str(GENERATOR), str(source), str(output)], capture_output=True, text=True)
    assert result.returncode != 0 and "duplicate parameter" in result.stderr
    assert not output.exists()


def test_unrendered_template_refuses_before_host_checks():
    result = subprocess.run(["bash", str(HERE / "install-ta.sh")], capture_output=True, text=True)
    assert result.returncode != 0
    assert "unrendered install template" in result.stderr

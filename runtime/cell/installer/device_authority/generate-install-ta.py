#!/usr/bin/env python3
"""Render an install-ta.sh from a reviewed JSON parameter file.

Usage: python3 generate-install-ta.py PARAMETERS.json OUTPUT/install-ta.sh
The output is created exclusively; a previous transaction script is never replaced.
"""
import argparse
import json
import os
from pathlib import Path
import re
import sys

HASH_FIELDS = {
    "old_ta_sha256", "new_ta_sha256", "archive_sha256", "key_identity_sha256",
    "installer_sha256", "state_result_sha256", "helper_sha256",
}
FIELDS = HASH_FIELDS | {"boot_id", "transaction_id", "stage_dir", "hostname"}


def render(parameters):
    if not isinstance(parameters, dict) or set(parameters) != FIELDS:
        raise ValueError("parameter fields must be exactly: " + ", ".join(sorted(FIELDS)))
    for field in HASH_FIELDS:
        if not isinstance(parameters[field], str) or not re.fullmatch(r"[0-9a-f]{64}", parameters[field]):
            raise ValueError(f"invalid {field}")
    boot = parameters["boot_id"]
    if not isinstance(boot, str) or not re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", boot):
        raise ValueError("invalid boot_id")
    transaction = parameters["transaction_id"]
    if not isinstance(transaction, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{7,63}", transaction):
        raise ValueError("invalid transaction_id")
    stage_dir = parameters["stage_dir"]
    if (
        not isinstance(stage_dir, str)
        or not re.fullmatch(r"/[A-Za-z0-9._/-]{1,255}", stage_dir)
        or ".." in stage_dir.split("/")
        or stage_dir.endswith("/")
    ):
        raise ValueError("invalid stage_dir")
    hostname = parameters["hostname"]
    if not isinstance(hostname, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,63}", hostname):
        raise ValueError("invalid hostname")
    if parameters["old_ta_sha256"] == parameters["new_ta_sha256"]:
        raise ValueError("old and new TA hashes must differ")
    template = Path(__file__).with_name("install-ta.sh").read_text(encoding="utf-8")
    for field, value in parameters.items():
        marker = f"@@{field}@@"
        if template.count(marker) != 1:
            raise ValueError(f"invalid template marker {field}")
        template = template.replace(marker, value)
    return template


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("parameters", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        params = json.loads(args.parameters.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
        script = render(params)
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(script)
    except (OSError, ValueError) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 1
    return 0


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate parameter {key}")
        result[key] = value
    return result


if __name__ == "__main__":
    sys.exit(main())

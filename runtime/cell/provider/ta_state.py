"""Read-only TA job-state probe for the provider.

Classifies the same getstate receipt as the harness doctor; anything that
cannot be proved idle or closed is unsafe.
"""
from __future__ import annotations

import subprocess


def classify_getstate(returncode, output):
    if isinstance(output, bytes):
        output = output.decode('utf-8', errors='replace')
    output = output.strip()
    if '0xffff0007' in output.lower():
        return 'idle'
    if returncode != 0 or not output:
        return 'unknown'
    try:
        receipt = bytes.fromhex(output.split()[-1])
    except ValueError:
        return 'unknown'
    if len(receipt) < 133:
        return 'unknown'
    sequence = int.from_bytes(receipt[32:36], 'little')
    if sequence > 0 and not any(receipt[68:100]) and not any(receipt[101:133]):
        return 'idle'
    return 'active'


def ta_state(helper, *, runner=None):
    runner = runner or subprocess.run
    try:
        result = runner([str(helper), 'getstate'], capture_output=True, text=True, timeout=45, check=False)
    except (OSError, subprocess.SubprocessError):
        return 'unknown'
    return classify_getstate(result.returncode, (result.stdout or '') + '\n' + (result.stderr or ''))

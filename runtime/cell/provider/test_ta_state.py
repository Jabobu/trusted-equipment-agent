from types import SimpleNamespace

import pytest

from lab.lease_acceptance.boundaries.tee import Tee
from .ta_state import classify_getstate, ta_state


def receipt(sequence=0, command=False):
    data = bytearray(133)
    data[32:36] = sequence.to_bytes(4, 'little')
    if command:
        data[68] = 1
    return data.hex()


@pytest.mark.parametrize('code,out,want', [
    (1, 'TEE error 0xffff0007', 'idle'),
    (0, receipt(2), 'idle'),
    (0, receipt(0), 'active'),
    (0, receipt(2, True), 'active'),
    (1, 'bad', 'unknown'),
    (0, 'not hex', 'unknown'),
])
def test_ta_classification_matches_harness_doctor(code, out, want):
    class Site:
        def get(self, key, default=None):
            return '/release' if key == 'jetson.release_dir' else default
    class Jetson:
        def run(self, command, timeout=None):
            if command.startswith('for p in /proc/'):
                return SimpleNamespace(ok=True, stdout='', returncode=0)
            if 'getstate' in command:
                return SimpleNamespace(ok=code == 0, stdout=out, returncode=code)
            return SimpleNamespace(ok=False, stdout='', returncode=1)
    assert Tee(Site(), Jetson()).ta_job_state()['state'] == want
    assert classify_getstate(code, out) == want


def test_ta_probe_uses_injected_runner_and_fails_closed():
    calls = []
    def run(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=1, stdout='', stderr='0xffff0007')
    assert ta_state('/release/bin/tee_helper', runner=run) == 'idle'
    assert calls[0][0] == ['/release/bin/tee_helper', 'getstate']
    assert calls[0][1]['timeout'] == 45
    assert ta_state('/missing', runner=lambda *a, **k: (_ for _ in ()).throw(OSError())) == 'unknown'
    assert classify_getstate(0, '00' * 36) == 'unknown'

import hashlib
import json

import pytest

from .open_check import repeat_open_check
from .store import CustomerStore, StoreError


def test_recovery_reads_chain_again_instead_of_using_cached_confirmation(tmp_path, monkeypatch):
    from . import open_check
    spec_path = tmp_path / 'actor-spec.json'
    old = tmp_path / 'old-confirmation.json'
    old.write_text('{"status":"OPEN_CONFIRMED","block":10}')
    spec = dict(actor='apps/client/distributed_client_confirm_open.ts', transactions=0,
                args=['--out', str(old)], result_out='old-result', capture_dir='old-capture')
    raw = json.dumps(spec).encode()
    spec_path.write_bytes(raw)
    calls = []

    class Actor:
        returncode = 0
        def __init__(self, command, **kwargs):
            calls.append(command)
            fresh = json.loads(open(command[-1]).read())
            out = fresh['args'][fresh['args'].index('--out') + 1]
            with open(out, 'w') as handle:
                json.dump({'status': 'OPEN_CONFIRMED', 'block': 12}, handle)
        def wait(self, **kwargs):
            return 0

    monkeypatch.setattr(open_check.subprocess, 'Popen', Actor)
    with CustomerStore(tmp_path / 'state') as store:
        lease = 'aa' * 32
        store.create_lease(lease, 'run')
        store.append(lease, action_id='read', step='actor:run:apps/client/distributed_client_confirm_open.ts',
            kind='intent', input_digest='x', evidence=dict(spec_path=str(spec_path),
                spec_sha256=hashlib.sha256(raw).hexdigest(), command=['fixed-actor', str(spec_path)],
                read_environment={'PATH': '/usr/bin:/bin', 'AZTEC_TSX_EXTERNAL_ROOT': str(tmp_path)}))
        seen = []
        value = repeat_open_check(store, lease, validate=seen.append)
        assert value['block'] == 12
        assert seen == [value]
        assert len(calls) == 1
        assert json.loads(old.read_text())['block'] == 10


def test_cached_artifact_without_retained_read_invocation_is_insufficient(tmp_path):
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease('aa', 'run')
        with pytest.raises(StoreError, match='no retained read-only OPEN actor'):
            repeat_open_check(store, 'aa', validate=lambda v: None)


def test_timeout_keeps_read_spec_and_refuses_while_container_may_live(tmp_path, monkeypatch):
    from . import open_check, actor
    import subprocess
    spec_path = tmp_path / 'actor-spec.json'
    raw = json.dumps(dict(actor='apps/client/distributed_client_confirm_open.ts', transactions=0,
        args=['--out', str(tmp_path / 'old.json')], result_out='old', capture_dir='old')).encode()
    spec_path.write_bytes(raw)
    observed_timeouts = []

    class Hanging:
        pid = 999999
        returncode = None
        def __init__(self, *args, **kwargs):
            self.first = True
        def wait(self, timeout=None):
            if self.first:
                self.first = False
                observed_timeouts.append(timeout)
                raise subprocess.TimeoutExpired('read', timeout)
            return -9

    monkeypatch.setattr(open_check.subprocess, 'Popen', Hanging)
    monkeypatch.setattr(open_check.os, 'killpg', lambda *a: None)
    with CustomerStore(tmp_path / 'state') as store:
        store.create_lease('aa', 'run')
        store.append('aa', action_id='read', step='actor:run:apps/client/distributed_client_confirm_open.ts',
            kind='intent', input_digest='x', evidence=dict(spec_path=str(spec_path),
                spec_sha256=hashlib.sha256(raw).hexdigest(), command=['fixed', str(spec_path)],
                read_environment={'PATH': '/usr/bin:/bin', 'AZTEC_TSX_EXTERNAL_ROOT': str(tmp_path)}))
        with pytest.raises(StoreError, match='timed out'):
            repeat_open_check(store, 'aa', validate=lambda v: None)
        assert observed_timeouts == [1260]
        assert len(list(store.root.glob('open-read-*/actor-spec.json'))) == 1
        monkeypatch.setattr(actor, '_containers_gone', lambda *a: False)
        with pytest.raises(StoreError, match='previous read container may still run'):
            repeat_open_check(store, 'aa', validate=lambda v: None)

"""Regressions from Codex's review of the R2 candidate (13 November).

A manager killed during the opening's host attestation leaves the issuance blocked
(S3-1, live kill 2). Request status must name that block from the durable records,
keep the non-final status 'pending', show it only to the claim's sender, and say the
same after another restart. No second attestation runs.
"""
import json
import subprocess
from pathlib import Path

import pytest

from protocol.setup.messages import make_unsigned_message, sign_message
from protocol.setup.signing import private_key_to_public_key_hex
from protocol.opening.test_open_flow import COMMS_CLIENT_KEY
from runtime.cell.provider.actors import ActorRunner
from runtime.cell.provider.api_status import request_status
from runtime.cell.provider.setup_messages import SetupMessageStore
from runtime.cell.provider.opening import issue_packages
from runtime.cell.provider.store import Store
from runtime.cell.provider.test_opening import context

OTHER_KEY = '19' * 32
BLOCKED = 'blocked: host attestation outcome uncertain'


class Killed(BaseException):
    """The manager process dies; nothing after this point runs in it."""


class NoChain:
    def transaction_status(self, tx):
        raise AssertionError('a no-transaction actor has nothing to look up')


def runner_for(store, tmp_path, monkeypatch, launches, *, killed):
    runner = ActorRunner(store, NoChain(), require_trusted_release=False, release_dir=tmp_path / 'release', cell_run_dir=tmp_path,
                         node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker')
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command', lambda **kw: [str(kw['spec_path'])])
    monkeypatch.setattr(runner, '_stop_group', lambda *a: [])
    monkeypatch.setattr(runner, '_stop_containers', lambda *a: [])
    monkeypatch.setattr(runner, '_other_actors_gone', lambda *a: [])

    class Process:
        pid, returncode = 1, None

        def __init__(self, args, **kwargs):
            launches.append(args)

        def wait(self, timeout=None):
            if killed:
                raise Killed()
            raise subprocess.TimeoutExpired('actor', timeout)

    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen', Process)
    return runner


def _poll(tmp_path, root, monkeypatch, launches, *, killed=False):
    with Store(root) as store:
        store.set_availability = lambda value: None   # recorded once, before the first start
        ctx, _ = context(tmp_path, store)
        ctx.messages = SetupMessageStore(store)
        ctx.actors = runner_for(store, tmp_path, monkeypatch, launches, killed=killed)
        return issue_packages(ctx, current_block=2)


def _status(root, delivery):
    with Store(root) as store:
        return request_status(store.conn, delivery)


def test_killed_host_attestation_is_named_after_restart_and_never_rerun(tmp_path, monkeypatch):
    (tmp_path / 'work/aztec_runtime_state').mkdir(parents=True)
    root, launches = tmp_path / 'store', []
    with Store(root) as store:
        ctx, fields = context(tmp_path, store)
        own = SetupMessageStore(store).add_inbox(sign_message(make_unsigned_message('OpeningRequest', **fields), COMMS_CLIENT_KEY))
    with pytest.raises(Killed):
        _poll(tmp_path, root, monkeypatch, launches, killed=True)
    assert len(launches) == 1
    # Restarted, before the first poll: only the intent is durable, which is also
    # what an attestation still running looks like. Nothing is claimed yet.
    assert _status(root, own) == {'request_id': own, 'status': 'pending', 'reason': 'issuing'}

    outcome = _poll(tmp_path, root, monkeypatch, launches)
    assert outcome[0]['status'] == 'blocked'
    assert len(launches) == 1
    assert _status(root, own) == {'request_id': own, 'status': 'pending', 'reason': BLOCKED}

    # Another restart and poll: the same named block, still one attestation.
    _poll(tmp_path, root, monkeypatch, launches)
    assert len(launches) == 1
    assert _status(root, own) == {'request_id': own, 'status': 'pending', 'reason': BLOCKED}

    # Another customer re-signing the same request learns nothing about it.
    with Store(root) as store:
        other = SetupMessageStore(store).add_inbox(sign_message(
            {**json.loads(store.conn.execute('SELECT envelope_json FROM inbox WHERE delivery_id=?', (own,)).fetchone()[0]),
             'sender_pubkey': private_key_to_public_key_hex(OTHER_KEY)}, OTHER_KEY))
    _poll(tmp_path, root, monkeypatch, launches)
    status = _status(root, other)
    assert status['status'] == 'refused' and 'attestation' not in json.dumps(status)
    assert len(launches) == 1


def test_attestation_that_failed_cleanly_is_still_issuing(tmp_path, monkeypatch):
    """A retryable failure is not a block: the next poll may issue the package."""
    root = tmp_path / 'store'
    with Store(root) as store:
        ctx, fields = context(tmp_path, store)
        ctx.messages = SetupMessageStore(store)
        own = ctx.messages.add_inbox(sign_message(make_unsigned_message('OpeningRequest', **fields), COMMS_CLIENT_KEY))
        from runtime.cell.provider.interfaces import ActorResult
        ctx.actors.results = [ActorResult('failed_nothing_sent', reason='actor failed before any transaction')]
        assert issue_packages(ctx, current_block=1)[0]['status'] == 'failed'
        assert request_status(store.conn, own) == {'request_id': own, 'status': 'pending', 'reason': 'issuing'}
        assert issue_packages(ctx, current_block=2)[0]['status'] == 'issued'
        assert request_status(store.conn, own)['status'] == 'issued'

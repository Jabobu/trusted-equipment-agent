"""Host checks for lab entry and customer wallet routing."""
import hashlib
import json
import shlex
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from lab.lease_acceptance.boundaries.actors import ActorError, Actors, actor_spec
from lab.lease_acceptance.boundaries.shell import Result, Shell
from lab.lease_acceptance.model import RunContext, StepFailed
from lab.lease_acceptance.runner import artifact
from lab.lease_acceptance.scenarios import load
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.steps import settlement
from lab.lease_acceptance.steps.customer_runtime import SETTLEMENT_PROOF_ACTOR, run_customer_stage
from runtime.client.customer.store import CustomerStore


def context(tmp_path, chain):
    site = Site(tmp_path / 'site.json', {'repository': str(tmp_path), 'chain': chain})
    return RunContext(site=site, params={}, outputs={}, run_dir=tmp_path, step_dir=tmp_path,
                      boundaries={}, dry_run=False)


@pytest.mark.parametrize('account', [{'alias': 'c', 'address': '0x1'}, None])
def test_customer_wallet_lock_and_timeout(tmp_path, account):
    data = {'repository': str(tmp_path), 'customer': {'role_root': str(tmp_path)},
            'chain': {'node_url': 'http://node', 'l1_url': 'http://l1'},
            'workstation': {'toolchain': {'node': '/node', 'noir_execute': '/noir', 'bb': '/bb', 'crs_dir': '/crs'}}}
    shell = MagicMock()
    shell.run.return_value = Result((), 0, '', '')
    actors = Actors(Site(tmp_path / 'site', data), shell, None)
    workdir = tmp_path / 'work'
    workdir.mkdir()
    spec = actor_spec(actor='proof.ts', args=[], capture_dir=str(workdir / 'capture'), transactions=0,
                      result_out=str(workdir / 'result'), account=account)
    with patch.object(actors, '_result', return_value={}):
        actors.run_customer(spec, run_id='r', workdir=workdir, timeout=1000)
    args = shell.run.call_args.args[0]
    if account:
        assert args[args.index('--wallet-lock') + 1] == str(tmp_path / 'aztec_runtime_state/.wallet.lock')
        assert shell.run.call_args.kwargs['timeout'] == 1360
    else:
        assert '--wallet-lock' not in args
        assert shell.run.call_args.kwargs['timeout'] == 1000


def test_customer_actor_stage_calls_runtime_and_reuses_staged_bytes(tmp_path):
    data = {'repository': str(tmp_path), 'customer': {'role_root': str(tmp_path), 'comms_private_key': '/key'},
            'provider': {'endpoint_file': '/endpoint'}, 'cell': {'comms_public_key': 'ab'},
            'chain': {'node_url': 'http://node', 'l1_url': 'http://l1'},
            'workstation': {'toolchain': {'node': '/node', 'noir_execute': '/noir', 'bb': '/bb', 'crs_dir': '/crs'}}}
    site = Site(tmp_path / 'site', data)
    actors = Actors(site, MagicMock(), None)
    calls = []
    def run(argv, timeout):
        calls.append((argv, timeout))
        return Result(tuple(argv), 0, json.dumps({'status': 'received', 'actor_result': {'status': 'done', 'record': {'ok': True}, 'sent': []}}), '')
    actors.run_customer_python = run
    ctx = RunContext(site=site, params={}, outputs={}, run_dir=tmp_path, step_dir=tmp_path,
                     boundaries={'actors': actors}, dry_run=False)
    def args(ctx, wd):
        (wd / 'private.json').write_text('{}')
        return ['--out', str(wd / 'result.json'), '--private-state', str(wd / 'private.json')]
    kw = dict(step='authorize', actor='apps/client/distributed_client_authorize_open.ts', args=args,
              transactions=0, account=None, anchor=None, seed_capture=None, timeout=300, run_id='run')
    wd, result = run_customer_stage(ctx, **kw)
    staged = (wd / 'customer-actor-stage.json').read_bytes()
    wd2, _ = run_customer_stage(ctx, **kw)
    assert wd2 == wd and (wd2 / 'customer-actor-stage.json').read_bytes() == staged
    assert result['ok'] and result['sent'] == []
    argv, timeout = calls[0]
    assert argv[:2] == ['-m', 'runtime.client.customer']
    assert argv[argv.index('lease') + 1] == 'authorize'
    assert '--actor-spec' in argv and '--actor-config' in argv
    assert argv[argv.index('--operation') + 1] == 'complete'
    assert timeout == 780
    with pytest.raises(ActorError, match='stored customer stage uses a different operation'):
        run_customer_stage(ctx, **kw, actor_only=True)
    assert len(calls) == 2


@pytest.mark.parametrize('legacy_stages', [True, False])
def test_dispute_proofs_use_distinct_immutable_runtime_actions(tmp_path, legacy_stages):
    # Exercise the real customer CLI and journal. Replace the native actor with
    # a local output writer and stub Docker's empty container listing.
    (tmp_path / 'runtime').symlink_to(Path(__file__).resolve().parents[3] / 'runtime', target_is_directory=True)
    wrapper = tmp_path / 'aztec/scripts/run_native_actor.sh'
    wrapper.parent.mkdir(parents=True)
    actor = tmp_path / 'fixture_actor.py'
    actor.write_text("""import json
import os
import sys
from pathlib import Path

assert '--wallet-lock' not in sys.argv
spec = json.loads(Path(sys.argv[-2]).read_text())
assert spec['transactions'] == 0 and spec['account'] is None
args = spec['args']
sequence = int(args[args.index('--sequence') + 1])
Path(args[args.index('--out') + 1]).write_text(json.dumps(sequence))
Path(spec['result_out']).write_text('{"ok": true, "sent": []}')
with (Path(os.environ['AZTEC_TSX_EXTERNAL_ROOT']) / 'launches').open('a') as launches:
    launches.write(f'{sequence}\\n')
""")
    wrapper.write_text(f'exec {shlex.quote(sys.executable)} {shlex.quote(str(actor))} "$@"\n')
    docker = tmp_path / 'toolchain/docker'
    docker.parent.mkdir()
    docker.write_text('#!/bin/sh\nexit 0\n')
    docker.chmod(0o700)
    role_root, state = tmp_path / 'role', tmp_path / 'state'
    data = {'repository': str(tmp_path), 'customer': {'role_root': str(role_root), 'state_dir': str(state)},
            'chain': {'node_url': 'http://node', 'l1_url': 'http://l1'},
            'workstation': {'python': sys.executable, 'toolchain': {'node': str(docker.with_name('node')),
                            'noir_execute': '/noir', 'bb': '/bb', 'crs_dir': '/crs'}}}
    site = Site(tmp_path / 'site', data)
    actors = Actors(site, Shell(), None)
    deal, run = 'dd' * 32, 'run-1'
    with CustomerStore(state) as store:
        store.create_lease(deal, run, state='OPEN')
    receipts = tmp_path / 'receipts.json'
    receipts.write_text('{}')
    ctx = RunContext(site=site, params={'sequence_one': 1, 'sequence_two': 2},
                     outputs={'deal_id': deal, 'live_receipts': artifact(receipts)},
                     run_dir=tmp_path / run, step_dir=tmp_path, boundaries={'actors': actors}, dry_run=False)
    steps = {step.id: step for step in load('dispute_release_next_lease').steps}
    close, final = steps['close_proof'], steps['final_proof']
    stage_root = role_root / 'lease-acceptance/runtime-stages' / hashlib.sha256(run.encode()).hexdigest()
    stage_names = ('customer-actor-stage.json', 'actor-spec.json', 'customer-actor-config.json')
    paths = [stage_root / step.id / name for step in (close, final) for name in stage_names]
    old_route = settlement.prove_settlement('final_proof', sequence_from='sequence_two')
    if legacy_stages:
        # Recreate the stage files written before proof purposes were persisted.
        def before_launch(argv, *, timeout):
            return Result(tuple(argv), 1, '{"status":"blocked","reason":"prelaunch fixture"}', '')

        with patch.object(actors, 'run_customer_python', side_effect=before_launch):
            for step in (close, final):
                with pytest.raises(StepFailed, match='prelaunch fixture'):
                    step.run(ctx)
                path = stage_root / step.id / 'customer-actor-stage.json'
                spec = json.loads(path.read_bytes())
                spec.pop('proof_purpose', None)
                path.write_text(json.dumps(spec, sort_keys=True))
        retained = [path.read_bytes() for path in paths]

    closed = close.perform(ctx)
    if legacy_stages:
        with pytest.raises(StepFailed, match='actor step inputs changed'):
            old_route.perform(ctx)
    finalized = final.perform(ctx)
    for result, step_id, sequence in ((closed, close.id, 1), (finalized, final.id, 2)):
        assert result[f'{step_id}_sequence'] == sequence
        assert result[f'{step_id}_transactions'] == []
        assert json.loads(Path(result[step_id]).read_text()) == sequence

    if not legacy_stages:
        retained = [path.read_bytes() for path in paths]
        assert json.loads(retained[0])['proof_purpose'] == 'close'
        assert json.loads(retained[3])['proof_purpose'] == 'finalize'
        with pytest.raises(StepFailed, match='stored settlement proof uses a different purpose'):
            old_route.perform(ctx)

    assert close.perform(ctx) == closed
    assert final.perform(ctx) == finalized
    assert [path.read_bytes() for path in paths] == retained
    for path in paths[3:5]:
        spec = json.loads(path.read_bytes())
        args = spec['args']
        args[args.index('--sequence') + 1] = '1'
        path.write_text(json.dumps(spec, sort_keys=True))
    with pytest.raises(StepFailed, match='actor step inputs changed'):
        final.perform(ctx)
    assert (role_root / 'launches').read_text().splitlines() == ['1', '2']
    with CustomerStore(state) as store:
        assert store.lease_status(deal)['state'] == 'OPEN'
        actions = store.records(deal)
    assert [(a['step'], a['kind']) for a in actions] == [
        (f'actor:{purpose}:{SETTLEMENT_PROOF_ACTOR}', kind)
        for purpose in ('close', 'finalize') for kind in ('intent', 'result')]
    assert [a['evidence']['status'] for a in actions if a['kind'] == 'result'] == ['done', 'done']


@pytest.mark.parametrize(('overrides', 'message'), [
    ({'proof_purpose': 'fund'}, 'proof purpose must be close or finalize'),
    ({'actor': 'apps/client/distributed_client_close_finalize.ts'}, 'requires the customer settlement proof actor'),
    ({'account': {'alias': 'customer'}}, 'requires zero transactions and no wallet account'),
    ({'transactions': 1}, 'requires zero transactions and no wallet account'),
])
def test_customer_proof_purpose_refuses_other_actor_commands(overrides, message):
    stage = dict(step='proof', actor=SETTLEMENT_PROOF_ACTOR, args=None, transactions=0,
                 account=None, anchor=None, seed_capture=None, timeout=10, run_id='run', proof_purpose='finalize')
    with pytest.raises(ActorError, match=message):
        run_customer_stage(None, **(stage | overrides))


def test_cell_actor_refuses_customer_proof_purpose():
    with pytest.raises(ValueError, match='requires the wallet-free customer settlement proof actor'):
        settlement.prove_settlement('proof', sequence_from='sequence_two', role='cell', purpose='finalize')


@pytest.mark.parametrize(('scenario', 'operation'), [
    ('normal_paid_lifecycle', 'complete'),
    ('manager_kill_during_attestation', 'actor'),
])
def test_prepare_only_defers_the_provider_exchange_for_attestation_fault(tmp_path, scenario, operation):
    root = tmp_path / 'role'
    state = tmp_path / 'results'
    state.mkdir()
    registration = state / 'registration.json'
    registration.write_text('{}')
    site = Site(tmp_path / 'site', {
        'repository': str(tmp_path), 'customer': {'role_root': str(root), 'comms_private_key': '/key',
                                                 'account': {'alias': 'customer', 'address': '0x123'}},
        'provider': {'endpoint_file': '/endpoint'}, 'cell': {'comms_public_key': 'ab'},
        'chain': {'node_url': 'http://node', 'l1_url': 'http://l1'},
        'workstation': {'toolchain': {'node': '/node', 'noir_execute': '/noir', 'bb': '/bb', 'crs_dir': '/crs'}},
    })
    actors = Actors(site, MagicMock(), None)
    deal_id = 'ab' * 32

    def run(argv, *, timeout):
        assert argv[argv.index('lease') + 1] == 'request'
        assert argv[argv.index('--operation') + 1] == operation
        config = json.loads(Path(argv[argv.index('--actor-config') + 1]).read_bytes())
        assert config.get('provider_endpoint') == ('/endpoint' if operation == 'complete' else None)
        spec = json.loads(Path(argv[argv.index('--actor-spec') + 1]).read_bytes())
        assert spec['transactions'] == 2
        assert spec.get('actor_only', False) == (operation == 'actor')
        args = spec['args']
        for flag, value in (
            ('--out', {'status': 'PRE_DEAL_CLIENT_READY', 'deployed': {'token_address': '0x456'},
                       'run': {'deal_id_hex': deal_id}}),
            ('--opening-request-out', {'opening_request_hex': 'ab'}),
            ('--private-state-out', {}),
        ):
            Path(args[args.index(flag) + 1]).write_text(json.dumps(value))
        actor = {'status': 'done', 'record': {}, 'sent': ['tx1', 'tx2']}
        reply = {'status': 'issued', 'actor_result': actor} if operation == 'complete' else actor
        return Result(tuple(argv), 0, json.dumps(reply), '')

    actors.run_customer_python = run
    steps = load(scenario).steps
    prepare = next(step for step in steps if step.id == 'prepare_customer')
    ctx = RunContext(site=site, params={'escrow_amount': 1000},
                     outputs={'registration_input': artifact(registration)}, run_dir=state, step_dir=state,
                     boundaries={'actors': actors}, dry_run=False)
    outputs = prepare.perform(ctx)
    assert outputs['deal_id'] == deal_id and outputs['prepare_customer_transactions'] == ['tx1', 'tx2']
    if operation == 'actor':
        ids = [step.id for step in steps]
        assert ids.index('prepare_customer') < ids.index('post_opening_request')
        assert ids.index('post_opening_request') + 1 == ids.index('interrupt_manager_during_attestation')


def test_open_confirmation_observes_runtime_output_without_actor(tmp_path):
    import json
    from lab.lease_acceptance.runner import artifact
    from lab.lease_acceptance.steps.session import confirm_open
    wd = tmp_path / 'session'
    wd.mkdir()
    notice = {'message_type': 'OpenAcceptedNotice', 'tx_hash': '1' * 64}
    (wd / 'OpenAcceptedNotice.json').write_text(json.dumps(notice))
    (wd / 'OPEN_CONFIRMED.json').write_text(json.dumps({'status': 'OPEN_CONFIRMED', 'latest_receipt_hash': '0x' + 'a' * 64}))
    earlier = tmp_path / 'notice.json'
    earlier.write_text(json.dumps(notice))
    ctx = context(tmp_path, {})
    ctx._outputs.update({'customer_session': {'workdir': str(wd)}, 'open_accepted_notice': artifact(earlier),
                         'receipt0_field_hash': 'a' * 64})
    step = confirm_open(notice_timeout=0)
    assert step.tier.value == 'local'
    result = step.run(ctx)
    assert json.loads(Path(result['open_confirmed']['artifact']).read_text())['status'] == 'OPEN_CONFIRMED'
    (wd / 'OPEN_CONFIRMED.json').write_text(json.dumps({'status': 'OPEN_CONFIRMED', 'latest_receipt_hash': 'b' * 64}))
    with pytest.raises(StepFailed, match='did not confirm Receipt0'):
        step.run(ctx)


@pytest.mark.parametrize(('scenario', 'step_id', 'fault_flags', 'has_work'), [
    ('normal_paid_lifecycle', 'start_customer_session', (), True),
    ('abandoned_after_begin', 'start_customer_session', ('--leave-receipt0-unconfirmed',), False),
    ('abandoned_with_operation_pending', 'start_customer_session', ('--leave-prc-operation-pending',), True),
    ('coordinator_restart_after_accepted_work', 'start_customer_session', ('--stop-after-first-prc-operation',), True),
    ('zero_work_close_release', 'start_customer_session', (), False),
    ('deviated_evidence_abort', 'start_customer_session', ('--prc-fault-mode', 'deviated'), True),
    ('incomplete_evidence_abort', 'start_customer_session', ('--prc-fault-mode', 'incomplete'), True),
    ('response_loss_pending', 'start_customer_session', ('--prc-response-loss',), True),
    ('response_loss_reconnect', 'start_customer_session', ('--prc-response-loss', '--prc-response-loss-reconnect'), True),
    ('forged_intent_refused', 'start_customer_session', ('--prc-forged-intent',), True),
    ('scope_enforcement', 'a_only_start_customer_session', ('--prc-out-of-scope-intent',), True),
    ('dispute_release_next_lease', 'next_start_customer_session', ('--prc-replay-intent',), False),
])
def test_fresh_session_configuration_and_manifest_mount(tmp_path, scenario, step_id, fault_flags, has_work):
    from lab.lease_acceptance.steps import session

    run_dir = tmp_path / 'run-1'
    run_dir.mkdir()
    step_dir = tmp_path / 'step'
    step_dir.mkdir()
    root = tmp_path / 'customer'
    root.mkdir()
    package = tmp_path / 'package.json'
    package.write_text(json.dumps({'coordinator_tls_cert_pem': 'CERT'}))
    placeholder = run_dir / 'deposit-manifest.json'
    placeholder.write_bytes(b'{"manifest":"retained exact bytes"}\n')
    anchor = {'number': 42, 'hash': '0x' + 'aa' * 32}
    site = Site(tmp_path / 'site', {'repository': str(tmp_path), 'customer': {'role_root': str(root),
        'account': {'alias': 'customer', 'address': '0x123'}, 'comms_private_key': '/key', 'comms_public_key': 'aa'},
        'chain': {'node_url': 'http://node', 'l1_url': 'http://l1', 'anchor_block': anchor},
        'provider': {'endpoint_file': '/endpoint'},
        'workstation': {'toolchain': {'node': '/node', 'noir_execute': '/noir', 'bb': '/bb', 'crs_dir': '/crs'}},
        'ros_link': {'jetson_ipv4': '192.0.2.1'}, 'jetson': {'coordinator_tls_port': 9443},
        'cell': {'comms_public_key': 'bb'}, 'controller': {'policy_fingerprint': 'cc'}})
    class Actors:
        customer_root = root
        repo = tmp_path
        node_url = 'http://node'
        def customer_workdir(self, run_id, step):
            path = root / step
            path.mkdir()
            return path
        def start_customer_python(self, argv, log):
            self.argv = argv
            config = json.loads(Path(argv[argv.index('--actor-config') + 1]).read_text())
            assert config['customer_account'] == site.require('customer.account')
            assert config['timeout_seconds'] == 900 and config['node_url'] == 'http://node'
            assert config['anchor'] == anchor
            args = json.loads(Path(argv[argv.index('--session-args') + 1]).read_text())
            self.session_args = args
            staged = Path(args[args.index('--manifest') + 1])
            assert staged.is_relative_to(root) and not placeholder.is_relative_to(root)
            assert staged.read_bytes() == placeholder.read_bytes()
            assert artifact(staged)['sha256'] == artifact(placeholder)['sha256']
            if '--leave-receipt0-unconfirmed' in args:
                assert '--wait-open-accepted' not in args and '--save-receipts' not in args
                assert '--close-job' not in args
                Path(args[args.index('--receipt-out') + 1]).write_text('aa' * 334)
            else:
                ready = Path(args[args.index('--out') + 1])
                ready.write_text(json.dumps({'message_type': 'Receipt0Ready', 'run_id': argv[argv.index('--run-id') + 1],
                                             'receipt_0_hash': 'aa' * 32, 'job_id': 'bb' * 32}))
            return SimpleNamespace(pid=1234, poll=lambda: None)
    actors = Actors()
    outputs = {'deposit_manifest': artifact(placeholder), 'customer_private_state': '/private',
               'opening_package': artifact(package), 'opening_authorization': artifact(placeholder),
               'init_deposit_notice': artifact(placeholder), 'prc_signed_agreement': '/agreement',
               'deal_id': 'dd' * 32, 'prc_work_spec': artifact(placeholder), 'prc_work_output': str(root / 'prior')}
    for prefix in ('next_', 'a_only_'):
        if step_id.startswith(prefix):
            outputs.update({f'{prefix}{key}': value for key, value in tuple(outputs.items()) if key != 'prc_work_output'})
    ctx = RunContext(site=site, params={}, outputs=outputs, run_dir=run_dir, step_dir=step_dir,
                     boundaries={'actors': actors}, dry_run=False)
    try:
        start = next(step for step in load(scenario).steps if step.id == step_id)
        result = start.run(ctx)
        assert result[step_id.removesuffix('start_customer_session') + 'customer_session']['pid'] == 1234
        assert actors.argv[actors.argv.index('--operation') + 1] == 'session'
        assert '--actor-config' in actors.argv
        assert '--resume' not in actors.argv and '--resume' not in actors.session_args
        assert ('--lab-only' in actors.session_args) == bool(fault_flags)
        assert all(flag in actors.session_args for flag in fault_flags)
        assert '--prc-work-spec' not in actors.session_args
        assert ('--work' in actors.argv) == has_work
        if has_work:
            assert actors.argv[actors.argv.index('--work') + 1] == str(placeholder)
    finally:
        session.SESSIONS.pop('run-1', None)
        session.SESSIONS.pop('run-1-next', None)


def test_fresh_session_refuses_changed_deposit_manifest_before_launch(tmp_path):
    from lab.lease_acceptance.steps import session

    root = tmp_path / 'role'
    root.mkdir()
    manifest = tmp_path / 'retained-deposit.json'
    manifest.write_text('{}')
    retained = artifact(manifest)
    manifest.write_text('{"changed": true}')
    opening = tmp_path / 'package.json'
    opening.write_text('{"coordinator_tls_cert_pem":"CERT"}')
    actors = MagicMock()
    actors.customer_workdir.return_value = root
    ctx = RunContext(site=Site(tmp_path / 'site', {}), params={},
                     outputs={'deposit_manifest': retained, 'opening_package': artifact(opening)},
                     run_dir=tmp_path, step_dir=tmp_path, boundaries={'actors': actors}, dry_run=False)
    with pytest.raises(StepFailed, match='deposit_manifest changed since it was recorded'):
        session.start_customer_session().run(ctx)
    actors.start_customer_python.assert_not_called()


def test_finalized_channel_observation_binds_receipt_to_proof(tmp_path):
    import json
    from lab.lease_acceptance.steps.settlement import observe_finalized_channel
    proof = tmp_path / 'proof.json'
    proof.write_text(json.dumps({'publicInputs': ['0x123']}))
    run_dir, step_dir = tmp_path / 'run-1', tmp_path / 'step'
    run_dir.mkdir()
    step_dir.mkdir()
    site = Site(tmp_path / 'site', {'repository': str(tmp_path), 'chain': {},
                                    'customer': {'account': {'alias': 'c', 'address': '0x1'}}})
    class Actors:
        final = '0x123'
        def customer_workdir(self, run_id, step):
            path = tmp_path / step
            (path / 'capture').mkdir(parents=True, exist_ok=True)
            return path
        def run_customer(self, spec, *, run_id, workdir, timeout):
            assert spec['transactions'] == 0 and spec['account']['alias'] == 'c'
            (workdir / 'channel.json').write_text(json.dumps({'status': '0x4', 'settled_sequence': '0x2',
                                                               'final_receipt_hash': self.final}))
            return {'ok': True, 'sent': []}
    actors = Actors()
    ctx = RunContext(site=site, params={'seq': 2}, outputs={'channel_address': '0x1', 'proof': str(proof)},
                     run_dir=run_dir, step_dir=step_dir, boundaries={'actors': actors}, dry_run=False)
    step = observe_finalized_channel(sequence_from='seq', proof_from='proof')
    assert step.perform(ctx)['finalize_channel_final_receipt_hash'] == '0x123'
    actors.final = '0x124'
    with pytest.raises(StepFailed, match='differs from the settlement proof'):
        step.perform(ctx)


def test_mutating_stage_uses_its_own_private_state_copy(tmp_path):
    from lab.lease_acceptance.steps.opening import _private_state_copy
    from lab.lease_acceptance.steps.customer_runtime import _effect_checks
    original = tmp_path / 'original.json'
    original.write_text('{"phase":"OUTSTANDING"}')
    work = tmp_path / 'stage'
    work.mkdir()
    ctx = context(tmp_path, {})
    ctx._outputs['customer_private_state'] = str(original)
    copied = Path(_private_state_copy(ctx, work))
    assert copied.stat().st_mode & 0o777 == 0o600
    copied.write_text('{"phase":"AUTHORIZED"}')
    assert original.read_text() == '{"phase":"OUTSTANDING"}'
    effects = _effect_checks('apps/client/distributed_client_authorize_open.ts',
                             ['--private-state', str(copied), '--out', str(work / 'auth.json')])
    assert {'path': str(copied), 'check': 'exists'} in effects
    with pytest.raises(FileExistsError):
        _private_state_copy(ctx, work)

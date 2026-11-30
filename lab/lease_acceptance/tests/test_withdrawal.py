"""Customer binding, retained retries, recovery inputs, and scenario wiring."""
import contextlib
import io
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from lab.lease_acceptance import cli, runner
from lab.lease_acceptance.actors import customer_protocol
from lab.lease_acceptance.model import Outcome, Scenario, Step, StepFailed, Tier
from lab.lease_acceptance.runner import artifact
from lab.lease_acceptance.scenarios import RECOVERY_NAMES, load
from lab.lease_acceptance.steps.withdrawal import (build_package_withdrawal, load_prior_package,
                                                  post_package_withdrawal, wait_withdrawal_result)
from lab.lease_acceptance.tests.test_scenarios_and_steps import ctx
from protocol.setup.messages import make_unsigned_message, message_hash_hex, sign_message
from protocol.setup.signing import private_key_to_public_key_hex
from protocol.opening.test_coordinator_auth import _materials
from protocol.opening.test_open_flow import COMMS_CELL_KEY, COMMS_CLIENT_KEY


class Actors:
    def __init__(self, root):
        self.customer_root = Path(root)
        self.count = 0

    def customer_workdir(self, run_id, step):
        self.count += 1
        path = self.customer_root / 'fake-customer' / str(self.count)
        path.mkdir(parents=True)
        return path

    def run_customer_python(self, args, timeout):
        tool = args[args.index('--tool') + 1]
        options = json.loads(Path(args[args.index('--args-json') + 1]).read_text())
        legacy_args = [tool]
        for key, value in options.items():
            legacy_args += ['--' + key.replace('_', '-'), str(value)]
        output = io.StringIO()
        try:
            with contextlib.redirect_stdout(output):
                customer_protocol.main(legacy_args)
        except (ValueError, SystemExit) as exc:
            return SimpleNamespace(ok=False, stdout='', stderr=str(exc))
        return SimpleNamespace(ok=True, stdout=output.getvalue(), stderr='')


def materials(tmp_path):
    _, package, _, _, _ = _materials()
    package_path = tmp_path / 'OpeningPackage.json'
    package_path.write_text(json.dumps(package))
    state = tmp_path / 'customer-state.json'
    state.write_text(json.dumps({'run_id': package['run_id'], 'deal_id': '0x' + package['deal_id'],
                                'opening_request_hex': package['opening_request_hex'],
                                'opening_request_hash': package['opening_request_hash']}))
    state.chmod(0o600)
    key = tmp_path / 'customer-key.json'
    key.write_text(json.dumps({'private_key': COMMS_CLIENT_KEY}))
    context = ctx(tmp_path, outputs={'opening_package': artifact(package_path),
                                    'customer_private_state': str(state)}, boundaries={'actors': Actors(tmp_path)})
    context.site.data.update({'customer': {'comms_private_key': str(key)},
                              'cell': {'comms_public_key': package['sender_pubkey']}})
    return context, package


def result_for(package, withdrawal, **changes):
    fields = dict(run_id=package['run_id'], deal_id=package['deal_id'],
                  sender_pubkey=package['sender_pubkey'], opening_package_hash=message_hash_hex(package),
                  opening_request_hash=package['opening_request_hash'],
                  client_comms_pubkey=withdrawal['sender_pubkey'], withdrawal_hash=message_hash_hex(withdrawal),
                  outcome='withdrawn', reason='')
    fields.update(changes)
    key = COMMS_CELL_KEY if fields['sender_pubkey'] == package['sender_pubkey'] else '03' * 32
    return sign_message(make_unsigned_message('PackageWithdrawalResult', **fields), key)


def build(context):
    outputs = build_package_withdrawal().perform(context)
    context._outputs.update(outputs)
    return json.loads(Path(outputs['package_withdrawal']['artifact']).read_text())


def test_customer_persists_identical_signed_withdrawal_and_posts_original_run(tmp_path):
    context, package = materials(tmp_path)
    message = build(context)
    saved = Path(context.get('package_withdrawal')['artifact']).read_bytes()
    assert build(context) == message
    assert Path(context.get('package_withdrawal')['artifact']).read_bytes() == saved
    assert message['run_id'] != context.run_dir.name
    class FakeProvider:
        def post(self, value):
            self.message = value
            return '9'
    provider = FakeProvider()
    def api(ctx, operation, *, message_path, **kwargs):
        return {'request_id': provider.post(json.loads(Path(message_path).read_text()))}
    with patch('lab.lease_acceptance.steps.customer_runtime.call_customer_api', side_effect=api):
        assert post_package_withdrawal().perform(context) == {'post_package_withdrawal_request_id': '9'}
    assert provider.message == message
    assert message['opening_package_hash'] == message_hash_hex(package)
    assert message['cell_comms_pubkey'] == package['sender_pubkey']


@pytest.mark.parametrize('field,value', [
    ('run_id', 'other-run'), ('deal_id', '11' * 32), ('opening_request_hash', '22' * 32),
    ('opening_request_hex', 'ab' * 256),
])
def test_customer_cannot_withdraw_using_another_state(tmp_path, field, value):
    context, _ = materials(tmp_path)
    path = Path(context.get('customer_private_state'))
    state = json.loads(path.read_text())
    path.write_text(json.dumps({**state, field: value}))
    with pytest.raises(StepFailed, match='state does not match'):
        build(context)


@pytest.mark.parametrize('deciding_newer', [False, True])
def test_customer_accepts_result_for_either_signed_request(tmp_path, deciding_newer):
    context, package = materials(tmp_path)
    first = build(context)
    newer = sign_message({**first, 'generated_at': '2026-11-12T19:00:00Z'}, COMMS_CLIENT_KEY)
    deciding, waiting = (newer, first) if deciding_newer else (first, newer)
    result = result_for(package, deciding)
    assert message_hash_hex(waiting) != result['withdrawal_hash']
    client = private_key_to_public_key_hex(COMMS_CLIENT_KEY)
    assert customer_protocol.validate_withdrawal_result(package, result, client_pubkey=client) == message_hash_hex(deciding)
    # Results for either immutable provider decision are accepted by binding.
    refusal = result_for(package, deciding, outcome='refused', reason='admitted')
    assert customer_protocol.validate_withdrawal_result(package, refusal, client_pubkey=client) == message_hash_hex(deciding)
    # The wait finishes on the bound decision, regardless of request order.
    Path(context.get('package_withdrawal')['artifact']).write_text(json.dumps(waiting))
    with patch('lab.lease_acceptance.steps.customer_runtime.call_customer_api', return_value={'messages': [result]}):
        output = wait_withdrawal_result(timeout=0).perform(context)
    assert output['withdrawal_outcome'] == 'withdrawn'
    assert output['deciding_withdrawal_hash'] == message_hash_hex(deciding)


@pytest.mark.parametrize('field,value', [
    ('run_id', 'other-run'), ('deal_id', '11' * 32), ('opening_package_hash', '22' * 32),
    ('opening_request_hash', '33' * 32), ('client_comms_pubkey', private_key_to_public_key_hex('04' * 32)),
    ('sender_pubkey', private_key_to_public_key_hex('03' * 32)), ('signature', '00' * 64),
])
def test_customer_rejects_each_mismatched_result_for_both_request_hashes(tmp_path, field, value):
    context, package = materials(tmp_path)
    first = build(context)
    newer = sign_message({**first, 'generated_at': '2026-11-12T19:00:00Z'}, COMMS_CLIENT_KEY)
    for deciding in (first, newer):
        if field == 'signature':
            result = {**result_for(package, deciding), field: value}
        else:
            result = result_for(package, deciding, **{field: value})
        with pytest.raises(ValueError):
            customer_protocol.validate_withdrawal_result(package, result, client_pubkey=first['sender_pubkey'])


def test_wait_refuses_invalid_provider_response(tmp_path):
    context, package = materials(tmp_path)
    build(context)
    # The customer runtime refuses a response containing forged or mismatched
    # messages; its signature and binding checks are covered in test_api_cli.
    with patch('lab.lease_acceptance.steps.customer_runtime.call_customer_api', side_effect=RuntimeError('invalid provider response')):
        with pytest.raises(StepFailed, match='timed out'):
            wait_withdrawal_result(timeout=0).perform(context)
    assert not (context.step_dir / 'PackageWithdrawalResult.json').exists()


def test_wait_does_not_accept_a_mismatched_result(tmp_path):
    context, package = materials(tmp_path)
    build(context)
    with patch('lab.lease_acceptance.steps.customer_runtime.call_customer_api', side_effect=RuntimeError('mismatched customer')):
        with pytest.raises(StepFailed, match='timed out'):
            wait_withdrawal_result(timeout=0).perform(context)


def test_recovery_loads_retained_package_and_state_then_builds_original_identity(tmp_path):
    context, package = materials(tmp_path)
    source = tmp_path / 'normal_paid_lifecycle' / package['run_id']
    folder = source / 'steps' / '01-package'
    folder.mkdir(parents=True)
    package_path = folder / 'OpeningPackage.json'
    package_path.write_text(json.dumps(package))
    index_path = source / 'run-index.json'
    index_path.write_text(json.dumps({'run_id': package['run_id'], 'steps': [
        {'status': 'passed', 'outputs': {'opening_package': artifact(package_path),
                                       'customer_private_state': context.get('customer_private_state')}}]}))
    context.params['from_run'] = package['run_id']
    outputs = load_prior_package().perform(context)
    context._outputs.update(outputs)
    assert outputs['source_run_index'] == artifact(index_path)
    assert build(context)['run_id'] == package['run_id']
    package_path.write_text('{}')
    with pytest.raises(StepFailed, match='artifact changed'):
        load_prior_package().perform(context)


@pytest.mark.parametrize('from_run', [None, '', '../other', '.', '..', 'missing'])
def test_recovery_rejects_missing_or_unsafe_run_ids(tmp_path, from_run):
    context = ctx(tmp_path, params={'from_run': from_run})
    with pytest.raises(StepFailed):
        load_prior_package().perform(context)


def test_scenarios_withdraw_before_escrow_recovery_and_plan_cleanly():
    # S2-6: the unopened scenarios withdraw first so the same customer can lease at once.
    # The runtime's `lease recover` itself does not require a withdrawal (runtime tests).
    for name, recovery in [('unopened_cancel', 'cancel'), ('unopened_deadline_refund', 'refund')]:
        scenario = load(name)
        ids = [step.id for step in scenario.steps]
        assert ids.index('post_package_withdrawal') < ids.index('wait_withdrawal_result') < ids.index(recovery)
        assert scenario.outcome.expectations['withdrawal_outcome'] == 'withdrawn'
        assert runner.plan(scenario, None)['problems'] == []
    assert 'withdraw_package' in RECOVERY_NAMES
    scenario = load('withdraw_package')
    assert runner.plan(scenario, None)['problems'] == []
    assert [step.id for step in scenario.steps] == [
        'load_prior_package', 'build_package_withdrawal', 'post_package_withdrawal',
        'wait_withdrawal_result']


def test_runner_records_parameters_and_uses_them_on_resume_and_check(tmp_path, monkeypatch):
    context = ctx(tmp_path)
    monkeypatch.setattr(runner, 'source_revision', lambda repo: {'commit': 'a' * 40, 'dirty': False})
    scenario = Scenario('demo', 'demo', (
        Step('read', Tier.LOCAL, 'local', 'read parameter', lambda c: {'value': c.get('from_run')},
             needs=('from_run',), provides=('value',),
             check=lambda c, evidence: {'value': c.get('from_run')}),
    ), Outcome({'value': 'earlier-run'}), params={'from_run': None})
    with pytest.raises(runner.RunRefused, match='required scenario parameter'):
        runner.Run.create(scenario, context.site, 'missing')
    with pytest.raises(runner.RunRefused, match='unknown scenario parameter'):
        runner.Run.create(scenario, context.site, 'unknown', params={'other': 'value'})
    run = runner.Run.create(scenario, context.site, 'recovery', params={'from_run': 'earlier-run'})
    assert run.index['params'] == {'from_run': 'earlier-run'}
    restored = runner.Run.load(scenario, context.site, run.run_dir)
    assert restored.execute({})['status'] == 'passed'
    assert restored.outputs() == {'value': 'earlier-run'}


def test_cli_passes_declared_parameter_into_run_index(tmp_path, monkeypatch):
    context = ctx(tmp_path)
    scenario = Scenario('demo', 'demo', (), params={'from_run': None})
    monkeypatch.setattr(cli, '_site', lambda args: context.site)
    monkeypatch.setattr(cli, 'load', lambda name: scenario)
    monkeypatch.setattr(cli, 'build_boundaries', lambda site: {})
    monkeypatch.setattr(runner, 'source_revision', lambda repo: {'commit': 'a' * 40, 'dirty': False})
    assert cli.main(['run', 'demo', '--run-id', 'recovery', '--param', 'from_run=earlier']) == 0
    index = json.loads((tmp_path / 'demo' / 'recovery' / 'run-index.json').read_text())
    assert index['params'] == {'from_run': 'earlier'}
    assert cli.main(['run', 'demo', '--resume', str(tmp_path / 'demo' / 'recovery'),
                     '--param', 'from_run=different']) == 1
    assert cli.main(['run', 'demo', '--param', 'unknown=value']) == 1

"""The one bound recovery uses ordinary sends and preserves the stopped run."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from lab.lease_acceptance.boundaries.actors import Actors
from lab.lease_acceptance.boundaries.shell import Result
from lab.lease_acceptance.model import RunContext, Step, StepFailed, Tier
from lab.lease_acceptance.scenarios import RECOVERY_NAMES, all_scenarios, load
from lab.lease_acceptance.scenarios import recover_interrupted_paid_lease as recovery
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.steps import run_id
from lab.lease_acceptance.steps.customer_runtime import SETTLEMENT_PROOF_ACTOR, run_customer_stage


@pytest.fixture
def ctx(tmp_path):
    site = Site(tmp_path / 'site.json', {'results_root': str(tmp_path)})
    return RunContext(site=site, params={}, outputs={}, run_dir=tmp_path / recovery.NAME / recovery.RECOVERY_RUN,
                      step_dir=tmp_path, boundaries={}, dry_run=False)


def test_recovery_is_excluded_from_campaign_and_has_only_the_ordinary_suffix():
    scenario = load(recovery.NAME)
    original = load(recovery.SOURCE_SCENARIO)
    split = next(i for i, step in enumerate(original.steps) if step.id == recovery.FAULT)
    assert recovery.NAME in RECOVERY_NAMES
    assert scenario not in all_scenarios()
    assert scenario.dependency_problems() == []
    assert [s.id for s in scenario.steps] == ['load_source',
                                             *[s.id for s in original.steps[split + 1:]]]
    assert scenario.outcome == original.outcome


def test_binding_refuses_alternate_run_even_before_close_preflight(ctx, monkeypatch):
    ctx.run_dir = ctx.run_dir.with_name('another-run')
    preflight = MagicMock()
    actor = MagicMock()
    monkeypatch.setattr(recovery, '_preflight', preflight)
    step = recovery._reuse(Step('close_channel', Tier.LIVE, 'actors', 'close', actor))
    with pytest.raises(StepFailed, match='bound recovery directory'):
        step.run(ctx)
    preflight.assert_not_called()
    actor.assert_not_called()


def test_source_index_and_intent_digest_refuse_mutation(ctx, monkeypatch):
    source = ctx.site.results_root / recovery.SOURCE_SCENARIO / recovery.SOURCE_RUN
    source.mkdir(parents=True)
    index = source / 'run-index.json'
    intent = source / f'{recovery.FAULT}-intent.json'
    index.write_bytes(b'original stopped index')
    intent.write_bytes(b'original intent')
    monkeypatch.setattr(recovery, 'SOURCE_INDEX_SHA', hashlib.sha256(index.read_bytes()).hexdigest())
    monkeypatch.setattr(recovery, 'FAULT_INTENT_SHA', hashlib.sha256(intent.read_bytes()).hexdigest())
    assert recovery._source(ctx)[0] == source
    intent.write_bytes(b'edited intent')
    with pytest.raises(StepFailed, match='differs from the reviewed record'):
        recovery._source(ctx)
    assert index.read_bytes() == b'original stopped index'


def test_readonly_preflight_refusal_leaves_close_unsent(ctx, monkeypatch):
    monkeypatch.setattr(recovery, '_preflight', MagicMock(side_effect=RuntimeError('read timed out')))
    actor = MagicMock()
    step = recovery._reuse(Step('close_channel', Tier.LIVE, 'actors', 'close', actor))
    with pytest.raises(StepFailed, match='before any settlement send: read timed out') as caught:
        step.run(ctx)
    assert caught.value.side_effect is False
    actor.assert_not_called()


def test_ordinary_close_retains_protocol_identity_artifact_paths_and_send_failure(ctx, monkeypatch):
    def act(view):
        assert run_id(view) == recovery.SOURCE_RUN
        assert view.run_dir == ctx.run_dir and view.step_dir == ctx.step_dir
        assert view.get('settlement_proof') == '/separate/validated.json'
        return {'actor': 'evidence'}

    def check(view, evidence):
        assert run_id(view) == recovery.SOURCE_RUN and evidence['actor'] == 'evidence'
        return {'close': 'done'}

    proof = {'artifact': '/separate/validated.json', 'sha256': 'digest'}
    monkeypatch.setattr(recovery, '_preflight', lambda ctx: {'recovery_settlement_proof': proof})
    original = Step('close_channel', Tier.LIVE, 'actors', 'close', act, check=check)
    step = recovery._reuse(original)
    assert step.perform(ctx) == {'close': 'done', 'recovery_settlement_proof': proof}
    assert not hasattr(ctx, 'lease_run_id')
    failure = StepFailed('send identity unknown', side_effect=True)
    failed = recovery._reuse(Step('close_channel', Tier.LIVE, 'actors', 'close', MagicMock(side_effect=failure)))
    with pytest.raises(StepFailed, match='send identity unknown') as caught:
        failed.run(ctx)
    assert caught.value is failure


@pytest.fixture
def provider(ctx):
    deal, channel = '1' * 64, '0x' + '2' * 64
    cfg = {'store_dir': '/store', 'poll_seconds': 5}
    ctx._outputs.update(deal_id=deal, channel_address=channel, open_block=1001, open_tx_hash='b' * 64,
                        source_terminal_sha256='a' * 64,
                        source_fault_observed={'intent': {'config_path': '/config'},
                                               'kill': {'killed_at': recovery._timestamp(recovery.NEW_STARTED) - 1}})
    observed = {
        'pid': recovery.NEW_PID, 'start_ticks': recovery.NEW_START_TICKS, 'boot': recovery.NEW_BOOT,
        'config_path': '/config', 'config_sha256': hashlib.sha256((json.dumps(cfg, sort_keys=True) + '\n').encode()).hexdigest(),
        'status': {'instance_id': recovery.NEW_INSTANCE, 'started_at': recovery.NEW_STARTED,
                   'last_poll_at': '2026-11-14T19:44:45.146849+00:00', 'last_poll_block': 1001},
        'slot': deal, 'deal_id': deal, 'job_id': deal, 'run_id': recovery.SOURCE_RUN, 'channel': channel.removeprefix('0x'),
        'generation': 23, 'opens': [['0x' + 'b' * 64]], 'terminal': ['a' * 64], 'unresolved': [],
        'settlement_activity': [], 'terminal_seen': [{'block': 1001}], 'customer_grace_blocks': 4096,
        'remote_now': recovery._timestamp('2026-11-14T19:44:46.146849+00:00'),
    }
    return cfg, observed


def test_bound_provider_accepts_only_the_new_process_and_lease(ctx, provider):
    cfg, observed = provider
    assert recovery._check_provider(ctx, observed, cfg) == pytest.approx(1)


@pytest.mark.parametrize(('field', 'value', 'match'), [
    ('pid', 4019293, 'verified restarted manager'),
    ('start_ticks', '0', 'verified restarted manager'),
    ('config_sha256', '0' * 64, 'verified restarted manager'),
    ('slot', 'other lease', 'bound OPEN lease'),
    ('generation', 24, 'bound OPEN lease'),
    ('terminal', ['wrong'], 'bound OPEN lease'),
    ('unresolved', ['actor:accept_open'], 'bound OPEN lease'),
    ('settlement_activity', ['actor:settlement_close_channel'], 'bound OPEN lease'),
    ('customer_grace_blocks', 2, 'grace window'),
])
def test_provider_preflight_refuses_every_changed_binding(ctx, provider, field, value, match):
    cfg, observed = provider
    observed[field] = value
    with pytest.raises(StepFailed, match=match):
        recovery._check_provider(ctx, observed, cfg)


def test_customer_runtime_uses_original_protocol_id_and_separate_stage_directory(ctx):
    root = ctx.step_dir
    ctx.site.data.update({
        'repository': str(root), 'customer': {'role_root': str(root)},
        'chain': {'node_url': 'http://node', 'l1_url': 'http://l1'}, 'workstation': {'toolchain': {}}})
    actors = Actors(ctx.site, MagicMock(), None)
    actors.run_customer_python = MagicMock(return_value=Result((), 0, '{"status":"done","sent":[]}', ''))
    ctx.boundaries['actors'] = actors
    ctx._outputs['deal_id'] = 'a' * 64
    view = recovery._source_view(ctx)
    wd, _ = run_customer_stage(view, step='settlement_proof', actor=SETTLEMENT_PROOF_ACTOR,
                               args=lambda ctx, wd: ['--out', str(wd / 'proof.json')], transactions=0,
                               account=None, anchor=None, seed_capture=None, timeout=300, run_id=run_id(view))
    argv = actors.run_customer_python.call_args.args[0]
    assert argv[argv.index('--run-id') + 1] == recovery.SOURCE_RUN
    assert wd.parent.name == hashlib.sha256(recovery.RECOVERY_RUN.encode()).hexdigest()
    assert not wd.parent.with_name(hashlib.sha256(recovery.SOURCE_RUN.encode()).hexdigest()).exists()


def test_stage_binds_exact_sequence_two_bytes_and_rejects_older_invocation(ctx):
    root = ctx.step_dir
    ctx.boundaries['actors'] = SimpleNamespace(customer_root=root)
    key = hashlib.sha256(recovery.RECOVERY_RUN.encode()).hexdigest()
    workspace = root / 'lease-acceptance' / 'runtime-stages' / key
    source = workspace / 'settlement_proof' / 'live_cosig_proof.json'
    source.parent.mkdir(parents=True)
    digest, deal = 'f' * 64, '0' * 63 + '1'
    inputs = [str(int(digest, 16) % recovery.BN254_FIELD_MODULUS), '1', '2', '3', '4', '5']
    proof = {'schema_version': 'live_receipt_only_cosig_proof_v1', 'publicInputs': inputs}
    ctx._outputs.update(settlement_proof=str(source), source_settlement_receipt_sha256=digest,
                        deal_id=deal, receipt0_field_hash='3')
    inputs[2] = '1'
    source.write_text(json.dumps(proof))
    with pytest.raises(StepFailed, match='source sequence-2'):
        recovery._stage_proof(ctx)

    inputs[2] = '2'
    source.write_text(json.dumps(proof))
    staged = recovery._stage_proof(ctx)
    assert Path(staged['artifact']).read_bytes() == source.read_bytes()
    assert Path(staged['artifact']).stat().st_mode & 0o777 == 0o400
    assert recovery._stage_proof(ctx) == staged

    invocation = workspace / 'close_channel' / 'customer-actor-stage.json'
    invocation.parent.mkdir()
    invocation.write_text(json.dumps({'args': ['--proof', str(source)]}))
    with pytest.raises(StepFailed, match='existing recovery close invocation'):
        recovery._stage_proof(ctx)

    invocation.unlink()
    source.write_text(json.dumps(proof, indent=2))
    with pytest.raises(StepFailed, match='retained copy differs'):
        recovery._stage_proof(ctx)


def test_close_preflight_checks_fresh_channel_snapshot_and_grace(ctx, provider, monkeypatch):
    _, observed = provider
    proof = ctx.step_dir / 'validated.json'
    proof.write_text('{}')
    index = ctx.step_dir / 'source-index.json'
    index.write_text(json.dumps({'approval': {'release': recovery.release_pins(ctx.site)}}))
    monkeypatch.setattr(recovery, '_source', lambda ctx: (None, index, None))
    monkeypatch.setattr(recovery, '_stage_proof', lambda ctx: recovery.artifact(proof))
    monkeypatch.setattr(recovery, '_provider_snapshot', lambda ctx: observed)
    read = MagicMock()
    read.perform.return_value = {'recovery_channel_block': 1001}
    channel_actor = MagicMock(return_value=read)
    monkeypatch.setattr(recovery, 'actor_step', channel_actor)
    chain = MagicMock()
    chain.node.side_effect = lambda method, *args: (0 if method == 'getPendingTxCount' else
                                                     {'executionResult': 'success', 'blockNumber': 1001})
    chain.tips.return_value = {'proposed': 1001}
    chain.l1.return_value = {'pending': '0x0', 'queued': '0x0'}
    ctx.boundaries['chain'] = chain
    ctx._outputs.update(run_operations_accepted_sequence=2, live_receipt_count=4,
                        live_receipts={'sha256': recovery.CAPTURE_SHA})

    evidence = recovery._preflight(ctx)
    assert evidence['provider_close_earliest_block'] == 5097
    assert evidence['recovery_settlement_proof'] == recovery.artifact(proof)
    assert channel_actor.call_args.kwargs['transactions'] == 0
    assert channel_actor.call_args.kwargs['tier'] is Tier.LOCAL

    chain.tips.return_value = {'proposed': 5096}
    read.perform.return_value = {'recovery_channel_block': 5096}
    with pytest.raises(StepFailed, match='provider grace'):
        recovery._preflight(ctx)

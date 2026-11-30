"""The restart recovery binds the reviewed source and finalizes only sequence one."""
import copy
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from lab.lease_acceptance.model import RunContext, StepFailed, Tier
from lab.lease_acceptance.runner import INDEX_SCHEMA, artifact
from lab.lease_acceptance.scenarios import NAMES, RECOVERY_NAMES, all_scenarios, load
from lab.lease_acceptance.scenarios import recover_restart_payout as recovery
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.steps import run_id, settlement
from lab.lease_acceptance.steps import observe_provider as provider

RELEASE = {'release_dir': '/opt/r', 'source_manifest_sha256': 'a' * 64, 'dependency_manifest_sha256': 'b' * 64}


def context(tmp_path, *, outputs=None, boundaries=None):
    site = Site(tmp_path / 'site.json', {'results_root': str(tmp_path)})
    return RunContext(site=site, params={}, outputs=outputs or {},
                      run_dir=tmp_path / recovery.NAME / recovery.RECOVERY_RUN,
                      step_dir=tmp_path / 'recovery-step', boundaries=boundaries or {}, dry_run=False)


@pytest.fixture
def source(tmp_path, monkeypatch):
    ctx = context(tmp_path)
    ctx.step_dir.mkdir()
    root = tmp_path / recovery.SOURCE_SCENARIO / recovery.SOURCE_RUN
    manifest_path = root / 'steps' / '24-wait_open_accepted_notice' / 'manifest.json'
    manifest_path.parent.mkdir(parents=True)
    deal, channel = '1' * 64, '0x' + '2' * 64
    manifest = {'schema_version': 'distributed_deployment_manifest_v1', 'status': 'OPEN_ACCEPTED',
                'run': {'run_id': recovery.SOURCE_RUN, 'deal_id_hex': deal},
                'deployed': {'channel_address': channel, 'token_address': '0x3'},
                'deal_terms': {'escrow_amount': 1000, 'max_transitions': 100, 'challenge_window': 3}}
    manifest_path.write_text(json.dumps(manifest))
    steps, seen = [], False
    for step in load(recovery.SOURCE_SCENARIO).steps:
        if step.id == recovery.STOPPED:
            seen = True
            steps.append({'id': step.id, 'status': 'check_failed', 'error': "KeyError: 'config'", 'outputs': {}})
        else:
            steps.append({'id': step.id, 'status': 'pending' if seen else 'passed', 'outputs': {}})
    outputs = {'deal_id': deal, 'job_id': deal, 'channel_address': channel, 'escrow_token': '0x3',
               'balance_after_fund': 0, 'first_operations_accepted_sequence': 1, 'open_block': 100,
               'open_manifest': artifact(manifest_path)}
    next(s for s in steps if s['id'] == 'wait_open_accepted_notice')['outputs'] = outputs
    index = {'schema': INDEX_SCHEMA, 'scenario': recovery.SOURCE_SCENARIO, 'run_id': recovery.SOURCE_RUN,
             'status': 'check_failed', 'approval': {'commit': recovery.SOURCE_COMMIT, 'release': RELEASE},
             'params': {'escrow_amount': 1000, 'max_transitions': 100, 'challenge_window': 3}, 'steps': steps}
    index_path = root / 'run-index.json'
    index_path.write_text(json.dumps(index))
    monkeypatch.setattr(recovery, 'SOURCE_INDEX_SHA', artifact(index_path)['sha256'])
    monkeypatch.setattr(recovery, 'release_pins', lambda site: RELEASE)
    return SimpleNamespace(ctx=ctx, root=root, index=index, index_path=index_path, manifest=manifest_path,
                           monkeypatch=monkeypatch)


def test_reviewed_source_index_hash_is_fixed():
    assert recovery.SOURCE_INDEX_SHA == '1b08ada78746098c2689e5ee5c196ab6803b61a4a3ec13e84177fa84236cb7d5'


def test_exact_source_binds_and_copies_manifest(source):
    assert recovery.SOURCE_INDEX_SHA == artifact(source.index_path)['sha256']
    assert recovery.SOURCE_RUN == 'coordinator_restart_after_accepted_work-20261115T172545Z'
    assert recovery.RECOVERY_RUN == 'recover_restart_payout-20261115T172545Z'
    assert recovery.SOURCE_COMMIT == 'c64974350434ce53cf3a6114ac281c73e7833c76'
    out = recovery.load_source(source.ctx)
    assert out['deal_id'] == out['job_id'] == '1' * 64
    assert out['balance_after_fund'] == 0 and out['first_operations_accepted_sequence'] == 1
    assert (out['escrow_amount'], out['max_transitions'], out['challenge_window']) == (1000, 100, 3)
    assert Path(out['open_manifest']['artifact']).read_bytes() == source.manifest.read_bytes()
    assert run_id(recovery._source_view(source.ctx)) == recovery.SOURCE_RUN


def test_changed_index_hash_refuses(source):
    source.index_path.write_text(source.index_path.read_text() + ' ')
    with pytest.raises(StepFailed):
        recovery.load_source(source.ctx)


@pytest.mark.parametrize('change', ['status', 'later_step_started', 'release', 'manifest'])
def test_changed_source_refuses(source, change):
    if change == 'status':
        source.index['status'] = 'passed'
    elif change == 'later_step_started':
        pending = next(s for s in source.index['steps'] if s['status'] == 'pending')
        (source.root / 'steps' / ('99-' + pending['id'])).mkdir()
    elif change == 'release':
        source.monkeypatch.setattr(recovery, 'release_pins', lambda site: {**RELEASE, 'release_dir': '/other'})
    else:
        source.manifest.write_text(source.manifest.read_text() + ' ')
    source.index_path.write_text(json.dumps(source.index))
    source.monkeypatch.setattr(recovery, 'SOURCE_INDEX_SHA', artifact(source.index_path)['sha256'])
    with pytest.raises(StepFailed):
        recovery.load_source(source.ctx)


def test_source_check_refuses_changed_stop(source):
    index = copy.deepcopy(source.index)
    recovery.check_source(index, RELEASE)
    stop = next(s for s in index['steps'] if s['id'] == recovery.STOPPED)
    stop['error'] = 'KeyError: other'
    with pytest.raises(StepFailed):
        recovery.check_source(index, RELEASE)


def test_scenario_is_excluded_from_campaign_and_does_not_advance_l2():
    scenario = load(recovery.NAME)
    assert recovery.NAME in RECOVERY_NAMES and recovery.NAME not in NAMES
    assert scenario not in all_scenarios()
    assert not scenario.dependency_problems()
    assert not any('advance' in s.id and 'finality' not in s.id and s.id != 'finalize_settlement'
                   for s in scenario.steps)
    assert dict(scenario.outcome.expectations) == {'settled_sequence': 1, 'cell_payout': 10, 'customer_refund': 990}
    assert [s.id for s in scenario.steps if s.tier is Tier.LIVE] == ['finalize_channel', 'finalize_settlement']


def test_payout_uses_original_terms_and_measured_balances(tmp_path):
    ctx = context(tmp_path, outputs={'escrow_amount': 1000, 'max_transitions': 100, 'settled_sequence': 1,
                                     'balance_after_fund': 0, 'balance_after_settlement': 990,
                                     'cell_balance_after_settlement': 10})
    assert settlement.check_payout().run(ctx) == {'cell_payout': 10, 'customer_refund': 990}
    ctx._outputs['cell_balance_after_settlement'] = 9
    with pytest.raises(StepFailed):
        settlement.check_payout().run(ctx)


@pytest.mark.parametrize(('status', 'sequence'), [(4, 1), (1, 1), (3, 1), (2, 0), (2, 2)])
def test_preflight_rejects_wrong_channel_before_send(tmp_path, monkeypatch, status, sequence):
    ctx = context(tmp_path, outputs={'challenge_window': 3, 'open_block': 100, 'channel_address': '0xc'})
    ctx.step_dir.mkdir()
    wd = tmp_path / 'channel-read'
    wd.mkdir()
    (wd / 'channel.json').write_text(json.dumps({'status': hex(status), 'settled_sequence': hex(sequence),
                                                 'challenge_window': '0x3', 'block': 200}))
    # Exercise the actual channel collector inside the live-act preflight.
    monkeypatch.setattr(recovery, 'CHANNEL_READ', SimpleNamespace(perform=lambda inner: recovery._collect_channel(inner, wd, {})))
    ctx.boundaries['chain'] = MagicMock()
    ctx.boundaries['chain'].tips.return_value = {'proposed': 200}
    with pytest.raises(StepFailed) as raised:
        recovery.recovery_finalize().run(ctx)
    assert raised.value.side_effect is False


def test_finalize_collect_requires_sequence_and_captured_hash(tmp_path):
    ctx = context(tmp_path)
    ctx.step_dir.mkdir()
    wd = tmp_path / 'actor'
    wd.mkdir()
    manifest = {'status': 'FINALIZED', 'settlement': {'settled_sequence': 1, 'finalize_tx_hash': '0xabc'},
                'aztec_transactions': [{'label': 'finalize_live', 'block_number': 210}]}
    path = wd / 'manifest.finalized.json'
    path.write_text(json.dumps(manifest))
    out = recovery._collect_finalize(ctx, wd, {'sent': ['0xabc']})
    assert out['settled_sequence'] == 1 and out['finalize_channel_block'] == 210
    for changed, sent in (({**manifest, 'settlement': {**manifest['settlement'], 'settled_sequence': 0}}, ['0xabc']),
                          (manifest, ['0xdef']), (manifest, [])):
        path.write_text(json.dumps(changed))
        with pytest.raises(StepFailed):
            recovery._collect_finalize(ctx, wd, {'sent': sent})


@pytest.fixture
def provider_preflight(tmp_path, monkeypatch):
    deal, tx = '1' * 64, '0x' + 'a' * 64
    ctx = context(tmp_path, outputs={'deal_id': deal, 'challenge_window': 3, 'open_block': 100,
                                     'channel_address': '0xc'})
    ctx.step_dir.mkdir()
    ctx.site.data['jetson'] = {'run_dir': '/run'}
    wd = tmp_path / 'read'
    wd.mkdir()
    path = wd / 'channel.json'
    channel = {'status': '0x2', 'settled_sequence': '0x1', 'challenge_window': '0x3', 'block': 200}
    path.write_text(json.dumps(channel))
    monkeypatch.setattr(recovery, 'CHANNEL_READ', SimpleNamespace(
        perform=lambda inner: recovery._collect_channel(inner, wd, {})))
    actor = {'status': 'done', 'sent': [tx]}
    close = {'status': 'CLOSE_PENDING', 'settled_sequence': '1', 'tx_hash': tx,
             'challenge_window': '3', 'close_actor': {'protocol_role': 'cell'}}

    def remote(args, timeout):
        assert args[:2] == ['python3', '-c'] and timeout == 20
        if args[2] == provider._JOURNAL:
            assert args[3:] == ['/run/provider/state/provider.sqlite', deal, 'actor:settlement_close_channel']
            data = actor
        else:
            assert args[2] == provider._CLOSE
            assert args[3:] == [f'/run/provider/store/leases/{deal}/settlement/close.json']
            data = close
        return SimpleNamespace(ok=True, stdout=json.dumps(data), stderr='')

    jetson = MagicMock()
    jetson.run.side_effect = remote
    receipt = {'executionResult': 'success', 'blockNumber': 196}
    chain = MagicMock()
    chain.tips.return_value = {'proposed': channel['block']}
    chain.node.side_effect = lambda method, *args: receipt if method == 'getTxReceipt' else 0
    ctx.boundaries.update(jetson=jetson, chain=chain)
    sender = MagicMock(return_value={'workdir': str(wd), 'result': {'sent': ['finalize-tx']}})
    original_actor_step = recovery.actor_step
    monkeypatch.setattr(recovery, 'actor_step', lambda **kwargs: replace(original_actor_step(**kwargs), run=sender))
    return SimpleNamespace(ctx=ctx, path=path, channel=channel, actor=actor, close=close, receipt=receipt,
                           chain=chain, jetson=jetson, sender=sender, tx=tx)


def test_preflight_binds_provider_close_and_expired_window_before_send(provider_preflight):
    p = provider_preflight
    evidence = recovery.recovery_finalize().run(p.ctx)
    preflight = evidence['recovery_preflight']
    assert preflight['close_tx_hash'] == p.tx and preflight['close_block'] == 196
    assert preflight['recovery_channel_block'] == 200
    p.sender.assert_called_once()
    assert run_id(p.sender.call_args.args[0]) == recovery.SOURCE_RUN
    assert p.jetson.run.call_count == 2
    assert p.chain.node.call_args_list[0].args == ('getTxReceipt', p.tx)
    assert p.chain.node.call_args_list[1].args == ('getPendingTxCount',)


@pytest.mark.parametrize('head', [198, 199])
def test_close_window_not_over_refuses_before_send(provider_preflight, head):
    p = provider_preflight
    p.path.write_text(json.dumps({**p.channel, 'block': head}))
    p.chain.tips.return_value = {'proposed': head}
    # Both heads pass the old open-block lower bound; equality at close + window
    # must still refuse because a dispute can be included at that block.
    with pytest.raises(StepFailed, match='provider close challenge window') as raised:
        recovery.recovery_finalize().run(p.ctx)
    assert raised.value.side_effect is False
    p.sender.assert_not_called()


@pytest.mark.parametrize('change', ['no_hash', 'two_hashes', 'not_done', 'wrong_sequence', 'wrong_role',
                                   'hash_mismatch', 'wrong_status', 'wrong_window', 'failed_receipt',
                                   'missing_receipt', 'unmined_receipt', 'close_before_open'])
def test_invalid_provider_close_refuses_before_send(provider_preflight, change):
    p = provider_preflight
    if change == 'no_hash':
        p.actor['sent'] = []
    elif change == 'two_hashes':
        p.actor['sent'] = [p.tx, '0x' + 'b' * 64]
    elif change == 'not_done':
        p.actor['status'] = 'started'
    elif change == 'wrong_sequence':
        p.close['settled_sequence'] = '2'
    elif change == 'wrong_role':
        p.close['close_actor']['protocol_role'] = 'client'
    elif change == 'hash_mismatch':
        p.close['tx_hash'] = '0x' + 'b' * 64
    elif change == 'wrong_status':
        p.close['status'] = 'DISPUTED'
    elif change == 'wrong_window':
        p.close['challenge_window'] = '4'
    elif change == 'failed_receipt':
        p.receipt['executionResult'] = 'reverted'
    elif change == 'missing_receipt':
        p.receipt.clear()
    elif change == 'unmined_receipt':
        p.receipt['blockNumber'] = None
    elif change == 'close_before_open':
        p.receipt['blockNumber'] = 100
    with pytest.raises(StepFailed) as raised:
        recovery.recovery_finalize().run(p.ctx)
    assert raised.value.side_effect is False
    p.sender.assert_not_called()


@pytest.mark.parametrize('change', ['head_moved', 'pending_transaction'])
def test_preflight_keeps_head_and_pending_guards(provider_preflight, change):
    p = provider_preflight
    if change == 'head_moved':
        p.chain.tips.return_value = {'proposed': 201}
    else:
        p.chain.node.side_effect = lambda method, *args: p.receipt if method == 'getTxReceipt' else 1
    with pytest.raises(StepFailed, match='head moved.*transactions are pending'):
        recovery.recovery_finalize().run(p.ctx)
    p.sender.assert_not_called()


def test_finalize_act_uses_source_protocol_id_after_preflight(tmp_path, monkeypatch):
    ctx = context(tmp_path, outputs={'challenge_window': 3, 'open_block': 100, 'channel_address': '0xc'})
    ctx.step_dir.mkdir()
    calls = []
    monkeypatch.setattr(recovery, 'finalize_preflight', lambda view: calls.append('preflight') or {'checked': True})
    original_actor_step = recovery.actor_step

    def fake_actor_step(**kwargs):
        step = original_actor_step(**kwargs)
        def act(view):
            calls.append('send')
            assert run_id(view) == recovery.SOURCE_RUN
            assert view.run_dir == ctx.run_dir
            return {'workdir': str(tmp_path), 'result': {'sent': ['0xabc']}}
        return replace(step, run=act)

    monkeypatch.setattr(recovery, 'actor_step', fake_actor_step)
    evidence = recovery.recovery_finalize().run(ctx)
    assert calls == ['preflight', 'send']
    assert evidence['recovery_preflight'] == {'checked': True}

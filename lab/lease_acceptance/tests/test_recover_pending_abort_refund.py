"""The run-16 recovery binds only the reviewed stop and sends only the ordinary suffix."""
import copy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from lab.lease_acceptance.model import RunContext, Step, StepFailed, Tier
from lab.lease_acceptance.runner import INDEX_SCHEMA
from lab.lease_acceptance.scenarios import NAMES, RECOVERY_NAMES, load
from lab.lease_acceptance.scenarios import recover_pending_abort_refund as recovery
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.steps import run_id

RELEASE = {'release_dir': '/opt/r', 'source_manifest_sha256': 'a' * 64, 'dependency_manifest_sha256': 'b' * 64}
ATTEMPT = Path('/role/lease-acceptance') / recovery.SOURCE_RUN / f'{recovery.STOPPED}.1'


def source_index():
    original = load(recovery.SOURCE_SCENARIO)
    steps, seen = [], False
    for step in original.steps:
        if step.id == recovery.STOPPED:
            seen = True
            steps.append({'id': step.id, 'status': 'stopped', 'side_effect': True,
                          'error': recovery.STOP_ERROR + '\n    at request (...)',
                          'observed': {'sent': [recovery.ACCEPTED], 'leftover': [], 'timed_out': False,
                                       'workdir': str(ATTEMPT)}})
        else:
            steps.append({'id': step.id, 'status': 'pending' if seen else 'passed', 'outputs': {}})
    return {'schema': INDEX_SCHEMA, 'scenario': recovery.SOURCE_SCENARIO, 'run_id': recovery.SOURCE_RUN,
            'status': 'stopped', 'approval': {'commit': recovery.SOURCE_COMMIT, 'release': RELEASE},
            'steps': steps}


def test_registered_as_recovery_not_campaign():
    assert recovery.NAME in RECOVERY_NAMES and recovery.NAME not in NAMES


def test_suffix_is_the_ordinary_zero_work_settlement():
    scenario = load(recovery.NAME)
    ids = [s.id for s in scenario.steps]
    assert ids == ['load_source', 'recovery_advance_challenge_window', 'finalize_channel', 'observe_finalized_channel',
                   'finalize_settlement', 'balance_after_settlement', 'cell_balance_after_settlement',
                   'check_payout']
    live = [s.id for s in scenario.steps if s.tier is Tier.LIVE]
    assert live == ['recovery_advance_challenge_window', 'finalize_channel', 'finalize_settlement']
    assert not scenario.dependency_problems()
    assert dict(scenario.outcome.expectations) == {'settled_sequence': 0, 'cell_payout': 0, 'customer_refund': 1000}
    # The original suffix after the stop is the same settlement, step for step.
    original = [s.id for s in load(recovery.SOURCE_SCENARIO).steps]
    assert original[original.index(recovery.STOPPED) + 1:] == ids[2:]


def test_check_source_accepts_only_the_reviewed_stop():
    index = source_index()
    offset = recovery.check_source(index, ATTEMPT, recovery.ATTEMPT_RESULT_SHA, RELEASE)
    assert index['steps'][offset]['id'] == recovery.STOPPED

    def refused(mutate, sha=recovery.ATTEMPT_RESULT_SHA, release=RELEASE, attempt=ATTEMPT):
        changed = copy.deepcopy(index)
        mutate(changed)
        with pytest.raises(StepFailed):
            recovery.check_source(changed, attempt, sha, release)

    stop = lambda i: i['steps'][offset]
    refused(lambda i: i.update(status='passed'))
    refused(lambda i: i['approval'].update(commit='0' * 40))
    refused(lambda i: i['steps'][offset - 1].update(status='failed'))
    refused(lambda i: stop(i).update(status='uncertain'))
    refused(lambda i: stop(i).update(error='actor failed: timeout'))
    refused(lambda i: stop(i)['observed'].update(sent=[recovery.ACCEPTED, recovery.REJECTED]))
    refused(lambda i: stop(i)['observed'].update(leftover=['x']))
    refused(lambda i: stop(i)['observed'].update(timed_out=True))
    refused(lambda i: None, sha='0' * 64)
    refused(lambda i: None, release={**RELEASE, 'release_dir': '/opt/other'})
    refused(lambda i: None, attempt=ATTEMPT.with_name(f'{recovery.STOPPED}.2'))


@pytest.mark.parametrize('head,count', [(1284, 9), (1283, 10), (1292, 1)])
def test_advance_count_reaches_close_plus_window_plus_one(head, count):
    assert recovery.advance_count(1282, 10, head) == count


@pytest.mark.parametrize('head', [1293, 1294, 1266])
def test_advance_count_refuses_outside_bounds(head):
    with pytest.raises(StepFailed, match='outside'):
        recovery.advance_count(1282, 10, head)


def context(tmp_path, run_dir=None, outputs=None, chain=None):
    site = Site(tmp_path / 'site.json', {'results_root': str(tmp_path)})
    return RunContext(site=site, params={}, outputs=outputs or {},
                      run_dir=run_dir or tmp_path / recovery.NAME / recovery.RECOVERY_RUN,
                      step_dir=tmp_path, boundaries={'chain': chain} if chain else {}, dry_run=False)


def test_bound_directory_and_source_protocol_id(tmp_path):
    with pytest.raises(StepFailed, match='bound recovery directory'):
        recovery.load_source(context(tmp_path, run_dir=tmp_path / recovery.NAME / 'other'))
    ctx = context(tmp_path)
    assert run_id(recovery._source_view(ctx)) == recovery.SOURCE_RUN
    assert recovery._source_view(ctx).run_dir == ctx.run_dir


OUTPUTS = {'close_channel_block': 1282, 'challenge_window': 10, 'source_accepted_block': 1284,
           'channel_address': '0xc', 'registration_input': {'artifact': '/x', 'sha256': '0'}}


@pytest.fixture
def live(tmp_path, monkeypatch):
    """The live advance with a mocked chain, channel read and actor."""
    chain = MagicMock()
    head = {'value': 1292}
    pending = {'value': 0}
    receipts = {recovery.ACCEPTED: {'executionResult': 'success', 'blockNumber': 1284},
                recovery.REJECTED: {'status': 'dropped', 'blockNumber': None}}
    chain.tips.side_effect = lambda: {'proposed': head['value']}
    chain.node.side_effect = lambda method, *a: receipts[a[0]] if method == 'getTxReceipt' else pending['value']
    monkeypatch.setattr(recovery, 'CHANNEL_READ', SimpleNamespace(
        perform=lambda ctx: {'recovery_channel': {'artifact': 'c', 'sha256': '1'},
                             'recovery_channel_block': head['value']}))
    sent = []

    def fake_run(ctx):
        n = ctx.get('recovery_advance_count')
        sent.append(n)
        assert run_id(ctx) == recovery.SOURCE_RUN
        return {'workdir': str(tmp_path), 'result': {'sent': ['0x%064x' % i for i in range(n)],
                                                     'chain_at_start': {'head_number': str(head['value'])}}}

    inner = recovery.advance_l2_blocks('recovery_advance_challenge_window', count_from='recovery_advance_count')
    fake = Step(inner.id, inner.tier, inner.boundary, inner.summary, fake_run, inner.needs, inner.provides,
                None, lambda ctx, ev: {'checked_count': ctx.get('recovery_advance_count')})
    monkeypatch.setattr(recovery, 'advance_l2_blocks', lambda *a, **k: fake)
    step = recovery.recovery_advance()
    return SimpleNamespace(step=step, chain=chain, head=head, pending=pending, receipts=receipts, sent=sent,
                           ctx=context(tmp_path, outputs=dict(OUTPUTS), chain=chain))


def test_count_is_computed_from_the_head_at_send_time(live):
    # A count prepared at an older head (9 at 1284) is never used: the act reads 1292 now.
    evidence = live.step.run(live.ctx)
    assert live.sent == [1]
    out = live.step.check(live.ctx, evidence)
    assert out['recovery_advance_count'] == 1 and out['checked_count'] == 1 and out['recovery_advance_head'] == 1292


def test_actor_must_start_from_the_preflight_head(live):
    evidence = live.step.run(live.ctx)
    evidence['result']['chain_at_start']['head_number'] = '1293'
    with pytest.raises(StepFailed, match='preflight head') as raised:
        live.step.check(live.ctx, evidence)
    assert raised.value.side_effect is True


@pytest.mark.parametrize('change', ['pending', 'mined_rejected', 'too_far', 'outside_dir'])
def test_preflight_refuses_before_any_send(live, tmp_path, change):
    ctx = live.ctx
    if change == 'pending':
        live.pending['value'] = 1
    elif change == 'mined_rejected':
        live.receipts[recovery.REJECTED] = {'status': 'proven', 'blockNumber': 1290}
    elif change == 'too_far':
        live.head['value'] = 1293
    else:
        ctx = context(tmp_path, run_dir=tmp_path / recovery.NAME / 'other', outputs=dict(OUTPUTS), chain=live.chain)
    with pytest.raises(StepFailed) as raised:
        live.step.run(ctx)
    assert live.sent == [] and raised.value.side_effect is False


def test_channel_must_still_be_close_pending(tmp_path):
    import json
    wd = tmp_path / 'wd'
    wd.mkdir()
    ctx = context(tmp_path, outputs={'challenge_window': 10})
    channel = {'status': '0x2', 'settled_sequence': '0x0', 'challenge_window': '0xa', 'block': 1284}
    (wd / 'channel.json').write_text(json.dumps(channel))
    out = recovery._collect_channel(ctx, wd, {})
    assert out['recovery_channel_block'] == 1284
    for field, value in (('status', '0x4'), ('settled_sequence', '0x1'), ('challenge_window', '0x3')):
        (wd / 'channel.json').write_text(json.dumps({**channel, field: value}))
        with pytest.raises(StepFailed, match='CLOSE_PENDING'):
            recovery._collect_channel(ctx, wd, {})

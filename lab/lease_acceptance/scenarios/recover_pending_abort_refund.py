"""Finish the zero-work settlement left by the 15 November R2 run 16 stop.

Source run ``response_loss_pending-20261115T021520Z`` is closed at sequence 0 and its
release is recorded. Its ``advance_challenge_window`` stopped after one of 11 lab
block-advance sends: the node accepted the first send and rejected the second as an
invalid proof. The source run stays stopped. This recovery sends only:
  - the remaining lab block-advance transactions, a number computed from the chain;
  - the customer's ordinary zero-work finalization;
  - the L1 finality blocks that make the settlement final.
Then it checks the 1000 refund.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from ..model import Outcome, RunContext, Scenario, Step, StepFailed, Tier
from ..runner import INDEX_SCHEMA, artifact, release_pins, step_dirs
from ..steps import actor_step, keep_public, read_json, settlement
from ..steps.balances import read_balance
from ..steps.chain import advance_l1_finality, advance_l2_blocks
from ..steps.lease import finalize_channel
from ..steps.opening import _field
from .recover_stranded_escrow import read_channel_args

NAME = 'recover_pending_abort_refund'
SOURCE_SCENARIO = 'response_loss_pending'
SOURCE_RUN = f'{SOURCE_SCENARIO}-20261115T021520Z'
# A fixed directory makes the runner's live intents cover every attempt.
RECOVERY_RUN = f'{NAME}-20261115T021520Z'
SOURCE_COMMIT = '0a41bf2c3a8e93f34f09e67120237788e11d68cd'
SOURCE_INDEX_SHA = '21eea39375c228aa43ca007a0ad4164964659c8d28315aefbe250651db7f1737'
STOPPED = 'advance_challenge_window'
STOP_ERROR = 'actor failed: Error: Invalid tx: Invalid proof'
# The stopped attempt's own capture: one accepted send, one rejected send.
ATTEMPT_RESULT_SHA = '9db29ea508a5ccf411de5d95eaa430648bcb668a3762788a712cb6083ac88fd1'
ACCEPTED = '0x03ae69928ec2d713df9d34e2fdd9a5750de0b8b8962f92fabb238dbdf4be1756'
REJECTED = '0x07dc50a8f3443ebb345e34213fc9f48d8c6cf084e84f19a8fdf2543ede783dd1'
REUSED = ('deal_id', 'job_id', 'channel_address', 'escrow_token', 'balance_after_fund', 'close_channel_block')
PARAMS = ('escrow_amount', 'max_transitions', 'challenge_window', 'zero_sequence')
PUBLIC_INPUTS = ('registration_input', 'close_pending_manifest')
CHANNEL_CLOSE_PENDING = 2


def _require(condition, reason):
    if not condition:
        raise StepFailed(reason)


def _canonical(ctx):
    expected = ctx.site.results_root / NAME / RECOVERY_RUN
    _require(ctx.run_dir == expected and ctx.run_dir.resolve() == expected,
             f'use the bound recovery directory {expected} (--run-id {RECOVERY_RUN})')


def _source_view(ctx):
    """The source lease's protocol run ID; work directories stay this recovery's."""
    inner = RunContext(site=ctx.site, params=ctx.params, outputs=ctx._outputs, run_dir=ctx.run_dir,
                       step_dir=ctx.step_dir, boundaries=ctx.boundaries, dry_run=ctx.dry_run)
    inner.lease_run_id = SOURCE_RUN
    return inner


def check_source(index, attempt_dir, attempt_result_sha, release):
    """The source run is exactly the reviewed stop: everything passed up to the advance,
    the advance stopped on the rejected proof with one accepted send, nothing ran after."""
    steps = index['steps']
    offset = next((i for i, s in enumerate(steps) if s['id'] == STOPPED), None)
    _require(offset is not None, 'source run has no challenge-window advance')
    stopped = steps[offset]
    observed = stopped.get('observed', {})
    _require(index['schema'] == INDEX_SCHEMA and index['scenario'] == SOURCE_SCENARIO
             and index['run_id'] == SOURCE_RUN and index['status'] == 'stopped'
             and index['approval']['commit'] == SOURCE_COMMIT and index['approval']['release'] == release
             and all(s['status'] == 'passed' for s in steps[:offset]),
             'source run is not the stopped lease at the reviewed release')
    _require(stopped['status'] == 'stopped' and stopped.get('side_effect') is True
             and stopped.get('error', '').startswith(STOP_ERROR)
             and observed.get('sent') == [ACCEPTED] and observed.get('leftover') == []
             and observed.get('timed_out') is False
             and Path(observed.get('workdir', '')).resolve() == attempt_dir.resolve(),
             'source advance does not show the one accepted send and the rejected proof')
    _require(attempt_result_sha == ATTEMPT_RESULT_SHA, 'source advance attempt result changed')
    return offset


def load_source(ctx):
    _canonical(ctx)
    source = ctx.site.results_root / SOURCE_SCENARIO / SOURCE_RUN
    index_record = artifact(source / 'run-index.json')
    _require(index_record['sha256'] == SOURCE_INDEX_SHA, 'source run index differs from the reviewed record')
    index = read_json(index_record)
    actors = ctx.boundary('actors')
    attempt_dir = actors.customer_root / 'lease-acceptance' / SOURCE_RUN / f'{STOPPED}.1'
    attempt = artifact(attempt_dir / 'actor-result.json')
    offset = check_source(index, attempt_dir, attempt['sha256'], release_pins(ctx.site))
    steps = index['steps']
    _require(all(s['status'] == 'pending' and not step_dirs(source, s['id']) for s in steps[offset + 1:]),
             'a source step after the advance has started')
    result = read_json(attempt)
    attempts = sorted(d.name for d in attempt_dir.parent.glob(f'{STOPPED}.*'))
    _require(result['sent'] == [ACCEPTED] and result['ok'] is False and result['expected_transactions'] == 11
             and attempts == [attempt_dir.name],
             'source advance attempt does not show exactly one attempt with one accepted send')

    passed = {k: v for s in steps[:offset] for k, v in s.get('outputs', {}).items()}
    out = {k: passed[k] for k in REUSED}
    out.update({k: index['params'][k] for k in PARAMS})
    for name in PUBLIC_INPUTS:
        value = passed[name]
        path = Path(value['artifact']).resolve(strict=True)
        _require(path.is_relative_to(source / 'steps') and artifact(path) == value,
                 f'source {name} artifact moved or changed')
        out[name] = keep_public(ctx, path, f'source-{path.name}')
        _require(out[name]['sha256'] == value['sha256'], f'source {name} changed during copy')
    manifest = read_json(out['close_pending_manifest'])
    _require(manifest['status'] == 'ZERO_WORK_CLOSE_PENDING' and manifest['run']['run_id'] == SOURCE_RUN
             and manifest['run']['deal_id_hex'] == out['deal_id'] == out['job_id']
             and _field(manifest['deployed']['channel_address']) == _field(out['channel_address'])
             and _field(manifest['zero_work_close']['tx_hash'])
             == _field(passed['close_channel_transactions'][0])
             and out['balance_after_fund'] == 0 and out['zero_sequence'] == 0 and out['challenge_window'] == 10,
             'close-pending manifest or terms differ from the source lease')

    accepted = _source_sends(ctx.boundary('chain'), out['close_channel_block'])
    return {**out, 'source_run_index': index_record, 'source_advance_result': attempt,
            'source_accepted_block': accepted}


def _source_sends(chain, close_block):
    accepted, rejected = chain.node('getTxReceipt', ACCEPTED), chain.node('getTxReceipt', REJECTED)
    _require(accepted and accepted.get('executionResult') == 'success'
             and int(accepted['blockNumber']) > close_block
             and rejected and rejected.get('status') == 'dropped' and rejected.get('blockNumber') is None,
             'the accepted send is not mined after the close, or the rejected send is not dropped')
    return int(accepted['blockNumber'])


def _collect_channel(ctx, wd, result):
    channel = read_json(wd / 'channel.json')
    _require(_field(channel['status']) == CHANNEL_CLOSE_PENDING and _field(channel['settled_sequence']) == 0
             and _field(channel['challenge_window']) == ctx.get('challenge_window'),
             'channel is no longer CLOSE_PENDING at sequence 0 with the lease window')
    return {'recovery_channel': keep_public(ctx, wd / 'channel.json'), 'recovery_channel_block': channel['block']}


def advance_count(close_block, window, head):
    """Blocks the lab must add so the finalization lands after the window, one block
    of margin as in the ordinary scenario: the head reaches close + window + 1."""
    count = close_block + window + 1 - head
    _require(1 <= count <= 16, f'remaining advance {count} is outside 1..16 (head {head}, close {close_block})')
    return count


CHANNEL_READ = actor_step(id='recovery_channel', role='customer', actor='lease_acceptance:chain_read.mjs',
                          tier=Tier.LOCAL, summary='Read the bound CLOSE_PENDING channel with zero sends',
                          args=read_channel_args, transactions=0, collect=_collect_channel,
                          needs=('channel_address', 'challenge_window'),
                          provides=('recovery_channel', 'recovery_channel_block'))
PREFLIGHT = ('recovery_channel', 'recovery_channel_block', 'recovery_advance_head', 'recovery_advance_count')


def advance_preflight(ctx):
    """Inside the live act, immediately before the first send: the channel is still
    CLOSE_PENDING, the source sends are unchanged, nothing is pending, and the count
    comes from the head at this moment. The advance check then requires the actor to
    have started from this same head."""
    chain = ctx.boundary('chain')
    _source_sends(chain, ctx.get('close_channel_block'))
    directory = ctx.step_dir / 'preflight'
    directory.mkdir(exist_ok=True, mode=0o700)
    inner = RunContext(site=ctx.site, params=ctx.params, outputs=ctx._outputs, run_dir=ctx.run_dir,
                       step_dir=directory, boundaries=ctx.boundaries, dry_run=ctx.dry_run)
    channel = dict(CHANNEL_READ.perform(inner))
    head = chain.tips()['proposed']
    _require(head == channel['recovery_channel_block'] and head >= ctx.get('source_accepted_block')
             and chain.node('getPendingTxCount') == 0,
             'chain head moved during the channel read, or transactions are pending')
    count = advance_count(ctx.get('close_channel_block'), ctx.get('challenge_window'), head)
    return {'recovery_channel': channel['recovery_channel'], 'recovery_channel_block': head,
            'recovery_advance_head': head, 'recovery_advance_count': count}


def _with(ctx, extra):
    inner = RunContext(site=ctx.site, params=ctx.params, outputs={**ctx._outputs, **extra}, run_dir=ctx.run_dir,
                       step_dir=ctx.step_dir, boundaries=ctx.boundaries, dry_run=ctx.dry_run)
    inner.lease_run_id = SOURCE_RUN
    return inner


def recovery_advance():
    step = advance_l2_blocks('recovery_advance_challenge_window', count_from='recovery_advance_count',
                             head_from='recovery_advance_head')

    def run(ctx):
        _canonical(ctx)
        try:
            preflight = advance_preflight(ctx)
        except Exception as exc:
            raise StepFailed(f'advance preflight refused before any send: {exc}') from None
        evidence = dict(step.run(_with(ctx, preflight)))
        evidence['recovery_preflight'] = preflight
        return evidence

    def check(ctx, evidence):
        _canonical(ctx)
        preflight = evidence['recovery_preflight']
        outputs = dict(step.check(_with(ctx, preflight), evidence))
        started = evidence['result'].get('chain_at_start', {}).get('head_number')
        if str(started) != str(preflight['recovery_advance_head']):
            raise StepFailed(f'advance started at head {started}, not the preflight head '
                             f'{preflight["recovery_advance_head"]}', side_effect=True)
        return {**outputs, **preflight}

    return replace(step, run=run, check=check,
                   needs=tuple(n for n in step.needs if n not in ('recovery_advance_count', 'recovery_advance_head'))
                   + ('channel_address', 'challenge_window', 'close_channel_block', 'source_accepted_block'),
                   provides=step.provides + PREFLIGHT)


def _bound(step):
    def run(ctx):
        _canonical(ctx)
        return step.run(_source_view(ctx))

    def check(ctx, evidence):
        _canonical(ctx)
        return step.check(_source_view(ctx), evidence)

    return replace(step, run=run, check=check if step.check else None)


SCENARIO = Scenario(
    NAME, f'Finish the zero-work settlement of stopped run {SOURCE_RUN} and check the 1000 refund',
    (Step('load_source', Tier.LOCAL, 'local', 'Bind the stopped run, its rejected advance and close-pending lease',
          load_source, provides=(*REUSED, *PARAMS, *PUBLIC_INPUTS, 'source_run_index', 'source_advance_result',
                                 'source_accepted_block')),
     recovery_advance(),
     *map(_bound, (
         finalize_channel(zero_work=True),
         settlement.observe_finalized_channel(sequence_from='zero_sequence'),
         advance_l1_finality('finalize_settlement', block_from='finalize_channel_block'),
         read_balance('balance_after_settlement', role='customer'),
         read_balance('cell_balance_after_settlement', role='cell'),
         settlement.check_payout()))),
    Outcome({'settled_sequence': 0, 'cell_payout': 0, 'customer_refund': 1000}),
)

"""Finish the paid settlement left by the 15 November R3 restart check failure.

The source index remains unchanged. This recovery reads the channel, finalizes
at its settled sequence, then observes finality and checks the token balances.
It never advances L2 blocks.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from ..model import Outcome, RunContext, Scenario, Step, StepFailed, Tier
from ..runner import INDEX_SCHEMA, artifact, release_pins, step_dirs
from ..steps import actor_step, customer_input, keep_public, read_json, settlement
from ..steps.balances import read_balance
from ..steps.chain import advance_l1_finality
from ..steps.observe_provider import _CLOSE, _journal, _lease, _remote_json, _store
from ..steps.opening import _field
from .recover_stranded_escrow import read_channel_args

NAME = 'recover_restart_payout'
SOURCE_SCENARIO = 'coordinator_restart_after_accepted_work'
SOURCE_RUN = f'{SOURCE_SCENARIO}-20261115T172545Z'
RECOVERY_RUN = f'{NAME}-20261115T172545Z'
SOURCE_COMMIT = 'c64974350434ce53cf3a6114ac281c73e7833c76'
SOURCE_INDEX_SHA = '1b08ada78746098c2689e5ee5c196ab6803b61a4a3ec13e84177fa84236cb7d5'
STOPPED = 'restart_coordinator'
STOP_ERROR = "KeyError: 'config'"
REUSED = ('deal_id', 'job_id', 'channel_address', 'escrow_token', 'balance_after_fund',
          'first_operations_accepted_sequence', 'open_block')
PARAMS = ('escrow_amount', 'max_transitions', 'challenge_window')


def _require(condition, reason):
    if not condition:
        raise StepFailed(reason)


def _canonical(ctx):
    expected = ctx.site.results_root / NAME / RECOVERY_RUN
    _require(ctx.run_dir == expected and ctx.run_dir.resolve() == expected,
             f'use the bound recovery directory {expected} (--run-id {RECOVERY_RUN})')


def _source_view(ctx):
    inner = RunContext(site=ctx.site, params=ctx.params, outputs=ctx._outputs, run_dir=ctx.run_dir,
                       step_dir=ctx.step_dir, boundaries=ctx.boundaries, dry_run=ctx.dry_run)
    inner.lease_run_id = SOURCE_RUN
    return inner


def check_source(index, release):
    steps = index['steps']
    offsets = [i for i, s in enumerate(steps) if s['id'] == STOPPED]
    _require(len(offsets) == 1, 'source run does not have exactly one restart step')
    offset = offsets[0]
    stopped = steps[offset]
    _require(index['schema'] == INDEX_SCHEMA and index['scenario'] == SOURCE_SCENARIO
             and index['run_id'] == SOURCE_RUN and index['status'] == 'check_failed'
             and index['approval']['commit'] == SOURCE_COMMIT and index['approval']['release'] == release
             and all(s['status'] == 'passed' for s in steps[:offset])
             and stopped['status'] == 'check_failed' and stopped.get('error') == STOP_ERROR
             and all(s['status'] == 'pending' for s in steps[offset + 1:]),
             'source run is not the reviewed restart check failure at the approved release')
    return offset


def load_source(ctx):
    _canonical(ctx)
    source = ctx.site.results_root / SOURCE_SCENARIO / SOURCE_RUN
    index_record = artifact(source / 'run-index.json')
    _require(index_record['sha256'] == SOURCE_INDEX_SHA, 'source run index differs from the reviewed record')
    index = read_json(index_record)
    offset = check_source(index, release_pins(ctx.site))
    steps = index['steps']
    _require(all(not step_dirs(source, s['id']) for s in steps[offset + 1:]),
             'a source step after the restart has started')
    passed = {k: v for s in steps[:offset] for k, v in s.get('outputs', {}).items()}
    out = {k: passed[k] for k in REUSED}
    out.update({k: index['params'][k] for k in PARAMS})
    opening = next(s for s in steps[:offset] if s['id'] == 'wait_open_accepted_notice')
    value = opening['outputs']['open_manifest']
    path = Path(value['artifact']).resolve(strict=True)
    _require(path.is_relative_to((source / 'steps').resolve()) and artifact(path) == value,
             'source open_manifest artifact moved or changed')
    out['open_manifest'] = keep_public(ctx, path, f'source-{path.name}')
    _require(out['open_manifest']['sha256'] == value['sha256'], 'source open_manifest changed during copy')
    m = read_json(out['open_manifest'])
    terms = m['deal_terms']
    _require(m['schema_version'] == 'distributed_deployment_manifest_v1' and m['status'] == 'OPEN_ACCEPTED'
             and m['run']['run_id'] == SOURCE_RUN and m['run']['deal_id_hex'] == out['deal_id'] == out['job_id']
             and _field(m['deployed']['channel_address']) == _field(out['channel_address'])
             and _field(m['deployed']['token_address']) == _field(out['escrow_token'])
             and out['balance_after_fund'] == 0 and out['first_operations_accepted_sequence'] == 1
             and out['escrow_amount'] == _field(terms['escrow_amount']) == 1000
             and out['max_transitions'] == _field(terms['max_transitions']) == 100
             and out['challenge_window'] == _field(terms['challenge_window']) == 3,
             'open manifest or terms differ from the source lease')
    return {**out, 'source_run_index': index_record}


def _collect_channel(ctx, wd, result):
    channel = read_json(wd / 'channel.json')
    _require(_field(channel['status']) == 2 and _field(channel['settled_sequence']) == 1
             and _field(channel['challenge_window']) == ctx.get('challenge_window'),
             'channel is no longer CLOSE_PENDING at sequence 1 with the lease window')
    head = int(channel['block'])
    return {'recovery_channel': keep_public(ctx, wd / 'channel.json'), 'recovery_channel_block': head}


CHANNEL_READ = actor_step(id='recovery_channel', role='customer', actor='lease_acceptance:chain_read.mjs',
                          tier=Tier.LOCAL, summary='Read the bound CLOSE_PENDING channel with zero sends',
                          args=read_channel_args, transactions=0, collect=_collect_channel,
                          needs=('channel_address', 'challenge_window'),
                          provides=('recovery_channel', 'recovery_channel_block'))


def finalize_preflight(ctx):
    directory = ctx.step_dir / 'preflight'
    directory.mkdir(exist_ok=True, mode=0o700)
    inner = RunContext(site=ctx.site, params=ctx.params, outputs=ctx._outputs, run_dir=ctx.run_dir,
                       step_dir=directory, boundaries=ctx.boundaries, dry_run=ctx.dry_run)
    inner.lease_run_id = SOURCE_RUN
    channel = dict(CHANNEL_READ.perform(inner))
    chain = ctx.boundary('chain')
    actor = _journal(ctx, 'actor:settlement_close_channel')
    sent = actor.get('sent') if isinstance(actor, dict) else None
    _require(isinstance(actor, dict) and actor.get('status') == 'done'
             and isinstance(sent, list) and len(sent) == 1 and isinstance(sent[0], str) and bool(sent[0]),
             'provider close journal has no single successful transaction')
    close = _remote_json(ctx, _CLOSE, f'{_store(ctx)}/leases/{_lease(ctx)}/settlement/close.json')
    _require(isinstance(close, dict) and close.get('status') == 'CLOSE_PENDING'
             and int(close.get('settled_sequence', -1)) == 1
             and isinstance(close.get('close_actor'), dict) and close['close_actor'].get('protocol_role') == 'cell'
             and close.get('tx_hash') == sent[0]
             and int(close.get('challenge_window', -1)) == int(ctx.get('challenge_window')),
             'provider close does not match sequence 1, the cell, the journal or the lease window')
    receipt = chain.node('getTxReceipt', sent[0])
    _require(isinstance(receipt, dict) and receipt.get('executionResult') == 'success'
             and receipt.get('blockNumber') is not None,
             'provider close transaction has no successful mined receipt')
    close_block = int(receipt['blockNumber'])
    _require(close_block > int(ctx.get('open_block')), 'provider close block is not after the source open')
    head = channel['recovery_channel_block']
    # Once this close's window is over, a dispute cannot change the observed
    # CLOSE_PENDING sequence while the finalizer waits to start.
    _require(head > close_block + int(ctx.get('challenge_window')),
             'head is not past the provider close challenge window')
    _require(chain.tips()['proposed'] == head
             and chain.node('getPendingTxCount') == 0,
             'chain head moved during the channel read, or transactions are pending')
    return {**channel, 'close_tx_hash': sent[0], 'close_block': close_block}


def _finalize_args(ctx, wd):
    return ['--node', '{node}', '--manifest', customer_input(ctx, wd, 'open_manifest'),
            '--out', str(wd / 'manifest.finalized.json'), '--actor-role', 'client',
            '--wallet-alias', ctx.site.require('customer.account.alias'), '--finalize-only']


def _collect_finalize(ctx, wd, result):
    m = read_json(wd / 'manifest.finalized.json')
    st = m.get('settlement', {})
    settled = int(st.get('settled_sequence', -1))
    if m.get('status') != 'FINALIZED' or settled != 1:
        raise StepFailed(f'finalized manifest status {m.get("status")} at {settled}', side_effect=True)
    if result.get('sent') != [st.get('finalize_tx_hash')] or not st.get('finalize_tx_hash'):
        raise StepFailed('finalization hash does not match its captured transaction', side_effect=True)
    return {'finalized_manifest': keep_public(ctx, wd / 'manifest.finalized.json'),
            'finalize_channel_block': settlement._block(m, 'finalize_live'), 'settled_sequence': settled}


def recovery_finalize():
    step = actor_step(id='finalize_channel', role='customer', actor='apps/client/distributed_client_close_finalize.ts',
                      summary='Finalize the source channel at sequence 1 after the challenge window',
                      args=_finalize_args, transactions=1, collect=_collect_finalize,
                      needs=('open_manifest',), provides=('finalized_manifest', 'finalize_channel_block', 'settled_sequence'))

    def run(ctx):
        _canonical(ctx)
        try:
            preflight = finalize_preflight(ctx)
        except Exception as exc:
            raise StepFailed(f'finalization preflight refused before any send: {exc}') from None
        evidence = dict(step.run(_source_view(ctx)))
        evidence['recovery_preflight'] = preflight
        return evidence

    def check(ctx, evidence):
        _canonical(ctx)
        return step.check(_source_view(ctx), evidence)

    return replace(step, run=run, check=check,
                   needs=step.needs + ('deal_id', 'channel_address', 'challenge_window', 'open_block'))


def _bound(step):
    def run(ctx):
        _canonical(ctx)
        return step.run(_source_view(ctx))

    def check(ctx, evidence):
        _canonical(ctx)
        return step.check(_source_view(ctx), evidence)

    return replace(step, run=run, check=check if step.check else None)


SCENARIO = Scenario(
    NAME, f'Finalize the accepted-work settlement of stopped run {SOURCE_RUN}',
    (Step('load_source', Tier.LOCAL, 'local', 'Bind the reviewed restart check failure and its open lease',
          load_source, provides=(*REUSED, *PARAMS, 'open_manifest', 'source_run_index')),
     _bound(CHANNEL_READ), recovery_finalize(),
     *map(_bound, (
         settlement.observe_finalized_channel(sequence_from='first_operations_accepted_sequence'),
         advance_l1_finality('finalize_settlement', block_from='finalize_channel_block'),
         read_balance('balance_after_settlement', role='customer'),
         read_balance('cell_balance_after_settlement', role='cell'),
         settlement.check_payout()))),
    Outcome({'settled_sequence': 1, 'cell_payout': 10, 'customer_refund': 990}),
)

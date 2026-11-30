"""Recover the funded, unopened channel from the failed November 12 run."""
from pathlib import Path

from .. import services
from ..model import Outcome, Scenario, Step, StepFailed, Tier
from ..runner import artifact
from ..steps import actor_step, keep_public, read_json
from ..steps.balances import read_balance
from ..steps.unopened import unopened_recovery

SOURCE_RUN = 'normal_paid_lifecycle-20261112T171714Z'
SOURCE_INDEX_SHA = 'db9d3dbfcb6a774c2fdf12eb51078de0ad9046981b827b70744587721be70388'
REFUSAL_JOURNAL_SHA = '99ede3f7753f4199a064660c4bf64402bb629d7645179a4c659ca0e1e203dad4'
ESCROW = 1000


def load_funding(ctx):
    source = ctx.site.results_root / 'normal_paid_lifecycle' / SOURCE_RUN
    index = artifact(source / 'run-index.json')
    if index['sha256'] != SOURCE_INDEX_SHA:
        raise StepFailed('source run index differs from the reviewed failed run')
    steps = {step['id']: step for step in read_json(index)['steps']}
    fund_step = steps['fund_channel']
    funding = fund_step['outputs']
    deposit = funding['deposit_manifest']
    path = Path(deposit['artifact']).resolve(strict=True)
    if not path.is_relative_to(source.resolve() / 'steps') or artifact(path) != deposit:
        raise StepFailed('deposit manifest differs from the source run artifact')
    manifest = read_json(deposit)
    channel = funding['channel_address']
    prepared = steps['prepare_customer']['outputs']
    lease, token = prepared['deal_id'], prepared['escrow_token']
    customer = ctx.site.require('customer.account')
    if (fund_step['status'] != 'passed' or manifest['schema_version'] != 'distributed_deployment_manifest_v1' or
            manifest['status'] != 'DEAL_INIT_DEPOSIT_READY' or manifest['run']['run_id'] != SOURCE_RUN or
            manifest['run']['deal_id_hex'].removeprefix('0x') != lease or
            manifest['parties']['client_wallet_alias'] != customer['alias'] or
            manifest['parties']['client_address'].lower() != customer['address'].lower() or
            manifest['deployed']['channel_address'] != channel or manifest['deployed']['token_address'] != token or
            int(manifest['deal_terms']['escrow_amount'], 16) != ESCROW):
        raise StepFailed('funding manifest does not match the original lease, token, channel, escrow and customer')
    txs = funding['fund_channel_transactions']
    recorded = [t['tx_hash'] for t in manifest['aztec_transactions']
                if t['label'] in ('manufacturing_channel_deploy', 'init_and_deposit')]
    if txs != recorded or txs != fund_step['evidence']['result']['sent'] or len(txs) != 2:
        raise StepFailed('funding manifest transactions differ from the source run capture')
    chain = ctx.boundary('chain')
    for tx_hash in txs:
        receipt = chain.node('getTxReceipt', tx_hash)
        if not receipt or receipt.get('executionResult') != 'success' or receipt.get('blockNumber') is None:
            raise StepFailed('source funding receipt is not successful and mined')
    if int(receipt['blockNumber']) != funding['deposit_block']:
        raise StepFailed('source funding block differs from its receipt')
    return {'source_run_index': index, 'deposit_manifest': deposit, 'deal_id': lease,
            'escrow_token': token, 'channel_address': channel, 'acceptance_deadline': funding['acceptance_deadline']}


def check_window(head, deadline):
    if head < deadline:
        return 'cancel'
    if head > deadline:
        return 'refund'
    raise StepFailed(f'head is at acceptance deadline {deadline}; no recovery transaction fits the current window')


def read_channel_args(ctx, wd):
    return ['--node', '{node}', '--mode', 'channel', '--channel', ctx.get('channel_address'),
            '--wallet-alias', ctx.site.require('customer.account.alias'), '--out', str(wd / 'channel.json')]


def check_recoverable(ctx, wd, result):
    channel = read_json(wd / 'channel.json')
    terms = read_json(ctx.get('deposit_manifest'))['deal_terms']
    deadline = ctx.get('acceptance_deadline')
    if (any(int(channel[field], 16) != 0 for field in ('status', 'settled_sequence', 'latest_receipt_hash', 'final_receipt_hash')) or
            int(channel['acceptance_deadline_block'], 16) != deadline or
            int(channel['deal_terms_commitment'], 16) != int(terms['deal_terms_commitment'], 16)):
        raise StepFailed('live channel is not the original funded and unopened channel')
    status = services.status(ctx.site, ctx.boundaries)
    manager = status['manager']
    if (not all(service['up'] and not service.get('stale') for service in status.values()) or
            not manager['fresh'] or services._manager_slot(ctx.boundaries, manager) or
            ctx.boundary('tee').ta_job_state()['state'] != 'idle'):
        raise StepFailed('provider is not idle and ready for recovery')
    journal = f"{manager['config']['store_dir']}/leases/{ctx.get('deal_id')}/journal.jsonl"
    remote = ctx.boundary('jetson').run(['sha256sum', journal])
    if not remote.ok or remote.stdout.split()[:1] != [REFUSAL_JOURNAL_SHA]:
        raise StepFailed('provider refusal journal differs from the reviewed journal')
    chain = ctx.boundary('chain')
    pool = chain.l1('txpool_status')
    head = chain.tips()['proposed']
    if (chain.node('getPendingTxCount') != 0 or any(int(pool[key], 16) for key in ('pending', 'queued')) or
            head != channel['block']):
        raise StepFailed('pending transactions or a changed head make the unopened observation stale')
    return {'channel_before_recovery': keep_public(ctx, wd / 'channel.json'),
            'recovery_action': check_window(head, deadline)}


def observe_finality(ctx):
    chain = ctx.boundary('chain')
    tx_hash, = ctx.get('recover_escrow_transactions')
    tips = chain.tips()
    block = ctx.get('recover_escrow_block')
    receipt = chain.node('getTxReceipt', tx_hash)
    if not receipt or receipt.get('executionResult') != 'success' or int(receipt['blockNumber']) != block:
        raise StepFailed('recovery receipt no longer matches the mined transaction')
    return {'recovery_chain': {'tx_hash': tx_hash, 'block': block, 'finalized': tips['finalized'] >= block,
                               'tips': tips, 'receipt': receipt}}


SCENARIO = Scenario(
    name='recover_stranded_escrow',
    purpose='Recover escrow from a funded, unopened channel',
    steps=(
        Step('load_funding', Tier.LOCAL, 'chain', 'Verify the source run, funding manifest, and mined funding', load_funding,
             provides=('source_run_index', 'deposit_manifest', 'deal_id', 'escrow_token', 'channel_address', 'acceptance_deadline')),
        read_balance('balance_before_recovery', role='customer', expect=0),
        actor_step(id='confirm_unopened', role='customer', actor='lease_acceptance:chain_read.mjs', tier=Tier.LOCAL,
                   summary='Verify the unopened channel and determine whether to cancel or refund',
                   args=read_channel_args, transactions=0, collect=check_recoverable,
                   needs=('deposit_manifest', 'deal_id', 'channel_address', 'acceptance_deadline'),
                   provides=('channel_before_recovery', 'recovery_action')),
        unopened_recovery('recover_escrow'),
        read_balance('balance_after_recovery', role='customer', expect=ESCROW),
        Step('observe_finality', Tier.LOCAL, 'chain', 'Record receipt and observe chain finality', observe_finality,
             needs=('recover_escrow_block', 'recover_escrow_transactions'), provides=('recovery_chain',)),
    ),
    outcome=Outcome({'balance_before_recovery': 0, 'balance_after_recovery': ESCROW,
                     'recover_escrow_channel_status': 'FINALIZED'}),
)

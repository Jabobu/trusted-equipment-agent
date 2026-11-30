"""Opening steps: from a registered, AVAILABLE cell to a funded channel.

Order (matches the original distributed flow):

    derive_lease_registration  (local)     fresh registration input for this lease
    prepare_customer           (customer)  escrow token deploy + mint, opening request
    build_opening_request      (local)     customer signs the request for the provider API
    authorize_opening          (customer)  customer signs the terms (no transaction)
    fund_channel               (customer)  channel deploy + init_and_deposit
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path

from ..model import RunContext, Step, StepFailed, Tier
from ..runner import artifact
from . import actor_step, customer_input, keep_public, read_json, run_id


def _field(value) -> int:
    """A field element as written in manifests: 0x-hex, unprefixed 64-digit hex, or a decimal integer."""
    if isinstance(value, int):
        return value
    s = str(value).lower()
    if s.startswith('0x') or len(s) == 64 or any(c in 'abcdef' for c in s):
        return int(s.removeprefix('0x'), 16)
    return int(s)


# Public projection only. The provider's current availability comes from its
# latest recorded release; before any release, from its verified registration
# bootstrap record.
_LATEST_RELEASE = r"""
import json, pathlib, sqlite3, sys
db = pathlib.Path(sys.argv[1])
def number(x):
    x = str(x).lower()
    return int(x, 16) if x.startswith('0x') or len(x) == 64 or any(c in 'abcdef' for c in x) else int(x)
def public(manifest, epoch):
    availability = manifest['availability']
    return {'status': manifest['status'], 'parties': {'cell_address': manifest['parties']['cell_address']},
            'deployed': {'registry_address': manifest['deployed']['registry_address']},
            'availability': {k: availability[k] for k in ('cell_commitment', 'availability_epoch_snapshot', 'final_mode')},
            'release': {'successor_available_epoch': epoch}}
conn = sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True)
rows = []
# The S3-1 journal is a database table, one row per lease per sequence; a
# settlement_release_recorded result can come from any lease, so this reads
# every lease's journal, not the one this scenario is about to use.
for lease, text in conn.execute('SELECT lease_id, record_json FROM journal ORDER BY lease_id, sequence'):
    row = json.loads(text)
    if row.get('step') == 'settlement_release_recorded' and row.get('kind') == 'result':
        evidence = row['evidence']
        manifest = json.loads(pathlib.Path(evidence['manifest']).read_text())
        epoch = manifest['release']['successor_available_epoch']
        if str(epoch) != str(evidence['next_available_epoch']):
            raise ValueError('journal and release epoch differ')
        rows.append((number(epoch), public(manifest, epoch)))
if rows:
    rows.sort(key=lambda x: x[0])
    if len(rows) > 1 and rows[-1][0] == rows[-2][0]:
        raise ValueError('ambiguous latest release epoch')
    print(json.dumps({'source': 'release', 'release': rows[-1][1]}))
else:
    bootstrap_row = conn.execute('SELECT record_json FROM availability_source WHERE id=1').fetchone()
    if bootstrap_row:
        record = json.loads(bootstrap_row[0])
        if record.get('schema') != 'bootstrap_availability/v1' or record.get('source') != 'registration':
            raise ValueError('invalid bootstrap availability record')
        print(json.dumps({'source': 'bootstrap_registration', 'release': None}))
    else:
        print(json.dumps({'source': None, 'release': None}))
"""


def cell_records(id: str = 'cell_records') -> Step:
    """Read the registration and latest recorded provider release."""
    def run(ctx: RunContext):
        site = ctx.site
        from ..site import cell_paths
        db_path = cell_paths(site)['db_path']
        result = ctx.boundary('jetson').run(['python3', '-c', _LATEST_RELEASE, db_path], timeout=30)
        if not result.ok:
            raise StepFailed(f'could not read provider release journals: {result.stderr.strip()}')
        try:
            found = json.loads(result.stdout)
            source, release = found['source'], found['release']
        except (ValueError, KeyError, TypeError) as exc:
            raise StepFailed(f'invalid provider release projection: {exc}') from exc
        registration = artifact(site.require('cell.registration_manifest'))
        if source == 'bootstrap_registration':
            # The provider starts from its registration epoch; no release applies.
            return {'cell_registration_manifest': registration, 'cell_release_manifest': None}
        if source != 'release' or release is None:
            raise StepFailed('the provider store has no verified availability source (a fresh install is '
                             'bootstrapped with runtime.cell.provider.bootstrap --registration-only)')
        out = ctx.step_dir / 'latest-release.json'
        out.write_text(json.dumps(release, sort_keys=True) + '\n')
        return {'cell_registration_manifest': registration, 'cell_release_manifest': artifact(out)}

    return Step(id, Tier.LOCAL, 'jetson', "Locate the registration and latest recorded provider release", run,
                provides=('cell_registration_manifest', 'cell_release_manifest'),
                describe=lambda ctx: {'reads': 'site registration and provider release journals'})


def derive_lease_registration(id: str = 'derive_lease_registration') -> Step:
    """Build the registration input for a new lease from public records.

    Inputs (parameters): ``cell_registration_manifest`` (status
    CELL_REGISTERED_PRE_DEAL) and ``cell_release_manifest`` (the latest
    TERMINAL_RELEASED manifest with final mode AVAILABLE), or none for the
    first lease after registration. The result keeps the registration and
    replaces only the run id, the registry root and the availability epoch.
    """
    def run(ctx: RunContext):
        original = read_json(ctx.get('cell_registration_manifest'))
        if original.get('status') != 'CELL_REGISTERED_PRE_DEAL':
            raise StepFailed('cell_registration_manifest is not a CELL_REGISTERED_PRE_DEAL manifest')
        result = copy.deepcopy(original)
        result['run']['run_id'] = run_id(ctx)
        release = ctx.get('cell_release_manifest')
        if release:
            released = read_json(release)
            if released.get('status') != 'TERMINAL_RELEASED' or released.get('availability', {}).get('final_mode') != 'AVAILABLE':
                raise StepFailed('cell_release_manifest does not leave the cell AVAILABLE')
            for key in ('cell_address',):
                if released['parties'][key] != original['parties'][key]:
                    raise StepFailed(f'release and registration disagree on {key}')
            if released['deployed']['registry_address'] != original['deployed']['registry_address']:
                raise StepFailed('release and registration name different registries')
            if _field(released['availability']['cell_commitment']) != _field(original['availability']['cell_commitment']):
                raise StepFailed('cell commitment changed between registration and release')
            epoch = released['availability']['availability_epoch_snapshot']
            if _field(released.get('release', {}).get('successor_available_epoch')) != _field(epoch):
                raise StepFailed('release epoch does not match its availability snapshot')
            result['availability']['availability_epoch_snapshot'] = epoch
            result['availability']['initial_mode'] = 'AVAILABLE'
            if released.get('registry', {}).get('registry_root'):
                result['registry']['registry_root'] = released['registry']['registry_root']
        out = ctx.step_dir / 'registration-input.json'
        out.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
        return {'registration_input': artifact(out),
                'availability_epoch': result['availability']['availability_epoch_snapshot']}

    return Step(id, Tier.LOCAL, 'local', 'Derive this lease\'s registration input from the latest public cell records', run,
                needs=('cell_registration_manifest', 'cell_release_manifest'), provides=('registration_input', 'availability_epoch'),
                describe=lambda ctx: {'reads': ['cell_registration_manifest', 'cell_release_manifest (None before the first lease)']})


def prepare_customer(id: str = 'prepare_customer', *, actor_only: bool = False) -> Step:
    def args(ctx, wd):
        return ['--node', '{node}', '--run-id', run_id(ctx), '--manifest', customer_input(ctx, wd, 'registration_input'),
                '--out', str(wd / 'prepared-manifest.json'), '--private-state-out', str(wd / 'client-private-state.json'),
                '--opening-request-out', str(wd / 'opening-request.json'),
                '--wallet-alias', ctx.site.require('customer.account.alias'),
                '--escrow-amount', str(ctx.get('escrow_amount'))]

    def collect(ctx, wd, result):
        m = json.loads((wd / 'prepared-manifest.json').read_text())
        if m.get('status') != 'PRE_DEAL_CLIENT_READY':
            raise StepFailed(f'prepared manifest status {m.get("status")}', side_effect=True)
        return {'prepared_manifest': keep_public(ctx, wd / 'prepared-manifest.json'),
                'opening_request': keep_public(ctx, wd / 'opening-request.json'),
                'customer_private_state': str(wd / 'client-private-state.json'),
                'escrow_token': m['deployed']['token_address'], 'deal_id': m['run']['deal_id_hex']}

    return actor_step(id=id, role='customer', actor='apps/client/distributed_client_prepare.ts',
                      summary='Customer deploys and mints the escrow token and creates the opening request',
                      args=args, transactions=2, collect=collect, needs=('registration_input', 'escrow_amount'),
                      provides=('prepared_manifest', 'opening_request', 'customer_private_state', 'escrow_token', 'deal_id'),
                      customer_actor_only=actor_only)


def build_opening_request(id: str = 'build_opening_request') -> Step:
    """Sign the customer's prepared request for provider API delivery."""
    def run(ctx: RunContext):
        from .session import _customer_tool
        out = ctx.step_dir / 'OpeningRequest.json'
        _customer_tool(ctx, ['opening-request', '--request', ctx.get('opening_request')['artifact'],
                             '--run-id', run_id(ctx), '--deal-id', str(ctx.get('deal_id')),
                             '--comms-private-key', ctx.site.require('customer.comms_private_key'), '--out', str(out)])
        return {'opening_request_message': artifact(out)}

    return Step(id, Tier.LOCAL, 'local', 'Customer signs the opening request for provider API delivery', run,
                needs=('opening_request', 'deal_id'), provides=('opening_request_message',),
                describe=lambda ctx: {'signs': 'opening_request', 'sends': 'nothing'})


def _private_state_copy(ctx, wd):
    """Give a mutating actor its own restricted copy of prior private state."""
    raw = Path(ctx.get('customer_private_state')).read_bytes()
    path = Path(wd) / 'client-private-state.json'
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    return str(path)


def authorize_opening(id: str = 'authorize_opening', *, prc_scope_mask: int | None = None) -> Step:
    """Customer signs the opening terms and retains the authorization for API delivery."""
    def args(ctx, wd):
        s = ctx.site
        a = ['--node', '{node}', '--manifest', customer_input(ctx, wd, 'prepared_manifest'),
             '--opening-package', customer_input(ctx, wd, 'opening_package'),
             '--private-state', _private_state_copy(ctx, wd),
             '--comms-private-key', s.require('customer.comms_private_key'),
             '--out', str(wd / 'opening-authorization.json'), '--manifest-out', str(wd / 'authorized-manifest.json'),
             '--rules-cid', str(ctx.get('rules_cid')), '--max-transitions', str(ctx.get('max_transitions')),
             '--expected-cell-comms-pubkey', s.require('cell.comms_public_key')]
        if prc_scope_mask is not None:
            a += ['--prc-signed-agreement', ctx.get('prc_signed_agreement'),
                  '--prc-policy-fingerprint', s.require('controller.policy_fingerprint'),
                  '--prc-scope-mask', str(prc_scope_mask)]
        return a

    needs = ['prepared_manifest', 'opening_package', 'customer_private_state', 'rules_cid', 'max_transitions']
    if prc_scope_mask is not None:
        needs.append('prc_signed_agreement')

    def collect(ctx, wd, result):
        return {'opening_authorization': keep_public(ctx, wd / 'opening-authorization.json'),
                'authorized_manifest': keep_public(ctx, wd / 'authorized-manifest.json'),
                'customer_private_state': str(wd / 'client-private-state.json')}

    # Signs with the customer's comms key; opens no wallet and sends nothing.
    return actor_step(id=id, role='customer', actor='apps/client/distributed_client_authorize_open.ts',
                      summary='Customer verifies the opening package and signs the lease terms',
                      args=args, transactions=0, collect=collect, needs=needs, effect_without_tx=False, wallet=False,
                      provides=('opening_authorization', 'authorized_manifest', 'customer_private_state'))


def fund_channel(id: str = 'fund_channel') -> Step:
    def args(ctx, wd):
        return ['--node', '{node}', '--manifest', customer_input(ctx, wd, 'authorized_manifest'),
                '--opening-package', customer_input(ctx, wd, 'opening_package'),
                '--opening-authorization', customer_input(ctx, wd, 'opening_authorization'),
                '--private-state', _private_state_copy(ctx, wd), '--out', str(wd / 'deposit-manifest.json'),
                '--wallet-alias', ctx.site.require('customer.account.alias'),
                '--vk-whitelist', str(ctx.site.repository / 'aztec/data/vk_whitelist.json'),
                '--max-transitions', str(ctx.get('max_transitions')),
                '--acceptance-window', str(ctx.get('acceptance_window')),
                '--challenge-window', str(ctx.get('challenge_window'))]

    def collect(ctx, wd, result):
        m = json.loads((wd / 'deposit-manifest.json').read_text())
        if m.get('status') != 'DEAL_INIT_DEPOSIT_READY':
            raise StepFailed(f'deposit manifest status {m.get("status")}', side_effect=True)
        txs = {t.get('label'): t for t in m['aztec_transactions']}
        deploy, deposit = txs['manufacturing_channel_deploy'], txs['init_and_deposit']
        return {'deposit_manifest': keep_public(ctx, wd / 'deposit-manifest.json'),
                'customer_private_state': str(wd / 'client-private-state.json'),
                'channel_address': m['deployed']['channel_address'],
                'deposit_block': int(deposit['block_number']),
                # The channel constructor sets the deadline to its deployment block plus the window.
                'acceptance_deadline': int(deploy['block_number']) + int(m['deal_terms']['acceptance_window'])}

    return actor_step(id=id, role='customer', actor='apps/client/distributed_client_init_deposit.ts',
                      summary='Customer deploys the channel and deposits the escrow',
                      args=args, transactions=2, seed_capture=True, collect=collect,
                      needs=('authorized_manifest', 'opening_package', 'opening_authorization', 'customer_private_state',
                             'max_transitions', 'acceptance_window', 'challenge_window'),
                      provides=('deposit_manifest', 'customer_private_state', 'channel_address', 'deposit_block', 'acceptance_deadline'))

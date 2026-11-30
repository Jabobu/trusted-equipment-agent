"""Withdraw admission authority; escrow rights depend on channel state and deadlines.

A funded, unopened channel can be cancelled before its acceptance deadline or
refunded after it. After OPEN, only close and settlement apply. Withdrawal
does not refund, cancel a channel, or close the TA lease.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..model import RunContext, Step, StepFailed, Tier
from ..runner import artifact
from . import read_json
from .observe_provider import _save, _wait
from .session import _customer_tool, post_message


def build_package_withdrawal(id='build_package_withdrawal'):
    def run(ctx: RunContext):
        out = ctx.step_dir / 'PackageWithdrawal.json'
        _customer_tool(ctx, ['package-withdrawal', '--opening-package', ctx.get('opening_package')['artifact'],
                             '--private-state', ctx.get('customer_private_state'),
                             '--comms-private-key', ctx.site.require('customer.comms_private_key'),
                             '--cell-pubkey', ctx.site.require('cell.comms_public_key'), '--out', str(out)])
        message = read_json(out)
        return {'package_withdrawal': artifact(out), 'withdrawal_run_id': message['run_id']}
    return Step(id, Tier.LOCAL, 'actors', 'Customer signs and retains a package withdrawal for retries', run,
                needs=('opening_package', 'customer_private_state'),
                provides=('package_withdrawal', 'withdrawal_run_id'),
                describe=lambda ctx: {'signs': 'PackageWithdrawal', 'sends': 'nothing'})


def post_package_withdrawal():
    return post_message('post_package_withdrawal', name='package_withdrawal',
                        message_type='PackageWithdrawal', from_role='client', run_id_from='withdrawal_run_id')


def wait_withdrawal_result(id='wait_withdrawal_result', *, timeout=600):
    def run(ctx):
        withdrawal = read_json(ctx.get('package_withdrawal'))
        def read():
            from .customer_runtime import call_customer_api
            response = call_customer_api(ctx, 'lease', deal_id=withdrawal['deal_id'], run_id=withdrawal['run_id'])
            message = next((m for m in response['messages'] if m.get('message_type') == 'PackageWithdrawalResult'), None)
            if message is None:
                return None
            return message, {'withdrawal_outcome': message['outcome'], 'withdrawal_hash': message['withdrawal_hash']}
        message, result = _wait('provider PackageWithdrawalResult through the API', timeout, read)
        return {'withdrawal_result': _save(ctx, 'PackageWithdrawalResult.json', message),
                'withdrawal_outcome': result['withdrawal_outcome'],
                'deciding_withdrawal_hash': result['withdrawal_hash']}
    return Step(id, Tier.LOCAL, 'actors', 'Wait for the customer runtime to verify the provider withdrawal result', run,
                needs=('opening_package', 'package_withdrawal'),
                provides=('withdrawal_result', 'withdrawal_outcome', 'deciding_withdrawal_hash'))


def load_prior_package(id='load_prior_package'):
    def run(ctx):
        from_run = ctx.get('from_run')
        if not isinstance(from_run, str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', from_run) or from_run in ('.', '..'):
            raise StepFailed('from_run must name an earlier run id')
        matches = list(ctx.site.results_root.glob(f'*/{from_run}/run-index.json'))
        if len(matches) != 1:
            raise StepFailed('from_run must identify exactly one retained run')
        source = matches[0]
        index = read_json(source)
        if index['run_id'] != from_run:
            raise StepFailed('source run index names a different run')
        outputs = {}
        for step in index['steps']:
            if step['status'] == 'passed':
                outputs.update(step.get('outputs', {}))
        try:
            package = outputs['opening_package']
            state = outputs['customer_private_state']
            path = Path(package['artifact']).resolve(strict=True)
            if not path.is_relative_to(source.parent.resolve() / 'steps') or artifact(path) != package:
                raise ValueError('opening package artifact changed or is outside the source run')
            if read_json(package)['run_id'] != from_run:
                raise ValueError('opening package names a different run')
            if not Path(state).is_file():
                raise ValueError('customer state is missing')
        except (KeyError, ValueError, OSError) as exc:
            raise StepFailed(f'cannot load the earlier package and customer state: {exc}') from exc
        return {'source_run_index': artifact(source), 'opening_package': package,
                'customer_private_state': state}
    return Step(id, Tier.LOCAL, 'local', 'Load the earlier run opening package and customer state', run,
                needs=('from_run',), provides=('source_run_index', 'opening_package', 'customer_private_state'),
                describe=lambda ctx: {'reads': 'from_run retained opening_package and customer state'})

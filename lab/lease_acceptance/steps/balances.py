"""Private token balances, read without sending anything."""
from __future__ import annotations

import json

from ..model import StepFailed, Tier
from ..runner import artifact
from . import actor_step, keep_public


def read_balance(id: str, *, role: str, token_from: str = 'escrow_token', expect: int | str | None = None):
    """Read ``role``'s private balance of the token in ``ctx.get(token_from)``.

    ``expect`` is a number, the name of an earlier output, or None to only record.
    The actor runs with zero allowed transactions, so it cannot send anything.
    """
    def args(ctx, wd):
        return ['--node', '{node}', '--wallet-alias', ctx.site.require(f'{role}.account.alias'),
                '--token', ctx.get(token_from), '--out', str(wd / 'balance.json') if role == 'customer' else f'{wd}/balance.json']

    def collect(ctx, wd, result):
        if role == 'customer':
            data = json.loads((wd / 'balance.json').read_text())
            record = keep_public(ctx, wd / 'balance.json')
        else:
            ctx.boundary('actors').fetch_cell_public(wd, ctx.step_dir, ['balance.json'])
            data = json.loads((ctx.step_dir / 'balance.json').read_text())
            record = artifact(ctx.step_dir / 'balance.json')
        balance = int(data['balance'])
        if expect is not None:
            want = int(ctx.get(expect)) if isinstance(expect, str) else int(expect)
            if balance != want:
                raise StepFailed(f'{role} balance is {balance}, expected {want}')
        return {id: balance, f'{id}_record': record}

    needs = (token_from,) + ((expect,) if isinstance(expect, str) else ())
    return actor_step(id=id, role=role, actor='lease_acceptance:private_balance.mjs', tier=Tier.LOCAL,
                      summary=f'Read the {role} private balance (no transaction can be sent)',
                      args=args, transactions=0, collect=collect, needs=needs, provides=(id, f'{id}_record'))

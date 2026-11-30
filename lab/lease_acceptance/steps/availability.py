"""Cell availability before a new lease."""
from __future__ import annotations

import json

from ..model import StepFailed, Tier
from ..runner import artifact
from . import actor_step, read_json


def _norm(x) -> str:
    from .opening import _field
    return format(_field(x), '064x')


def probe_cell_availability(id: str = 'probe_cell_availability', *, epoch_from: str = 'availability_epoch'):
    """Simulate the cell's ``occupy_for_open`` at the expected epoch, sending nothing.

    Passes only if the cell's own availability note for its commitment is
    AVAILABLE at ``availability_epoch``: exactly what the opening transaction
    will consume. Runs as the cell, in the Jetson's actor container.
    """
    def reg(ctx):
        r = read_json(ctx.get('registration_input'))
        want = ctx.site.require('cell.account.address').lower()
        if r['parties']['cell_address'].lower() != want:
            raise StepFailed('registration input names a different cell account than the site file')
        return r

    def args(ctx, wd):
        r = reg(ctx)
        return ['--node', '{node}', '--wallet-alias', ctx.site.require('cell.account.alias'),
                '--registry', r['deployed']['registry_address'],
                '--cell-commitment', r['availability']['cell_commitment'],
                '--epoch', _norm(ctx.get(epoch_from)), '--out', f'{wd}/availability.json']

    def collect(ctx, wd, result):
        ctx.boundary('actors').fetch_cell_public(wd, ctx.step_dir, ['availability.json'])
        path = ctx.step_dir / 'availability.json'
        data = json.loads(path.read_text())
        if _norm(data['availability_epoch']) != _norm(ctx.get(epoch_from)):
            raise StepFailed('probe checked a different epoch')
        if not data['available']:
            raise StepFailed(f'cell is not AVAILABLE at epoch {ctx.get(epoch_from)}: {data["reason"]}')
        return {f'{id}_epoch': data['availability_epoch'], f'{id}_record': artifact(path)}

    return actor_step(id=id, role='cell', actor='lease_acceptance:cell_availability.mjs', tier=Tier.LOCAL,
                      summary="Simulate the cell's occupy_for_open at the expected epoch (no transaction can be sent)",
                      args=args, transactions=0, collect=collect, timeout=900,
                      needs=('registration_input', epoch_from),
                      provides=(f'{id}_epoch', f'{id}_record'))

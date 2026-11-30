"""Privacy / data-map check as steps (scenario ``privacy_data_map``; design/PRIVACY_CHECK.md).

    privacy_inventory     (privacy, local)  what was collected, by category; unclassified fields; what is unchecked
    privacy_repository    (privacy, local)  both repositories, every commit, binaries as raw bytes
    privacy_run_records   (privacy, local)  workstation run records; permissions (hygiene)
    privacy_jetson        (jetson, live)    cell secrets in the Jetson harness tree, public/ and logs/
    privacy_summary       (privacy, local)  totals; the deferred chain inspection is stated

Every step re-collects the values in memory; outputs and the ``findings.json``
artifact hold categories, places, encodings, source field names and counts only.
A scan that covers nothing (no commits or blobs, no run-record files, no Jetson
files) fails its step: zero findings from an empty destination is not a pass.
"""
from __future__ import annotations

import json

from .. import privacy as P
from ..model import RunContext, Step, StepFailed, Tier
from ..runner import artifact

DEFERRED = ('mined chain effects (data map line 83: inspect actual mined effects) are not inspected; '
            'deferred until after Gate E and stated as a Gate E exception')
MAX_LISTED = 40


def _result(ctx: RunContext, name: str, findings: P.Findings, scanned: dict) -> dict:
    c = findings.classify(P.load_reviewed())
    path = ctx.step_dir / 'findings.json'
    path.write_text(json.dumps({'scanned': scanned, **c}, indent=1, sort_keys=True) + '\n')
    shown = [f for f in c['findings'] if f['status'] in ('violation', 'unreviewed')][:MAX_LISTED]
    return {f'privacy_{name}': {'scanned': scanned, 'findings': artifact(path), 'needs_attention': shown,
                                **{k: c[k] for k in ('violations', 'unreviewed', 'reviewed', 'known_exceptions',
                                                     'allowed_hits')}},
            f'privacy_{name}_violations': c['violations'], f'privacy_{name}_unreviewed': c['unreviewed']}


def inventory() -> Step:
    def run(ctx):
        vals = P.collect(ctx.site)
        if not vals.counts():
            raise StepFailed('no values collected; nothing to check')
        return {'privacy_inventory': P.inventory(vals)}
    return Step('privacy_inventory', Tier.LOCAL, 'privacy', 'Collect the known values by data-map category (in memory)',
                run, (), ('privacy_inventory',))


def _scan(fn, *args, **kw):
    """A read-only scan; an empty or failed scan fails the step loudly (never zero findings)."""
    try:
        return fn(*args, **kw)
    except RuntimeError as e:  # includes P.CoverageError; read-only: a failed scan changed nothing
        raise StepFailed(str(e), side_effect=False) from None


def repository() -> Step:
    def run(ctx):
        findings, scanned = _scan(P.scan_repository, ctx.site, P.collect(ctx.site))
        return _result(ctx, 'repository', findings, scanned)
    return Step('privacy_repository', Tier.LOCAL, 'privacy',
                'Both repositories, every commit: no secret or restricted value; proof outputs only if reviewed',
                run, ('privacy_inventory',),
                ('privacy_repository', 'privacy_repository_violations', 'privacy_repository_unreviewed'))


def run_records() -> Step:
    def run(ctx):
        findings, scanned = _scan(P.scan_run_records, ctx.site, P.collect(ctx.site), require_nonempty=True)
        out = _result(ctx, 'run_records', findings, scanned)
        out['privacy_run_records']['permissions'] = P.permissions(scanned['roots'])
        return out
    return Step('privacy_run_records', Tier.LOCAL, 'privacy',
                'Workstation run records: no secret anywhere, restricted values in logs only if reviewed',
                run, ('privacy_inventory',),
                ('privacy_run_records', 'privacy_run_records_violations', 'privacy_run_records_unreviewed'))


def jetson() -> Step:
    def run(ctx):
        findings, scanned = _scan(P.scan_jetson, ctx.site, P.collect(ctx.site), ctx.boundary('jetson'))
        return _result(ctx, 'jetson', findings, scanned)
    return Step('privacy_jetson', Tier.LIVE, 'jetson',
                'On the Jetson: no cell secret in the harness logs, captures, handed-over files or public/ '
                '(read-only; values stay on the Jetson)',
                run, ('privacy_inventory',), ('privacy_jetson', 'privacy_jetson_violations', 'privacy_jetson_unreviewed'))


PARTS = ('repository', 'run_records', 'jetson')


def summary() -> Step:
    def run(ctx):
        return {'privacy_violations': sum(ctx.get(f'privacy_{p}_violations') for p in PARTS),
                'privacy_unreviewed': sum(ctx.get(f'privacy_{p}_unreviewed') for p in PARTS),
                'privacy_deferred': [DEFERRED], 'privacy_unchecked': list(P.UNCHECKED)}
    return Step('privacy_summary', Tier.LOCAL, 'privacy', 'Totals; the deferred chain inspection is stated',
                run, tuple(f'privacy_{p}_{k}' for p in PARTS for k in ('violations', 'unreviewed')),
                ('privacy_violations', 'privacy_unreviewed', 'privacy_deferred', 'privacy_unchecked'))

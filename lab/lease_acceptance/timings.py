"""Per-step timings from run indexes (read-only; the runner already records them).

Each step entry has ``started`` and ``finished`` (UTC, whole seconds). A run's
``wall`` time is the first step start to the last step finish; ``steps`` is the
sum of step durations; ``idle`` is the rest (the wait between the local
attempt and the live resume, i.e. approval, plus runner overhead).
"""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Iterable


def _t(s: str | None) -> datetime | None:
    return datetime.fromisoformat(s) if s else None


def steps(index: dict) -> list[dict]:
    rows = []
    for e in index.get('steps', []):
        a, b = _t(e.get('started')), _t(e.get('finished'))
        rows.append({'id': e['id'], 'boundary': e.get('boundary', ''), 'tier': e.get('tier', ''),
                     'status': e.get('status', ''),
                     'seconds': (b - a).total_seconds() if a and b else None})
    return rows


def run(index: dict) -> dict:
    rows = steps(index)
    times = [(_t(e.get('started')), _t(e.get('finished'))) for e in index.get('steps', [])]
    starts = [a for a, _ in times if a]
    ends = [b for _, b in times if b]
    wall = (max(ends) - min(starts)).total_seconds() if starts and ends else None
    total = sum(r['seconds'] for r in rows if r['seconds'] is not None)
    by_boundary: dict[str, float] = defaultdict(float)
    for r in rows:
        if r['seconds'] is not None:
            by_boundary[r['boundary']] += r['seconds']
    return {'scenario': index.get('scenario'), 'run_id': index.get('run_id'), 'status': index.get('status'),
            'commit': (index.get('live_source') or (index.get('attempts') or [{}])[-1].get('source', {}).get('commit')),
            'wall_seconds': wall, 'step_seconds': total,
            'idle_seconds': (wall - total) if wall is not None else None,
            'by_boundary': dict(sorted(by_boundary.items(), key=lambda kv: -kv[1])), 'steps': rows}


def load(run_dir: Path) -> dict:
    return run(json.loads((Path(run_dir) / 'run-index.json').read_text()))


def latest(results_root: Path, scenarios: Iterable[str], *, status: str = 'passed', since: str | None = None) -> dict:
    """The newest run per scenario with ``status`` (run ids sort by their UTC stamp); ``since`` is a stamp prefix."""
    out: dict[str, Path] = {}
    for name in scenarios:
        best = None
        for index in Path(results_root).glob(f'{name}/{name}-*/run-index.json'):
            stamp = index.parent.name.rsplit('-', 1)[-1]
            if since and stamp < since:
                continue
            try:
                d = json.loads(index.read_text())
            except ValueError:
                continue
            if d.get('status') == status and (best is None or stamp > best[0]):
                best = (stamp, index.parent)
        if best:
            out[name] = best[1]
    return out


def _fmt(s: float | None) -> str:
    if s is None:
        return '-'
    m, sec = divmod(int(round(s)), 60)
    return f'{m}:{sec:02d}'


def render(r: dict, *, top: int | None = None) -> list[str]:
    lines = [f'{r["scenario"]} {r["run_id"]} ({r["status"]}, {str(r["commit"])[:12]}): '
             f'wall {_fmt(r["wall_seconds"])}, steps {_fmt(r["step_seconds"])}, idle {_fmt(r["idle_seconds"])}',
             '  by boundary: ' + ', '.join(f'{b} {_fmt(s)}' for b, s in r['by_boundary'].items())]
    rows = r['steps']
    if top:
        rows = sorted((x for x in rows if x['seconds'] is not None), key=lambda x: -x['seconds'])[:top]
    for x in rows:
        lines.append(f'  {_fmt(x["seconds"]):>6}  {x["boundary"]:<12} {x["id"]}')
    return lines


def table(runs: dict[str, dict]) -> list[str]:
    lines = [f'{"scenario":<28} {"wall":>7} {"steps":>7}  slowest steps']
    for name, r in runs.items():
        slow = sorted((x for x in r['steps'] if x['seconds'] is not None), key=lambda x: -x['seconds'])[:3]
        lines.append(f'{name:<28} {_fmt(r["wall_seconds"]):>7} {_fmt(r["step_seconds"]):>7}  '
                     + ', '.join(f'{x["id"]} {_fmt(x["seconds"])}' for x in slow))
    return lines

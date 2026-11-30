"""V1 requirements evidence map, assembled from the run indexes.

``requirements_map.json`` lists each baseline invariant and PRC integration
requirement with the source paths it binds and the evidence it needs. This
module reads every ``run-index.json`` under the results root (the only status
record; nothing else is written) and, for each claim:

* ``scenario``: the newest *passed* run of that lease scenario (and, if named,
  its steps passed). Its source commit is the run's ``live_source``; the Jetson
  release comes from its approval.
* ``suite``: the newest recorded result of that original suite (a step of an
  ``original_suites_*`` run).
* ``record`` / ``review``: an earlier stage record or document, listed as is.
  The map does not re-check them.

For every observed claim it also lists which of the requirement's source
paths changed between the evidence commit and HEAD (``git diff``), so stale
evidence is visible. Read-only: it never opens run artifacts, only indexes.

Candidate identity (PLAN-v2 §7). Each observed claim carries the candidate its
run was bound to (``runner.candidate_identity``). ``strict_problems`` (``evidence
--strict``) fails on any required claim that is missing, not passing, stale,
unapproved (live runs) or bound to a different candidate than the current one
(commit, tree, finalized site, release and manifests, image, chain/Registry).

Clean-machine Step 3 receipts (``STEP3_SCHEMA``) are imported with
``import_step3`` into ``<results_root>/step3/``. They satisfy host and chain
suite claims by their common frozen source tree, payload and recipe identity,
while keeping their own clean-machine site, local image observations and
throwaway chain identity; they never supply a device claim.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any, Iterable, Mapping

from . import runner as R
from .runner import INDEX_SCHEMA, identity_mismatch

STEP3_SCHEMA = 'lease_acceptance_step3_receipt/v1'
STEP3_SCENARIOS = ('original_suites_host', 'original_suites_chain')
STEP3_PARITY = ('source', 'vk', 'contracts', 'ta_inputs')
STEP3_PAYLOAD = ('release_id', 'source_manifest_sha256', 'dependency_manifest_sha256', 'recipe_sha256')
# The candidate fields evidence must share with the current candidate, by kind.
DEVICE_FIELDS = ('commit', 'tree', 'site_sha256', 'release', 'candidate_identity', 'image', 'chain')

TABLE = Path(__file__).with_name('requirements_map.json')
KINDS = ('source_review', 'host_test', 'native_proof', 'local_chain', 'real_device')
CLAIM_KEYS = ('scenario', 'suite', 'record', 'review')
STATUSES = ('covered', 'partial', 'recorded', 'missing')


class MapError(ValueError):
    pass


def load_table(path: Path = TABLE) -> dict[str, Any]:
    table = json.loads(Path(path).read_text())
    check_table(table)
    return table


def check_table(table: Mapping[str, Any]) -> None:
    """The table is consistent: unique ids, known kinds, scenarios, suites and steps."""
    from .scenarios import CHECK_NAMES, NAMES, load
    problems = []
    suites = {s['id']: s for s in table['suites']}
    if len(suites) != len(table['suites']):
        problems.append('duplicate suite ids')
    for s in table['suites']:
        bad = set(s['kinds']) - set(KINDS)
        if bad:
            problems.append(f'suite {s["id"]}: unknown kinds {sorted(bad)}')
    ids = [r['id'] for r in table['requirements']]
    if len(set(ids)) != len(ids):
        problems.append('duplicate requirement ids')
    for r in table['requirements']:
        for c in r['evidence']:
            keys = [k for k in CLAIM_KEYS if k in c]
            if len(keys) != 1:
                problems.append(f'{r["id"]}: a claim needs exactly one of {CLAIM_KEYS}: {c}')
                continue
            bad = set(c.get('kinds', [])) - set(KINDS)
            if bad:
                problems.append(f'{r["id"]}: unknown kinds {sorted(bad)}')
            if 'scenario' in c:
                if c['scenario'] not in NAMES + CHECK_NAMES:
                    problems.append(f'{r["id"]}: unknown scenario {c["scenario"]}')
                    continue
                if not c.get('kinds'):
                    problems.append(f'{r["id"]}: scenario claim {c["scenario"]} names no kinds')
                steps = {s.id for s in load(c['scenario']).steps}
                for step in c.get('steps', []):
                    if step not in steps:
                        problems.append(f'{r["id"]}: {c["scenario"]} has no step {step}')
            if 'suite' in c and c['suite'] not in suites:
                problems.append(f'{r["id"]}: unknown suite {c["suite"]}')
    if problems:
        raise MapError('; '.join(problems))


# ------------------------------------------------------------------ inputs

def read_runs(results_root: Path) -> list[dict[str, Any]]:
    """Every run index under the results root, oldest first, with its directory."""
    runs = []
    for path in Path(results_root).glob('*/*/run-index.json'):
        try:
            index = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if not isinstance(index, dict) or index.get('schema') != INDEX_SCHEMA:
            continue
        index['_dir'] = str(path.parent)
        runs.append(index)
    return sorted(runs, key=lambda d: d.get('created') or '')


def run_commit(index: Mapping[str, Any]) -> str | None:
    """The commit the run's evidence comes from: the live commit, else the source at creation."""
    return index.get('live_source') or (index.get('source') or {}).get('commit')


def _run_ref(index: Mapping[str, Any]) -> dict[str, Any]:
    approval = index.get('approval') or {}
    release = approval.get('release') or {}
    ref = {'run_id': index.get('run_id'), 'run_dir': index['_dir'], 'commit': run_commit(index),
           'replay': f'python3 -m lab.lease_acceptance replay {index["_dir"]}',
           'approved': bool(approval.get('reviewer')), 'live': bool(index.get('live_source')),
           'candidate': index.get('live_candidate') or index.get('candidate'),
           'tree': index.get('live_tree') or (index.get('live_candidate') or index.get('candidate') or {}).get('tree')
           or (index.get('source') or {}).get('tree')}
    if release:
        ref['jetson_release'] = release.get('source_manifest_sha256')
        ref['release_differs_from_commit'] = approval.get('release_differs_from_commit') or []
    if index.get('live_source_changes'):
        ref['harness_changes_during_run'] = [c.get('reason') for c in index['live_source_changes']]
    return ref


def newest_passed(runs: Iterable[Mapping[str, Any]], scenario: str) -> Mapping[str, Any] | None:
    found = [r for r in runs if r.get('scenario') == scenario and r.get('status') == 'passed']
    return found[-1] if found else None


def suite_results(runs: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """The newest recorded result of each suite (``suite_<id>`` output of a passed step)."""
    from .scenarios import SUITE_NAMES
    from .steps.suites import output_name
    results: dict[str, dict[str, Any]] = {}
    for index in runs:
        if index.get('scenario') not in SUITE_NAMES:
            continue
        for entry in index.get('steps', []):
            out = (entry.get('outputs') or {}).get(output_name(entry['id']))
            if entry.get('status') == 'passed' and isinstance(out, dict):
                results[entry['id']] = {**_run_ref(index), 'passed': bool(out.get('passed')),
                                        'commands': out.get('commands', [])}
    return results


class Git:
    """``git diff --name-only COMMIT HEAD -- PATHS``, cached. None when git cannot tell."""

    def __init__(self, repository: Path):
        self.repository = Path(repository)
        self._cache: dict[tuple, list[str] | None] = {}
        self.head = self._run('rev-parse', 'HEAD')

    def _run(self, *args) -> str | None:
        r = subprocess.run(['git', '-C', str(self.repository), *args], capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else None

    def changed(self, commit: str | None, paths: list[str]) -> list[str] | None:
        if not commit or not paths:
            return [] if commit else None
        key = (commit, tuple(paths))
        if key not in self._cache:
            out = self._run('diff', '--name-only', commit, 'HEAD', '--', *paths)
            self._cache[key] = None if out is None else [l for l in out.splitlines() if l]
        return self._cache[key]


# --------------------------------------------------------------------- map

def _planned_owners(scenario: str) -> list[str]:
    from .scenarios import load
    from .steps import lease
    return sorted({lease.planned_for(s) for s in load(scenario).steps if not lease.implemented(s)})


def _suite_result(sid: str, suites, imported, expected) -> dict[str, Any] | None:
    """The local result, unless it is not for the expected tree and an imported Step 3
    row for that tree exists (then the imported row)."""
    local = suites.get(sid)
    tree = (expected or {}).get('tree')
    if local is not None and (not tree or local.get('tree') == tree):
        return local
    for result in reversed(imported.get(sid, [])):
        if not tree or result.get('tree') == tree:
            return result
    return local


def _claim(c: Mapping[str, Any], row: Mapping[str, Any], runs, suites, suite_specs, git: Git,
           imported=None, expected=None) -> dict[str, Any]:
    if 'scenario' in c:
        out = {'claim': 'scenario', 'scenario': c['scenario'], 'kinds': list(c['kinds']), 'steps': list(c.get('steps', []))}
        index = newest_passed(runs, c['scenario'])
        if index is None:
            planned = _planned_owners(c['scenario'])
            tried = [r for r in runs if r.get('scenario') == c['scenario']]
            why = f'steps planned for {", ".join(planned)}' if planned else 'no passed run'
            if tried:
                why += f' ({len(tried)} run(s), newest {tried[-1].get("status")})'
            return {**out, 'status': 'missing', 'reason': why}
        status = {e['id']: e.get('status') for e in index.get('steps', [])}
        unpassed = [s for s in c.get('steps', []) if status.get(s) != 'passed']
        if unpassed:
            return {**out, 'status': 'missing', 'reason': f'{index.get("run_id")}: steps not passed {unpassed}'}
        ref = _run_ref(index)
        return {**out, 'status': 'observed', **ref, 'sources_changed_since': git.changed(ref['commit'], row['sources'])}
    if 'suite' in c:
        spec = suite_specs[c['suite']]
        out = {'claim': 'suite', 'suite': c['suite'], 'kinds': list(spec['kinds']), 'needs': spec['needs']}
        result = _suite_result(c['suite'], suites, imported or {}, expected)
        if result is None:
            reason = f'planned for {spec["planned_for"]}' if spec.get('planned_for') else 'not run'
            return {**out, 'status': 'missing', 'reason': reason}
        status = 'observed' if result['passed'] else 'failed'
        return {**out, 'status': status, **{k: v for k, v in result.items() if k != 'passed'},
                'sources_changed_since': git.changed(result['commit'], row['sources'])}
    if 'record' in c:
        return {'claim': 'record', 'record': c['record'], 'kinds': list(c.get('kinds', [])), 'status': 'recorded',
                'commit': c.get('commit'), 'note': c.get('note', ''),
                'sources_changed_since': git.changed(c.get('commit'), row['sources'])}
    return {'claim': 'review', 'review': c['review'], 'kinds': ['source_review'], 'status': 'recorded'}


def row_status(claims: list[Mapping[str, Any]]) -> str:
    tested = [c for c in claims if c['claim'] in ('scenario', 'suite')]
    seen = [c for c in tested if c['status'] == 'observed']
    if tested and len(seen) == len(tested):
        return 'covered'
    if seen:
        return 'partial'
    if any(c['status'] == 'recorded' for c in claims):
        return 'recorded'
    return 'missing'


def build(table: Mapping[str, Any], results_root: Path, repository: Path, *,
          expected: Mapping[str, Any] | None = None) -> dict[str, Any]:
    runs = read_runs(results_root)
    suites = suite_results(runs)
    imported = step3_results(results_root, table, expected=expected or {})
    specs = {s['id']: s for s in table['suites']}
    git = Git(repository)
    rows = []
    for r in table['requirements']:
        claims = [_claim(c, r, runs, suites, specs, git, imported, expected) for c in r['evidence']]
        observed = sorted({k for c in claims if c['status'] == 'observed' for k in c['kinds']}, key=KINDS.index)
        recorded = sorted({k for c in claims if c['status'] == 'recorded' for k in c['kinds']}, key=KINDS.index)
        stale = sorted({p for c in claims if c['status'] in ('observed', 'recorded')
                        for p in (c.get('sources_changed_since') or [])})
        rows.append({'id': r['id'], 'group': r['group'], 'stage': r['stage'], 'title': r['title'], 'ref': r['ref'],
                     'sources': r['sources'], 'status': row_status(claims), 'observed_kinds': observed,
                     'recorded_kinds': recorded, 'stale_sources': stale, 'limitation': r.get('limitation', ''),
                     'claims': claims})
    keys = sorted({r['group'] for r in rows}) + sorted({f'stage {r["stage"]}' for r in rows}) + ['all']
    summary = {key: {s: 0 for s in STATUSES} for key in keys}
    for row in rows:
        for key in (row['group'], f'stage {row["stage"]}', 'all'):
            summary[key][row['status']] += 1
    missing = [{'requirement': row['id'], **{k: c[k] for k in ('claim', c['claim'], 'status')},
                'reason': c.get('reason', 'tests failed')}
               for row in rows for c in row['claims'] if c['status'] in ('missing', 'failed')]
    validated = {row['receipt']: {key: row['candidate'][key] for key in ('tree', *STEP3_PAYLOAD)}
                 for results in imported.values() for row in results}
    return {'schema': 'lease_acceptance_evidence_map/v1', 'head': git.head, 'results_root': str(results_root),
            'runs_read': len(runs), 'summary': summary, 'rows': rows, 'missing': missing,
            'step3_imported': sorted(validated), 'step3_candidates': validated,
            'expected_candidate': dict(expected) if expected else None,
            'suites': {sid: {'needs': s['needs'], 'kinds': s['kinds'], 'planned_for': s.get('planned_for'),
                             'result': ('passed' if suites[sid]['passed'] else 'failed') if sid in suites else 'not run'}
                       for sid, s in specs.items()}}


def render(m: Mapping[str, Any]) -> list[str]:
    lines = [f'V1 evidence map at {str(m["head"])[:12]} from {m["runs_read"]} run index(es) in {m["results_root"]}', '']
    for row in m['rows']:
        kinds = '+'.join(row['observed_kinds']) or '-'
        lines.append(f'{row["status"]:<9} {row["id"]:<24} [{kinds}] {row["title"]}')
        for c in row['claims']:
            what = c.get(c['claim'])
            if c['status'] == 'observed':
                where = c.get('run_id', '')
                detail = f'{where} @ {str(c.get("commit"))[:12]}'
                if c.get('release_differs_from_commit'):
                    detail += f'; Jetson release differs in {len(c["release_differs_from_commit"])} file(s)'
            elif c['status'] == 'recorded':
                detail = f'{c.get("commit") or ""} {c.get("note", "")}'.strip()
            else:
                detail = c.get('reason', '')
            changed = c.get('sources_changed_since')
            if changed:
                detail += f'; sources changed since: {", ".join(changed[:4])}{" ..." if len(changed) > 4 else ""}'
            lines.append(f'    {c["status"]:<8} {c["claim"]:<8} {what}  {detail}')
        if row['limitation']:
            lines.append(f'    limit    {row["limitation"]}')
    lines += ['', 'summary (covered / partial / recorded only / missing):']
    for key, b in m['summary'].items():
        lines.append(f'  {key:<10} {b["covered"]:>3} / {b["partial"]:>3} / {b["recorded"]:>3} / {b["missing"]:>3}')
    lines += ['', 'suites:']
    for sid, s in m['suites'].items():
        extra = f' (planned for {s["planned_for"]})' if s['planned_for'] else ''
        lines.append(f'  {s["result"]:<8} {sid:<22} needs {s["needs"]}{extra}')
    return lines


# -------------------------------------------------------- Step 3 receipts

class Step3Error(ValueError):
    pass


def receipt_content_sha256(receipt: Mapping[str, Any]) -> str:
    """Canonical SHA-256 of a receipt without its own ``content_sha256`` field."""
    import hashlib
    body = {k: v for k, v in receipt.items() if k != 'content_sha256'}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def step3_expected_rows(table: Mapping[str, Any]) -> dict[str, list[str]]:
    from .scenarios.original_suites import GROUPS
    return {name: sorted(s['id'] for s in table['suites'] if s['needs'] in GROUPS[name] and not s.get('planned_for'))
            for name in STEP3_SCENARIOS}


def _step3_expected(expected: Mapping[str, Any]) -> None:
    for key in ('tree', *STEP3_PAYLOAD):
        length = 40 if key == 'tree' else 64
        if not R.is_hex_digest(expected.get(key), length):
            raise Step3Error(f'current candidate needs {key} as {length} lowercase hex digits')


def step3_candidate(site, revision: Mapping[str, Any]) -> dict[str, Any]:
    """Current candidate pins, with the freeze receipt supplying missing release pins."""
    frozen = R.frozen_receipt(site, revision) or {}
    pins = R.release_pins(site)
    expected = {'tree': revision.get('tree'),
                'recipe_sha256': site.get('candidate.recipe_sha256') or R.source_pins_sha256(site)}
    for key in ('source_manifest_sha256', 'dependency_manifest_sha256'):
        if pins[key] is not None and key in frozen and pins[key] != frozen[key]:
            raise Step3Error(f'site and freeze receipt disagree on {key}')
        expected[key] = pins[key] if pins[key] is not None else frozen.get(key)
    expected['release_id'] = R.release_identity(expected['source_manifest_sha256'],
                                               expected['dependency_manifest_sha256'])
    _step3_expected(expected)
    return expected


def _object(value: Any) -> dict:
    if not isinstance(value, dict):
        raise Step3Error('receipt fields must have the expected object structure')
    return value


def _nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _strings(value: Any) -> list[str]:
    if not isinstance(value, list) or not all(_nonempty(item) for item in value):
        raise Step3Error('receipt IDs and rows must be lists of non-empty strings')
    return value


STEP3_CHAIN_SCENARIO = 'original_suites_chain'
# The suite env value naming the disposable chain instance; recorded in the chain run index.
STEP3_CHAIN_GENERATION_ENV = 'AZTEC_CHAIN_GENERATION_ID'


def chain_run_generation(run: Mapping[str, Any]) -> str | None:
    """The chain generation the passed ``aztec_chain`` step recorded in its run index (None if absent)."""
    from .steps.suites import output_name
    for entry in run.get('steps') or []:
        if not isinstance(entry, dict) or entry.get('id') != 'aztec_chain' or entry.get('status') != 'passed':
            continue
        out = (entry.get('outputs') or {}).get(output_name('aztec_chain'))
        value = ((out or {}).get('env') or {}).get(STEP3_CHAIN_GENERATION_ENV) if isinstance(out, dict) else None
        return value if _nonempty(value) else None
    return None


_COMMIT_ID = re.compile(r'[0-9a-f]{40}(?:[0-9a-f]{24})?')  # SHA-1 or SHA-256 object name


def _validate_chain_approval(approval: Any, cand: Mapping[str, Any], chain_rows: list[str]) -> dict:
    """The recorded approval must be a real ``original_suites_chain`` approval of this candidate."""
    approval = _object(approval)
    if approval.get('schema') != R.APPROVAL_SCHEMA or approval.get('scenario') != STEP3_CHAIN_SCENARIO:
        raise Step3Error(f'chain approval is not a {R.APPROVAL_SCHEMA} approval for {STEP3_CHAIN_SCENARIO}')
    if not _nonempty(approval.get('reviewer')) or approval.get('tree') != cand['source_tree']:
        raise Step3Error('chain approval must name a reviewer and bind the frozen tree')
    commit = cand.get('commit')
    if not (isinstance(commit, str) and _COMMIT_ID.fullmatch(commit)):
        raise Step3Error('the Step 3 candidate must record a full Git commit ID')
    if approval.get('commit') != commit:
        raise Step3Error('chain approval must bind the candidate commit')
    approved = _object(approval.get('candidate'))
    if approved.get('kind') != 'suites' or approved.get('tree') != cand['source_tree'] \
            or approved.get('commit') != approval['commit']:
        raise Step3Error('chain approval candidate is not the suites-only identity of this tree and commit')
    suites = approved.get('suites')
    if not isinstance(suites, list) or not set(chain_rows) <= set(suites):
        raise Step3Error('chain approval does not cover the expected chain rows')
    return approval


def validate_step3(receipt: Any, table: Mapping[str, Any], expected: Mapping[str, Any]) -> dict[str, Any]:
    """Validate a clean-machine Step 3 receipt against the current candidate pins."""
    _step3_expected(expected)
    if not isinstance(receipt, dict) or receipt.get('schema') != STEP3_SCHEMA:
        raise Step3Error(f'not a {STEP3_SCHEMA} receipt')
    if receipt.get('content_sha256') != receipt_content_sha256(receipt):
        raise Step3Error('receipt content does not match its content_sha256 (tampered or edited)')
    cand = _object(receipt.get('candidate'))
    if _object(receipt.get('worktree')).get('dirty') is not False:
        raise Step3Error('the clean-machine run was not from a clean worktree')
    if cand.get('source_tree') != expected['tree']:
        raise Step3Error(f'receipt source tree {cand.get("source_tree")} is not the frozen tree {expected["tree"]}')
    for key in STEP3_PAYLOAD:
        if cand.get(key) != expected[key]:
            raise Step3Error(f'receipt payload {key} {cand.get(key)} differs from the candidate pin {expected[key]}')
    if cand['release_id'] != R.release_identity(cand['source_manifest_sha256'], cand['dependency_manifest_sha256']):
        raise Step3Error('receipt release_id is not derived from its two manifest hashes')
    parity = _object(receipt.get('parity'))
    bad = [k for k in STEP3_PARITY if parity.get(k) != 'passed']
    if bad:
        raise Step3Error(f'parity checks not passed: {bad}')
    specs = {s['id']: s for s in table['suites']}
    scenarios = _object(receipt.get('scenarios'))
    run_ids = []
    for name, rows in step3_expected_rows(table).items():
        got = _object(scenarios.get(name))
        if not _nonempty(got.get('run_id')):
            raise Step3Error(f'{name}: a run_id is required')
        run_ids.append(got['run_id'])
        if got.get('status') != 'passed':
            raise Step3Error(f'{name}: status {got.get("status")!r}, not passed')
        if sorted(_strings(got.get('expected_rows'))) != rows:
            raise Step3Error(f'{name}: expected rows differ from {rows}')
        if sorted(_strings(got.get('passed_rows'))) != rows:
            raise Step3Error(f'{name}: not every expected row passed')
        for sid in rows:
            if 'real_device' in specs[sid]['kinds'] or specs[sid]['needs'] not in ('host', 'chain'):
                raise Step3Error(f'{sid} cannot come from a clean machine')
    if set(scenarios) - set(STEP3_SCENARIOS):
        raise Step3Error(f'unexpected scenarios {sorted(set(scenarios) - set(STEP3_SCENARIOS))} (device evidence is never imported)')
    if sorted(_strings(cand.get('group_ids'))) != sorted(run_ids):
        raise Step3Error('candidate group_ids differ from the scenario run IDs')
    chain_run = scenarios['original_suites_chain']
    if 'aztec_chain' not in chain_run['passed_rows']:
        raise Step3Error('the throwaway real-proof chain row aztec_chain is missing')
    chain = _object(_object(receipt.get('clean_machine')).get('chain'))
    if chain.get('throwaway') is not True or not _nonempty(chain.get('generation_id')):
        raise Step3Error('the clean-machine chain must be recorded as a throwaway generation with a generation_id')
    if not _nonempty(chain_run.get('chain_generation_id')) or chain_run['chain_generation_id'] != chain['generation_id']:
        raise Step3Error('clean-machine chain generation_id differs from the generation recorded by the chain run')
    approval = _validate_chain_approval(chain_run.get('approval'), cand,
                                        step3_expected_rows(table)[STEP3_CHAIN_SCENARIO])
    approved = _object(_object(approval.get('candidate')).get('frozen_receipt'))
    if any(approved.get(key) != cand[key] for key in ('source_tree', 'release_id', 'recipe_sha256')):
        raise Step3Error('chain approval frozen receipt differs from the candidate')
    return receipt


def build_step3_receipt(site, table: Mapping[str, Any], *, parity: Mapping[str, Any],
                        clean_chain: Mapping[str, Any]) -> dict[str, Any]:
    """Build Step 3 evidence from passed run indexes and the current chain approval."""
    from .scenarios import load

    rev = R.source_revision(site.repository)
    if rev.get('dirty') is not False:
        raise Step3Error('Step 3 export requires a clean worktree')
    frozen = R.frozen_receipt(site, rev, required=True)
    expected = step3_candidate(site, rev)
    runs = read_runs(site.results_root)
    scenarios = {}
    chain_name = 'original_suites_chain'
    approval = R.check_approval(site, load(chain_name), rev)
    for name, rows in step3_expected_rows(table).items():
        scenario = load(name)
        identity = R.candidate_identity(site, rev, scenario)
        run = newest_passed(
            (r for r in runs if r.get('source', {}).get('dirty') is False
             and r.get('source', {}).get('tree') == rev['tree'] and r.get('candidate') == identity
             and all(attempt.get('source', {}).get('dirty') is False
                     and attempt['source'].get('commit') == rev['commit'] for attempt in r.get('attempts', []))
             and Path(r['_dir']) == site.results_root / name / str(r.get('run_id'))
             and (name != chain_name or (r.get('approval') == approval and r.get('live_candidate') == identity))),
            name)
        if run is None:
            raise Step3Error(f'no passed {name} run index for the frozen candidate')
        passed = suite_results([run])
        scenarios[name] = {'status': run['status'], 'run_id': run['run_id'], 'expected_rows': rows,
                           'passed_rows': sorted(sid for sid, result in passed.items() if result['passed'])}
        if name == chain_name:
            generation = chain_run_generation(run)
            if generation is None:
                raise Step3Error(f'the {name} run records no {STEP3_CHAIN_GENERATION_ENV} for its chain')
            if not isinstance(clean_chain, Mapping) or clean_chain.get('generation_id') != generation:
                raise Step3Error(f'clean-chain generation_id differs from {generation!r} recorded by run {run["run_id"]}')
            scenarios[name]['approval'] = approval
            scenarios[name]['chain_generation_id'] = generation
    receipt = {'schema': STEP3_SCHEMA,
               'candidate': {'commit': rev['commit'], 'source_tree': frozen['source_tree'],
                             **{key: frozen[key] for key in STEP3_PAYLOAD},
                             'group_ids': [run['run_id'] for run in scenarios.values()]},
               'worktree': {'dirty': rev['dirty']}, 'parity': parity,
               'clean_machine': {'chain': clean_chain, 'site_sha256': approval['candidate']['site_sha256']},
               'scenarios': scenarios}
    receipt['content_sha256'] = receipt_content_sha256(receipt)
    return validate_step3(receipt, table, expected)


def import_step3(path: Path, results_root: Path, table: Mapping[str, Any], expected: Mapping[str, Any]) -> Path:
    """Validate a Step 3 receipt and keep an exclusive owner-only copy under ``<results_root>/step3``."""
    import os
    raw = Path(path).read_bytes()
    try:
        receipt = json.loads(raw)
    except ValueError:
        raise Step3Error('receipt is not JSON') from None
    validate_step3(receipt, table, expected)
    target_dir = Path(results_root) / 'step3'
    target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = target_dir / f'{receipt["candidate"]["source_tree"]}-{receipt["content_sha256"][:16]}.json'
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw)
    return target


def step3_results(results_root: Path, table: Mapping[str, Any], *, expected: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Suite rows of the imported Step 3 receipts (re-validated for content and shape)."""
    out: dict[str, list[dict[str, Any]]] = {}
    for path in sorted((Path(results_root) / 'step3').glob('*.json')):
        try:
            receipt = json.loads(path.read_text())
            validate_step3(receipt, table, expected)
            cand = receipt['candidate']
        except (OSError, ValueError):
            continue
        for name, got in receipt['scenarios'].items():
            for sid in got['passed_rows']:
                out.setdefault(sid, []).append({
                    'run_id': got.get('run_id'), 'run_dir': str(path), 'commit': cand.get('commit'),
                    'tree': cand['source_tree'], 'passed': True, 'imported': True, 'receipt': str(path),
                    'approved': True, 'live': name != 'original_suites_host',
                    'candidate': {'tree': cand['source_tree'], **{key: cand[key] for key in STEP3_PAYLOAD},
                                  'group_ids': cand['group_ids']},
                    'clean_machine': receipt.get('clean_machine'), 'commands': []})
    return out


# ------------------------------------------------------------- strict mode

def strict_problems(m: Mapping[str, Any], *, require_step3: bool = False) -> list[str]:
    """Every reason the evidence does not cover this candidate (empty when it does)."""
    expected = m.get('expected_candidate') or {}
    device = expected.get('device') or {}
    problems = []
    if expected.get('dirty'):
        problems.append('HEAD has uncommitted changes: the candidate is not frozen')
    for row in m['rows']:
        for c in row['claims']:
            what = f'{row["id"]} {c["claim"]} {c.get(c["claim"])}'
            if c['claim'] in ('record', 'review'):
                if c.get('sources_changed_since'):
                    problems.append(f'{what}: stale, sources changed since {c.get("commit")}: {c["sources_changed_since"]}')
                continue
            if c['status'] != 'observed':
                problems.append(f'{what}: {c["status"]} ({c.get("reason", "not passing")})')
                continue
            if c.get('sources_changed_since'):
                problems.append(f'{what}: stale, sources changed since {c.get("commit")}: {c["sources_changed_since"]}')
            if c.get('live') and not c.get('approved'):
                problems.append(f'{what}: live run {c.get("run_id")} has no approval')
            if c['claim'] == 'scenario':
                wrong = identity_mismatch({k: device.get(k) for k in DEVICE_FIELDS},
                                          {k: (c.get('candidate') or {}).get(k) for k in DEVICE_FIELDS}) \
                    if isinstance(c.get('candidate'), dict) else ['candidate']
                if wrong:
                    problems.append(f'{what}: run {c.get("run_id")} is bound to a different candidate ({", ".join(wrong)})')
            elif expected.get('tree') and c.get('tree') != expected['tree']:
                problems.append(f'{what}: result {c.get("run_id")} is for tree {c.get("tree")}, not {expected["tree"]}')
    if require_step3:
        current = {key: expected.get(key) for key in ('tree', *STEP3_PAYLOAD)}
        validated = m.get('step3_candidates') or {}
        if current not in validated.values():
            problems.append('no clean-machine Step 3 receipt is imported for this candidate')
    return problems

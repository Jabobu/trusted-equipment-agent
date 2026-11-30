"""Runs scenarios and keeps the run index.

Rules the runner enforces, so individual steps and scenarios do not have to:

* ``plan`` touches nothing. It checks step dependencies and prints what each
  step would do.
* A run without ``live=True`` executes only LOCAL steps and stops before the
  first LIVE step.
* A live run needs an approval for this scenario at the current commit, and a
  clean worktree, so the approved source is exactly what runs. The approval
  binds the full candidate identity (``candidate_identity``): commit and Git
  tree, the finalized site digest, the Jetson release path and both manifest
  hashes with their derived identity, the coordinator image ID and platform, and
  the chain generation and Registry. A scenario made only of original suites
  (``suites_only``, the clean-machine ``original_suites_chain``) binds instead the
  commit, tree, site digest, frozen receipt, reviewed source pins, the selected
  suites and the locked suite environment digest; it needs no Jetson.
* Before a LIVE step starts, an intent record is written. A LIVE step with an
  intent but no result (for example after a crash) is UNCERTAIN: the runner
  refuses to continue until a person records how it was resolved.
* A LIVE step that fails after a possible side effect STOPS the run. It is
  never retried. One that fails with evidence that nothing left the run
  (no forward record of any transaction) may run again on resume.
* Only one harness process runs at a time per results root (``RunLock``).
* A run that has gone live is pinned to that commit.
* A LOCAL step that fails can be fixed and the run resumed; passed steps are
  not repeated.
* ``run-index.json`` is the only status record. It is rewritten atomically
  after every state change.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Mapping

from .model import Outcome, RunContext, Scenario, Step, StepFailed, Tier

INDEX_SCHEMA = 'lease_acceptance_run/v1'
APPROVAL_SCHEMA = 'lease_acceptance_approval/v1'
FREEZE_RECEIPT_SCHEMA = 'lease_acceptance_freeze_receipt/v1'


class RunRefused(RuntimeError):
    """The runner will not start or continue this run."""


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec='seconds')


def _write_json_atomic(path: Path, data: Any, mode: int = 0o600) -> None:
    tmp = path.with_name(path.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, 'w') as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def step_dirs(run_dir: Path, step_id: str) -> list[Path]:
    """The directories of step ``step_id``: ``<NN>-<id>``, two or more digits
    (a scenario may have more than 99 steps). An exact match, so ``x`` never
    picks up ``next_x``."""
    pattern = re.compile(r'\d{2,}-' + re.escape(step_id))
    root = run_dir / 'steps'
    return sorted(d for d in root.iterdir() if pattern.fullmatch(d.name)) if root.is_dir() else []


def _write_json_once(path: Path, data: Any) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def artifact(path: str | Path) -> dict[str, str]:
    """Output value for a file a step produced. ``replay`` re-checks it."""
    p = Path(path)
    return {'artifact': str(p), 'sha256': sha256_file(p)}


def source_revision(repository: Path) -> dict[str, Any]:
    def git(*args):
        return subprocess.run(['git', '-C', str(repository), *args], capture_output=True,
                              text=True, check=True).stdout.strip()
    try:
        commit = git('rev-parse', 'HEAD')
        tree = git('rev-parse', 'HEAD^{tree}')
        # Untracked files count: a new module imported by tracked code would otherwise run unreviewed.
        changes = git('status', '--porcelain', '--untracked-files=all').splitlines()
        # Ignored files inside the harness (other than bytecode caches) would run unreviewed too.
        ignored = [l for l in git('status', '--porcelain', '--ignored=matching', '--untracked-files=all',
                                  '--', 'lab/lease_acceptance').splitlines()
                   if l.startswith('!!') and '__pycache__' not in l and not l.endswith('.pyc')]
    except (subprocess.CalledProcessError, FileNotFoundError):
        return {'commit': None, 'tree': None, 'dirty': None}
    return {'commit': commit, 'tree': tree, 'dirty': bool(changes or ignored), 'changes': (changes + ignored)[:20]}


# ------------------------------------------------------- candidate identity

def suites_only(scenario: Scenario) -> bool:
    """A scenario made only of original suites (no lab service, no Jetson)."""
    return bool(scenario.steps) and all(s.boundary == 'suites' for s in scenario.steps)


def release_identity(source_sha256: str | None, dependency_sha256: str | None) -> str | None:
    """The packager's release ID: SHA-256 of the two lowercase hex manifest digests concatenated."""
    if not (isinstance(source_sha256, str) and isinstance(dependency_sha256, str)):
        return None
    return hashlib.sha256((source_sha256 + dependency_sha256).encode()).hexdigest()


def chain_identity(site) -> dict[str, Any]:
    """The chain generation (``chain.generation_id``, else the stack's generation record)
    and the ``DeviceRegistry`` address (``provider.registry_address``) once commissioned."""
    generation = site.get('chain.generation_id')
    if not generation and site.get('chain.stack_root'):
        try:
            generation = json.loads((Path(site.get('chain.stack_root')) / 'generation.json').read_text()).get('generation_id')
        except (OSError, ValueError, AttributeError):
            generation = None
    return {'generation_id': generation or None, 'registry_address': site.get('provider.registry_address') or None}


def source_pins_sha256(site) -> str | None:
    """SHA-256 of the reviewed source-pin file (``integration/prc/dependencies.json``)."""
    path = Path(site.repository) / 'integration/prc/dependencies.json'
    return sha256_file(path) if path.is_file() else None


def is_hex_digest(value: Any, length: int) -> bool:
    return isinstance(value, str) and re.fullmatch(rf'[0-9a-f]{{{length}}}', value) is not None


def frozen_receipt(site, revision: Mapping[str, Any] | None = None, *,
                   required: bool = False) -> dict[str, Any] | None:
    """Read and validate the versioned frozen candidate and hash the same bytes."""
    path = site.get('candidate.frozen_receipt')
    if not path:
        if required:
            raise RunRefused('candidate.frozen_receipt is required')
        return None
    if not isinstance(path, (str, os.PathLike)):
        raise RunRefused('candidate.frozen_receipt must name a file')
    p = Path(path)
    if not p.is_file() or p.is_symlink():
        raise RunRefused(f'candidate.frozen_receipt {p} must be a regular non-symlink file')
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError('receipt must be a regular file')
            raw = stream.read()
        receipt = json.loads(raw)
    except (OSError, ValueError) as e:
        raise RunRefused(f'cannot read candidate.frozen_receipt {p}: {e}') from None
    if not isinstance(receipt, dict) or receipt.get('schema') != FREEZE_RECEIPT_SCHEMA:
        raise RunRefused(f'candidate.frozen_receipt must use schema {FREEZE_RECEIPT_SCHEMA}')
    digests = {'source_tree': 40, 'source_manifest_sha256': 64, 'dependency_manifest_sha256': 64,
               'release_id': 64, 'recipe_sha256': 64}
    for key, length in {**digests, **({'commit': 40} if 'commit' in receipt else {})}.items():
        if not is_hex_digest(receipt.get(key), length):
            raise RunRefused(f'frozen receipt {key} must be {length} lowercase hex digits')
    revision = revision or {}
    for key, field in (('tree', 'source_tree'), ('commit', 'commit')):
        if field in receipt and revision.get(key) is not None and receipt[field] != revision[key]:
            raise RunRefused(f'frozen receipt {field} differs from HEAD {key} {revision[key]}')
    if receipt['release_id'] != release_identity(receipt['source_manifest_sha256'],
                                                 receipt['dependency_manifest_sha256']):
        raise RunRefused('frozen receipt release_id is not derived from its two manifest hashes')
    for pin in (source_pins_sha256(site), site.get('candidate.recipe_sha256')):
        if pin and receipt['recipe_sha256'] != pin:
            raise RunRefused('frozen receipt recipe_sha256 differs from the pinned recipe')
    return {'path': str(p), 'sha256': hashlib.sha256(raw).hexdigest(), 'schema': FREEZE_RECEIPT_SCHEMA,
            **{key: receipt[key] for key in (*digests, 'context_sha256') if key in receipt}}


def candidate_identity(site, revision: Mapping[str, Any], scenario: Scenario | None = None) -> dict[str, Any]:
    """Everything a real campaign approval, run and accepted evidence are bound to."""
    from .site import site_digest
    ident: dict[str, Any] = {'commit': revision.get('commit'), 'tree': revision.get('tree'),
                             'site_sha256': site_digest(site)}
    if scenario is not None and suites_only(scenario):
        from .suite_envs import environment_digest
        frozen = frozen_receipt(site, revision, required=True)
        ident.update({'kind': 'suites', 'suites': sorted(s.id for s in scenario.steps),
                      'source_pins_sha256': source_pins_sha256(site),
                      'suite_environment_sha256': environment_digest(site),
                      'frozen_receipt': frozen})
        return ident
    pins = release_pins(site)
    ident.update({'kind': 'device', 'release': pins,
                  'candidate_identity': release_identity(pins['source_manifest_sha256'],
                                                         pins['dependency_manifest_sha256']),
                  'image': {'image_id': site.get('jetson.coordinator.image_id'),
                            'image_platform': site.get('jetson.coordinator.image_platform')},
                  'chain': chain_identity(site)})
    return ident


def identity_mismatch(expected: Mapping[str, Any], recorded: Mapping[str, Any] | None,
                      skip: tuple[str, ...] = ()) -> list[str]:
    """Fields of a recorded candidate identity that differ from the expected one."""
    if not isinstance(recorded, Mapping):
        return ['candidate']
    return sorted(k for k in set(expected) | set(recorded) if k not in skip and expected.get(k) != recorded.get(k))


# --------------------------------------------------------------------- plan

def plan(scenario: Scenario, site, boundaries: Mapping[str, Any] | None = None) -> dict[str, Any]:
    problems = scenario.dependency_problems()
    steps = []
    ctx = RunContext(site=site, params=scenario.params, outputs={}, run_dir=None,
                     step_dir=None, boundaries=boundaries or {}, dry_run=True)
    for step in scenario.steps:
        detail: Mapping[str, Any] = {}
        if step.describe is not None:
            try:
                detail = step.describe(ctx)
            except Exception as e:  # a describe failure is a plan problem, not a crash
                problems.append(f'step {step.id}: cannot describe: {e}')
        steps.append({'id': step.id, 'tier': step.tier.value, 'boundary': step.boundary,
                      'summary': step.summary, 'needs': list(step.needs),
                      'provides': list(step.provides), 'detail': dict(detail)})
    return {'scenario': scenario.name, 'purpose': scenario.purpose, 'live': scenario.live,
            'steps': steps, 'outcome': dict(scenario.outcome.expectations), 'problems': problems}


# ---------------------------------------------------------------- approvals

def approval_path(site, scenario: Scenario) -> Path:
    return site.results_root / 'approvals' / f'{scenario.name}.json'


def check_approval(site, scenario: Scenario, revision: Mapping[str, Any]) -> dict[str, Any]:
    path = approval_path(site, scenario)
    try:
        approval = json.loads(path.read_text())
    except FileNotFoundError:
        raise RunRefused(f'live run needs an approval at {path}') from None
    if approval.get('schema') != APPROVAL_SCHEMA or approval.get('scenario') != scenario.name:
        raise RunRefused(f'{path} is not an approval for {scenario.name}')
    if not approval.get('reviewer'):
        raise RunRefused(f'{path} names no reviewer')
    if revision.get('commit') is None or approval.get('commit') != revision['commit']:
        raise RunRefused(f'approval is for commit {approval.get("commit")}, but HEAD is {revision.get("commit")}')
    if revision.get('dirty'):
        raise RunRefused('live run needs a clean worktree (tracked, untracked and ignored harness files): '
                         'the approved commit must be exactly what runs. Changes: ' + ', '.join(revision.get('changes', [])))
    if not suites_only(scenario) and approval.get('release') != release_pins(site):
        raise RunRefused(f'approval is for Jetson release {approval.get("release")}, but the site pins {release_pins(site)}')
    if not revision.get('tree'):
        raise RunRefused('cannot determine the Git tree of HEAD; the approval binds it')
    expected = candidate_identity(site, revision, scenario)
    wrong = identity_mismatch(expected, approval.get('candidate'))
    if wrong:
        raise RunRefused(f'approval candidate identity differs in {", ".join(wrong)} '
                         '(approvals bind commit, tree, site, release, image and chain; approve this candidate again)')
    return approval


HARNESS_DIR = 'lab/lease_acceptance/'
# Step statuses whose act is done and recorded: only the check may run again.
ACTED = ('acted', 'check_failed')
# Customer protocol code is inside the harness but not exempt: a change to it
# mid-run changes what acts. The runtime actor wrapper is outside the harness.
HARNESS_ACTING_DIRS = ('lab/lease_acceptance/actors/',)


def changed_files(repository, a: str, b: str) -> list[str] | None:
    """Files that differ between commits ``a`` and ``b`` (None if git cannot tell)."""
    r = subprocess.run(['git', '-C', str(repository), 'diff', '--name-only', a, b], capture_output=True, text=True)
    return r.stdout.split() if r.returncode == 0 else None


def release_pins(site) -> dict[str, Any]:
    """The Jetson release the cell actors run from; doctor checks the installed copy against it."""
    return {'release_dir': site.get('jetson.release_dir'),
            'source_manifest_sha256': site.get('jetson.release_source_manifest_sha256'),
            'dependency_manifest_sha256': site.get('jetson.release_dependency_manifest_sha256')}


def write_approval(site, scenario: Scenario, *, reviewer: str, commit: str, note: str = '',
                   release_differs: list[str] | None = None, revision: Mapping[str, Any] | None = None) -> Path:
    path = approval_path(site, scenario)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    current = dict(revision or source_revision(site.repository))
    if current.get('commit') != commit:
        current = {'commit': commit, 'tree': None}
    _write_json_atomic(path, {'schema': APPROVAL_SCHEMA, 'scenario': scenario.name,
                              'reviewer': reviewer, 'commit': commit, 'tree': current.get('tree'), 'note': note,
                              'release': None if suites_only(scenario) else release_pins(site),
                              'release_differs_from_commit': release_differs,
                              'candidate': candidate_identity(site, current, scenario),
                              'approved_at': _now()})
    return path


class RunLock:
    """One harness process at a time per results root: runs and resolutions open the
    same wallets and run index, so they must never overlap."""

    def __init__(self, site):
        self.path = site.results_root / '.lock'
        self.fd = None

    def __enter__(self):
        import fcntl
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self.fd)
            holder = self.path.read_text().strip() or 'another process'
            raise RunRefused(f'another harness run holds {self.path} ({holder})') from None
        os.ftruncate(self.fd, 0)
        os.write(self.fd, f'pid {os.getpid()} since {_now()}\n'.encode())
        return self

    def __exit__(self, *exc):
        os.close(self.fd)


# ---------------------------------------------------------------------- run

class Run:
    """One execution of a scenario, backed by a run directory."""

    def __init__(self, scenario: Scenario, site, run_dir: Path, index: dict[str, Any]):
        self.scenario = scenario
        self.site = site
        self.run_dir = run_dir
        self.index = index

    # -- creation / loading
    @classmethod
    def create(cls, scenario: Scenario, site, run_id: str | None = None, *, params=None,
               measure: bool = False) -> 'Run':
        problems = scenario.dependency_problems()
        if problems:
            raise RunRefused('scenario has dependency problems: ' + '; '.join(problems))
        params = dict(params or {})
        if params.keys() - scenario.params.keys():
            raise RunRefused('unknown scenario parameter')
        params = {**scenario.params, **params}
        if any(value is None for value in params.values()):
            raise RunRefused('required scenario parameter missing: ' +
                             ', '.join(k for k, v in params.items() if v is None))
        run_id = run_id or f'{scenario.name}-{_dt.datetime.now(_dt.timezone.utc):%Y%m%dT%H%M%SZ}'
        revision = source_revision(site.repository)
        candidate = candidate_identity(site, revision, scenario)
        run_dir = site.results_root / scenario.name / run_id
        run_dir.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        run_dir.mkdir(mode=0o700)  # fails if the run already exists
        index = {
            'schema': INDEX_SCHEMA, 'scenario': scenario.name, 'purpose': scenario.purpose,
            'run_id': run_id, 'created': _now(), 'site': str(site.path),
            'source': revision, 'status': 'created', 'approval': None,
            'candidate': candidate,
            'params': _jsonable(params),
            'steps': [{'id': s.id, 'tier': s.tier.value, 'boundary': s.boundary,
                       'summary': s.summary, 'status': 'pending'} for s in scenario.steps],
            'outcome': {'expected': _jsonable(scenario.outcome.expectations)},
        }
        if measure:
            index['measure'] = True
        run = cls(scenario, site, run_dir, index)
        run._save()
        return run

    @classmethod
    def load(cls, scenario: Scenario, site, run_dir: Path) -> 'Run':
        index = json.loads((run_dir / 'run-index.json').read_text())
        if index.get('schema') != INDEX_SCHEMA or index.get('scenario') != scenario.name:
            raise RunRefused(f'{run_dir} is not a run of {scenario.name}')
        if [s['id'] for s in index['steps']] != [s.id for s in scenario.steps]:
            raise RunRefused('the scenario steps changed since this run started; start a new run')
        pinned = index.get('live_candidate')
        if pinned is not None:
            # Commit and tree are checked by execute (a recorded harness-only change may move them).
            current = candidate_identity(site, {'commit': pinned.get('commit'), 'tree': pinned.get('tree')}, scenario)
            wrong = identity_mismatch(current, pinned, skip=('commit', 'tree'))
            if wrong:
                raise RunRefused(f'{run_dir} went live as a different candidate; it differs in {", ".join(wrong)}')
        return cls(scenario, site, run_dir, index)

    # -- helpers
    def _save(self) -> None:
        _write_json_atomic(self.run_dir / 'run-index.json', self.index)

    def _entry(self, step_id: str) -> dict[str, Any]:
        return next(e for e in self.index['steps'] if e['id'] == step_id)

    def outputs(self) -> dict[str, Any]:
        merged: dict[str, Any] = {}
        for e in self.index['steps']:
            if e['status'] == 'passed':
                merged.update(e.get('outputs', {}))
        return merged

    # -- execution
    def execute(self, boundaries: Mapping[str, Any], *, live: bool = False,
                harness_change: str | None = None) -> dict[str, Any]:
        """Run the pending steps. ``harness_change`` (a reason) lets a run that went
        live continue on a newer commit, but only when every file changed since its
        live commit is harness code (``HARNESS_DIR``): the protocol code that
        produced the earlier outputs is the same. The change is recorded."""
        revision = source_revision(self.site.repository)
        if live:
            approval = check_approval(self.site, self.scenario, revision)
            pinned = self.index.get('live_source')
            if pinned and pinned != revision['commit']:
                if not harness_change:
                    raise RunRefused(f'this run went live at commit {pinned}; HEAD is {revision["commit"]}. '
                                     'Outputs from different code cannot be combined: start a new run '
                                     '(or, for a harness-only fix, --harness-change REASON).')
                changed = changed_files(self.site.repository, pinned, revision['commit'])
                outside = [f for f in changed if not f.startswith(HARNESS_DIR) or f.startswith(HARNESS_ACTING_DIRS)]
                if changed is None or outside:
                    raise RunRefused(f'{pinned[:12]}..{revision["commit"][:12]} changes files outside {HARNESS_DIR}: '
                                     f'{outside or "unknown"}; start a new run')
                self.index.setdefault('live_source_changes', []).append(
                    {'from': pinned, 'to': revision['commit'], 'reason': harness_change, 'files': changed, 'at': _now()})
            # The run is pinned to its live candidate: a resume must present the same
            # identity (a recorded harness-only change may move only commit and tree).
            current = candidate_identity(self.site, revision, self.scenario)
            pinned_candidate = self.index.get('live_candidate')
            if pinned_candidate is not None:
                moved = ('commit', 'tree') if self.index.get('live_source_changes') and pinned != revision['commit'] else ()
                wrong = identity_mismatch(current, pinned_candidate, skip=moved)
                if wrong:
                    raise RunRefused(f'this run went live as a different candidate; it differs in {", ".join(wrong)}. '
                                     'Start a new run.')
            self.index['approval'] = approval
            self.index['live_source'] = revision['commit']
            self.index['live_tree'] = revision.get('tree')
            self.index['live_candidate'] = current
        self._refuse_unresolved()
        self.index['status'] = 'running'
        self.index.pop('next_step', None)  # only a run waiting for live names one
        self.index.setdefault('attempts', []).append({'started': _now(), 'live': live, 'source': revision})
        self._save()

        # Measurement is telemetry: every stage below is isolated, so a failure is
        # recorded under measurement_errors and never changes the run's result.
        measuring = bool(self.index.get('measure'))
        actors = boundaries.get('actors')
        sampler = None
        if measuring and live:
            self._telemetry('measurement window', lambda: self._open_measurement_window(boundaries))
        if measuring and actors is not None and hasattr(actors, 'configure_measurement'):
            self._telemetry('configure measurement', lambda: actors.configure_measurement(
                scenario=self.scenario.name, run_id=self.index['run_id']))
        if measuring and live:
            self._telemetry('jetson snapshot before',
                            lambda: self._record_jetson_snapshot(boundaries.get('jetson'), 'before'))
            sampler = self._telemetry('jetson sampler start', lambda: self._start_sampler(boundaries.get('jetson')))
        try:
            for n, step in enumerate(self.scenario.steps, 1):
                entry = self._entry(step.id)
                if entry['status'] == 'passed':
                    continue
                if entry['status'] in ACTED and not (step.tier is Tier.LIVE and not live):
                    self._check_step(n, step, entry, boundaries)
                    if entry['status'] != 'passed':
                        self.index['status'] = 'check_failed'
                        self._save()
                        return self.index
                    continue
                if step.tier is Tier.LIVE and not live:
                    self.index['status'] = 'waiting_for_live'
                    self.index['next_step'] = step.id
                    self._save()
                    return self.index
                self._run_step(n, step, entry, boundaries)
                if entry['status'] in ACTED:
                    self._check_step(n, step, entry, boundaries)
                if entry['status'] != 'passed':
                    self.index['status'] = {'stopped': 'stopped', 'uncertain': 'stopped',
                                            'check_failed': 'check_failed'}.get(entry['status'], 'failed')
                    self._save()
                    return self.index
        finally:
            self._finish_measurement(boundaries, measuring=measuring, live=live, sampler=sampler, actors=actors)

        observed = self.outputs()
        problems = self.scenario.outcome.check(observed)
        self.index['outcome'] = {'expected': _jsonable(self.scenario.outcome.expectations),
                                 'observed': {k: _jsonable(observed.get(k)) for k in self.scenario.outcome.expectations},
                                 'problems': problems}
        self.index['status'] = 'passed' if not problems else 'outcome_mismatch'
        self.index.pop('next_step', None)
        self.index['finished'] = _now()
        self._save()
        return self.index

    def _tier(self, step_id: str) -> Tier:
        return next(s.tier for s in self.scenario.steps if s.id == step_id)

    def _step_dir(self, step_id: str) -> Path | None:
        found = step_dirs(self.run_dir, step_id)
        return found[0] if found else None

    def _refuse_unresolved(self) -> None:
        for e in self.index['steps']:
            if self._tier(e['id']) is not Tier.LIVE:
                continue
            if e['status'] == 'stopped':
                raise RunRefused(f'live step {e["id"]} failed after a possible side effect; '
                                 f'this run cannot continue. Start a new run.')
            d = self._step_dir(e['id'])
            orphan = (e['status'] != 'passed' and e['status'] not in ACTED and d is not None
                      and (d / 'intent.json').exists())
            if e['status'] in ('running', 'uncertain') or orphan:
                e['status'] = 'uncertain'
                self._save()
                raise RunRefused(f'live step {e["id"]} started but has no result; record its resolution '
                                 f'with `resolve` before continuing')

    # -- measurement (telemetry only; see execute)
    def _telemetry(self, stage: str, fn):
        """Run one measurement stage; record and report a failure instead of raising."""
        try:
            return fn()
        except Exception as e:  # noqa: BLE001 - measurement never decides the run's result
            self.index.setdefault('measurement_errors', []).append(
                {'stage': stage, 'error': f'{type(e).__name__}: {e}'[:500], 'at': _now()})
            try:
                print(f'MEASUREMENT_ERROR {stage}: {type(e).__name__}: {e}', file=sys.stderr, flush=True)
            except Exception:  # noqa: BLE001
                pass
            return None

    def _finish_measurement(self, boundaries, *, measuring: bool, live: bool, sampler, actors) -> None:
        errors_before = len(self.index.get('measurement_errors', []))
        if sampler is not None:
            self._telemetry('jetson sampler stop', lambda: self._stop_sampler(sampler))
        if measuring and live:
            self._telemetry('jetson snapshot after',
                            lambda: self._record_jetson_snapshot(boundaries.get('jetson'), 'after'))
        if measuring:
            self._telemetry('collect measurements', lambda: self._collect_measurements(boundaries, live=live))
        if measuring and actors is not None and hasattr(actors, 'configure_measurement'):
            self._telemetry('reset measurement', lambda: actors.configure_measurement(scenario=None, run_id=None))
        if len(self.index.get('measurement_errors', [])) != errors_before:
            # Early returns saved the index already; keep their errors too. A failure here
            # leaves the earlier record, and the run's own final save still reports it.
            self._telemetry('save measurement errors', self._save)

    def lease_ids(self) -> dict[str, list[str]]:
        """This run's lease and deal IDs, channel addresses and work run IDs (namespaced leases included)."""
        from .measurements import run_scope
        return run_scope(self.index)

    def _open_measurement_window(self, boundaries) -> None:
        from . import services as S
        S.open_measurement_window(self.site, boundaries, self.index['run_id'])

    def _start_sampler(self, jetson):
        from .measurements import JetsonSampler
        if jetson is None or not hasattr(jetson, 'run'):
            return None
        interval = self.site.get('measurement.jetson_sample_seconds', 10)
        return JetsonSampler(jetson, float(interval)).start()

    def _stop_sampler(self, sampler) -> None:
        summary = sampler.stop()
        mdir = self.run_dir / 'measurements'
        mdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        _write_json_atomic(mdir / 'jetson-samples.json', summary)

    def _record_jetson_snapshot(self, jetson, label: str) -> None:
        from .measurements import capture_jetson_snapshot
        snap = capture_jetson_snapshot(jetson, self.site.get('jetson.run_dir'))
        if snap is None:
            return
        mdir = self.run_dir / 'measurements'
        mdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        _write_json_atomic(mdir / f'jetson-{label}.json', snap)

    def _collect_measurements(self, boundaries: Mapping[str, Any], *, live: bool = False) -> None:
        """Copy this run's measurements, and only this run's, into run_dir/measurements.

        Transaction attempts are kept only for the run's lease IDs, channel
        addresses and work run IDs (``lease_ids``); foreign records are counted
        as dropped and never copied. Coordinator events come from the run's
        recorded log segments (``services.close_measurement_window``), read on the
        Jetson from verified byte offsets. Each part is isolated: one failure is
        recorded in ``collection.json`` and the others still run.
        """
        import shutil
        from pathlib import Path as _Path
        from . import measurements as M
        from . import remote_collect as RC
        mdir = self.run_dir / 'measurements'
        mdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        scope = self.lease_ids()
        collection: dict[str, Any] = {'schema': 'run_measurement_collection/v1', 'collected': _now(), 'scope': scope,
                                      'errors': [], 'proofs': [], 'gaps': [], 'coordinator_segments': [],
                                      'artifact_bytes': {}, 'remote_counts': {}, 'direct_invocations': []}

        def part(name, fn):
            try:
                fn()
            except Exception as e:  # noqa: BLE001
                collection['errors'].append({'part': name, 'error': f'{type(e).__name__}: {e}'[:500]})

        def write_records(name, records):
            if records:
                _write_json_atomic(mdir / name, {'schema_version': 'tx_measurement/v1', 'records': records})

        customer_root = self.site.get('customer.role_root')
        dirs = M.customer_run_dirs(_Path(customer_root), scope) if customer_root else []

        local_records = []

        def customer_records():
            paths = [p for d in dirs for p in (d / 'tx_measurements.d', d / 'tx_measurements.json')]
            records, stats = M.load_tx_records(paths, scope)
            local_records.extend(records)
            collection['remote_counts']['customer'] = stats
            write_records('customer-tx_records.json', records)

        def customer_events():
            for d in dirs:
                for ev in sorted(d.rglob('client-events.jsonl')):
                    if ev.is_file() and not ev.is_symlink():
                        shutil.copyfile(ev, mdir / f'customer-{d.name[:24]}-{ev.parent.name}-client-events.jsonl')

        def customer_proofs():
            collection['proofs'].extend(M.local_proof_entries(dirs, local_records))
            collection['artifact_bytes']['customer_workdirs'] = M.local_artifact_sizes(dirs)

        part('customer records', customer_records)
        part('customer events', customer_events)
        part('customer proofs', customer_proofs)

        jetson = boundaries.get('jetson')
        segments: list[dict[str, Any]] = []
        if live:
            def close_window():
                from . import services as S
                segments.extend(S.close_measurement_window(self.site, boundaries, self.index['run_id']))
            part('close measurement window', close_window)
        if (jetson is not None and hasattr(jetson, 'run')
                and (self.site.get('jetson.root') or self.site.get('jetson.run_dir'))):
            def remote():
                from . import services as S
                from .site import cell_paths
                paths = cell_paths(self.site)
                manager = S.load_state(self.site).get('manager') or {}
                store = (manager.get('config') or {}).get('store_dir') or paths['store_dir']
                request = {'scope': scope, 'store_dir': store, 'direct_root': paths['harness_root'],
                           'provider_tx_paths': [f'{paths["provider_dir"]}/tx_measurements.d',
                                                 f'{paths["provider_dir"]}/tx_measurements.json'],
                           'segments': segments}
                source = _Path(RC.__file__).read_text(encoding='utf-8')
                r = jetson.run(['python3', '-c', source], input=json.dumps(request), timeout=180)
                if not r.ok:
                    raise RuntimeError((r.stderr or r.stdout or 'remote collection failed').strip()[:300])
                got = json.loads(r.stdout)
                collection['errors'].extend(got.get('errors', []))
                for key, name in (('provider', 'provider-tx_records.json'), ('direct', 'jetson-direct-tx_records.json')):
                    found = got.get(key) or {}
                    collection['remote_counts'][key] = {k: found.get(k, 0) for k in ('kept', 'dropped', 'incomplete')}
                    write_records(name, found.get('records') or [])
                collection['direct_invocations'] = [r.get('invocation_id') for r in
                                                    (got.get('direct') or {}).get('records') or []
                                                    if r.get('invocation_id')]
                collection['proofs'].extend(got.get('proofs') or [])
                collection['artifact_bytes'].update(got.get('artifact_bytes') or {})
                malformed = 0
                for seg in got.get('coordinator_segments') or []:
                    events = seg.pop('events', [])
                    gen = seg.get('generation') or 0
                    if events:
                        with open(mdir / f'coordinator-segment-{gen:02d}-events.jsonl', 'w', encoding='utf-8') as f:
                            for event in events:
                                f.write(json.dumps(event, sort_keys=True, separators=(',', ':')) + '\n')
                    malformed += int(seg.get('malformed_lines') or 0)
                    seg['events'] = len(events)
                    collection['coordinator_segments'].append(seg)
                    collection['gaps'].extend({'generation': gen, **g} for g in seg.get('gaps') or [])
                collection['remote_malformed_lines'] = malformed
            part('jetson collection', remote)
        elif segments:
            collection['gaps'].append({'kind': 'segments_not_read', 'segments': len(segments)})
        _write_json_atomic(mdir / 'collection.json', collection)

    def _run_step(self, n: int, step: Step, entry: dict[str, Any], boundaries: Mapping[str, Any]) -> None:
        step_dir = self.run_dir / 'steps' / f'{n:02d}-{step.id}'
        step_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if step.tier is Tier.LIVE:
            # One-shot marker: written before anything can change outside the run.
            try:
                _write_json_once(step_dir / 'intent.json', {'step': step.id, 'at': _now(),
                                                            'source': source_revision(self.site.repository)})
            except FileExistsError:
                entry['status'] = 'uncertain'
                self._save()
                raise RunRefused(f'live step {step.id} already has an intent record; resolve it first') from None
        entry.update(status='running', started=_now())
        entry.pop('error', None)
        self._save()
        ctx = RunContext(site=self.site, params=self.index['params'], outputs=self.outputs(),
                         run_dir=self.run_dir, step_dir=step_dir, boundaries=boundaries, dry_run=False,
                         measure=bool(self.index.get('measure')))
        t0 = time.monotonic_ns()
        try:
            result = dict(step.run(ctx))
            if step.check is not None:
                # The act is done: record its evidence before anything judges it.
                entry.update(status='acted', evidence=_jsonable(result), acted=_now(),
                             duration_ms=round((time.monotonic_ns() - t0) / 1e6, 3))
                self._save()
                return
            missing = [p for p in step.provides if p not in result]
            if missing:
                raise StepFailed(f'step did not provide {missing}', side_effect=step.tier is Tier.LIVE)
            entry.update(status='passed', outputs=_jsonable(result))
        except StepFailed as e:
            stop = step.tier is Tier.LIVE and e.side_effect
            entry.update(status='stopped' if stop else 'failed', error=str(e),
                         side_effect=e.side_effect, observed=_jsonable(e.observed))
        except Exception as e:  # unexpected error: a live step may have had a side effect
            stop = step.tier is Tier.LIVE
            entry.update(status='stopped' if stop else 'failed', error=f'{type(e).__name__}: {e}',
                         side_effect=stop)
        entry['finished'] = _now()
        entry['duration_ms'] = round((time.monotonic_ns() - t0) / 1e6, 3)
        self._save()
        if step.tier is Tier.LIVE and entry['status'] == 'failed':
            # Evidence shows nothing left the run: retire this attempt's intent so the
            # step may run again. Saved first, so a crash here leaves it uncertain.
            entry['attempts'] = entry.get('attempts', 0) + 1
            (step_dir / 'intent.json').rename(step_dir / f'intent.failed-{entry["attempts"]}.json')
            self._save()

    def _check_step(self, n: int, step: Step, entry: dict[str, Any], boundaries: Mapping[str, Any]) -> None:
        """Judge recorded evidence; never repeats the act. Each attempt is kept with its commit."""
        step_dir = self.run_dir / 'steps' / f'{n:02d}-{step.id}'
        ctx = RunContext(site=self.site, params=self.index['params'], outputs=self.outputs(),
                         run_dir=self.run_dir, step_dir=step_dir, boundaries=boundaries, dry_run=False,
                         measure=bool(self.index.get('measure')))
        attempt = {'at': _now(), 'source': source_revision(self.site.repository)['commit']}
        try:
            result = dict(step.check(ctx, entry['evidence']))
            missing = [p for p in step.provides if p not in result]
            if missing:
                raise StepFailed(f'check did not provide {missing}')
            entry.update(status='passed', outputs=_jsonable(result))
            entry.pop('error', None)
            attempt['result'] = 'passed'
        except Exception as e:  # noqa: BLE001 - any check failure leaves the evidence for a recheck
            msg = str(e) if isinstance(e, StepFailed) else f'{type(e).__name__}: {e}'
            entry.update(status='check_failed', error=msg,
                         observed=_jsonable(getattr(e, 'observed', {})))
            attempt['result'] = msg
        entry.setdefault('checks', []).append(attempt)
        entry['finished'] = _now()
        self._save()

    def resolve(self, step_id: str, *, by: str, resolution: str, outputs: Mapping[str, Any] | None = None) -> None:
        """Record how a person resolved an UNCERTAIN live step: ``completed`` (with
        the outputs a person verified) or ``not_executed`` (verified that nothing
        happened; the step may run again). A step whose act finished but whose
        check failed is not resolved by hand: fix the check and resume."""
        entry = self._entry(step_id)
        if entry['status'] != 'uncertain':
            raise RunRefused(f'step {step_id} is {entry["status"]}, not uncertain')
        if resolution == 'completed':
            step = next(s for s in self.scenario.steps if s.id == step_id)
            missing = [p for p in step.provides if p not in (outputs or {})]
            if missing:
                raise RunRefused(f'a completed resolution must record {missing}')
            entry.update(status='passed', outputs=_jsonable(outputs))
        elif resolution == 'not_executed':
            entry.update(status='pending')
            for d in step_dirs(self.run_dir, step_id):
                intent = d / 'intent.json'
                if intent.exists():
                    intent.rename(d / f'intent.resolved-{_dt.datetime.now(_dt.timezone.utc):%Y%m%dT%H%M%SZ}.json')
        else:
            raise RunRefused('resolution must be completed or not_executed')
        entry.setdefault('resolutions', []).append({'by': by, 'resolution': resolution, 'at': _now()})
        self._save()


# ------------------------------------------------------------------- replay

def replay(run_dir: Path) -> list[str]:
    """Re-check a finished run offline: artifact hashes and recorded outcome."""
    index = json.loads((Path(run_dir) / 'run-index.json').read_text())
    problems = []
    if index.get('schema') != INDEX_SCHEMA:
        return [f'{run_dir}: not a lease acceptance run index']

    def walk(value, where):
        if isinstance(value, dict):
            if set(value) == {'artifact', 'sha256'}:
                p = Path(value['artifact'])
                if not p.is_file():
                    problems.append(f'{where}: missing artifact {p}')
                elif sha256_file(p) != value['sha256']:
                    problems.append(f'{where}: artifact {p} changed')
                return
            for k, v in value.items():
                walk(v, f'{where}.{k}')
        elif isinstance(value, list):
            for i, v in enumerate(value):
                walk(v, f'{where}[{i}]')

    for e in index['steps']:
        walk(e.get('outputs', {}), e['id'])
    outcome = index.get('outcome', {})
    expected, observed = outcome.get('expected', {}), outcome.get('observed', {})
    if index.get('status') == 'passed':
        problems += Outcome(expected).check(observed)
    return problems


def _jsonable(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, Tier):
        return value.value
    return str(value)

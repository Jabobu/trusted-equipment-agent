"""lease-acceptance: plan, check and run real-device lease scenarios.

    python3 -m lab.lease_acceptance list
    python3 -m lab.lease_acceptance doctor
    python3 -m lab.lease_acceptance plan SCENARIO [--json]
    python3 -m lab.lease_acceptance run SCENARIO [--run-id ID]          local steps only; stops before the first live step
    python3 -m lab.lease_acceptance approve SCENARIO --reviewer NAME    approve a live run of the current commit
    python3 -m lab.lease_acceptance run SCENARIO --live [--resume RUN_DIR]
    python3 -m lab.lease_acceptance resolve RUN_DIR STEP --by NAME --resolution completed|not_executed [--outputs FILE]
    python3 -m lab.lease_acceptance replay RUN_DIR
    python3 -m lab.lease_acceptance evidence [--json] [--strict]        Requirements evidence map from the run indexes
    python3 -m lab.lease_acceptance evidence --import-step3 RECEIPT     import a clean-machine Step 3 receipt
    python3 -m lab.lease_acceptance controller-runtime --write PATH     first install: write controller.runtime_json
    python3 -m lab.lease_acceptance init --role workstation|cell --root DIR   create the owner-only role layout
    python3 -m lab.lease_acceptance cell-projection --write PATH        the cell-side projection of the site

The site file comes from --site or $LEASE_ACCEPTANCE_SITE.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import runner as R
from .boundaries import build_boundaries, doctor
from .scenarios import CHECK_NAMES, FAULT_NAMES, NAMES, RECOVERY_NAMES, SUITE_NAMES, load
from .site import SiteError, load_site
from .steps import lease


def _site(args):
    path = args.site or os.environ.get('LEASE_ACCEPTANCE_SITE')
    if not path:
        raise SiteError('no site file: pass --site or set LEASE_ACCEPTANCE_SITE')
    return load_site(path)


def cmd_list(args) -> int:
    for name in NAMES + SUITE_NAMES + RECOVERY_NAMES + FAULT_NAMES + CHECK_NAMES:
        s = load(name)
        todo = [st for st in s.steps if not lease.implemented(st)]
        owners = sorted({lease.planned_for(st) for st in todo})
        state = 'ready' if not todo else f'{len(todo)} step(s) planned for {", ".join(owners)}'
        print(f'{name:<28} {state:<36} {s.purpose}')
    return 0


def cmd_runs(args) -> int:
    """Runs under the results root, newest first: scenario, run id, status, directory."""
    site = _site(args)
    rows = []
    for index in site.results_root.glob('*/*/run-index.json'):
        try:
            d = json.loads(index.read_text())
        except ValueError:
            continue
        if args.scenario and d.get('scenario') != args.scenario:
            continue
        if args.status and d.get('status') != args.status:
            continue
        rows.append((d.get('run_id', ''), d.get('scenario', ''), d.get('status', ''), str(index.parent)))
    for run_id, scenario, status, path in sorted(rows, key=lambda r: r[0].rsplit('-', 1)[-1], reverse=True)[:args.limit]:
        print(f'{status:<17} {scenario:<26} {run_id:<44} {path}')
    return 0


def cmd_plan(args) -> int:
    scenario = load(args.scenario)
    site = _site(args) if (args.site or os.environ.get('LEASE_ACCEPTANCE_SITE')) else None
    p = R.plan(scenario, site)
    if args.json:
        print(json.dumps(p, indent=2))
    else:
        print(f'{p["scenario"]}: {p["purpose"]}\n')
        for i, s in enumerate(p['steps'], 1):
            mark = 'LIVE ' if s['tier'] == 'live' else 'local'
            todo = '' if s['detail'].get('implemented', 'yes') != 'no' else f'   [not implemented: {s["detail"]["planned_for"]}]'
            print(f'{i:2d}. {mark} {s["boundary"]:<10} {s["id"]:<26} {s["summary"]}{todo}')
        print(f'\noutcome: {json.dumps(p["outcome"])}')
        for problem in p['problems']:
            print(f'PROBLEM: {problem}')
    return 1 if p['problems'] else 0


def _doctor(site, boundaries):
    from .services import deployed_controller_checks, doctor_checks
    from .pins import doctor_check
    from dataclasses import replace
    from .suite_envs import status as suite_status
    # Suite environments are shown, but a broken one blocks only the suites, never a lease.
    suites = [c if c.ok else replace(c, ok=True, warning=True, detail=c.detail + ' (suites only)')
              for c in suite_status(site)]
    checked = doctor(boundaries)
    return doctor_checks(site, boundaries, checked) + deployed_controller_checks(site, boundaries) + [doctor_check(site)] + suites


def cmd_doctor(args) -> int:
    site = _site(args)
    results = _doctor(site, build_boundaries(site))
    for c in results:
        print(c.line())
    failed = [c for c in results if not c.ok]
    warned = [c for c in results if c.ok and c.warning]
    print(f'\n{len(results) - len(failed) - len(warned)} ok, {len(warned)} warning(s), {len(failed)} failed')
    return 1 if failed else 0


def cmd_suites_env(args) -> int:
    from . import suite_envs as E
    site = _site(args)
    if args.action == 'setup':
        for k, v in E.setup(site).items():
            print(f'{k:<15} {v}')
        print('site file updated (backup next to it); now `suites-env status`')
        return 0
    if args.action == 'lock':
        print(E.lock(args.env, E.python_of(site, args.env)))
        print('review the diff, commit it, then `suites-env setup`')
        return 0
    checks = E.status(site)
    for c in checks:
        print(c.line())
    return 0 if all(c.ok for c in checks) else 1


def cmd_pins(args) -> int:
    from .pins import show
    return show(_site(args))


def cmd_approve(args) -> int:
    """Approve a live run of this candidate. Every approval binds the clean commit and
    its Git tree, the finalized site and the reviewed source pins. A suites-only
    scenario (the clean-machine ``original_suites_chain``) also binds the selected suites,
    the locked suite environment and the frozen receipt, and never needs or contacts
    the Jetson; every device-backed scenario binds the installed release (checked on
    the Jetson), the coordinator image and the chain."""
    site, scenario = _site(args), load(args.scenario)
    rev = R.source_revision(site.repository)
    if rev['dirty']:
        print('refusing: the worktree has uncommitted changes; commit first so the approval names exactly what runs')
        return 1
    if not rev.get('commit') or not rev.get('tree'):
        print('refusing: cannot determine the commit and Git tree of HEAD')
        return 1
    from .pins import check as check_pins
    stale = [r for r in check_pins(site) if not r['ok']]
    if stale:
        for r in stale:
            print(f'FAIL {r["name"]}: ' + ' | '.join(r['detail']))
        print('refusing: source pins are stale (`pins` shows the current hashes for review)')
        return 1
    if R.suites_only(scenario):
        from .suite_envs import status as suite_status
        bad = [c for c in suite_status(site) if not c.ok]
        if bad:
            for c in bad:
                print(c.line())
            print('refusing: the suite environments are not as locked (`suites-env status`)')
            return 1
        try:
            candidate = R.candidate_identity(site, rev, scenario)
        except R.RunRefused as e:
            print(f'refusing: {e}')
            return 1
        path = R.write_approval(site, scenario, reviewer=args.reviewer, commit=rev['commit'], note=args.note or '',
                                revision=rev)
        print(f'approved {scenario.name} at {rev["commit"]} tree {rev["tree"]} for suites '
              f'{", ".join(candidate["suites"])} on environment {candidate["suite_environment_sha256"][:16]} -> {path}')
        return 0
    if scenario.live and not all(R.release_pins(site).values()):
        print('refusing: the site file must pin jetson.release_dir and both release manifest hashes')
        return 1
    checks = build_boundaries(site)['actors'].release_checks()
    bad = [c for c in checks if not c.ok]
    if bad:
        for c in bad:
            print(c.line())
        print('refusing: the installed Jetson release does not match its pins')
        return 1
    differ = next((c.data.get('differ') for c in checks if c.name == 'release vs checkout'), None)
    try:
        R.candidate_identity(site, rev, scenario)
    except R.RunRefused as e:
        print(f'refusing: {e}')
        return 1
    path = R.write_approval(site, scenario, reviewer=args.reviewer, commit=rev['commit'], note=args.note or '',
                            release_differs=differ, revision=rev)
    print(f'approved {scenario.name} at {rev["commit"]} with release {R.release_pins(site)["source_manifest_sha256"][:16]} -> {path}')
    if differ:
        print('the release differs from this commit in: ' + ', '.join(differ))
    return 0


def live_gate(site, scenario, boundaries):
    """The checks a live run must pass. A scenario made only of original suites uses
    no lab service (aztec_chain needs a disposable network, guarded in its step), so
    it gates on the source pins and the locked suite environments, as hard
    failures; every other scenario gates on the whole doctor."""
    if R.suites_only(scenario):
        from .pins import doctor_check
        from .suite_envs import status as suite_status
        return [doctor_check(site), *suite_status(site)]
    return _doctor(site, boundaries)


def cmd_run(args) -> int:
    site, scenario = _site(args), load(args.scenario)
    params = {}
    for value in args.param:
        key, separator, text = value.partition('=')
        if not separator or not text or key not in scenario.params or scenario.params[key] is not None or key in params:
            print('refusing: --param requires a scenario-declared text parameter, once, as NAME=VALUE')
            return 1
        params[key] = text
    todo = [s.id for s in scenario.steps if not lease.implemented(s)]
    if args.live and todo:
        print(f'refusing a live run: steps not implemented yet: {", ".join(todo)}')
        return 1
    if R.suites_only(scenario):
        # Original suites only: no lab service and no Jetson (a clean machine has neither).
        from .boundaries.shell import Shell
        boundaries = {'shell': Shell()}
    else:
        boundaries = build_boundaries(site)
    try:
        with R.RunLock(site):
            if args.live:
                checks = live_gate(site, scenario, boundaries)
                failed = [c for c in checks if not c.ok]
                if failed:
                    for c in failed:
                        print(c.line())
                    print('refusing a live run: doctor checks failed')
                    return 1
            run = (R.Run.load(scenario, site, Path(args.resume)) if args.resume else
                   R.Run.create(scenario, site, args.run_id, params=params, measure=bool(args.measure)))
            if args.resume and any(run.index['params'].get(k) != v for k, v in params.items()):
                raise R.RunRefused('scenario parameters cannot change on resume')
            if args.resume and args.measure and not run.index.get('measure'):
                raise R.RunRefused('measurement mode cannot change on resume')
            index = run.execute(boundaries, live=args.live, harness_change=args.harness_change)
    except R.RunRefused as e:
        print(f'refused: {e}')
        return 1
    _summary(index, run.run_dir)
    return 0 if index['status'] in ('passed', 'waiting_for_live') else 1


def cmd_resolve(args) -> int:
    run_dir = Path(args.run_dir)
    index = json.loads((run_dir / 'run-index.json').read_text())
    site, scenario = _site(args), load(index['scenario'])
    outputs = json.loads(Path(args.outputs).read_text()) if args.outputs else None
    try:
        with R.RunLock(site):
            R.Run.load(scenario, site, run_dir).resolve(args.step, by=args.by, resolution=args.resolution, outputs=outputs)
    except R.RunRefused as e:
        print(f'refused: {e}')
        return 1
    print(f'recorded {args.resolution} for {args.step}')
    return 0


def cmd_teardown(args) -> int:
    from .teardown import teardown
    run_dir = Path(args.run_dir)
    site = _site(args)
    try:
        with R.RunLock(site):
            record = teardown(run_dir, build_boundaries(site), by=args.by)
    except (R.RunRefused, RuntimeError) as e:
        print(f'refused: {e}')
        return 1
    for a in record['actions'] or [{'kind': 'nothing', 'result': 'no open processes recorded for this run'}]:
        print(f'{a["kind"]:<17} {a["result"]}')
    print(f'after: {record["after"]}')
    for n in record['notes']:
        print(f'NOTE: {n}')
    clean = not record['after']['tee_holders']
    return 0 if clean else 1


def cmd_services(args) -> int:
    from . import services as S
    site = _site(args)
    boundaries = build_boundaries(site)
    try:
        with R.RunLock(site):
            if args.action == 'up':
                done = S.up(site, boundaries, controller_scenario=args.controller_scenario,
                            manager=not args.without_manager, measure=bool(args.measure))
                for k, v in done.items():
                    print(f'{k:<12} {v if isinstance(v, str) else "started"}')
            elif args.action == 'down':
                done = S.down(site, boundaries, force=args.force)
                for k, v in done.items():
                    print(f'{k:<12} {v}')
    except (R.RunRefused, S.ServiceError) as e:
        print(f'refused: {e}')
        return 1
    st = S.status(site, boundaries)
    for name, sv in st.items():
        print(f'{name:<12} {"up  " if sv["up"] else "down"} {sv["detail"]}')
    expected = [sv for name, sv in st.items() if not (name == 'manager' and args.without_manager)]
    return 0 if args.action != 'up' or all(sv['up'] and not sv.get('stale') for sv in expected) else 1


def cmd_controller_runtime(args) -> int:
    from . import controller_runtime as C
    from . import services as S
    site = _site(args)
    boundaries = build_boundaries(site)
    try:
        with R.RunLock(site):
            result = C.write_runtime_json(site, boundaries, args.write)
    except (R.RunRefused, S.ServiceError, C.ControllerRuntimeError) as e:
        print(f'refused: {e}')
        return 1
    print(f'wrote        {result["path"]} (controller {result["controller"]})')
    print(f'sha256       {result["sha256"]}  (set controller.runtime_json_sha256)')
    return 0


def cmd_lab(args) -> int:
    from . import lab as L
    site = _site(args)
    boundaries = build_boundaries(site)
    if args.action == 'status':
        for line in L.status(site, boundaries):
            print(line)
        return 0
    try:
        with R.RunLock(site):
            if args.action == 'init-chain':
                L.init_chain(site, boundaries)
                return 0
            if args.action == 'up':
                L.up(site, boundaries, recover_unclean=args.recover_unclean)
            else:
                L.down(site, boundaries)
    except (R.RunRefused, L.LabError) as e:
        print(f'refused: {e}')
        return 1
    if args.action == 'up':
        results = _doctor(site, boundaries)
        failed = [c for c in results if not c.ok]
        for c in failed:
            print(c.line())
        print(f'doctor: {len(results) - len(failed)} ok, {len(failed)} failed')
        return 1 if failed else 0
    return 0


def cmd_init(args) -> int:
    """Create or check one role root (no site file needed: the site is configured from it)."""
    from .site import InitError, init_role_root
    try:
        result = init_role_root(args.role, args.root)
    except (InitError, OSError, ValueError) as e:
        print(f'refused: {e}')
        return 1
    print(f'{result["role"]} root {result["root"]}: {len(result["created"])} created, '
          f'{len(result["existing"])} already present (owner-only, nothing overwritten)')
    for rel in result['created']:
        print(f'  created  {rel}')
    print(f'set {result["site_key"]} = {result["root"]} in the site; backups go to {result["backup_root"]} '
          '(outside the root)')
    return 0


def cmd_cell_projection(args) -> int:
    """Write the cell-side projection of the site (cell paths, pins, policy, DDS and manager settings)."""
    from . import services as S
    from .site import cell_site
    site = _site(args)
    try:
        manager = S.manager_config(site)
    except (S.ServiceError, SiteError) as e:
        if not args.without_manager:
            print(f'refused: manager settings: {e} (or pass --without-manager)')
            return 1
        manager = None
    projection = cell_site(site, manager=manager)
    path = Path(args.write)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        print(f'refused: {path} exists; the projection is never overwritten')
        return 1
    with os.fdopen(fd, 'w') as f:
        json.dump(projection, f, indent=2, sort_keys=True)
        f.write('\n')
    import hashlib
    print(f'wrote        {path} (copy to <jetson.root>/config/ through the reviewed procedure)')
    print(f'sha256       {hashlib.sha256(path.read_bytes()).hexdigest()}')
    return 0


def cmd_evidence(args) -> int:
    """Requirements evidence map: requirement rows from requirements_map.json against the run indexes.

    Without ``--strict`` it only reports (exit 0, as before). ``--strict`` exits 1 when any
    required row is missing, not passing, stale, unapproved or bound to another candidate
    (commit, tree, finalized site, release and manifests, image, chain/Registry), or when a
    required Step 3 import is absent. ``--import-step3 PATH`` validates and imports one
    clean-machine Step 3 receipt for this candidate."""
    from . import evidence_map as E
    site = _site(args)
    table = E.load_table()
    rev = R.source_revision(site.repository)
    if args.import_step3 or args.export_step3:
        try:
            if args.import_step3:
                expected = E.step3_candidate(site, rev)
                path = E.import_step3(Path(args.import_step3), site.results_root, table, expected)
                print(f'imported clean-machine Step 3 receipt for tree {rev.get("tree")} -> {path}')
            else:
                if not args.step3_parity or not args.step3_clean_chain:
                    raise E.Step3Error('export requires --step3-parity and --step3-clean-chain JSON files')
                receipt = E.build_step3_receipt(
                    site, table, parity=json.loads(Path(args.step3_parity).read_text()),
                    clean_chain=json.loads(Path(args.step3_clean_chain).read_text()))
                path = Path(args.export_step3)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, 'w') as stream:
                    json.dump(receipt, stream, indent=2, sort_keys=True)
                    stream.write('\n')
                print(f'exported clean-machine Step 3 receipt for tree {rev.get("tree")} -> {path}')
        except (ValueError, R.RunRefused, OSError) as e:
            print(f'refused: Step 3 receipt: {e}')
            return 1
        return 0
    expected = {key: rev.get(key) for key in ('commit', 'tree', 'dirty')}
    try:
        expected.update(E.step3_candidate(site, rev))
    except (E.Step3Error, R.RunRefused) as e:
        if args.strict and (args.require_step3 or site.get('evidence.require_step3')):
            print(f'STRICT Step 3 candidate: {e}', file=sys.stderr if args.json else sys.stdout)
            return 1
    if args.strict:
        try:
            expected['device'] = R.candidate_identity(site, rev, None)
        except R.RunRefused as e:
            print(f'STRICT candidate: {e}')
            return 1
    m = E.build(table, site.results_root, site.repository, expected=expected)
    if args.json:
        print(json.dumps(m, indent=2))
    else:
        rows = [r for r in m['rows'] if not args.missing or r['status'] != 'covered']
        for line in E.render({**m, 'rows': rows}):
            print(line)
    if args.strict:
        problems = E.strict_problems(m, require_step3=bool(args.require_step3 or site.get('evidence.require_step3')))
        for problem in problems:
            print(f'STRICT {problem}', file=sys.stderr if args.json else sys.stdout)
        print(f'strict: {len(problems)} problem(s)' if problems else 'strict: every required row is covered by this candidate',
              file=sys.stderr if args.json else sys.stdout)
        return 1 if problems else 0
    return 0


def cmd_timings(args) -> int:
    """Per-step timings: given run directories, or the newest passed run of each lease scenario."""
    from . import timings as T
    site = _site(args)
    if args.run_dir:
        runs = {Path(d).name: T.load(Path(d)) for d in args.run_dir}
    else:
        found = T.latest(site.results_root, NAMES, since=args.since)
        runs = {name: T.load(path) for name, path in found.items()}
    if args.json:
        print(json.dumps(runs, indent=2))
    elif args.run_dir or args.detail:
        for r in runs.values():
            for line in T.render(r, top=args.top):
                print(line)
    else:
        for line in T.table(runs):
            print(line)
    return 0


def cmd_measurements(args) -> int:
    """Read-only measurement summary of runs (step ms, subspans, tx gas/timing, Jetson snapshots)."""
    from . import measurements as M
    from . import timings as T
    if args.run_dir:
        targets = [Path(d) for d in args.run_dir]
    else:
        site = _site(args)
        targets = list(T.latest(site.results_root, NAMES, since=args.since).values())
    summaries = [
        M.summarize_run(
            d,
            tx_files=[Path(p) for p in args.tx_file],
            event_logs=[Path(p) for p in args.event_log],
        )
        for d in targets
    ]
    if args.json:
        payload = summaries[0] if len(args.run_dir) == 1 else summaries
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for summary in summaries:
            for line in M.render_summary(summary):
                print(line)
    return 0


def cmd_replay(args) -> int:
    problems = R.replay(Path(args.run_dir))
    for p in problems:
        print(f'PROBLEM: {p}')
    print('replay ok' if not problems else f'{len(problems)} problem(s)')
    return 1 if problems else 0


def _summary(index, run_dir) -> None:
    print(f'{index["scenario"]} {index["run_id"]}: {index["status"]}   ({run_dir})')
    for e in index['steps']:
        line = f'  {e["status"]:<10} {e["tier"]:<5} {e["id"]}'
        if e.get('error'):
            line += f'   {e["error"][:160]}'
        print(line)
    if index.get('next_step'):
        print(f'next live step: {index["next_step"]} (needs `approve` and `run --live --resume {run_dir}`)')
    for p in index.get('outcome', {}).get('problems', []):
        print(f'OUTCOME: {p}')
    if index['status'] not in ('passed', 'waiting_for_live'):
        from .teardown import describe_open
        still = describe_open(index)
        if still:
            print('still running: ' + '; '.join(still))
            print(f'  resume the run to finish the lease, or stop them with `teardown {run_dir} --by NAME`')


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog='lease-acceptance', description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--site')
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('list').set_defaults(fn=cmd_list)
    sub.add_parser('doctor').set_defaults(fn=cmd_doctor)
    sub.add_parser('pins', help='check the reviewed source pins against the code (read-only)').set_defaults(fn=cmd_pins)
    p = sub.add_parser('suites-env', help='locked suite environments: setup, status, lock ENV')
    p.add_argument('action', choices=('setup', 'status', 'lock')); p.add_argument('env', nargs='?', default='suites')
    p.set_defaults(fn=cmd_suites_env)
    p = sub.add_parser('plan'); p.add_argument('scenario'); p.add_argument('--json', action='store_true'); p.set_defaults(fn=cmd_plan)
    p = sub.add_parser('approve'); p.add_argument('scenario'); p.add_argument('--reviewer', required=True)
    p.add_argument('--note'); p.set_defaults(fn=cmd_approve)
    p = sub.add_parser('run'); p.add_argument('scenario'); p.add_argument('--live', action='store_true')
    p.add_argument('--harness-change', metavar='REASON',
                   help='continue a live run on a newer commit that changes only harness code (recorded)')
    p.add_argument('--measure', action='store_true',
                   help='opt-in timing, transaction gas and Jetson resource capture (no protocol change)')
    p.add_argument('--run-id'); p.add_argument('--resume'); p.set_defaults(fn=cmd_run)
    p.add_argument('--param', action='append', default=[], metavar='NAME=VALUE',
                   help='set a scenario-declared text parameter (retained in the run index)')
    p = sub.add_parser('resolve'); p.add_argument('run_dir'); p.add_argument('step'); p.add_argument('--by', required=True)
    p.add_argument('--resolution', required=True, choices=('completed', 'not_executed')); p.add_argument('--outputs')
    p.set_defaults(fn=cmd_resolve)
    p = sub.add_parser('replay'); p.add_argument('run_dir'); p.set_defaults(fn=cmd_replay)
    p = sub.add_parser('timings', help='per-step timings of runs (read-only)')
    p.add_argument('run_dir', nargs='*'); p.add_argument('--since', help='UTC run-id stamp prefix, e.g. YYYYMMDD')
    p.add_argument('--detail', action='store_true'); p.add_argument('--top', type=int)
    p.add_argument('--json', action='store_true'); p.set_defaults(fn=cmd_timings)
    p = sub.add_parser('measurements', help='summarize opt-in run measurements (read-only)')
    p.add_argument('run_dir', nargs='*'); p.add_argument('--since', help='UTC run-id stamp prefix, e.g. YYYYMMDD')
    p.add_argument('--tx-file', action='append', default=[])
    p.add_argument('--event-log', action='append', default=[])
    p.add_argument('--json', action='store_true'); p.set_defaults(fn=cmd_measurements)
    p = sub.add_parser('evidence', help='Requirements evidence map from the run indexes and requirements_map.json (read-only)')
    p.add_argument('--json', action='store_true'); p.add_argument('--missing', action='store_true',
                                                                  help='only rows that are not fully covered')
    p.add_argument('--strict', action='store_true',
                   help='exit 1 on any missing, stale, mismatched, unapproved or non-passing required row')
    p.add_argument('--require-step3', action='store_true',
                   help='with --strict: an imported clean-machine Step 3 receipt for this tree is required')
    receipt_action = p.add_mutually_exclusive_group()
    receipt_action.add_argument('--import-step3', metavar='PATH', help='validate and import a clean-machine Step 3 receipt')
    receipt_action.add_argument('--export-step3', metavar='PATH', help='build a Step 3 receipt from passed suite run indexes')
    p.add_argument('--step3-parity', metavar='PATH', help='JSON object of reviewed parity outcomes for export')
    p.add_argument('--step3-clean-chain', metavar='PATH', help='JSON record of the disposable chain generation for export')
    p.set_defaults(fn=cmd_evidence)
    p = sub.add_parser('runs', help='runs under the results root, newest first')
    p.add_argument('--scenario'); p.add_argument('--status'); p.add_argument('--limit', type=int, default=20)
    p.set_defaults(fn=cmd_runs)
    p = sub.add_parser('lab', help='the whole lab: up (idempotent, in order), status, down; '
                                   'init-chain once at first install')
    p.add_argument('action', choices=('up', 'status', 'down', 'init-chain'))
    p.add_argument('--recover-unclean', action='store_true',
                   help='after a crash or power loss: back up the chain stack and record a clean stop before resuming')
    p.set_defaults(fn=cmd_lab)
    p = sub.add_parser('services', help='provider services that stay up across leases: up, status, down')
    p.add_argument('action', choices=('up', 'status', 'down'))
    p.add_argument('--controller-scenario', default='normal')
    p.add_argument('--force', action='store_true', help='down even with a lease context installed')
    p.add_argument('--without-manager', action='store_true',
                   help='up: start controller and coordinator only, for deployment acceptance before starting the manager')
    p.add_argument('--measure', action='store_true',
                   help='up: enable opt-in coordinator subspan event logging and provider tx measurements')
    p.set_defaults(fn=cmd_services)
    p = sub.add_parser('controller-runtime',
                       help='first install: start (or reuse) the normal controller and write controller.runtime_json')
    p.add_argument('--write', required=True, metavar='PATH', help='new output file; never overwritten')
    p.set_defaults(fn=cmd_controller_runtime)
    p = sub.add_parser('init', help='create (or check) an owner-only role root: workstation or cell')
    p.add_argument('--role', required=True, choices=('workstation', 'cell'))
    p.add_argument('--root', required=True, metavar='DIR')
    p.set_defaults(fn=cmd_init)
    p = sub.add_parser('cell-projection', help='write the cell-side projection of the site (never overwritten)')
    p.add_argument('--write', required=True, metavar='PATH')
    p.add_argument('--without-manager', action='store_true', help='omit the manager settings when incomplete')
    p.set_defaults(fn=cmd_cell_projection)
    p = sub.add_parser('teardown', help='stop the session, coordinator and controller a stopped run left running')
    p.add_argument('run_dir'); p.add_argument('--by', required=True); p.set_defaults(fn=cmd_teardown)
    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except SiteError as e:
        print(f'site: {e}', file=sys.stderr)
        return 2

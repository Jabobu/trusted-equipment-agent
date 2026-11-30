"""Original suites as steps (workplan step E6: "run the mapped original suites once").

Each suite in ``requirements_map.json`` becomes one step, so its result lands in the
run index like any other step: the commit that ran, the exit code of each
command and the hash of its log. A suite that runs to the end is a passed step
whether its tests passed or not (``suite_<id>_passed`` says which); the
scenario outcome expects every one to be True. A suite whose prerequisites are
missing fails before running anything and can be resumed once the site file
names them.

Tiers follow what the suite touches: ``host`` suites are LOCAL (disposable
stores, synthetic keys, no device). ``chain`` and ``controller`` suites are
LIVE and need the approval like a lease. ``device`` suites (the real TA) stay
planned until their change request is approved.

Site keys (all optional unless a suite names them):

* ``suites.env.<NAME>``: value of each environment variable a suite needs
  (``PRC_SCENE_DIR``, ``TA_DEV_KIT_DIR``, ``AZTEC_NODE_URL``, ...), and
  ``PYTHON`` for the interpreter (default ``python3``).
* ``suites.path_prepend``: directories put in front of ``PATH`` (the pinned Node).
* ``not_site`` in a suite spec: an env value that must differ from a site value
  (the chain suite deploys accounts and contracts, so it needs a disposable
  real-proof network, never the lab node ``chain.node_url``).
* ``suites.launchers.<needs>``: an argv prefix for suites that run inside another
  environment (``controller``: the ROS 2 interface environment of the controller host).
"""
from __future__ import annotations

import hashlib
import os
import re
import signal
import subprocess
import time
from typing import Any, Mapping

from ..model import RunContext, Step, StepFailed, Tier
from ..runner import artifact
from . import lease

TIERS = {'host': Tier.LOCAL, 'chain': Tier.LIVE, 'controller': Tier.LIVE, 'device': Tier.LIVE}
DEFAULT_TIMEOUT_S = 3600
# Never handed to a test process.
SECRET_ENV = ('JETSON_SSH_PASSWORD',)
# {NAME} in a command: PYTHON, STEP_DIR or one of the suite's env names. Anything else is left as is.
PLACEHOLDER = re.compile(r'\{([A-Z][A-Z0-9_]*)\}')


def output_name(suite_id: str) -> str:
    return f'suite_{suite_id}'


def _resolve(site, spec: Mapping[str, Any], step_dir) -> tuple[list[list[str]], dict[str, str], list[str]]:
    """Commands with placeholders filled, the environment, and the missing prerequisites."""
    configured = dict(site.get('suites.env', {}) or {})
    values = {'PYTHON': configured.get('PYTHON') or 'python3', 'STEP_DIR': str(step_dir)}
    missing = []
    for name in spec.get('env', []):
        if configured.get(name) in (None, ''):
            missing.append(f'suites.env.{name}')
        else:
            values[name] = str(configured[name])
    for name, key in spec.get('not_site', {}).items():
        lab_value = site.get(key)
        if lab_value and str(configured.get(name, '')).rstrip('/') == str(lab_value).rstrip('/'):
            missing.append(f'suites.env.{name} other than the lab\'s {key} (this suite needs its own disposable instance)')
    launcher: list[str] = []
    if spec.get('launcher'):
        launcher = list(site.get(f'suites.launchers.{spec["launcher"]}') or [])
        if not launcher:
            missing.append(f'suites.launchers.{spec["launcher"]}')
    fill = lambda part: PLACEHOLDER.sub(lambda m: values.get(m.group(1), m.group(0)), part)
    commands = [launcher + [fill(part) for part in cmd] for cmd in spec['commands']] if not missing else []
    env = {k: v for k, v in os.environ.items() if k not in SECRET_ENV}
    password_env = site.get('jetson.password_env')
    if password_env:
        env.pop(password_env, None)
    env.update({k: v for k, v in values.items() if k != 'STEP_DIR'})
    env.update(spec.get('fixed_env', {}))
    prepend = site.get('suites.path_prepend') or []
    if prepend:
        env['PATH'] = os.pathsep.join([*map(str, prepend), env.get('PATH', '')])
    return commands, env, missing


def _launcher_record(site, name: str) -> dict:
    """The launcher a suite ran under, with the hash of its script (it may supply the interpreter)."""
    argv = [str(a) for a in site.get(f'suites.launchers.{name}') or []]
    record = {'name': name, 'argv': argv}
    if argv and os.path.isfile(argv[0]):
        with open(argv[0], 'rb') as fh:
            record['sha256'] = hashlib.sha256(fh.read()).hexdigest()
    return record


def original_suite(spec: Mapping[str, Any]) -> Step:
    sid, needs = spec['id'], spec['needs']
    tier = TIERS[needs]
    name = output_name(sid)
    summary = f'Original suite {sid} ({needs}): {spec["title"]}'
    provides = (name, f'{name}_passed')
    if spec.get('planned_for'):
        return lease.planned_step(sid, tier=tier, boundary='suites', summary=summary, provides=provides,
                                  uses=[spec.get('ref', '')], planned_for=spec['planned_for'])

    def describe(ctx: RunContext) -> Mapping[str, Any]:
        return {'suite': sid, 'needs': needs, 'kinds': list(spec['kinds']), 'cwd': spec.get('cwd', '.'),
                'commands': [' '.join(c) for c in spec['commands']], 'env': list(spec.get('env', [])),
                'ref': spec.get('ref', '')}

    def run(ctx: RunContext) -> Mapping[str, Any]:
        commands, env, missing = _resolve(ctx.site, spec, ctx.step_dir)
        if missing:
            raise StepFailed(f'suite {sid} needs site keys {missing}; nothing ran')
        from .. import suite_envs
        broken = [c for c in suite_envs.status(ctx.site) if not c.ok]
        if broken:
            raise StepFailed('suite environments are not as locked; nothing ran: '
                             + '; '.join(f'{c.name}: {c.detail}' for c in broken[:4]) + ' (`suites-env status`)')
        cwd = ctx.site.repository / spec.get('cwd', '.')
        log = ctx.step_dir / 'suite.log'
        timeout = spec.get('timeout_s', DEFAULT_TIMEOUT_S)
        results, started = [], time.monotonic()
        with open(log, 'w') as out:
            for cmd in commands:
                out.write(f'$ (cd {spec.get("cwd", ".")} && {" ".join(cmd)})\n')
                out.flush()
                t0 = time.monotonic()
                proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=out, stderr=subprocess.STDOUT,
                                        start_new_session=True)
                try:
                    code = proc.wait(timeout=timeout)
                    result = {'command': cmd, 'exit_code': code}
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                    result = {'command': cmd, 'exit_code': None, 'timeout_s': timeout}
                result['seconds'] = round(time.monotonic() - t0, 1)
                out.write(f'\n# exit {result["exit_code"]} after {result["seconds"]} s\n')
                out.flush()
                results.append(result)
        passed = all(r['exit_code'] == 0 for r in results)
        return {name: {'suite': sid, 'needs': needs, 'kinds': list(spec['kinds']), 'passed': passed,
                       'cwd': spec.get('cwd', '.'), 'commands': results, 'log': artifact(log),
                       'env': {k: env[k] for k in ['PYTHON', *spec.get('env', [])]},
                       'environment': suite_envs.record(ctx.site, env['PYTHON']),
                       **({'launcher': _launcher_record(ctx.site, spec['launcher'])} if spec.get('launcher') else {}),
                       'seconds': round(time.monotonic() - started, 1)},
                f'{name}_passed': passed}

    return Step(sid, tier, 'suites', summary, run, (), provides, describe)

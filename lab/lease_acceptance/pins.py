"""Source pins: recorded hashes of protocol files that go stale when the code changes.

The repository keeps hashes of selected source files in a reviewed pin file
(``integration/prc/dependencies.json``). They
are not regenerated automatically: a person reviews a new hash. A change to
pinned code without its pin used to show up only in a full suite run, so the
same checks run here in seconds: ``approve`` refuses and ``doctor`` fails while
any pin is stale, and ``pins`` shows the current hashes for review
(``scripts/check_prc_manifest.py --print-source-hashes``). Nothing is rewritten.

The checks are the repository's own: the source-guard tests (pytest, with
``suites.env.PYTHON``) and ``scripts/check_prc_manifest.py``.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

CHECKS = (
    ('source-guard tests', ['{PYTHON}', '-m', 'pytest', '-q', '-p', 'no:cacheprovider', 'tests/source_guards']),
    ('integration manifest', ['{PYTHON}', 'scripts/check_prc_manifest.py']),
)


def _python(site) -> str:
    return str(site.get('suites.env.PYTHON') or 'python3')


def check(site, timeout: float = 180) -> list[dict]:
    """One entry per check: name, ok, and the lines that say what failed."""
    repo, python = Path(site.repository), _python(site)
    env = {**{k: v for k, v in os.environ.items() if k not in ('SSHPASS', 'JETSON_SSH_PASSWORD')},
           'PYTHONDONTWRITEBYTECODE': '1'}
    out = []
    for name, argv in CHECKS:
        argv = [python if a == '{PYTHON}' else a for a in argv]
        try:
            r = subprocess.run(argv, cwd=repo, env=env, capture_output=True, text=True, timeout=timeout)
            text = (r.stdout + r.stderr).strip().splitlines()
            ok = r.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as e:
            text, ok = [f'{type(e).__name__}: {e}'], False
        detail = [l for l in text if l.startswith(('FAILED', 'ERROR', 'Integration input differs', 'No module'))] or text[-3:]
        out.append({'name': name, 'ok': ok, 'detail': detail})
    return out


def doctor_check(site):
    from .boundaries import Check
    results = check(site)
    bad = [r for r in results if not r['ok']]
    detail = '; '.join(f'{r["name"]}: {" | ".join(r["detail"])[:300]}' for r in bad) or \
        'source-guard tests and integration manifest match the code'
    return Check('local', 'source pins', not bad, detail + ('; see `pins`' if bad else ''))


def show(site) -> int:
    results = check(site)
    for r in results:
        print(f'{"ok  " if r["ok"] else "FAIL"} {r["name"]}')
        for line in ([] if r['ok'] else r['detail']):
            print(f'     {line}')
    if not all(r['ok'] for r in results):
        r = subprocess.run([_python(site), 'scripts/check_prc_manifest.py', '--print-source-hashes'],
                           cwd=site.repository, capture_output=True, text=True)
        print('\ncurrent integration input hashes (review, then update the pin file by hand):')
        print(r.stdout.strip())
    return 0 if all(r['ok'] for r in results) else 1

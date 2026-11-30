"""Long-lived processes a run starts, and how to stop them after a run stops.

An opened lease keeps the customer's live session running across steps. (Runs from
before the provider services, 7 November, also started their own coordinator
and controller; those are stopped here too.) The runner never stops them on its own: after a
local failure the run is meant to be resumed with them still up, so that a
live TA job can still be closed. ``teardown`` is for a run that will not be
resumed. It stops them in dependency order (session, coordinator,
controller), confirms the TEE is free, and records what it did in
``run-index.json``. It does not change any step's status.
"""
from __future__ import annotations

import json
import os
import signal
import time
from pathlib import Path
from typing import Any

# output that names the process -> the step whose success means it already stopped
RESOURCES = (
    ('customer_session', 'customer_session', 'finish_customer_session'),
    ('coordinator', 'coordinator', 'stop_coordinator'),
    ('controller', 'start_controller_process', 'stop_controller'),
)


def _outputs(index) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for step in index['steps']:
        if step['status'] == 'passed':
            out.update(step.get('outputs') or {})
    return out


def pid_alive(pid: int) -> bool:
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


# A run may hold a second lease whose steps and outputs carry a prefix
# (steps.namespaced, e.g. dispute_release_next_lease's 'next_' lease).
LEASE_PREFIXES = ('', 'next_')


def open_resources(index) -> list[dict[str, Any]]:
    """Processes the run started and has not stopped through its own steps."""
    status = {s['id']: s['status'] for s in index['steps']}
    outputs = _outputs(index)
    return [{'kind': kind, 'record': outputs[p + key]} for p in LEASE_PREFIXES for kind, key, stopper in RESOURCES
            if p + key in outputs and status.get(p + stopper) != 'passed']


def describe_open(index, boundaries=None) -> list[str]:
    """One line per open resource that still looks alive (for the run summary)."""
    lines = []
    for r in open_resources(index):
        rec = r['record']
        if r['kind'] in ('customer_session', 'controller') and is_ours(rec['pid'], r['kind']):
            lines.append(f'{r["kind"]} pid {rec["pid"]}')
        elif r['kind'] == 'coordinator':
            lines.append(f'coordinator {rec.get("directory")}')
    return lines


COMMAND_MARKS = {'customer_session': 'runtime.client.customer.live_session', 'controller': 'tools.ros2_server'}


def is_ours(pid: int, kind: str) -> bool:
    """The pid is alive and still runs the recorded program (pids get reused)."""
    try:
        cmdline = Path(f'/proc/{int(pid)}/cmdline').read_bytes().replace(b'\0', b' ').decode(errors='replace')
    except OSError:
        return False
    return COMMAND_MARKS[kind] in cmdline


def _stop_session(pid: int, grace: float = 20) -> str:
    if not is_ours(pid, 'customer_session'):
        return 'already exited'
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 5)):
        try:
            os.killpg(int(pid), sig)
        except ProcessLookupError:
            return f'stopped ({sig.name})'
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            try:
                os.waitpid(int(pid), os.WNOHANG)
            except ChildProcessError:
                pass
            if not pid_alive(pid):
                return f'stopped ({sig.name})'
            time.sleep(0.5)
    return 'still running'


def teardown(run_dir: Path, boundaries, *, by: str) -> dict[str, Any]:
    path = run_dir / 'run-index.json'
    index = json.loads(path.read_text())
    if index.get('status') == 'running':
        raise RuntimeError('the run index says the run is still running; is another harness process active?')
    actions = []
    for r in open_resources(index):
        rec, kind = r['record'], r['kind']
        try:
            if kind == 'customer_session':
                result = _stop_session(rec['pid'])
            elif kind == 'coordinator':
                result = boundaries['coordinator'].stop(index['run_id'])
            elif not is_ours(rec['pid'], 'controller'):
                result = 'already exited'
            else:
                result = 'stopped on SIGINT' if boundaries['controller'].stop(int(rec['pid'])) else 'needed SIGTERM'
        except Exception as e:  # noqa: BLE001 - record and continue with the next one
            result = f'error: {e}'
        actions.append({'kind': kind, 'result': result})
    tee = boundaries['tee']
    after = {'tee_holders': tee.holders()}
    try:
        after['ta_job_state'] = tee.ta_job_state()
    except Exception as e:  # noqa: BLE001
        after['ta_job_state'] = {'state': 'unknown', 'detail': str(e)}
    statuses = {s['id']: s['status'] for s in index['steps']}
    notes = []
    for p in LEASE_PREFIXES:
        lease = f'the {p[:-1]} lease' if p else 'this lease'
        if statuses.get(p + 'start_customer_session') == 'passed' and statuses.get(p + 'finish_customer_session') != 'passed':
            notes.append(f'Receipt0 was issued but the session did not close the job: the TA may still hold {lease}\'s '
                         'job (see after.ta_job_state); the next begin_job may be refused.')
    record = {'at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'by': by, 'actions': actions,
              'after': after, 'notes': notes}
    index.setdefault('teardowns', []).append(record)
    from .runner import _write_json_atomic
    _write_json_atomic(path, index)
    return record

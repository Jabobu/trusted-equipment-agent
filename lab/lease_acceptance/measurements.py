"""Read-only summary of opt-in measurements recorded for a lease acceptance run.

Combines per-step durations from ``run-index.json`` with optional monotonic
subspan event logs (``lab/measurement/event_log.py``), Aztec transaction
attempt records (``aztec/scripts/lib/tx_measurement.ts``), standalone proof
timings, Jetson resource snapshots and samples.

Attribution: only records of this run's leases (including namespaced second
leases) and work runs are summarized; the counts of kept, dropped and
incomplete records and the coordinator log segments with their integrity notes
are reported under ``attribution``. Quantities without a valid observation are
reported as ``'unmeasured'``, never estimated.
"""
from __future__ import annotations

import datetime as _dt
import json
import statistics
import threading
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Mapping

from . import timings as T
from .remote_collect import (EVENT_FIELDS, attempt_leases, attempt_parts, load_tx_path, norm_host,
                             norm_id, record_in_scope, run_proof_entries, tree_size)

UNMEASURED = 'unmeasured'
LABELS = {
    'pxe_preparation_ms': 'full pre-submit interval (includes PXE proving)',
    'rpc_send_ms': 'submit to the node sendTx RPC returning',
    'client_observed_confirmation_ms': 'RPC return to client-observed confirmation (includes polling granularity)',
    'verified_block_inclusion_ms': 'needs an independent node or block-header timestamp source',
    'proving_ms': 'standalone proof artifacts (provingTimeMs / proof_elapsed_ms)',
    'mem_used_kb_peak': 'sampled lower bound',
}
PREPARE_ACTIONS = ('client_account_deploy', 'escrow_token_deploy', 'escrow_token_private_mint')

SUBSPAN_PAIRS: tuple[tuple[str, str, str], ...] = (
    ('prc_hello', 'coordinator.prc_hello_start', 'coordinator.prc_hello_done'),
    ('ta_authorize', 'coordinator.ta_authorize_start', 'coordinator.ta_authorize_done'),
    ('controller_execute', 'coordinator.controller_execute_start', 'coordinator.controller_execute_done'),
    ('ta_verify', 'coordinator.ta_verify_start', 'coordinator.ta_verify_done'),
    ('client_dispatch', 'client.prc_dispatch_start', 'client.prc_dispatch_done'),
    ('client_verify_and_confirm', 'client.prc_verify_and_confirm_start', 'client.prc_verify_and_confirm_done'),
    ('client_cosign_submit', 'client.cosignature_submitted', 'client.receipt_confirmation_received'),
    ('client_response_loss_dispatch', 'client.prc_response_loss_start', 'client.prc_response_loss_done'),
    ('client_response_loss_reconnect', 'client.prc_response_loss_reconnect_start',
     'client.prc_response_loss_reconnect_done'),
    ('client_response_loss_abort', 'client.prc_response_loss_abort_start', 'client.prc_response_loss_abort_done'),
)

# Fault to first recovery, and to settlement where the scenario settles. Endpoints
# are step boundaries in run-index.json (``point`` 'start' or 'end'), or, where the
# fault step records its own timestamps on one host clock, those evidence fields.
RECOVERY_PAIRS: tuple[dict[str, Any], ...] = (
    {'scenario': 'manager_kill_between_polls', 'fault': ('interrupt_manager_between_polls', 'evidence:kill.killed_at'),
     'recovery': ('interrupt_manager_between_polls', 'evidence:restart_poll'), 'settlement': ('finalize_settlement', 'end')},
    {'scenario': 'manager_kill_during_attestation',
     'fault': ('interrupt_manager_during_attestation', 'evidence:kill.killed_at'),
     'recovery': ('interrupt_manager_during_attestation', 'evidence:restart_poll'),
     'settlement': ('retried_attestation', 'end')},
    {'scenario': 'coordinator_restart_after_accepted_work', 'fault': ('restart_coordinator', 'start'),
     'recovery': ('resume_customer_session', 'end'), 'settlement': ('finalize_settlement', 'end')},
    {'scenario': 'response_loss_pending', 'fault': ('run_operations', 'end'),
     'recovery': ('pending_abort', 'end'), 'settlement': ('finalize_settlement', 'end')},
    {'scenario': 'response_loss_reconnect', 'fault': ('run_operations', 'end'),
     'recovery': ('pending_abort', 'end'), 'settlement': ('finalize_settlement', 'end')},
    {'scenario': 'deviated_evidence_abort', 'fault': ('run_operations', 'end'),
     'recovery': ('pending_abort', 'end'), 'settlement': ('finalize_settlement', 'end')},
    {'scenario': 'incomplete_evidence_abort', 'fault': ('run_operations', 'end'),
     'recovery': ('pending_abort', 'end'), 'settlement': ('finalize_settlement', 'end')},
    {'scenario': 'dispute_release_next_lease', 'fault': ('close_channel', 'end'),
     'recovery': ('dispute_higher', 'end'), 'settlement': ('finalize_settlement', 'end')},
    {'scenario': 'abandoned_after_begin', 'fault': ('finish_unconfirmed', 'end'),
     'recovery': ('cancel', 'end'), 'settlement': ('finalize_cancel', 'end')},
    {'scenario': 'abandoned_with_operation_pending', 'fault': ('pending_operation', 'end'),
     'recovery': ('wait_provider_close', 'end'), 'settlement': ('wait_provider_settlement', 'end')},
)


# ------------------------------------------------------------- attribution

def run_scope(index: Mapping[str, Any]) -> dict[str, list[str]]:
    """The run's lease and deal IDs, channel addresses and work run IDs.

    Collected from step outputs and recorded evidence, including namespaced
    second leases (``a_only_deal_id``, ``next_channel_address``), whose work
    run IDs are ``<run_id>-<label>``.
    """
    run_id = str(index.get('run_id') or '')
    leases: set[str] = set()
    channels: set[str] = set()
    labels: set[str] = set()

    def visit(value: Any, depth: int = 0) -> None:
        if depth > 6:
            return
        if isinstance(value, Mapping):
            for key, item in value.items():
                key = str(key)
                if isinstance(item, str):
                    for suffix, target in (('deal_id', leases), ('lease_id', leases), ('channel_address', channels)):
                        if key == suffix or key.endswith('_' + suffix):
                            if norm_id(item) is not None:
                                target.add(item)
                            if key != suffix:
                                labels.add(key[:-len(suffix) - 1])
                elif isinstance(item, (Mapping, list)):
                    visit(item, depth + 1)
        elif isinstance(value, list):
            for item in value[:256]:
                visit(item, depth + 1)

    for entry in index.get('steps', []) or []:
        visit(entry.get('outputs') or {})
        visit(entry.get('evidence') or {})
    runs = {run_id} | {f'{run_id}-{label}' for label in labels if label} if run_id else set()
    return {'lease_ids': sorted(leases), 'channel_addresses': sorted(channels), 'run_ids': sorted(runs)}


def load_tx_records(paths: Iterable[Path], scope: Mapping[str, Any] | None) -> tuple[list[dict], dict[str, int]]:
    """Records from per-attempt directories and legacy bundles, kept to ``scope``."""
    kept: list[dict] = []
    stats = {'kept': 0, 'dropped': 0, 'incomplete': 0}
    seen: set[str] = set()
    for path in paths:
        records, incomplete = load_tx_path(str(path))
        stats['incomplete'] += incomplete
        for record in records:
            if scope is not None and not record_in_scope(record, scope):
                stats['dropped'] += 1
                continue
            invocation = record.get('invocation_id')
            if isinstance(invocation, str) and invocation in seen:
                continue  # the same attempt collected twice
            if isinstance(invocation, str):
                seen.add(invocation)
            kept.append(record)
    stats['kept'] = len(kept)
    return kept, stats


# ----------------------------------------------------------------- events

def parse_event_log(path: Path) -> tuple[list[dict[str, Any]], int]:
    """Complete, well-formed events of a local log; malformed lines are counted."""
    rows, malformed = [], 0
    data = Path(path).read_bytes()
    lines = data.split(b'\n')
    if lines and lines[-1] != b'':
        malformed += 1  # unterminated final line
    for line in lines[:-1]:
        if not line.strip():
            continue
        try:
            value = json.loads(line.decode('utf-8'))
            if isinstance(value, dict) and isinstance(value.get('event'), str):
                rows.append({k: v for k, v in value.items() if k in EVENT_FIELDS})
            else:
                malformed += 1
        except (ValueError, UnicodeError):
            malformed += 1
    return rows, malformed


def compute_subspans(events: Iterable[Mapping[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Pair start/done monotonic timestamps within one process, boot and attempt.

    Repeated operations are matched to their own attempt: the key includes the
    operation index (or, without one, the receipt sequence), the attempt ID
    and the lease or channel context, then pairs first-in, first-out.
    """
    by_pair: dict[str, list[dict[str, Any]]] = {}
    starts: dict[tuple, list[Mapping[str, Any]]] = defaultdict(list)
    done_lookup = {done: (name, start) for name, start, done in SUBSPAN_PAIRS}
    start_names = {start for _, start, _ in SUBSPAN_PAIRS}

    def key(ev: str, row: Mapping[str, Any]) -> tuple:
        op = row.get('operation_index', row.get('sequence'))
        context = row.get('lease_id') or row.get('channel_address') or row.get('run_id')
        return (ev, str(row.get('boot_id', '')), row.get('pid'), op, row.get('attempt_id'), context)

    for row in events:
        ev = row.get('event')
        if not isinstance(ev, str) or not isinstance(row.get('monotonic_ns'), int):
            continue
        if ev in start_names:
            starts[key(ev, row)].append(row)
        elif ev in done_lookup:
            name, start_ev = done_lookup[ev]
            queue = starts.get(key(start_ev, row))
            if not queue:
                continue
            begin = queue.pop(0)
            delta_ns = int(row['monotonic_ns']) - int(begin['monotonic_ns'])
            if delta_ns < 0:
                continue
            entry: dict[str, Any] = {'duration_ms': round(delta_ns / 1e6, 3)}
            for field in ('operation_index', 'sequence', 'attempt_id', 'lease_id', 'path'):
                if field in begin:
                    entry[field] = begin[field]
            by_pair.setdefault(name, []).append(entry)
    return by_pair


# ----------------------------------------------------------- transactions

def _ms(timing: Mapping[str, Any], key: str) -> float | None:
    value = timing.get(key)
    try:
        return round(int(value) / 1e6, 3) if value is not None else None
    except (TypeError, ValueError):
        return None


def transaction_rows(records: Iterable[Mapping[str, Any]],
                     proofs: Iterable[Mapping[str, Any]] = ()) -> list[dict[str, Any]]:
    by_attempt = defaultdict(lambda: defaultdict(list))
    for proof in proofs:
        host, attempt = norm_host(proof.get('host')), proof.get('attempt')
        if (host and attempt_parts(attempt) and not proof.get('attribution_ambiguous')
                and isinstance(proof.get('proving_ms'), (int, float))):
            by_attempt[(host, attempt)][norm_id(proof.get('lease_id'))].append(float(proof['proving_ms']))
    rows = []
    for rec in records:
        timing = rec.get('timing') or {}
        if rec.get('hook_status') == 'ambiguous':
            # The submission was not tied to this invocation (out-of-context or
            # mismatched hash): no submission-split timing is credited to it.
            timing = {}
        gas = rec.get('gas_simulation') or {}
        billed = ((gas.get('gasUsed') or {}).get('billedGas') or {}) if isinstance(gas, Mapping) else {}
        tx = rec.get('transaction') or {}
        rpc = _ms(timing, 'rpc_send_ns')
        if rpc is None and timing.get('submission_rpc_returned_ns') and timing.get('submission_started_ns'):
            rpc = round((int(timing['submission_rpc_returned_ns']) - int(timing['submission_started_ns'])) / 1e6, 3)
        inclusion = _ms(timing, 'inclusion_ns')
        if inclusion is None and timing.get('confirmed_inclusion_received_ns') and timing.get('submission_rpc_returned_ns'):
            inclusion = round((int(timing['confirmed_inclusion_received_ns'])
                               - int(timing['submission_rpc_returned_ns'])) / 1e6, 3)
        payment = rec.get('payment_method')
        host = norm_host(rec.get('pxe_host'))
        lease = norm_id(rec.get('lease_id'))
        attempt = rec.get('attempt_label')
        legacy = rec.get('schema_version') == 'tx_attempt_measurement/v1'
        if not attempt and legacy:
            attempt = rec.get('attempt_id')
        candidates = by_attempt.get((host, attempt), {}) if attempt_parts(attempt) else {}
        proving = candidates.get(lease) if lease is not None else None
        if legacy and lease is None and len(candidates) == 1:
            proving = next(iter(candidates.values()))
        rows.append({
            'actor_role': rec.get('actor_role'),
            'action': rec.get('action'),
            'contract_class': rec.get('contract_class'),
            'status_transition': rec.get('status_transition'),
            'outcome': rec.get('outcome'),
            'lease_id': rec.get('lease_id'),
            'invocation_id': rec.get('invocation_id'),
            'attempt_label': rec.get('attempt_label'),
            'tx_hash': rec.get('tx_hash') or tx.get('tx_hash'),
            'pxe_host': rec.get('pxe_host'),
            'payment_method': payment,
            'fee_payer': rec.get('fee_payer') or tx.get('fee_payer'),
            'sponsored': payment == 'SponsoredFPC',
            'hook_status': rec.get('hook_status'),
            'pxe_preparation_ms': _ms(timing, 'pxe_preparation_ns'),
            'rpc_send_ms': rpc,
            'inclusion_ms': inclusion,
            'client_observed_confirmation_ms': inclusion,
            'verified_block_inclusion_ms': UNMEASURED,
            'submission_to_confirmed_ms': _ms(timing, 'submission_to_confirmed_ns'),
            'start_to_confirmed_ms': _ms(timing, 'start_to_confirmed_ns'),
            'proving_ms': round(sum(proving), 3) if proving else None,
            'billed_da_gas': billed.get('daGas'),
            'billed_l2_gas': billed.get('l2Gas'),
            'gas_simulation_status': ('skipped' if gas.get('skipped') else 'unavailable' if gas.get('unavailable')
                                      else 'timed_out' if gas.get('timed_out')
                                      else 'error' if gas.get('error') else 'ok' if billed else 'absent')
            if isinstance(gas, Mapping) else 'absent',
            'transaction_fee': tx.get('transaction_fee'),
        })
    return rows


def summarize_tx_bundle(path: Path) -> list[dict[str, Any]]:
    """Rows of one bundle or per-attempt directory, unfiltered (for explicit inspection)."""
    records, _ = load_tx_path(str(path))
    return transaction_rows(records)


def _fee(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def fee_attribution(rows: Iterable[Mapping[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Actual fees by initiating party (actor role) and by actual payer (sponsorship included)."""
    party: dict[str, dict[str, Any]] = {}
    payer: dict[str, dict[str, Any]] = {}
    for row in rows:
        fee = _fee(row.get('transaction_fee'))
        role = str(row.get('actor_role'))
        who = 'SponsoredFPC' if row.get('sponsored') else str(row.get('fee_payer') or 'unknown')
        for table, name in ((party, role), (payer, who)):
            item = table.setdefault(name, {'count': 0, 'with_fee': 0, 'sum_fee': 0, 'sponsored_count': 0,
                                           'tx_hashes': []})
            item['count'] += 1
            if fee is not None:
                item['with_fee'] += 1
                item['sum_fee'] += fee
            if row.get('sponsored'):
                item['sponsored_count'] += 1
            if row.get('tx_hash'):
                item['tx_hashes'].append(row['tx_hash'])
        if row.get('sponsored') and row.get('fee_payer'):
            payer['SponsoredFPC'].setdefault('payer_addresses', [])
            if row['fee_payer'] not in payer['SponsoredFPC']['payer_addresses']:
                payer['SponsoredFPC']['payer_addresses'].append(row['fee_payer'])
    for table in (party, payer):
        for item in table.values():
            item['sum_fee'] = str(item['sum_fee'])
    return party, payer


def latency_summary(rows: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    groups: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    for row in rows:
        name = f'{row.get("actor_role")}/{row.get("action")}'
        for metric in ('rpc_send_ms', 'inclusion_ms', 'pxe_preparation_ms'):
            if isinstance(row.get(metric), (int, float)):
                groups[name][metric].append(float(row[metric]))
    return {name: {metric: {'count': len(v), 'median': round(statistics.median(v), 3), 'total': round(sum(v), 3)}
                   for metric, v in metrics.items()}
            for name, metrics in sorted(groups.items())}


def proving_summary(proofs: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for host in ('workstation', 'jetson'):
        items = [p for p in proofs if norm_host(p.get('host')) == norm_host(host)
                 and isinstance(p.get('proving_ms'), (int, float))]
        out[host] = {'count': len(items), 'total_ms': round(sum(p['proving_ms'] for p in items), 3),
                     'items': [{k: p.get(k) for k in ('source', 'lease_id', 'attempt', 'file', 'proving_ms',
                                                       'witness_ms', 'verify_ms') if p.get(k) is not None}
                               for p in items]}
    out['totals'] = {'count': out['workstation']['count'] + out['jetson']['count'],
                     'total_ms': round(out['workstation']['total_ms'] + out['jetson']['total_ms'], 3)}
    out['isolated_pxe_proving_ms'] = UNMEASURED
    return out


# ---------------------------------------------------------------- recovery

def _when(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str) and value:
        try:
            return _dt.datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()
        except ValueError:
            return None
    return None


def _endpoint(steps: Mapping[str, Mapping[str, Any]], step: str, point: str) -> tuple[float | None, str]:
    entry = steps.get(step)
    if not entry:
        return None, 'missing'
    if point.startswith('evidence:'):
        value: Any = entry.get('evidence') or {}
        for part in point.split(':', 1)[1].split('.'):
            value = value.get(part) if isinstance(value, Mapping) else None
        return _when(value), 'step_evidence_wall_clock'
    started = _when(entry.get('started'))
    if started is None:
        return None, 'missing'
    if point == 'start':
        return started, 'step_wall_clock'
    duration = entry.get('duration_ms')
    if isinstance(duration, (int, float)):
        return started + duration / 1000, 'step_wall_clock'
    return _when(entry.get('finished')), 'step_wall_clock'


def recovery_durations(index: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Fault-to-first-recovery and fault-to-settlement durations for this scenario."""
    steps = {e['id']: e for e in index.get('steps', []) or [] if isinstance(e, Mapping) and 'id' in e}
    out = []
    for pair in RECOVERY_PAIRS:
        if pair['scenario'] != index.get('scenario'):
            continue
        fault, fault_clock = _endpoint(steps, *pair['fault'])
        recovery, recovery_clock = _endpoint(steps, *pair['recovery'])
        settled, settled_clock = _endpoint(steps, *pair['settlement'])
        row: dict[str, Any] = {'fault': '/'.join(pair['fault']), 'first_recovery': '/'.join(pair['recovery']),
                               'settlement': '/'.join(pair['settlement'])}
        row['fault_to_first_recovery_s'] = (round(recovery - fault, 3) if None not in (fault, recovery)
                                            and recovery_clock == fault_clock else None)
        # Evidence stamps are on the Jetson clock; step boundaries on the harness clock.
        row['fault_to_settlement_s'] = (round(settled - fault, 3) if None not in (fault, settled)
                                        else None)
        row['clocks'] = {'fault': fault_clock, 'first_recovery': recovery_clock, 'settlement': settled_clock}
        row['status'] = 'complete' if None not in (row['fault_to_first_recovery_s'], row['fault_to_settlement_s']) \
            else 'incomplete'
        if fault_clock != settled_clock and row['fault_to_settlement_s'] is not None:
            row['note'] = 'fault and settlement endpoints are on different host clocks'
        out.append(row)
    return out


# ------------------------------------------------------------ Jetson samples

# Argument-free and read-only: no run or provider path appears in the command
# line, so a backup quiescence scan keyed on such paths never matches it.
SAMPLE_SCRIPT = ('import json,os;print(json.dumps({"stat":open("/proc/stat").readline(),'
                 '"meminfo":open("/proc/meminfo").read(),"hz":os.sysconf("SC_CLK_TCK")}))')


def _cpu(line: str) -> tuple[int, int] | None:
    parts = line.split()
    if len(parts) < 8 or parts[0] != 'cpu':
        return None
    v = [int(x) for x in parts[1:9]] + [0] * max(0, 9 - len(parts))
    user, nice, system, idle, iowait, irq, softirq, steal = v[:8]
    busy = user + nice + system + irq + softirq + steal
    return busy, busy + idle + iowait


class JetsonSampler:
    """Bounded, read-only Jetson CPU and memory sampling during a measured run.

    One short ``python3 -c`` process per interval; only running aggregates are
    kept. ``stop`` always joins the thread; a failed sample is counted, never
    raised. Peak memory is a sampled lower bound.
    """

    def __init__(self, jetson, interval: float = 10.0, *, timeout: float = 5.0):
        self.jetson = jetson
        self.interval = max(float(interval), 0.05)
        self.timeout = timeout
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._previous: tuple[int, int] | None = None
        self.samples = 0
        self.errors = 0
        self.last_error: str | None = None
        self.busy_ticks = 0
        self.hz = 100
        self.util_max: float | None = None
        self.mem_peak_kb: int | None = None
        self.stop_timed_out = False

    def start(self) -> 'JetsonSampler':
        self._thread = threading.Thread(target=self._loop, name='jetson-sampler', daemon=True)
        self._thread.start()
        return self

    def _loop(self) -> None:
        while True:
            self.sample()
            if self._stop.wait(self.interval):
                return

    def sample(self) -> None:
        try:
            r = self.jetson.run(['python3', '-c', SAMPLE_SCRIPT], timeout=self.timeout)
            if not r.ok:
                raise RuntimeError((r.stderr or 'sample failed').strip()[:200])
            data = json.loads(r.stdout)
            cpu = _cpu(str(data.get('stat', '')))
            mem = {}
            for line in str(data.get('meminfo', '')).splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].rstrip(':') in ('MemTotal', 'MemAvailable'):
                    mem[parts[0].rstrip(':')] = int(parts[1])
            with self._lock:
                if isinstance(data.get('hz'), int) and data['hz'] > 0:
                    self.hz = data['hz']
                if cpu is not None:
                    if self._previous is not None:
                        busy = cpu[0] - self._previous[0]
                        total = cpu[1] - self._previous[1]
                        if busy >= 0 and total > 0:
                            self.busy_ticks += busy
                            util = busy / total
                            self.util_max = util if self.util_max is None else max(self.util_max, util)
                    self._previous = cpu
                if 'MemTotal' in mem and 'MemAvailable' in mem:
                    used = mem['MemTotal'] - mem['MemAvailable']
                    self.mem_peak_kb = used if self.mem_peak_kb is None else max(self.mem_peak_kb, used)
                self.samples += 1
        except Exception as e:  # noqa: BLE001 - sampling never affects the run
            with self._lock:
                self.errors += 1
                self.last_error = f'{type(e).__name__}: {e}'[:200]

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(self.interval + self.timeout + 5)
            self.stop_timed_out = self._thread.is_alive()
        return self.summary()

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return {'samples': self.samples, 'errors': self.errors, 'last_error': self.last_error,
                    'interval_s': self.interval,
                    'cpu_busy_seconds': round(self.busy_ticks / self.hz, 3) if self.samples > 1 else UNMEASURED,
                    'cpu_util_max': round(self.util_max, 4) if self.util_max is not None else UNMEASURED,
                    'mem_used_kb_peak': self.mem_peak_kb if self.mem_peak_kb is not None else UNMEASURED,
                    'mem_used_kb_peak_note': LABELS['mem_used_kb_peak'],
                    'stop_timed_out': self.stop_timed_out}


# ------------------------------------------------------------- snapshots

def parse_jetson_snapshot(raw: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {'at': raw.get('at')}
    mem: dict[str, int] = {}
    for line in str(raw.get('meminfo', '')).splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].rstrip(':') in ('MemTotal', 'MemAvailable', 'MemFree', 'SwapTotal', 'SwapFree'):
            try:
                mem[parts[0].rstrip(':')] = int(parts[1])
            except ValueError:
                pass
    if mem:
        out['mem_kb'] = mem
        if 'MemTotal' in mem and 'MemAvailable' in mem:
            out['mem_used_kb'] = mem['MemTotal'] - mem['MemAvailable']
    load = str(raw.get('loadavg', '')).strip().split()
    if len(load) >= 3:
        out['loadavg'] = load[:3]
    df_lines = [ln for ln in str(raw.get('df_kb', '')).splitlines() if ln.strip()]
    if len(df_lines) >= 2:
        cols = df_lines[-1].split()
        if len(cols) >= 4:
            try:
                out['disk_kb'] = {'total': int(cols[1]), 'used': int(cols[2]), 'avail': int(cols[3])}
            except ValueError:
                pass
    return out


def capture_jetson_snapshot(jetson, run_dir_remote: str | None = None) -> dict[str, Any] | None:
    """Best-effort read-only Jetson CPU/memory/disk snapshot."""
    if jetson is None or not hasattr(jetson, 'run'):
        return None
    target = run_dir_remote or '/'
    import shlex
    script = (
        'import json, pathlib, subprocess, sys; '
        'df = subprocess.run(["df", "-Pk", sys.argv[1]], capture_output=True, text=True).stdout; '
        'print(json.dumps({"meminfo": pathlib.Path("/proc/meminfo").read_text(), '
        '"loadavg": pathlib.Path("/proc/loadavg").read_text(), "df_kb": df}))'
    )
    cmd = f'python3 -c {shlex.quote(script)} {shlex.quote(target)}'
    try:
        res = jetson.run(cmd, timeout=15)
        if not res.ok:
            return None
        data = json.loads(res.stdout)
        data['at'] = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec='seconds')
        return parse_jetson_snapshot(data)
    except Exception:  # noqa: BLE001
        return None


# -------------------------------------------------------- local collection

def customer_run_dirs(customer_root: Path, scope: Mapping[str, Any]) -> list[Path]:
    """The customer's work directories of this run: ``lease-acceptance/<work run id>``
    and the runtime-stage directories keyed by ``sha256(<work run id>)``."""
    import hashlib
    base = Path(customer_root) / 'lease-acceptance'
    out = []
    for run in scope.get('run_ids', []):
        for candidate in (base / run, base / 'runtime-stages' / hashlib.sha256(run.encode()).hexdigest()):
            if candidate.is_dir() and not candidate.is_symlink():
                out.append(candidate)
    return out


def local_proof_entries(directories: Iterable[Path], records: Iterable[Mapping[str, Any]] = ()) -> list[dict[str, Any]]:
    """Workstation proof timings from the step work directories (one level below each run directory)."""
    entries = []
    attempts = attempt_leases(records, 'client')
    for directory in directories:
        for step in sorted(p for p in Path(directory).iterdir() if p.is_dir() and not p.is_symlink()):
            entries += run_proof_entries(str(step), host='client', source='customer',
                                         run=directory.name, leases_by_attempt=attempts)
    return entries


def local_artifact_sizes(directories: Iterable[Path]) -> dict[str, int]:
    total = files = 0
    for directory in directories:
        b, n = tree_size(str(directory))
        total += b
        files += n
    return {'bytes': total, 'files': files}


# ----------------------------------------------------------------- summary

def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None


def summarize_run(run_dir: Path, *, tx_files: Iterable[Path] = (), event_logs: Iterable[Path] = ()) -> dict[str, Any]:
    run_dir = Path(run_dir)
    index = json.loads((run_dir / 'run-index.json').read_text(encoding='utf-8'))
    timing = T.run(index)
    step_ms = [
        {'id': e['id'], 'boundary': e.get('boundary', ''), 'status': e.get('status', ''),
         'duration_ms': e.get('duration_ms')}
        for e in index.get('steps', [])
    ]
    scope = run_scope(index)
    mdir = run_dir / 'measurements'
    found_events: list[Path] = list(event_logs)
    found_tx: list[Path] = list(tx_files)
    collected = _read_json(mdir / 'collection.json') if mdir.is_dir() else None
    collected = collected if isinstance(collected, dict) else {}
    if mdir.is_dir():
        found_events.extend(sorted(mdir.glob('*events*.jsonl')))
        found_tx.extend(sorted(p for p in mdir.glob('*tx_measurements*') if p.is_file() or p.is_dir()))
        found_tx.extend(sorted(mdir.glob('*tx_records*.json')))
    all_events: list[dict[str, Any]] = []
    malformed = 0
    for p in found_events:
        if p.is_file():
            rows, bad = parse_event_log(p)
            all_events.extend(rows)
            malformed += bad
    records, stats = load_tx_records(found_tx, scope)
    proofs = [p for p in collected.get('proofs', []) if isinstance(p, dict)]
    rows = transaction_rows(records, proofs)
    by_party, by_payer = fee_attribution(rows)
    jetson = {}
    for label in ('before', 'after'):
        snap = mdir / f'jetson-{label}.json'
        if snap.is_file():
            jetson[label] = _read_json(snap)
    remote = collected.get('remote_counts') or {}
    attribution = {
        'lease_ids': scope['lease_ids'],
        'channel_addresses': scope['channel_addresses'],
        'run_ids': scope['run_ids'],
        'provider_records_kept': (remote.get('provider') or {}).get('kept', 0),
        'provider_records_dropped': (remote.get('provider') or {}).get('dropped', 0),
        'jetson_direct_records_kept': (remote.get('direct') or {}).get('kept', 0),
        'jetson_direct_records_dropped': (remote.get('direct') or {}).get('dropped', 0),
        'records_dropped_locally': stats['dropped'],
        'incomplete_tx_files': stats['incomplete'] + sum(int((remote.get(k) or {}).get('incomplete', 0))
                                                         for k in ('provider', 'direct')),
        'coordinator_segments': collected.get('coordinator_segments', []),
        'gaps': collected.get('gaps', []),
        'malformed_lines': malformed + int(collected.get('remote_malformed_lines', 0)),
        'collection_errors': collected.get('errors', []),
    }
    lease_tx = [r for r in rows if r.get('action') not in PREPARE_ACTIONS]
    coverage = {
        'distributed_client_prepare': {'instrumented': True,
                                       'records': sum(r.get('action') in PREPARE_ACTIONS for r in rows)},
        'jetson_direct_actions': {'instrumented': True,
                                  'records': len(set(collected.get('direct_invocations', []))
                                                 & {r.get('invocation_id') for r in rows})},
        'lease_transactions': len(lease_tx),
    }
    if not rows:
        coverage['note'] = 'no lease transactions in this scenario' if index.get('scenario', '').startswith(
            'original_suites') else 'no transaction records collected'
    samples = _read_json(mdir / 'jetson-samples.json') if mdir.is_dir() else None
    artifacts = collected.get('artifact_bytes') or {}
    unmeasured = {'disk_io': UNMEASURED, 'per_process_rss': UNMEASURED,
                  'isolated_pxe_proving_ms': UNMEASURED, 'verified_block_inclusion_ms': UNMEASURED}
    if not samples:
        unmeasured.update(jetson_cpu_busy_seconds=UNMEASURED, jetson_mem_used_kb_peak=UNMEASURED)
    return {
        'scenario': timing['scenario'],
        'run_id': timing['run_id'],
        'status': timing['status'],
        'measure': bool(index.get('measure', False)),
        'wall_seconds': timing['wall_seconds'],
        'step_seconds': timing['step_seconds'],
        'by_boundary': timing['by_boundary'],
        'steps_ms': step_ms,
        'subspans': compute_subspans(all_events),
        'transactions': rows,
        'transaction_latency': latency_summary(rows),
        'fees_by_party': by_party,
        'fees_by_payer': by_payer,
        'proving_ms': proving_summary(proofs),
        'recovery': recovery_durations(index),
        'jetson': jetson,
        'jetson_samples': samples if isinstance(samples, dict) else UNMEASURED,
        'artifact_sizes': artifacts or UNMEASURED,
        'attribution': attribution,
        'coverage': coverage,
        'measurement_errors': index.get('measurement_errors', []),
        'unmeasured': unmeasured,
        'labels': LABELS,
    }


def render_summary(summary: Mapping[str, Any]) -> list[str]:
    lines = [f'{summary["scenario"]} {summary["run_id"]} ({summary["status"]}, measure={summary["measure"]})']
    if summary.get('subspans'):
        lines.append('  subspans (ms):')
        for name, items in summary['subspans'].items():
            vals = ', '.join(f'{x["duration_ms"]:.1f}' for x in items)
            lines.append(f'    {name:<28} [{vals}]')
    if summary.get('transactions'):
        lines.append('  transactions:')
        for tx in summary['transactions']:
            lines.append(
                f'    {tx["actor_role"]:<7} {tx["action"]:<28} pxe={tx["pxe_preparation_ms"]}ms '
                f'rpc={tx.get("rpc_send_ms")}ms confirm={tx.get("inclusion_ms")}ms '
                f'da={tx["billed_da_gas"]} l2={tx["billed_l2_gas"]} fee={tx.get("transaction_fee")} '
                f'payer={"SponsoredFPC" if tx.get("sponsored") else tx.get("fee_payer")}'
            )
    for row in summary.get('recovery') or []:
        lines.append(f'  recovery {row["fault"]} -> {row["first_recovery"]}: {row["fault_to_first_recovery_s"]}s; '
                     f'-> {row["settlement"]}: {row["fault_to_settlement_s"]}s')
    attribution = summary.get('attribution') or {}
    if attribution:
        lines.append(f'  attribution: leases={len(attribution.get("lease_ids", []))} '
                     f'provider kept/dropped={attribution.get("provider_records_kept")}/'
                     f'{attribution.get("provider_records_dropped")} incomplete={attribution.get("incomplete_tx_files")} '
                     f'gaps={len(attribution.get("gaps", []))} malformed={attribution.get("malformed_lines")}')
    if summary.get('jetson'):
        lines.append('  jetson snapshots: ' + ', '.join(sorted(summary['jetson'])))
    return lines

"""Read-only measurement collection for one run, attributed to that run only.

Self-contained (standard library only): the runner sends this file's source to
the Jetson as ``python3 -c SOURCE`` with a JSON request on stdin, and the
workstation side (``measurements.py``) imports the same functions, so both
hosts apply one set of rules.

* Transaction attempt records come from per-attempt directories
  (``tx_measurements.d``) and legacy bundles (``tx_measurements.json``).
  Temporary names (``*.tmp*``, dot files) are skipped; a file that does not
  parse as a complete record is counted as incomplete and skipped. Only records
  attributed to the run's lease IDs, channel addresses or work run IDs are
  kept; every other record is counted as dropped and never returned.
* Coordinator event logs are read per generation (segment) from recorded byte
  offsets, in binary mode, checking the opened file's identity and size with
  ``fstat``. Truncation, replacement and discontinuity are reported as gaps.
  The SHA-256 of the whole prefix up to each recorded offset is verified over
  the same bytes that are parsed; any in-place rewrite is a gap, never parsed.
  A first line that straddles a non-zero start offset is dropped, an
  unterminated final line is flagged (``incomplete_tail``) and excluded, and a
  malformed interior line is skipped and counted. Only allowlisted event fields
  are returned (the event privacy schema of ``lab/measurement/event_log.py``).

The offsets assume an exclusive run (``RunLock``): one harness run owns the
coordinator during its window, so every event between a segment's offsets
belongs to it. Offsets cannot separate unrelated activity inside one window.

Proof artifacts contribute numeric timing fields only, never proof bytes or
inputs. Directory sizes are counts, never paths.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys

RECORD_SCHEMAS = ('tx_attempt_measurement/v1', 'tx_attempt_measurement/v2')
BUNDLE_SCHEMA = 'tx_measurement/v1'
# Fields an event may carry out of the log (lab/measurement/event_log.py and its callers).
EVENT_FIELDS = frozenset({
    'schema_version', 'clock', 'monotonic_ns', 'boot_id', 'pid', 'process_role', 'event',
    'operation_index', 'sequence', 'attempt_id', 'outcome', 'error_type', 'path',
    'run_id', 'lease_id', 'channel_address',
})
PROOF_TIME_FIELDS = ('provingTimeMs', 'proof_elapsed_ms', 'witnessTimeMs', 'verifyTimeMs')
MAX_RECORD_BYTES = 4 << 20
MAX_PROOF_BYTES = 64 << 20


def norm_id(value):
    """Canonical form of a lease, deal or channel identifier: lowercase hex
    without 0x or leading zeros. Non-hex strings are kept lowercased."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().lower()
    body = text[2:] if text.startswith('0x') else text
    if body and all(c in '0123456789abcdef' for c in body):
        return body.lstrip('0') or '0'
    return text


def norm_host(value):
    if not isinstance(value, str) or not value.strip():
        return None
    host = value.strip().lower()
    return {'workstation': 'client', 'customer': 'client', 'client': 'client',
            'jetson': 'cell', 'cell': 'cell'}.get(host)


def attempt_parts(value):
    if not isinstance(value, str):
        return ()
    parts = tuple(value.split('/'))
    return parts if len(parts) >= 2 and all(p and p not in ('.', '..') for p in parts) else ()


def attempt_leases(records, host):
    leases = {}
    for record in records:
        attempt = record.get('attempt_label')
        if norm_host(record.get('pxe_host')) == host and attempt_parts(attempt):
            leases.setdefault(attempt, set()).add(norm_id(record.get('lease_id')))
    return leases


def scope_sets(scope):
    ids = {n for n in (norm_id(v) for v in scope.get('lease_ids', ()) or ()) if n}
    ids |= {n for n in (norm_id(v) for v in scope.get('channel_addresses', ()) or ()) if n}
    runs = {r for r in scope.get('run_ids', ()) or () if isinstance(r, str) and r}
    return ids, runs


def in_run(name, runs):
    return isinstance(name, str) and any(name == r or name.startswith(r + '-') for r in runs)


def record_in_scope(record, scope):
    """Whether a transaction record belongs to this run's leases or work runs."""
    ids, runs = scope_sets(scope)
    identity = record.get('operation_identity') or {}
    if not isinstance(identity, dict):
        identity = {}
    # Legacy v1 records have no lease field: their attempt_id was RUN_ID (the
    # provider's lease ID) or '<run id>/<work directory>' (the customer's).
    legacy = record.get('schema_version') == 'tx_attempt_measurement/v1'
    candidates = [record.get('lease_id'), identity.get('deal_id'), identity.get('lease_id'),
                  identity.get('channel_address')] + ([record.get('attempt_id')] if legacy else [])
    for value in candidates:
        key = norm_id(value)
        if key is not None and key in ids:
            return True
    for value in [record.get('lease_id')] + ([record.get('attempt_id')] if legacy else []):
        if isinstance(value, str) and value in runs:
            return True
    labels = [record.get('attempt_label')] + ([record.get('attempt_id')] if legacy else [])
    for label in labels:
        if isinstance(label, str) and any(label == r or label.startswith(r + '/') for r in runs):
            return True
    return False


def _complete_record(value):
    return (isinstance(value, dict) and value.get('schema_version') in RECORD_SCHEMAS
            and isinstance(value.get('action'), str) and isinstance(value.get('actor_role'), str)
            and value.get('outcome') in ('SUCCESS', 'FAILED'))


def _temporary(name):
    return name.startswith('.') or '.tmp' in name


def _read_json(path, limit):
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('not a regular file of acceptable size')
        return json.loads(f.read().decode('utf-8'))


def load_tx_path(path):
    """``(records, incomplete)`` from one per-attempt directory or bundle file."""
    records, incomplete = [], 0
    if os.path.isdir(path) and not os.path.islink(path):
        for name in sorted(os.listdir(path)):
            if _temporary(name) or not name.endswith('.json'):
                continue
            try:
                value = _read_json(os.path.join(path, name), MAX_RECORD_BYTES)
            except (OSError, ValueError, UnicodeError):
                incomplete += 1
                continue
            if _complete_record(value):
                records.append(value)
            else:
                incomplete += 1
        return records, incomplete
    if not os.path.isfile(path) or _temporary(os.path.basename(path)):
        return records, incomplete
    try:
        value = _read_json(path, 64 * MAX_RECORD_BYTES)
    except (OSError, ValueError, UnicodeError):
        return records, incomplete + 1
    if isinstance(value, dict) and isinstance(value.get('records'), list):
        for item in value['records']:
            if _complete_record(item):
                records.append(item)
            else:
                incomplete += 1
    elif _complete_record(value):
        records.append(value)
    else:
        incomplete += 1
    return records, incomplete


def collect_records(paths, scope):
    kept, dropped, incomplete = [], 0, 0
    for path in paths:
        records, bad = load_tx_path(path)
        incomplete += bad
        for record in records:
            if record_in_scope(record, scope):
                kept.append(record)
            else:
                dropped += 1
    return {'records': kept, 'kept': len(kept), 'dropped': dropped, 'incomplete': incomplete}


def _event(line):
    value = json.loads(line.decode('utf-8'))
    if not isinstance(value, dict) or not isinstance(value.get('event'), str):
        raise ValueError('not an event')
    return {k: v for k, v in value.items() if k in EVENT_FIELDS}


def read_segment(segment):
    """Events between a segment's verified byte offsets, with integrity notes."""
    out = {k: segment.get(k) for k in ('generation', 'start_offset', 'end_offset', 'start_reason', 'end_reason')}
    out.update(events=[], gaps=[], malformed_lines=0, incomplete_tail=False, partial_first_line_dropped=False)
    path = segment.get('event_log')
    start = segment.get('start_offset')
    end = segment.get('end_offset')
    if segment.get('start_continuity_unknown'):
        out['gaps'].append({'kind': 'restart_continuity_unknown'})
    for side, offset in (('start', start), ('end', end)):
        if segment.get(f'{side}_error') or offset is None:
            out['gaps'].append({'kind': f'missing_{side}_snapshot'})
            return out
    if not isinstance(path, str) or type(start) is not int or type(end) is not int or min(start, end) < 0:
        out['gaps'].append({'kind': 'invalid_segment'})
        return out
    expected_end = (segment.get('end_dev'), segment.get('end_ino'))
    expected_start = (segment.get('start_dev'), segment.get('start_ino'))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if end:
            out['gaps'].append({'kind': 'missing', 'expected_bytes': end - start})
        return out
    except OSError as exc:
        out['gaps'].append({'kind': 'unreadable', 'error': type(exc).__name__})
        return out
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode):
            out['gaps'].append({'kind': 'invalid_segment'})
            return out
        identity = (info.st_dev, info.st_ino)
        if None not in expected_start and None not in expected_end and expected_start != expected_end:
            out['gaps'].append({'kind': 'replaced_during_segment'})
            return out
        expected = expected_end if None not in expected_end else expected_start
        if None not in expected and identity != tuple(expected):
            out['gaps'].append({'kind': 'replaced'})
            return out
        if info.st_size < end:
            out['gaps'].append({'kind': 'truncated', 'size': info.st_size, 'end_offset': end})
            return out
        if start > end:
            out['gaps'].append({'kind': 'inverted_offsets'})
            return out
        pins = {}
        for side, offset in (('start', start), ('end', end)):
            digest = segment.get(f'{side}_prefix_sha256')
            if offset == 0 and digest is None:
                continue  # an absent log at the zero boundary has no bytes to pin
            if digest is None or segment.get(f'{side}_prefix_len') != offset:
                out['gaps'].append({'kind': f'missing_{side}_snapshot'})
                return out
            pins[side] = digest
        # One pass over exactly [0, end): hash the full prefix at both recorded
        # offsets and keep only the bytes that are then parsed.
        hasher, kept, position = hashlib.sha256(), bytearray(), 0
        keep_from = max(start - 1, 0)
        f.seek(0)
        while position < end:
            if position == start and 'start' in pins and hasher.copy().hexdigest() != pins['start']:
                out['gaps'].append({'kind': 'rewritten_in_place', 'boundary': 'start'})
                return out
            limit = end - position
            if position < start:
                limit = min(limit, start - position)
            chunk = f.read(min(limit, 1 << 20))
            if not chunk:
                out['gaps'].append({'kind': 'truncated_during_read'})
                return out
            hasher.update(chunk)
            if position + len(chunk) > keep_from:
                kept += chunk[max(keep_from - position, 0):]
            position += len(chunk)
        if start == end and 'start' in pins and hasher.hexdigest() != pins['start']:
            out['gaps'].append({'kind': 'rewritten_in_place', 'boundary': 'start'})
            return out
        if 'end' in pins and hasher.hexdigest() != pins['end']:
            out['gaps'].append({'kind': 'rewritten_in_place', 'boundary': 'end'})
            return out
        boundary = b'\n'
        if start > 0:
            boundary = bytes(kept[:1])
            data = bytes(kept[1:])
        else:
            data = bytes(kept)
        if len(data) != end - start:
            out['gaps'].append({'kind': 'truncated_during_read'})
            return out
    if start > 0 and boundary != b'\n':
        cut = data.find(b'\n')
        data = data[cut + 1:] if cut >= 0 else b''
        out['partial_first_line_dropped'] = True
    lines = data.split(b'\n')
    if lines and lines[-1] != b'':
        out['incomplete_tail'] = True
    for line in lines[:-1]:
        if not line.strip():
            continue
        try:
            out['events'].append(_event(line))
        except (ValueError, UnicodeError):
            out['malformed_lines'] += 1
    return out


def read_segments(segments):
    """All segments of a run, in generation order, plus continuity gaps between them."""
    ordered = sorted((s for s in segments if isinstance(s, dict)), key=lambda s: s.get('generation') or 0)
    results = [read_segment(s) for s in ordered]
    for i in range(1, len(ordered)):
        previous, current, result = ordered[i - 1], ordered[i], results[i]
        if current.get('start_reason') != 'restart' or current.get('event_log') != previous.get('event_log'):
            continue
        if previous.get('end_offset') is not None and current.get('start_offset') != previous.get('end_offset'):
            result['events'] = []
            result['gaps'].append({'kind': 'discontinuity', 'previous_end': previous.get('end_offset'),
                                   'start': current.get('start_offset')})
        elif previous.get('end_offset') is None or previous.get('end_error'):
            if not current.get('start_continuity_unknown'):
                result['events'] = []
                result['gaps'].append({'kind': 'restart_continuity_unknown'})
        if (None not in (previous.get('end_ino'), current.get('start_ino'))
                and (previous.get('end_dev'), previous.get('end_ino'))
                != (current.get('start_dev'), current.get('start_ino'))):
            result['events'] = []
            result['gaps'].append({'kind': 'replaced_across_restart'})
    return results


def _numbers(value, depth=0, found=None):
    found = {} if found is None else found
    if depth > 6:
        return found
    if isinstance(value, dict):
        for key, item in value.items():
            if key in PROOF_TIME_FIELDS and isinstance(item, (int, float)) and not isinstance(item, bool):
                found.setdefault(key, float(item))
            elif isinstance(item, (dict, list)):
                _numbers(item, depth + 1, found)
    elif isinstance(value, list):
        for item in value[:64]:
            if isinstance(item, (dict, list)):
                _numbers(item, depth + 1, found)
    return found


def proof_timing(path):
    """Numeric proving fields of one proof artifact, or None."""
    try:
        times = _numbers(_read_json(path, MAX_PROOF_BYTES))
    except (OSError, ValueError, UnicodeError, RecursionError):
        return None
    proving = times.get('provingTimeMs', times.get('proof_elapsed_ms'))
    if proving is None:
        return None
    return {'proving_ms': round(proving, 3),
            **({'witness_ms': round(times['witnessTimeMs'], 3)} if 'witnessTimeMs' in times else {}),
            **({'verify_ms': round(times['verifyTimeMs'], 3)} if 'verifyTimeMs' in times else {})}


def proof_entries(directory, *, host, source, attempt, lease_id=None):
    """Timing entries for ``*proof*.json`` directly inside ``directory`` (no recursion)."""
    entries = []
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return entries
    for name in names:
        if 'proof' not in name or not name.endswith('.json') or _temporary(name):
            continue
        timing = proof_timing(os.path.join(directory, name))
        if timing is not None:
            entries.append({'host': norm_host(host), 'source': source, 'lease_id': norm_id(lease_id),
                            'attempt': attempt, 'file': name, **timing})
    return entries


def run_proof_entries(directory, *, host, source, run, leases_by_attempt):
    attempt = f'{run}/{os.path.basename(directory)}'
    leases = leases_by_attempt.get(attempt, {run})
    if len(leases) == 1:
        return proof_entries(directory, host=host, source=source, attempt=attempt, lease_id=next(iter(leases)))
    return [dict(entry, attribution_ambiguous=True)
            for entry in proof_entries(directory, host=host, source=source, attempt=attempt)]


def tree_size(path):
    """``(bytes, files)`` under ``path`` without following symlinks."""
    total = files = 0
    for root, dirs, names in os.walk(path, followlinks=False):
        for name in names:
            try:
                info = os.lstat(os.path.join(root, name))
            except OSError:
                continue
            if not os.path.islink(os.path.join(root, name)):
                total += info.st_size
                files += 1
    return total, files


def _subdirs(path):
    try:
        return sorted(e.path for e in os.scandir(path) if e.is_dir(follow_symlinks=False))
    except OSError:
        return []


def collect(request):
    """Collect one run's Jetson measurements as described in ``request``."""
    scope = request.get('scope') or {}
    ids, runs = scope_sets(scope)
    out = {'schema': 'remote_measurement_collection/v1', 'errors': []}

    def guarded(name, fn):
        try:
            out[name] = fn()
        except Exception as exc:  # noqa: BLE001 - one failed part never hides the others
            out['errors'].append({'part': name, 'error': f'{type(exc).__name__}: {exc}'})

    store = request.get('store_dir')
    lease_dirs = ([d for d in _subdirs(os.path.join(store, 'leases')) if norm_id(os.path.basename(d)) in ids]
                  if store else [])
    action_dirs = [(lease, action) for lease in lease_dirs for action in _subdirs(os.path.join(lease, 'actors'))]
    provider_paths = [p for p in request.get('provider_tx_paths', []) if isinstance(p, str)]
    # Also any per-action record directories of this run's leases.
    provider_paths += [os.path.join(action, 'tx_measurements.d') for _, action in action_dirs]
    guarded('provider', lambda: collect_records(provider_paths, scope))

    direct_root = request.get('direct_root')
    direct_dirs = [d for d in _subdirs(direct_root) if in_run(os.path.basename(d), runs)] if direct_root else []
    step_dirs = [s for d in direct_dirs for s in _subdirs(d)]
    guarded('direct', lambda: collect_records([os.path.join(s, 'tx_measurements.d') for s in step_dirs], scope))

    def proofs():
        entries = []
        provider_attempts = {}
        for attempt, leases in attempt_leases(out.get('provider', {}).get('records', ()), 'cell').items():
            parts = attempt_parts(attempt)
            if len(parts) == 3 and norm_id(parts[0]) in leases:
                provider_attempts.setdefault((norm_id(parts[0]), parts[2]), set()).add(attempt)
        for lease, action in action_dirs:
            lease_name, action_name = os.path.basename(lease), os.path.basename(action)
            labels = provider_attempts.get((norm_id(lease_name), action_name), set())
            attempt = next(iter(labels)) if len(labels) == 1 else f'{lease_name}/actors/{action_name}'
            entries += proof_entries(action, host='cell', source='provider',
                                     lease_id=lease_name, attempt=attempt)
        direct_attempts = attempt_leases(out.get('direct', {}).get('records', ()), 'cell')
        for step in step_dirs:
            run = os.path.basename(os.path.dirname(step))
            entries += run_proof_entries(step, host='cell', source='direct', run=run, leases_by_attempt=direct_attempts)
        sizes = {'provider_lease_dirs': [0, 0], 'direct_workdirs': [0, 0]}
        for lease in lease_dirs:
            b, n = tree_size(lease)
            sizes['provider_lease_dirs'][0] += b
            sizes['provider_lease_dirs'][1] += n
        for d in direct_dirs:
            b, n = tree_size(d)
            sizes['direct_workdirs'][0] += b
            sizes['direct_workdirs'][1] += n
        out['artifact_bytes'] = {k: {'bytes': v[0], 'files': v[1]} for k, v in sizes.items()}
        return entries

    guarded('proofs', proofs)
    guarded('coordinator_segments', lambda: read_segments(request.get('segments') or []))
    return out


def main():
    request = json.loads(sys.stdin.read() or '{}')
    print(json.dumps(collect(request), sort_keys=True))


if __name__ == '__main__':
    main()

"""Tests for opt-in run measurements: attribution, telemetry isolation and paper metrics."""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock as mock
from pathlib import Path
from types import SimpleNamespace

from lab.lease_acceptance import measurements as M
from lab.lease_acceptance import remote_collect as RC
from lab.lease_acceptance import runner as R
from lab.lease_acceptance import services as S
from lab.lease_acceptance.boundaries.shell import Result
from lab.lease_acceptance.model import Outcome, Scenario, Step, StepFailed, Tier
from lab.lease_acceptance.runner import Run
from lab.measurement.event_log import EventLog

LEASE_A = 'aa' * 32
LEASE_B = 'bb' * 32
FOREIGN = 'cc' * 32


def record(action, *, role='client', lease=None, label=None, payment='PREEXISTING_FEE_JUICE', payer='0xactor',
           fee='10', invocation=None, timing=None, deal=None, schema='tx_attempt_measurement/v2', tx_hash=None):
    return {
        'schema_version': schema, 'invocation_id': invocation or f'inv-{action}-{lease}-{label}'.replace('/', '_'),
        'attempt_label': label, 'lease_id': lease, 'actor_role': role, 'action': action,
        'outcome': 'SUCCESS', 'payment_method': payment, 'fee_payer': payer, 'tx_hash': tx_hash or f'0x{action}',
        'operation_identity': {'deal_id': deal} if deal else {}, 'pxe_host': 'cell' if role == 'cell' else 'customer',
        'timing': timing or {'pxe_preparation_ns': '2000000', 'submission_started_ns': '10000000',
                             'submission_rpc_returned_ns': '13000000', 'confirmed_inclusion_received_ns': '53000000',
                             'rpc_send_ns': '3000000', 'inclusion_ns': '40000000'},
        'gas_simulation': {'gasUsed': {'billedGas': {'daGas': 1, 'l2Gas': 2}}},
        'transaction': {'transaction_fee': fee, 'tx_hash': tx_hash or f'0x{action}'},
    }


def write_attempt(directory: Path, rec: dict) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f'scenario.{rec["action"]}.{rec["invocation_id"]}.json'
    path.write_text(json.dumps(rec))
    return path


class LocalJetson:
    """Runs the harness's ``python3 -c`` scripts locally; everything else fails or is scripted."""

    def __init__(self, fail: bool = False, raise_on=()):
        self.fail = fail
        self.raise_on = raise_on
        self.calls: list = []

    def run(self, argv, timeout=15, input=None, **kwargs):
        self.calls.append(argv)
        if self.fail:
            raise OSError('jetson unreachable')
        if isinstance(argv, list) and argv[:2] == ['python3', '-c']:
            if any(marker in argv[2] for marker in self.raise_on):
                raise OSError('remote error')
            r = subprocess.run([sys.executable, '-I', '-c', *argv[2:]], input=input, capture_output=True,
                               text=True, timeout=timeout)
            return Result(tuple(argv[:2]), r.returncode, r.stdout, r.stderr)
        return Result(('fake',), 1, '', 'unsupported in test')


def make_site(root: Path, **cfg):
    values = {'customer.role_root': str(root / 'customer'), 'jetson.run_dir': str(root / 'jetson'), **cfg}
    return SimpleNamespace(path=root / 'site.json', repository=root, results_root=root / 'results',
                           get=lambda k, default=None: values.get(k, default))


def scenario_with(name, *steps):
    return Scenario(name=name, purpose='measurement test', steps=tuple(steps), outcome=Outcome({'ok': True}))


def live_patches():
    return (mock.patch.object(R, 'source_revision', return_value={'commit': 'c0ffee', 'dirty': False}),
            mock.patch.object(R, 'check_approval', return_value={'reviewer': 'test'}))


class SubspanTests(unittest.TestCase):
    def test_compute_subspans_pairs_monotonic_events_per_process(self) -> None:
        events = [
            {'event': 'coordinator.prc_hello_start', 'monotonic_ns': 1_000_000, 'boot_id': 'b1', 'pid': 10, 'operation_index': 0},
            {'event': 'coordinator.prc_hello_done', 'monotonic_ns': 3_500_000, 'boot_id': 'b1', 'pid': 10, 'operation_index': 0},
            {'event': 'coordinator.ta_authorize_start', 'monotonic_ns': 4_000_000, 'boot_id': 'b1', 'pid': 10, 'operation_index': 0},
            {'event': 'coordinator.ta_authorize_done', 'monotonic_ns': 19_000_000, 'boot_id': 'b1', 'pid': 10, 'operation_index': 0},
            {'event': 'coordinator.ta_verify_start', 'monotonic_ns': 521_000_000, 'boot_id': 'b1', 'pid': 10, 'operation_index': 0},
            {'event': 'coordinator.ta_verify_done', 'monotonic_ns': 531_000_000, 'boot_id': 'b1', 'pid': 10, 'operation_index': 0},
            # Different boot_id must not pair across boots.
            {'event': 'client.prc_dispatch_start', 'monotonic_ns': 10_000_000, 'boot_id': 'b1', 'pid': 20, 'operation_index': 0, 'sequence': 1},
            {'event': 'client.prc_dispatch_done', 'monotonic_ns': 99_000_000, 'boot_id': 'b2', 'pid': 20, 'operation_index': 0, 'sequence': 1},
        ]
        spans = M.compute_subspans(events)
        self.assertEqual(spans['prc_hello'], [{'duration_ms': 2.5, 'operation_index': 0}])
        self.assertEqual(spans['ta_authorize'], [{'duration_ms': 15.0, 'operation_index': 0}])
        self.assertEqual(spans['ta_verify'], [{'duration_ms': 10.0, 'operation_index': 0}])
        self.assertNotIn('client_dispatch', spans)

    def test_repeated_operations_and_response_loss_spans_match_their_own_attempt(self) -> None:
        base = {'boot_id': 'b', 'pid': 5}
        events = [
            # Two leases in one process, same operation index, interleaved.
            {**base, 'event': 'client.prc_dispatch_start', 'monotonic_ns': 0, 'operation_index': 0, 'lease_id': 'L1'},
            {**base, 'event': 'client.prc_dispatch_start', 'monotonic_ns': 1_000_000, 'operation_index': 0, 'lease_id': 'L2'},
            {**base, 'event': 'client.prc_dispatch_done', 'monotonic_ns': 3_000_000, 'operation_index': 0, 'lease_id': 'L2'},
            {**base, 'event': 'client.prc_dispatch_done', 'monotonic_ns': 9_000_000, 'operation_index': 0, 'lease_id': 'L1'},
            # Verify-and-confirm advances the sequence between start and done; it pairs by operation.
            {**base, 'event': 'client.prc_verify_and_confirm_start', 'monotonic_ns': 10_000_000, 'operation_index': 1, 'sequence': 2, 'lease_id': 'L1'},
            {**base, 'event': 'client.prc_verify_and_confirm_done', 'monotonic_ns': 12_000_000, 'operation_index': 1, 'sequence': 3, 'lease_id': 'L1'},
            # Cosignature spans pair on the attempt and sequence.
            {**base, 'event': 'client.cosignature_submitted', 'monotonic_ns': 20_000_000, 'sequence': 1, 'attempt_id': 'x'},
            {**base, 'event': 'client.cosignature_submitted', 'monotonic_ns': 21_000_000, 'sequence': 1, 'attempt_id': 'y'},
            {**base, 'event': 'client.receipt_confirmation_received', 'monotonic_ns': 22_000_000, 'sequence': 1, 'attempt_id': 'y'},
            {**base, 'event': 'client.receipt_confirmation_received', 'monotonic_ns': 30_000_000, 'sequence': 1, 'attempt_id': 'x'},
            {**base, 'event': 'client.prc_response_loss_start', 'monotonic_ns': 40_000_000, 'operation_index': 0, 'sequence': 1, 'path': 'response_loss', 'lease_id': 'L3'},
            {**base, 'event': 'client.prc_response_loss_done', 'monotonic_ns': 45_000_000, 'operation_index': 0, 'sequence': 1, 'path': 'response_loss', 'lease_id': 'L3'},
            {**base, 'event': 'client.prc_response_loss_abort_start', 'monotonic_ns': 50_000_000, 'operation_index': 0, 'sequence': 1, 'lease_id': 'L3'},
            {**base, 'event': 'client.prc_response_loss_abort_done', 'monotonic_ns': 57_000_000, 'operation_index': 0, 'sequence': 1, 'lease_id': 'L3'},
        ]
        spans = M.compute_subspans(events)
        self.assertEqual({(s['lease_id'], s['duration_ms']) for s in spans['client_dispatch']}, {('L1', 9.0), ('L2', 2.0)})
        self.assertEqual(spans['client_verify_and_confirm'][0]['duration_ms'], 2.0)
        self.assertEqual({(s['attempt_id'], s['duration_ms']) for s in spans['client_cosign_submit']}, {('x', 10.0), ('y', 1.0)})
        self.assertEqual(spans['client_response_loss_dispatch'], [{'duration_ms': 5.0, 'operation_index': 0, 'sequence': 1,
                                                                   'lease_id': 'L3', 'path': 'response_loss'}])
        self.assertEqual(spans['client_response_loss_abort'][0]['duration_ms'], 7.0)


class RecordLoadingTests(unittest.TestCase):
    def test_legacy_bundle_and_per_attempt_directory_are_both_summarized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'tx_measurements.json').write_text(json.dumps({'schema_version': 'tx_measurement/v1', 'records': [
                record('funding', schema='tx_attempt_measurement/v1', invocation='legacy-1') | {'lease_id': None,
                                                                                               'attempt_id': 'run-1/fund.1'}]}))
            write_attempt(root / 'tx_measurements.d', record('close', lease=LEASE_A, invocation='new-1'))
            rows = M.summarize_tx_bundle(root / 'tx_measurements.json') + M.summarize_tx_bundle(root / 'tx_measurements.d')
            self.assertEqual([r['action'] for r in rows], ['funding', 'close'])
            scope = {'lease_ids': [LEASE_A], 'run_ids': ['run-1']}
            records, stats = M.load_tx_records([root / 'tx_measurements.json', root / 'tx_measurements.d'], scope)
            self.assertEqual(stats, {'kept': 2, 'dropped': 0, 'incomplete': 0})

    def test_temporary_partial_and_corrupt_files_are_skipped_and_counted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / 'tx_measurements.d'
            write_attempt(d, record('ok', lease=LEASE_A))
            (d / '.scenario.ok.x.json.tmp-1-2').write_text('{"partial": ')       # in-flight writer
            (d / 'scenario.ok.y.json.tmp').write_text('{}')
            (d / 'scenario.torn.z.json').write_text('{"schema_version": "tx_attempt_measurement/v2", ')
            (d / 'scenario.noschema.w.json').write_text(json.dumps({'action': 'x', 'actor_role': 'client'}))
            records, incomplete = RC.load_tx_path(str(d))
            self.assertEqual([r['action'] for r in records], ['ok'])
            self.assertEqual(incomplete, 2)

    def test_foreign_leases_are_dropped_and_namespaced_leases_kept(self) -> None:
        index = {'run_id': 'scope_enforcement-1', 'steps': [
            {'id': 'prepare_customer', 'status': 'passed', 'outputs': {'deal_id': LEASE_A}},
            {'id': 'fund_channel', 'status': 'passed', 'outputs': {'channel_address': '0x' + '12' * 32}},
            {'id': 'a_only_prepare_customer', 'status': 'passed', 'outputs': {'a_only_deal_id': LEASE_B}},
        ]}
        scope = M.run_scope(index)
        self.assertEqual(scope['lease_ids'], [LEASE_A, LEASE_B])
        self.assertEqual(scope['run_ids'], ['scope_enforcement-1', 'scope_enforcement-1-a_only'])
        keep = [record('accept_open', role='cell', lease=LEASE_A),
                record('accept_open', role='cell', lease='0x' + LEASE_B.upper()),        # other spelling
                record('funding', lease='scope_enforcement-1-a_only'),                   # customer RUN_ID fallback
                record('funding2', deal='0x' + LEASE_A),
                record('close', label='scope_enforcement-1/close.1'),
                record('legacy', schema='tx_attempt_measurement/v1') | {'attempt_id': LEASE_B, 'lease_id': None}]
        drop = [record('accept_open', role='cell', lease=FOREIGN, invocation='f1'),
                record('funding', lease='scope_enforcement-10', invocation='f2'),
                record('legacy', schema='tx_attempt_measurement/v1', invocation='f3') | {'attempt_id': FOREIGN}]
        self.assertTrue(all(RC.record_in_scope(r, scope) for r in keep))
        self.assertFalse(any(RC.record_in_scope(r, scope) for r in drop))


class SegmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / 'coordinator-events.jsonl'

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def line(self, name, ns):
        return (json.dumps({'event': name, 'monotonic_ns': ns, 'pid': 1, 'boot_id': 'b',
                            'secret_digest': 'must-not-leave'}) + '\n').encode()

    def segment(self, start, end, **extra):
        st = os.stat(self.log)
        data = self.log.read_bytes()
        pins = {}
        for side, offset in (('start', start), ('end', end)):
            pins.update({f'{side}_prefix_sha256': hashlib.sha256(data[:offset]).hexdigest(),
                         f'{side}_prefix_len': offset})
        return {'generation': 1, 'event_log': str(self.log), 'start_offset': start, 'end_offset': end,
                'start_dev': st.st_dev, 'start_ino': st.st_ino, 'end_dev': st.st_dev, 'end_ino': st.st_ino,
                **pins, **extra}

    def test_reads_only_the_segment_dropping_a_straddling_first_line(self) -> None:
        old = self.line('old.event', 1)
        self.log.write_bytes(old + self.line('a.start', 2) + self.line('a.done', 3))
        start = len(old) + 5  # inside the second line
        out = RC.read_segment(self.segment(start, os.path.getsize(self.log)))
        self.assertTrue(out['partial_first_line_dropped'])
        self.assertEqual([e['event'] for e in out['events']], ['a.done'])
        self.assertNotIn('secret_digest', out['events'][0])
        aligned = RC.read_segment(self.segment(len(old), os.path.getsize(self.log)))
        self.assertFalse(aligned['partial_first_line_dropped'])
        self.assertEqual([e['event'] for e in aligned['events']], ['a.start', 'a.done'])

    def test_incomplete_tail_and_malformed_interior_line(self) -> None:
        self.log.write_bytes(self.line('one', 1) + b'{"event": "torn\n' + self.line('two', 2) + b'{"event": "tail"')
        out = RC.read_segment(self.segment(0, os.path.getsize(self.log)))
        self.assertEqual([e['event'] for e in out['events']], ['one', 'two'])
        self.assertEqual(out['malformed_lines'], 1)
        self.assertTrue(out['incomplete_tail'])

    def test_truncation_and_replacement_are_gaps(self) -> None:
        self.log.write_bytes(self.line('one', 1) + self.line('two', 2))
        seg = self.segment(0, os.path.getsize(self.log))
        self.log.write_bytes(self.line('one', 1))            # truncated in place
        self.assertEqual([g['kind'] for g in RC.read_segment(seg)['gaps']], ['truncated'])
        replacement = self.log.with_name('new')
        replacement.write_bytes(self.line('x', 1) * 3)
        os.replace(replacement, self.log)                      # new inode
        out = RC.read_segment(seg)
        self.assertEqual([g['kind'] for g in out['gaps']], ['replaced'])
        self.assertEqual(out['events'], [])

    def test_same_inode_rewrite_and_regrowth_fail_at_the_saved_tail(self) -> None:
        prefix = self.line('earlier', 0) * 100
        self.log.write_bytes(prefix + self.line('before', 1) * 100)
        segment = self.segment(len(prefix), self.log.stat().st_size)
        inode = self.log.stat().st_ino
        self.log.write_bytes(prefix + self.line('forged', 2) * 101)
        self.assertEqual(self.log.stat().st_ino, inode)
        result = RC.read_segment(segment)
        self.assertEqual(result['gaps'], [{'kind': 'rewritten_in_place', 'boundary': 'end'}])
        self.assertEqual(result['events'], [])

    def test_same_inode_rewrite_of_only_middle_bytes_is_a_gap(self) -> None:
        # Boundary windows of 4 KiB would miss this: the first and last 8 KiB
        # stay identical and the file keeps its inode and size.
        head = self.line('earlier', 0) * 200
        middle = self.line('real', 1) * 50
        tail = self.line('later', 2) * 200
        self.log.write_bytes(head + middle + tail)
        segment = self.segment(len(head) // 2, self.log.stat().st_size)
        inode, size = self.log.stat().st_ino, self.log.stat().st_size
        forged = self.line('fake', 1) * 50
        self.assertEqual(len(forged), len(middle))
        with open(self.log, 'r+b') as f:
            f.seek(len(head))
            f.write(forged)
        self.assertEqual((self.log.stat().st_ino, self.log.stat().st_size), (inode, size))
        result = RC.read_segment(segment)
        self.assertEqual(result['gaps'], [{'kind': 'rewritten_in_place', 'boundary': 'end'}])
        self.assertEqual(result['events'], [])
        # A rewrite before the start offset fails at the start boundary.
        self.log.write_bytes(head + middle + tail)
        segment = self.segment(len(head) + len(middle), self.log.stat().st_size)
        with open(self.log, 'r+b') as f:
            f.seek(len(head))
            f.write(forged)
        result = RC.read_segment(segment)
        self.assertEqual(result['gaps'], [{'kind': 'rewritten_in_place', 'boundary': 'start'}])
        self.assertEqual(result['events'], [])

    def test_snapshot_hashes_the_whole_prefix(self) -> None:
        self.log.write_bytes(self.line('a', 1) * 500)
        snap = S._event_log_snapshot({'jetson': LocalJetson()}, str(self.log))
        data = self.log.read_bytes()
        self.assertEqual((snap['prefix_len'], snap['prefix_sha256']),
                         (len(data), hashlib.sha256(data).hexdigest()))

    def test_failed_or_missing_end_never_absorbs_appended_events(self) -> None:
        self.log.write_bytes(self.line('verified', 1))
        boundary = self.log.stat().st_size
        first = self.segment(0, boundary)
        with self.log.open('ab') as stream:
            stream.write(self.line('unverified', 2))
        second = self.segment(boundary, self.log.stat().st_size, generation=2, start_reason='restart')
        for overrides in ({'end_offset': None}, {'end_error': 'unreachable'}):
            with self.subTest(overrides=overrides):
                good, failed = RC.read_segments([first, {**second, **overrides}])
                self.assertEqual([event['event'] for event in good['events']], ['verified'])
                self.assertEqual(failed['events'], [])
                self.assertIn({'kind': 'missing_end_snapshot'}, failed['gaps'])

    def test_restart_after_failed_end_takes_a_fresh_start(self) -> None:
        self.log.write_bytes(self.line('previously_verified', 1))
        first_end = self.log.stat().st_size
        first = self.segment(0, first_end)
        with self.log.open('ab') as stream:
            stream.write(self.line('unverified', 2))
        failed = self.segment(first_end, self.log.stat().st_size, generation=2, start_reason='restart')
        failed.update(end_offset=None, end_error='unreachable')
        state = {'measurement_window': {'run_id': 'run'}, 'coordinator_segments': {'run': [first, failed]}}
        rec = {'name': 'c', 'directory': self.tmp.name, 'event_log': str(self.log), 'measure': True}
        S._segment_start(state, {'jetson': LocalJetson()}, rec, 'restart')
        current = state['coordinator_segments']['run'][-1]
        self.assertTrue(current['start_continuity_unknown'])
        self.assertEqual(current['start_offset'], self.log.stat().st_size)
        with self.log.open('ab') as stream:
            stream.write(self.line('after_restart', 3))
        S._segment_end(state, {'jetson': LocalJetson()}, rec, 'collection')
        results = RC.read_segments(state['coordinator_segments']['run'])
        self.assertEqual([[ev['event'] for ev in seg['events']] for seg in results],
                         [['previously_verified'], [], ['after_restart']])
        self.assertIn({'kind': 'restart_continuity_unknown'}, results[-1]['gaps'])

    def test_generations_across_a_restart_are_kept_and_continuity_checked(self) -> None:
        first = self.line('g1.start', 1) + self.line('g1.done', 2)
        self.log.write_bytes(first)
        g1 = self.segment(0, len(first), start_reason='new_directory')
        with open(self.log, 'ab') as f:
            f.write(self.line('g2.start', 3) + self.line('g2.done', 4))
        g2 = self.segment(len(first), os.path.getsize(self.log), generation=2, start_reason='restart')
        out = RC.read_segments([g2, g1])
        self.assertEqual([[e['event'] for e in s['events']] for s in out],
                         [['g1.start', 'g1.done'], ['g2.start', 'g2.done']])
        self.assertEqual(out[1]['gaps'], [])
        g2_bad = dict(g2, start_offset=len(first) - 3)
        self.assertIn('discontinuity', [g['kind'] for g in RC.read_segments([g1, g2_bad])[1]['gaps']])

    def test_services_track_each_generation_from_verified_offsets(self) -> None:
        # Exclusive-run window over: a coordinator already running (older events),
        # a coordinator-only restart, then a fresh instance directory.
        root = Path(self.tmp.name)
        site = SimpleNamespace(results_root=root / 'results')
        site.results_root.mkdir()
        jetson = LocalJetson()
        old_dir, new_dir = root / 'c1', root / 'c2'
        old_dir.mkdir(), new_dir.mkdir()
        log1 = old_dir / S.EVENT_LOG_NAME
        log1.write_bytes(self.line('earlier.run', 0))
        S.save_state(site, {'coordinator': {'name': 'c1', 'directory': str(old_dir), 'measure': True}})
        S.open_measurement_window(site, {'jetson': jetson}, 'run-1')
        with open(log1, 'ab') as f:
            f.write(self.line('g1', 1))
        coord = mock.Mock()
        coord.stop.return_value = {'holders': [], 'listening': False}
        coord.start.side_effect = lambda *a, **k: (open(log1, 'ab').write(self.line('g2', 2)),
                                                   {'container': 'x', 'log': 'l'})[1]
        boundaries = {'jetson': jetson, 'coordinator': coord, 'tee': mock.Mock()}
        with mock.patch.object(S, 'coordinator_status', return_value={'up': True}):
            S.restart_coordinator(site, boundaries)
        state = S.load_state(site)
        S._segment_end(state, boundaries, state['coordinator'], 'stop')
        rec2 = {'name': 'c2', 'directory': str(new_dir), 'measure': True}
        S._segment_start(state, boundaries, rec2, 'new_directory')
        S.save_state(site, state)
        (new_dir / S.EVENT_LOG_NAME).write_bytes(self.line('g3', 3))
        segments = S.close_measurement_window(site, {'jetson': jetson}, 'run-1')
        self.assertEqual([(s['generation'], s['start_reason'], s['end_reason']) for s in segments],
                         [(1, 'running_at_window_start', 'restart'), (2, 'restart', 'stop'),
                          (3, 'new_directory', 'collection')])
        self.assertEqual(segments[0]['start_offset'], len(self.line('earlier.run', 0)))
        self.assertEqual(segments[1]['start_offset'], segments[0]['end_offset'])
        self.assertEqual(segments[2]['start_offset'], 0)
        events = [[e['event'] for e in s['events']] for s in RC.read_segments(segments)]
        self.assertEqual(events, [['g1'], ['g2'], ['g3']])   # never the earlier run's event
        self.assertNotIn('measurement_window', S.load_state(site))

    def test_an_unclosed_window_is_superseded_by_the_next_run(self) -> None:
        root = Path(self.tmp.name)
        site = SimpleNamespace(results_root=root / 'results')
        site.results_root.mkdir()
        log = root / S.EVENT_LOG_NAME
        log.write_bytes(b'')
        S.save_state(site, {'coordinator': {'name': 'c1', 'directory': str(root), 'measure': True}})
        jetson = LocalJetson()
        S.open_measurement_window(site, {'jetson': jetson}, 'crashed-run')
        log.write_bytes(self.line('crashed', 1))
        S.open_measurement_window(site, {'jetson': jetson}, 'next-run')
        with open(log, 'ab') as f:
            f.write(self.line('next', 2))
        crashed = S.load_state(site)['coordinator_segments']['crashed-run']
        self.assertEqual(crashed[0]['end_reason'], 'superseded')
        self.assertEqual(RC.read_segment(crashed[0])['events'], [])
        self.assertIn({'kind': 'missing_end_snapshot'}, RC.read_segment(crashed[0])['gaps'])
        mine = S.close_measurement_window(site, {'jetson': jetson}, 'next-run')
        self.assertEqual([e['event'] for e in RC.read_segments(mine)[0]['events']], ['next'])

    def test_segment_snapshot_failure_never_stops_the_service_operation(self) -> None:
        root = Path(self.tmp.name)
        site = SimpleNamespace(results_root=root / 'results')
        site.results_root.mkdir()
        S.save_state(site, {'coordinator': {'name': 'c1', 'directory': str(root), 'measure': True}})
        S.open_measurement_window(site, {'jetson': LocalJetson(fail=True)}, 'run-2')
        self.log.write_bytes(self.line('unverified', 1))
        segments = S.close_measurement_window(site, {'jetson': LocalJetson()}, 'run-2')
        self.assertIn('start_error', segments[0])
        self.assertIsNone(segments[0]['start_offset'])
        self.assertEqual(RC.read_segment(segments[0])['events'], [])
        self.assertIn({'kind': 'missing_start_snapshot'}, RC.read_segment(segments[0])['gaps'])


class MetricTests(unittest.TestCase):
    def test_proofs_join_only_by_host_lease_and_full_attempt(self):
        label = 'run-a/01-s.1'
        records = [
            record('customer-a', lease=LEASE_A, label=label),
            record('cell-a', role='cell', lease=LEASE_A, label=label),
            record('cell-b', role='cell', lease=LEASE_B, label=label),
            record('other-run', role='cell', lease=LEASE_A, label='run-b/01-s.1'),
            record('other-lease', role='cell', lease=FOREIGN, label=label),
            record('bare-legacy', label='01-s.1', schema='tx_attempt_measurement/v1'),
            record('unique-legacy', role='cell', schema='tx_attempt_measurement/v1') | {'attempt_id': 'run-b/01-s.1'},
            record('ambiguous-legacy', role='cell', label=label, schema='tx_attempt_measurement/v1'),
            record('missing-lease', role='cell', label='run-b/01-s.1'),
        ]
        proofs = [
            {'host': 'workstation', 'lease_id': LEASE_A, 'attempt': label, 'proving_ms': 10},
            {'host': 'jetson', 'lease_id': '0x00' + LEASE_A.upper(), 'attempt': label, 'proving_ms': 20},
            {'host': 'cell', 'lease_id': LEASE_B, 'attempt': label, 'proving_ms': 30},
            {'host': 'cell', 'lease_id': LEASE_A, 'attempt': 'run-b/01-s.1', 'proving_ms': 40},
            {'host': 'client', 'attempt': '01-s.1', 'proving_ms': 1000},
            {'host': 'cell', 'lease_id': LEASE_A, 'attempt': label, 'proving_ms': 1000,
             'attribution_ambiguous': True},
        ]
        self.assertEqual([row['proving_ms'] for row in M.transaction_rows(records, proofs)],
                         [10, 20, 30, 40, None, None, 40, None, None])

    def test_rpc_send_and_client_observed_confirmation_are_separate(self) -> None:
        legacy_timing = {'submission_started_ns': '1000000', 'submission_rpc_returned_ns': '6000000',
                         'confirmed_inclusion_received_ns': '106000000'}
        rows = M.transaction_rows([record('a', lease=LEASE_A), record('b', timing=legacy_timing)])
        self.assertEqual((rows[0]['rpc_send_ms'], rows[0]['inclusion_ms']), (3.0, 40.0))
        self.assertEqual((rows[1]['rpc_send_ms'], rows[1]['client_observed_confirmation_ms']), (5.0, 100.0))
        self.assertTrue(all(r['verified_block_inclusion_ms'] == 'unmeasured' for r in rows))
        for key in ('tx_hash', 'fee_payer', 'payment_method', 'sponsored', 'actor_role', 'lease_id', 'invocation_id'):
            self.assertIn(key, rows[0])
        latency = M.latency_summary(rows)
        self.assertEqual(latency['client/a']['rpc_send_ms'], {'count': 1, 'median': 3.0, 'total': 3.0})

    def test_an_ambiguous_submission_is_never_credited_with_timing(self) -> None:
        rec = {**record('a', lease=LEASE_A), 'hook_status': 'ambiguous'}
        (row,) = M.transaction_rows([rec])
        self.assertEqual([row[k] for k in ('pxe_preparation_ms', 'rpc_send_ms', 'inclusion_ms',
                                           'submission_to_confirmed_ms', 'start_to_confirmed_ms')], [None] * 5)
        self.assertEqual(row['hook_status'], 'ambiguous')
        unavailable = {**record('b'), 'gas_simulation': {'unavailable': True}}
        self.assertEqual(M.transaction_rows([unavailable])[0]['gas_simulation_status'], 'unavailable')

    def test_fees_by_initiating_party_and_actual_payer_with_sponsorship(self) -> None:
        rows = M.transaction_rows([
            record('client_account_deploy', payment='SponsoredFPC', payer='0xfpc', fee='5'),
            record('funding', payment='SponsoredFPC', payer='0xfpc', fee='7'),
            record('accept_open', role='cell', payer='0xcell', fee='20'),
            record('dispute', role='cell', payer='0xcell', fee=None),
        ])
        party, payer = M.fee_attribution(rows)
        self.assertEqual(party['client']['sum_fee'], '12')
        self.assertEqual(party['client']['sponsored_count'], 2)
        self.assertEqual((party['cell']['count'], party['cell']['with_fee'], party['cell']['sum_fee']), (2, 1, '20'))
        self.assertEqual(payer['SponsoredFPC']['sum_fee'], '12')
        self.assertEqual(payer['SponsoredFPC']['payer_addresses'], ['0xfpc'])
        self.assertEqual(payer['0xcell']['tx_hashes'], ['0xaccept_open', '0xdispute'])

    def test_recovery_pairs_from_evidence_and_step_boundaries(self) -> None:
        index = {'scenario': 'manager_kill_between_polls', 'steps': [
            {'id': 'interrupt_manager_between_polls', 'started': '2026-11-22T10:00:00+00:00', 'duration_ms': 9000,
             'evidence': {'kill': {'killed_at': 1795341610.25}, 'restart_poll': 1795341614.75}},
            {'id': 'finalize_settlement', 'started': '2026-11-22T10:20:00+00:00', 'duration_ms': 2500},
        ]}
        (row,) = M.recovery_durations(index)
        self.assertEqual(row['fault_to_first_recovery_s'], 4.5)
        self.assertEqual(row['clocks']['fault'], 'step_evidence_wall_clock')
        self.assertIsNotNone(row['fault_to_settlement_s'])
        restart = {'scenario': 'coordinator_restart_after_accepted_work', 'steps': [
            {'id': 'restart_coordinator', 'started': '2026-11-22T10:00:00+00:00', 'duration_ms': 1000},
            {'id': 'resume_customer_session', 'started': '2026-11-22T10:00:30+00:00', 'duration_ms': 4500},
        ]}
        (row,) = M.recovery_durations(restart)
        self.assertEqual(row['fault_to_first_recovery_s'], 34.5)
        self.assertIsNone(row['fault_to_settlement_s'])
        self.assertEqual(row['status'], 'incomplete')
        self.assertEqual(M.recovery_durations({'scenario': 'normal_paid_lifecycle', 'steps': []}), [])

    def test_sampler_aggregates_and_survives_remote_errors(self) -> None:
        sampler = M.JetsonSampler(LocalJetson(), interval=0.05)
        sampler.start()
        time.sleep(0.4)
        summary = sampler.stop()
        self.assertFalse(sampler._thread.is_alive())
        self.assertGreaterEqual(summary['samples'], 2)
        self.assertIsInstance(summary['mem_used_kb_peak'], int)
        self.assertEqual(summary['mem_used_kb_peak_note'], 'sampled lower bound')
        self.assertNotIn('/', M.SAMPLE_SCRIPT.replace('/proc/stat', '').replace('/proc/meminfo', ''))
        broken = M.JetsonSampler(LocalJetson(fail=True), interval=0.05).start()
        time.sleep(0.2)
        out = broken.stop()
        self.assertEqual(out['samples'], 0)
        self.assertGreaterEqual(out['errors'], 1)
        self.assertEqual(out['cpu_busy_seconds'], 'unmeasured')


class RunnerMeasurementTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_measure_mode_configures_actors_records_ms_and_summarizes(self) -> None:
        site = make_site(self.root)
        calls: list[tuple] = []

        class FakeActors:
            def configure_measurement(self, *, scenario, run_id):
                calls.append((scenario, run_id))

        def step_fn(ctx):
            self.assertTrue(ctx.measure)
            mdir = ctx.run_dir / 'measurements'
            mdir.mkdir(parents=True, exist_ok=True)
            log = EventLog(mdir / 'client-events.jsonl', 'client')
            log.emit('client.prc_dispatch_start', operation_index=0, sequence=1)
            log.emit('client.prc_dispatch_done', operation_index=0, sequence=1)
            return {'ok': True}

        run = Run.create(scenario_with('sample', Step('one', Tier.LOCAL, 'local', 'one', step_fn, provides=('ok',))),
                         site, 'sample-20261120T120000Z', measure=True)
        index = run.execute({'actors': FakeActors()}, live=False)
        self.assertEqual(index['status'], 'passed')
        self.assertEqual(calls, [('sample', 'sample-20261120T120000Z'), (None, None)])
        summary = M.summarize_run(run.run_dir)
        self.assertIn('client_dispatch', summary['subspans'])
        self.assertEqual(summary['unmeasured']['disk_io'], 'unmeasured')
        self.assertIn('client_dispatch', '\n'.join(M.render_summary(summary)))

    def build_jetson_tree(self, run_id, *, role_layout=False, store_override=None):
        """A local stand-in for the Jetson run directory with this and foreign leases."""
        jrun = self.root / 'jetson'
        data = jrun / 'data' if role_layout else jrun
        provider = data / 'provider'
        store = store_override or provider / 'store'
        write_attempt(provider / 'tx_measurements.d', record('accept_open', role='cell', lease=LEASE_A,
                                                             label=f'{LEASE_A}/accept_open/act1', fee='20'))
        write_attempt(provider / 'tx_measurements.d', record('accept_open', role='cell', lease=LEASE_B,
                                                             label=f'{LEASE_B}/accept_open/act2', fee='21'))
        write_attempt(provider / 'tx_measurements.d', record('accept_open', role='cell', lease=FOREIGN,
                                                             invocation='foreign-1'))
        (provider / 'tx_measurements.d' / '.x.json.tmp-9').write_text('{')
        (provider / 'tx_measurements.json').write_text(json.dumps({'schema_version': 'tx_measurement/v1', 'records': [
            record('old_close', role='cell', schema='tx_attempt_measurement/v1', invocation='old-foreign')
            | {'attempt_id': FOREIGN, 'lease_id': None}]}))
        for lease, action, ms in ((LEASE_A, 'act1', 1500.5), (FOREIGN, 'actf', 999.0)):
            d = store / 'leases' / lease / 'actors' / action
            d.mkdir(parents=True)
            (d / 'accept-open-proof.json').write_text(json.dumps({'proof': 'ff' * 64, 'proof_elapsed_ms': ms,
                                                                  'metadata': {'provingTimeMs': ms}}))
        direct = data / 'lease-acceptance' / f'{run_id}-a_only' / 'dispute_higher.1'
        write_attempt(direct / 'tx_measurements.d', record('dispute', role='cell', lease=LEASE_B,
                                                           label=f'{run_id}-a_only/dispute_higher.1', fee='30'))
        (direct / 'dispute-proof.json').write_text(json.dumps({'provingTimeMs': 800}))
        other = data / 'lease-acceptance' / f'{run_id}0' / 'dispute.1'
        write_attempt(other / 'tx_measurements.d', record('dispute', role='cell', lease=FOREIGN, invocation='other-run'))
        coord = data / 'lease-acceptance' / 'services' / 'coordinator-1' / 'coordinator'
        coord.mkdir(parents=True)
        (coord / S.EVENT_LOG_NAME).write_text(json.dumps({'event': 'coordinator.ta_verify_start', 'monotonic_ns': 1,
                                                          'pid': 2, 'boot_id': 'j', 'operation_index': 0}) + '\n')
        return jrun, coord

    def test_live_run_collects_only_its_leases_proofs_and_segments(self) -> None:
        run_id = 'scope_enforcement-20261120T120000Z'
        self.check_live_measurement_collection(run_id, role_layout=False)

    def test_role_layout_collects_and_finalizes_without_legacy_run_dir(self):
        self.check_live_measurement_collection('scope_enforcement-role', role_layout=True)

    def check_live_measurement_collection(self, run_id, *, role_layout):
        store_override = self.root / 'custom-store' if not role_layout else None
        jrun, coord = self.build_jetson_tree(run_id, role_layout=role_layout, store_override=store_override)
        site = make_site(self.root, **({'jetson.root': str(jrun), 'jetson.run_dir': None} if role_layout else {}))
        site.results_root.mkdir()
        state = {'coordinator': {'name': 'c', 'directory': str(coord), 'measure': True}}
        if store_override:
            state['manager'] = {'config': {'store_dir': str(store_override)}}
        S.save_state(site, state)
        customer = self.root / 'customer' / 'lease-acceptance' / run_id
        write_attempt(customer / 'tx_measurements.d', record('client_account_deploy', lease=LEASE_A,
                                                             payment='SponsoredFPC', payer='0xfpc', fee='5'))
        write_attempt(customer / 'tx_measurements.d', record('funding', lease=f'{run_id}-a_only',
                                                             payment='SponsoredFPC', payer='0xfpc', fee='6'))
        (customer / 'settlement_proof.1').mkdir(parents=True)
        (customer / 'settlement_proof.1' / 'live-cosig-proof.json').write_text(
            json.dumps({'metadata': {'provingTimeMs': 2500, 'witnessTimeMs': 100}, 'proof': ['0x1'] * 50}))
        ev = EventLog(customer / 'session.1' / 'client-events.jsonl', 'client', lease_id=LEASE_A)
        ev.emit('client.prc_dispatch_start', operation_index=0, sequence=1)
        ev.emit('client.prc_dispatch_done', operation_index=0, sequence=1)

        def step(ctx):
            with open(coord / S.EVENT_LOG_NAME, 'a') as f:
                for name, ns in (('coordinator.ta_authorize_start', 10_000_000), ('coordinator.ta_authorize_done', 16_000_000)):
                    f.write(json.dumps({'event': name, 'monotonic_ns': ns, 'pid': 2, 'boot_id': 'j',
                                        'operation_index': 0}) + '\n')
            return {'ok': True, 'deal_id': LEASE_A, 'a_only_deal_id': LEASE_B}

        scenario = scenario_with('scope_enforcement', Step('one', Tier.LOCAL, 'local', 'noop', step,
                                                           provides=('ok', 'deal_id', 'a_only_deal_id')))
        run = Run.create(scenario, site, run_id, measure=True)
        p1, p2 = live_patches()
        with p1, p2, mock.patch.object(M.JetsonSampler, 'start', lambda self: self):
            index = run.execute({'jetson': LocalJetson()}, live=True)
        self.assertEqual(index['status'], 'passed')
        self.assertNotIn('measurement_errors', index)
        summary = M.summarize_run(run.run_dir)
        actions = sorted((t['actor_role'], t['action'], t['lease_id']) for t in summary['transactions'])
        self.assertEqual(actions, sorted([('cell', 'accept_open', LEASE_A), ('cell', 'accept_open', LEASE_B),
                                          ('cell', 'dispute', LEASE_B), ('client', 'client_account_deploy', LEASE_A),
                                          ('client', 'funding', f'{run_id}-a_only')]))
        attribution = summary['attribution']
        self.assertEqual(attribution['provider_records_kept'], 2)
        self.assertEqual(attribution['provider_records_dropped'], 2)   # per-attempt foreign + legacy foreign
        self.assertEqual(attribution['jetson_direct_records_kept'], 1)
        self.assertEqual(attribution['gaps'], [])
        self.assertEqual(len(attribution['coordinator_segments']), 1)
        # Coordinator events from this run's window only; the earlier verify_start is excluded.
        self.assertEqual(summary['subspans']['ta_authorize'], [{'duration_ms': 6.0, 'operation_index': 0}])
        self.assertIn('client_dispatch', summary['subspans'])
        self.assertNotIn('ta_verify', summary['subspans'])
        proving = summary['proving_ms']
        self.assertEqual(proving['workstation']['total_ms'], 2500.0)
        self.assertEqual(proving['jetson']['total_ms'], 2300.5)              # provider 1500.5 + direct 800, no foreign
        self.assertEqual(proving['isolated_pxe_proving_ms'], 'unmeasured')
        rows = {t['action']: t for t in summary['transactions']}
        self.assertEqual([t['proving_ms'] for t in summary['transactions'] if t['lease_id'] == LEASE_A
                          and t['action'] == 'accept_open'], [1500.5])
        self.assertEqual(rows['dispute']['proving_ms'], 800.0)
        self.assertEqual(summary['fees_by_payer']['SponsoredFPC']['sum_fee'], '11')
        self.assertEqual(summary['fees_by_party']['cell']['sum_fee'], '71')
        self.assertEqual(summary['coverage']['distributed_client_prepare']['records'], 1)
        self.assertEqual(summary['coverage']['jetson_direct_actions']['records'], 1)
        self.assertGreater(summary['artifact_sizes']['customer_workdirs']['bytes'], 0)
        self.assertEqual(summary['artifact_sizes']['provider_lease_dirs']['files'], 1)
        text = json.dumps(summary)
        self.assertNotIn('ff' * 64, text)              # never proof bytes
        self.assertNotIn(str(self.root), json.dumps(summary['proving_ms']))

    def test_telemetry_failures_never_change_the_run_result(self) -> None:
        site = make_site(self.root, **{'customer.role_root': str(self.root / 'not-a-dir-file')})
        (self.root / 'not-a-dir-file').write_text('x')

        class BrokenActors:
            def configure_measurement(self, **kw):
                raise RuntimeError('configure failed')

        run = Run.create(scenario_with('sample', Step('one', Tier.LOCAL, 'local', 'ok', lambda ctx: {'ok': True},
                                                      provides=('ok',))), site, 'sample-1', measure=True)
        p1, p2 = live_patches()
        with p1, p2, mock.patch.object(R, '_write_json_atomic', wraps=R._write_json_atomic) as writes, \
                mock.patch.object(M, 'capture_jetson_snapshot', side_effect=OSError('snapshot failed')), \
                mock.patch.object(S, 'open_measurement_window', side_effect=OSError('state unwritable')):
            index = run.execute({'actors': BrokenActors(), 'jetson': LocalJetson(fail=True)}, live=True)
        self.assertEqual(index['status'], 'passed')
        stages = {e['stage'] for e in index['measurement_errors']}
        self.assertTrue({'measurement window', 'configure measurement', 'jetson snapshot before',
                         'jetson snapshot after', 'reset measurement'} <= stages)
        on_disk = json.loads((run.run_dir / 'run-index.json').read_text())
        self.assertEqual(on_disk['status'], 'passed')
        self.assertTrue(writes.called)
        collection = json.loads((run.run_dir / 'measurements' / 'collection.json').read_text())
        self.assertIn('jetson collection', {e['part'] for e in collection['errors']})

    def test_unwritable_measurement_directory_keeps_the_real_outcome(self) -> None:
        site = make_site(self.root)

        def step(ctx):
            mdir = ctx.run_dir / 'measurements'
            mdir.mkdir()
            os.chmod(mdir, 0o500)
            return {'ok': True}

        run = Run.create(scenario_with('sample', Step('one', Tier.LOCAL, 'local', 'ok', step, provides=('ok',))),
                         site, 'sample-2', measure=True)
        try:
            index = run.execute({'jetson': LocalJetson()}, live=False)
        finally:
            os.chmod(run.run_dir / 'measurements', 0o700)
        self.assertEqual(index['status'], 'passed')
        if os.getuid() != 0:
            self.assertIn('collect measurements', {e['stage'] for e in index['measurement_errors']})

    def test_sampler_is_stopped_in_finally_when_a_step_raises(self) -> None:
        site = make_site(self.root, **{'measurement.jetson_sample_seconds': 0.05})
        started: list = []
        real_start = M.JetsonSampler.start

        def start(self):
            started.append(self)
            return real_start(self)

        def boom(ctx):
            time.sleep(0.2)
            raise StepFailed('step failed on purpose')

        run = Run.create(scenario_with('sample', Step('one', Tier.LOCAL, 'local', 'fails', boom, provides=('ok',))),
                         site, 'sample-3', measure=True)
        p1, p2 = live_patches()
        with p1, p2, mock.patch.object(M.JetsonSampler, 'start', start):
            index = run.execute({'jetson': LocalJetson(raise_on=('/proc/stat',))}, live=True)
        self.assertEqual(index['status'], 'failed')
        self.assertEqual(len(started), 1)
        self.assertFalse(started[0]._thread.is_alive())
        samples = json.loads((run.run_dir / 'measurements' / 'jetson-samples.json').read_text())
        self.assertEqual(samples['samples'], 0)
        self.assertGreaterEqual(samples['errors'], 1)

    def test_sampler_runs_only_when_measuring_and_live(self) -> None:
        site = make_site(self.root)
        for name, measure, live in (('a', False, True), ('b', True, False)):
            run = Run.create(scenario_with('sample', Step('one', Tier.LOCAL, 'local', 'ok', lambda ctx: {'ok': True},
                                                          provides=('ok',))), site, f'sample-{name}', measure=measure)
            p1, p2 = live_patches()
            with p1, p2, mock.patch.object(M, 'JetsonSampler') as sampler:
                run.execute({'jetson': LocalJetson()}, live=live)
            sampler.assert_not_called()


class ActorMeasurementTests(unittest.TestCase):
    def test_customer_attempt_label_is_per_workdir_and_records_go_to_a_directory(self) -> None:
        from lab.lease_acceptance.boundaries.actors import Actors
        with tempfile.TemporaryDirectory(prefix='actors-measure-') as tmp:
            root = Path(tmp)
            cfg = {'chain.node_url': 'http://192.0.2.1:18080', 'chain.l1_url': 'http://192.0.2.1:18545',
                   'customer.role_root': str(root / 'customer'),
                   'workstation.toolchain': {'node': '/usr/bin/node', 'noir_execute': '/usr/bin/noir-execute',
                                             'bb': '/usr/bin/bb', 'crs_dir': str(root / 'crs')}}
            site = SimpleNamespace(repository=str(root), require=lambda k: cfg[k],
                                   get=lambda k, default=None: cfg.get(k, default))
            seen_envs: list[dict] = []

            class RecordingShell:
                def run(self, argv, **kwargs):
                    seen_envs.append(dict(kwargs['env']))
                    out = json.loads(Path(argv[-2]).read_text())['result_out']
                    Path(out).write_text('{"ok": true}')
                    return SimpleNamespace(ok=True, timed_out=False, stdout='', stderr='')

            actors = Actors(site, RecordingShell(), None)
            actors.configure_measurement(scenario='scope_enforcement', run_id='scope-run-1')
            self.assertNotIn('TX_MEASUREMENT_ATTEMPT_ID', actors.python_env())
            self.assertEqual(actors.python_env()['TX_MEASUREMENT_OUT'],
                             str(root / 'customer/lease-acceptance/scope-run-1/tx_measurements.d'))
            for rid, step in (('scope-run-1', 'fund'), ('scope-run-1-a_only', 'fund'), ('scope-run-1', 'fund')):
                wd = actors.customer_workdir(rid, step)
                actors.run_customer({'actor': 'apps/client/x.ts', 'args': [], 'result_out': str(wd / 'result.json')},
                                    run_id=rid, workdir=wd)
            self.assertEqual([e['TX_MEASUREMENT_ATTEMPT_ID'] for e in seen_envs],
                             ['scope-run-1/fund.1', 'scope-run-1-a_only/fund.1', 'scope-run-1/fund.2'])

    def test_harness_direct_cell_actor_including_dispute_is_measured(self) -> None:
        from lab.lease_acceptance.boundaries.actors import Actors, actor_spec
        from lab.lease_acceptance.tests.test_boundaries import FakeShell, site

        class Jetson:
            def __init__(self):
                self.commands = []

            def run(self, command, **kwargs):
                self.commands.append(command)
                return Result(('fake',), 0, '{"ok": true}' if isinstance(command, list) else '', '')

        s = site(chain={'node_url': 'http://node'}, customer={'role_root': '/customer'},
                 jetson={'run_dir': '/cell/run', 'release_dir': '/release', 'crs_dir': '/crs', 'docker_socket': '/s'})
        for measured in (True, False):
            jetson = Jetson()
            actors = Actors(s, FakeShell({}), jetson)
            actors.release_matches_checkout = lambda path: None
            if measured:
                actors.configure_measurement(scenario='dispute_release_next_lease', run_id='d-run')
            spec = actor_spec(actor='apps/cell/distributed_cell_dispute.ts', args=[], capture_dir='/c',
                              transactions=1, result_out='/cell/result', account={'alias': 'cell', 'address': '0x1'})
            actors.run_cell(spec, run_id='d-run', workdir='/cell/run/lease-acceptance/d-run/dispute_higher.1',
                            lease_id=LEASE_A)
            script = shlex.split(jetson.commands[0])[-1]
            exports = dict(t.split('=', 1) for t in shlex.split(script.split('export PATH=', 1)[1].split(';', 1)[0])[1:]
                           if '=' in t)
            if measured:
                self.assertEqual(exports['TX_MEASUREMENT'], '1')
                self.assertEqual(exports['TX_MEASUREMENT_OUT'],
                                 '/cell/run/lease-acceptance/d-run/dispute_higher.1/tx_measurements.d')
                self.assertEqual(exports['TX_MEASUREMENT_LEASE_ID'], LEASE_A)
                self.assertEqual(exports['TX_MEASUREMENT_PXE_HOST'], 'cell')
                self.assertEqual(exports['TX_MEASUREMENT_SCENARIO_ID'], 'dispute_release_next_lease')
                self.assertEqual(exports['TX_MEASUREMENT_ATTEMPT_ID'], 'd-run/dispute_higher.1')
            else:
                self.assertFalse(any(k.startswith('TX_MEASUREMENT') for k in exports))


class ServicesMeasureTests(unittest.TestCase):
    def test_services_restart_preserves_and_enforces_measure_mode(self) -> None:
        with tempfile.TemporaryDirectory(prefix='services-measure-') as tmp:
            site = SimpleNamespace(results_root=Path(tmp))
            S.save_state(site, {
                'coordinator': {'name': 'c1', 'measure': True},
                'manager': {'pid': 123, 'measure': True, 'config': {'lab_settlement_gate': False}, 'short_idle': False},
            })
            up_calls: list[dict] = []
            with mock.patch.object(S, 'down', return_value={}), \
                    mock.patch.object(S, 'up', side_effect=lambda *a, **kw: up_calls.append(kw) or {}):
                S.restart(site, {}, controller_scenario='normal')
            self.assertTrue(up_calls[0]['measure'])
            fake_status = {
                'coordinator': {'up': True, 'stale': False, 'lab_withhold_response': False, 'measure': False, 'detail': 'ok'},
                'controller': {'up': True, 'scenario': 'normal', 'detail': 'ok'},
                'manager': {'up': True, 'measure': False, 'detail': 'ok'},
            }
            with mock.patch.object(S, 'status', return_value=fake_status):
                ps = S.provider_state(site, {}, controller_scenario='normal', withhold_response=False, measure=True)
            self.assertEqual(ps['state'], S.WRONG_MODE)

    def test_measured_manager_writes_one_record_per_attempt_into_a_directory(self) -> None:
        commands = []

        class Jetson:
            def run(self, command, **kwargs):
                commands.append(command)
                return Result(('fake',), 0, '4242\n' if 'setsid' in str(command) else '', '')

        with tempfile.TemporaryDirectory() as tmp:
            site = SimpleNamespace(results_root=Path(tmp), require=lambda k: {'jetson.run_dir': '/run',
                                   'provider.policy_file': '/p.json'}[k], repository=Path(tmp))
            with mock.patch.object(S, 'manager_config', return_value={'policy_file': '/run/x.json',
                                                                        'release_dir': '/release'}), \
                    mock.patch.object(S, '_check_release_schema'), mock.patch.object(S, '_commit', return_value='c'), \
                    mock.patch.object(S, 'bootstrap_manager', return_value={'action': 'already_recorded'}):
                S.start_manager(site, {'jetson': Jetson()}, measure=True)
        launch = next(c for c in commands if 'setsid' in str(c))
        self.assertIn("TX_MEASUREMENT_OUT=/run/provider/tx_measurements.d ", launch)


if __name__ == '__main__':
    unittest.main()

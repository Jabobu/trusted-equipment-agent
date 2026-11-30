"""Privacy check: rules, value handling and every scanner on fake stores (no real values)."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from lab.lease_acceptance import privacy as P
from lab.lease_acceptance import privacy_jetson as J
from lab.lease_acceptance.site import Site

SECRET = bytes(range(1, 33))            # 32 significant bytes
RESTRICTED = bytes(range(101, 133))
PROOF = bytes(range(201, 233))
LOW = (5).to_bytes(32, 'big')           # below the entropy floor


def git(repo, *args):
    subprocess.run(['git', '-C', str(repo), '-c', 'user.name=t', '-c', 'user.email=t@t', *args], check=True,
                   capture_output=True)


class Fake:
    """A results root with one lease run, a customer role root and a controller key dir."""

    def __init__(self, root: Path):
        self.root = root
        run = root / 'runs' / 'normal_paid_lifecycle' / 'normal_paid_lifecycle-20261110T000000Z' / 'steps' / '01-x'
        run.mkdir(parents=True)
        (run / 'receipts.json').write_text(json.dumps({'command_digest': RESTRICTED.hex(), 'deal_id': PROOF.hex(),
                                                       'escrow_amount': '0x' + LOW.hex(), 'mystery': 'ab' * 20}))
        customer = root / 'customer'
        customer.mkdir()
        (customer / 'client-private-state.json').write_text(json.dumps({'client_authorization_private_key': SECRET.hex()}))
        self.run = run
        self.site = Site(root / 'site.json', {'results_root': str(root / 'runs'), 'repository': str(root / 'repo'),
                                              'customer': {'role_root': str(customer)}})


class ValueTests(unittest.TestCase):
    def test_collection_categories_floor_and_unclassified(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Fake(Path(tmp))
            v = P.collect(f.site, environ={})
            self.assertEqual(v.counts(), {'public.proof': 1, 'restricted.evidence': 1, 'secret.customer': 1})
            self.assertEqual(dict(v.unclassified), {'mystery': 1})
            self.assertIsNone(v.password)

    def test_precedence_secret_then_proof_then_restricted_then_chain(self):
        v = P.Values()
        v.add(SECRET, 'public.proof', 's')
        v.add(SECRET, 'secret.customer', 's')
        v.add(PROOF, 'restricted.linking', 's')
        v.add(PROOF, 'public.proof', 's')
        v.add(RESTRICTED, 'public.chain', 's')
        v.add(RESTRICTED, 'restricted.linking', 's')
        self.assertEqual(v.category(SECRET), 'secret.customer')
        self.assertEqual(v.category(PROOF), 'public.proof')
        self.assertEqual(v.category(RESTRICTED), 'restricted.linking')

    def test_encodings_and_long_values_need_the_whole_value(self):
        v = P.Values()
        v.add(SECRET, 'secret.customer', 's')
        import hashlib
        long = b''.join(hashlib.sha256(bytes([i])).digest() for i in range(64))  # 2 KiB, no repeats
        v.add(long, 'restricted.evidence', 's')
        hexes = v.patterns(case_sensitive=False)
        self.assertIn(SECRET.hex(), hexes)
        self.assertIn(str(int.from_bytes(SECRET, 'big')), hexes)
        windows = [e for e in hexes.values() if len(e) == 3]
        self.assertEqual(len(windows), 3)
        self.assertTrue(P.confirm(windows[0], long.hex().upper().encode()))
        self.assertFalse(P.confirm(windows[0], long.hex()[:P.WINDOW_HEX].encode()))
        self.assertIn('base64', {e[1] for e in v.patterns(case_sensitive=True).values()})

    def test_grep_takes_patterns_on_a_pipe_and_redacts_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'a.txt').write_text(f'x{SECRET.hex().upper()}y')
            hits = list(P.grep([P.GREP, '-r', '-o', '-Z', '-H', '-F', '-i', P.PATTERNS, '--', tmp], [SECRET.hex()]))
            self.assertEqual([m.lower() for _, m in hits], [SECRET.hex()])
            with self.assertRaises(RuntimeError) as e:
                list(P.grep([P.GREP, '-F', P.PATTERNS, '--', f'/nonexistent/{SECRET.hex()}'], ['zz']))
            self.assertNotIn(SECRET.hex(), str(e.exception))


class ScanTests(unittest.TestCase):
    def test_run_records_rules_by_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Fake(Path(tmp))
            (f.run / 'actor.log').write_text(f'restricted {RESTRICTED.hex()} proof {PROOF.hex()}\n')
            (f.run / 'leak.json').write_text(json.dumps({'note': SECRET.hex(), 'ticket_randomness': '0x01'}))
            (f.run / 'blob.bin').write_bytes(b'\0\1' + SECRET + b'\0')
            findings, scanned = P.scan_run_records(f.site, P.collect(f.site, environ={}))
            c = findings.classify([])
            by = {(r['place'].rsplit('/', 1)[-1], r['category']): r['status'] for r in c['findings']}
            self.assertEqual(by[('actor.log', 'restricted.evidence')], 'unreviewed')
            self.assertEqual(by[('leak.json', 'secret.customer')], 'violation')
            self.assertEqual(by[('leak.json', 'secret.field_name')], 'violation')
            self.assertEqual(by[('blob.bin (raw bytes)', 'secret.customer')], 'violation')
            self.assertNotIn(('actor.log', 'public.proof'), by)  # allowed in a role-owned log
            self.assertEqual(c['violations'], 3)
            reviewed = [{'destination': 'runs_log', 'path': '*/actor.log', 'category': 'restricted.evidence',
                         'reason': 'r', 'approved': 'user'}]
            self.assertEqual(findings.classify(reviewed)['unreviewed'], 0)
            self.assertEqual(scanned['binaries'], 1)
            self.assertNotIn(SECRET.hex(), json.dumps(c))

    def test_run_records_skip_this_checks_own_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Fake(Path(tmp))
            own = Path(tmp) / 'runs' / 'privacy_data_map' / 'privacy_data_map-1' / 'steps'
            own.mkdir(parents=True)
            (own / 'findings.json').write_text(json.dumps({'encoding': 'ticket_randomness', 'ticket_randomness': 1}))
            findings, scanned = P.scan_run_records(f.site, P.collect(f.site, environ={}))
            self.assertFalse([r for r in findings.classify([])['findings'] if 'privacy_data_map' in r['place']])
            self.assertFalse([r for r in scanned['roots'] if r.endswith('privacy_data_map')])
            nested = f.run / 'privacy_data_map'  # same name below another scenario: still scanned
            nested.mkdir()
            (nested / 'x.json').write_text(json.dumps({'ticket_randomness': 1}))
            findings, _ = P.scan_run_records(f.site, P.collect(f.site, environ={}))
            self.assertTrue([r for r in findings.classify([])['findings'] if r['place'].endswith('privacy_data_map/x.json')])

    def test_repository_history_and_review_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Fake(Path(tmp))
            repo = Path(tmp) / 'repo'
            repo.mkdir()
            git(repo, 'init', '-q')
            (repo / 'notes.md').write_text(f'old {SECRET.hex()}\n')
            git(repo, 'add', '.')
            git(repo, 'commit', '-qm', 'a')
            (repo / 'notes.md').write_text(f'deal {PROOF.hex()}\n')
            git(repo, 'commit', '-qam', 'b')
            findings, scanned = P.scan_repository(f.site, P.collect(f.site, environ={}))
            c = findings.classify([])
            got = {(r['place'], r['category'], r['status']) for r in c['findings']}
            self.assertIn(('repo:notes.md (history only)', 'secret.customer', 'violation'), got)
            self.assertIn(('repo:notes.md', 'public.proof', 'unreviewed'), got)
            self.assertEqual(scanned['repo']['commits'], 2)

    def test_unapproved_review_entries_do_not_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'r.json'
            path.write_text(json.dumps({'entries': [{'destination': 'repo', 'path': '*', 'category': 'public.proof',
                                                     'reason': 'r', 'approved': ''}]}))
            self.assertEqual(P.load_reviewed(path), [])

    def test_an_exception_entry_turns_a_violation_into_a_known_exception(self):
        fs = P.Findings()
        fs.add('jetson_egress', '/x/public/m.json', 'secret.cell', 'hex')
        fs.add('jetson_egress', '/x/other.log', 'secret.cell', 'hex')
        c = fs.classify([{'destination': 'jetson_egress', 'path': '/x/public/m.json', 'category': 'secret.cell',
                          'exception': True, 'reason': 'r', 'approved': 'user'}])
        self.assertEqual((c['violations'], c['known_exceptions']), (1, 1))


class JetsonScriptTests(unittest.TestCase):
    def tree(self, root: Path):
        harness, public, private = root / 'lease-acceptance', root / 'public', root / 'private'
        step = harness / 'run-1' / 'terminal_release.1'
        step.mkdir(parents=True)
        (public / 'lifecycle').mkdir(parents=True)
        private.mkdir()
        ticket = '0x' + SECRET.hex()
        (step / 'manifest.terminal-released.json').write_text(json.dumps({'release': {'ticket_randomness': ticket}}))
        (step / 'actor-result.json').write_text(json.dumps({'ok': True}))
        (step / 'actor.log').write_text(f'oops {str(int(ticket, 16))}\n')
        (public / 'lifecycle' / 'manifest.terminal-released.json').write_text(
            json.dumps({'release': {'ticket_randomness': ticket}}))
        (private / 'cell-comms-key.json').write_text(json.dumps({'private_key': RESTRICTED.hex()}))
        (harness / 'run-1' / 'capture.bin').write_bytes(b'\0' + RESTRICTED + b'\0')
        (root / 'home').mkdir()
        (root / 'home' / '1234\\n').write_text('')
        import hashlib
        return {'harness_root': str(harness), 'historical_public': str(public),
                'cell_comms_key': str(private / 'cell-comms-key.json'), 'tls_key': None, 'home': str(root / 'home'),
                'password_sha256': hashlib.sha256(b'1234').hexdigest()}

    def test_scan_finds_cell_secrets_outside_stores_and_prints_no_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self.tree(Path(tmp))
            out = J.scan(cfg)
            got = {(os.path.basename(r['place']), r['category'], r['encoding']) for r in out['findings']}
            self.assertIn(('actor.log', 'secret.cell', 'decimal'), got)
            self.assertIn(('capture.bin', 'secret.cell', 'raw'), got)
            self.assertIn(('manifest.terminal-released.json', 'secret.cell', 'hex'), got)  # public/: not a store
            self.assertIn(('manifest.terminal-released.json', 'secret.field_name', 'ticket_randomness'), got)
            self.assertIn(('<file named with the password>', 'secret.operator', 'file name'), got)
            self.assertNotIn(('actor-result.json', 'secret.cell', 'hex'), got)
            self.assertEqual(out['stores_skipped'], 1)
            text = json.dumps(out)
            self.assertNotIn(SECRET.hex(), text)
            self.assertNotIn(RESTRICTED.hex(), text)

    def test_streamed_form_runs_with_config_in_the_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self.tree(Path(tmp))
            script = (P.HERE / 'privacy_jetson.py').read_text() + f'\nmain(json.loads({json.dumps(json.dumps(cfg))}))\n'
            r = subprocess.run(['python3', '-'], input=script, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(json.loads(r.stdout)['findings'])

    def test_provider_database_is_mapped_as_restricted_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self.tree(Path(tmp))
            db = Path(tmp) / 'provider' / 'state' / 'provider.sqlite'
            db.parent.mkdir(parents=True)
            db.write_bytes(RESTRICTED)
            out = J.scan(cfg)
            self.assertEqual(out['restricted_stores'], [str(db)])
            self.assertFalse(any(row['place'] == str(db) for row in out['findings']))
            Path(str(db) + '-journal').write_bytes(b'')
            self.assertEqual(J.scan(cfg)['restricted_stores'], [str(db), str(db) + '-journal'])


class ReviewedEntryTests(unittest.TestCase):
    """The two owner-approved public.chain entries, through the real classifier and JSON."""
    POLICY = 'lab/config/lease_acceptance/provider-policy.lab.example.json'
    TEST = 'lab/lease_acceptance/tests/test_provider_policy_template.py'

    def test_the_shipped_entries_are_exactly_the_two_approved_reviews(self):
        entries = P.load_reviewed()
        self.assertEqual([(e['destination'], e['category'], e['path'], e['approved']) for e in entries], [
            ('repo', 'public.chain', '*:' + self.POLICY, 'owner, 2026-11-21'),
            ('repo', 'public.chain', '*:' + self.TEST, 'owner, 2026-11-21')])
        self.assertFalse(any(e.get('exception') for e in entries))
        self.assertTrue(all('owner-approved Phase 3 review' in e['reason'] for e in entries))

    def test_both_places_are_reviewed_under_a_differently_named_checkout(self):
        fs = P.Findings()
        for path in (self.POLICY, self.TEST):
            fs.add('repo', f'v1_export_tree:{path}', 'public.chain', 'hex', 'currentContractClassId')
        c = fs.classify(P.load_reviewed())
        self.assertEqual((c['reviewed'], c['violations'], c['unreviewed']), (2, 0, 0))
        self.assertEqual({r['status'] for r in c['findings']}, {'reviewed'})
        self.assertTrue(all(r['reviewed_as'] for r in c['findings']))

    def test_other_findings_stay_subject_to_review(self):
        fs = P.Findings()
        fs.add('repo', f'v1_export_tree:{self.POLICY} (+1 other paths)', 'public.chain', 'hex')  # shared blob
        fs.add('repo', f'v1_export_tree:{self.POLICY} (history only)', 'public.chain', 'hex')
        fs.add('repo', 'v1_export_tree:lab/config/lease_acceptance/provider-policy.example.json', 'public.chain', 'hex')
        fs.add('repo', f'v1_export_tree:{self.TEST}', 'public.proof', 'hex')        # another category
        fs.add('repo', f'v1_export_tree:{self.TEST}', 'secret.customer', 'hex')     # a violation rule
        fs.add('runs_log', f'/runs/{self.POLICY}', 'restricted.evidence', 'hex')    # another destination
        fs.add('repo', f'v1_export_tree:{self.POLICY}', 'public.chain', 'hex')
        c = fs.classify(P.load_reviewed())
        self.assertEqual((c['reviewed'], c['violations'], c['unreviewed']), (1, 1, 5))


class CoverageTests(unittest.TestCase):
    """An empty or misconfigured destination fails instead of reporting zero findings."""

    def test_an_empty_or_missing_repository_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Fake(Path(tmp))
            repo = Path(tmp) / 'repo'
            repo.mkdir()
            with self.assertRaisesRegex(P.CoverageError, 'cannot be scanned'):
                P.scan_repository(f.site, P.collect(f.site, environ={}))
            git(repo, 'init', '-q')
            with self.assertRaisesRegex(P.CoverageError, 'nothing to scan|cannot be scanned'):
                P.scan_repository(f.site, P.collect(f.site, environ={}))

    def test_empty_or_wrong_run_record_roots_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'runs'
            site = Site(Path(tmp) / 's.json', {'results_root': str(root), 'repository': str(Path(tmp) / 'repo')})
            with self.assertRaisesRegex(P.CoverageError, 'not a directory'):
                P.scan_run_records(site, P.Values())
            (root / 'normal_paid_lifecycle' / 'empty').mkdir(parents=True)
            (root / 'suite-envs').mkdir()
            (root / 'suite-envs' / 'env.json').write_text('{}')     # skipped: does not count as coverage
            with self.assertRaisesRegex(P.CoverageError, 'no run-record files'):
                P.scan_run_records(site, P.Values(), require_nonempty=False)
            for child in (root / 'normal_paid_lifecycle').iterdir():
                child.rmdir()
            (root / 'normal_paid_lifecycle').rmdir()
            # No roots at all: never fall back to grep's working-directory search.
            with self.assertRaisesRegex(P.CoverageError, 'no run-record files'):
                P.scan_run_records(site, P.Values())
            (root / 'run.log').write_text('nothing secret\n')
            _, scanned = P.scan_run_records(site, P.Values())
            self.assertEqual(scanned['files'], 1)

    def test_role_layout_logs_are_scanned_as_run_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Fake(Path(tmp))
            logs = Path(tmp) / 'logs'
            logs.mkdir()
            (logs / 'controller.log').write_text(f'restricted {RESTRICTED.hex()}\n')
            site = Site(f.site.path, {**f.site.data, 'workstation': {'root': tmp}})
            self.assertIn(logs, P.run_record_roots(site))
            findings, scanned = P.scan_run_records(site, P.collect(site, environ={}))
            self.assertIn(str(logs), scanned['roots'])
            got = {(r['place'].rsplit('/', 1)[-1], r['status']) for r in findings.classify([])['findings']}
            self.assertIn(('controller.log', 'unreviewed'), got)

    def test_workstation_requires_results_files_and_a_real_logs_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runs, logs = root / 'runs', root / 'logs'
            runs.mkdir()
            run = runs / 'run.json'
            run.write_text('{}')
            site = Site(root / 's.json', {'results_root': str(runs), 'workstation': {'root': tmp}})
            with self.subTest('missing logs'), self.assertRaisesRegex(P.CoverageError, 'workstation logs'):
                P.scan_run_records(site, P.Values())
            other_logs = root / 'other-logs'
            other_logs.mkdir()
            (other_logs / 'controller.log').write_text('controller ready\n')
            logs.symlink_to(other_logs, target_is_directory=True)
            with self.subTest('symlinked logs'), self.assertRaisesRegex(P.CoverageError, 'workstation logs'):
                P.scan_run_records(site, P.Values())
            logs.unlink()
            logs.mkdir()
            with self.subTest('empty logs'):
                findings, scanned = P.scan_run_records(site, P.Values())
                self.assertIn(str(logs), scanned['roots'])
                self.assertEqual(scanned['files'], 1)
                self.assertFalse(findings.hits)
            (logs / 'controller.log').write_text('controller ready\n')
            run.unlink()
            with self.subTest('empty results'), self.assertRaisesRegex(P.CoverageError, 'no run-record files under'):
                P.scan_run_records(site, P.Values())

    def test_an_empty_jetson_scan_fails(self):
        class Jetson:
            def __init__(self, out):
                self.out = out

            def run(self, argv, **kw):
                from types import SimpleNamespace
                return SimpleNamespace(ok=True, stdout=json.dumps(self.out) + '\n', stderr='')
        site = Site(Path('/s.json'), {'results_root': '/r', 'repository': '/repo', 'jetson': {'run_dir': '/run'},
                                       'cell': {'comms_private_key': '/run/private/k.json'}})
        base = {'collected': {}, 'stores_skipped': 0, 'findings': [], 'restricted_stores': [], 'permissions': {},
                'files_by_root': {'harness': 2, 'public': 1, 'logs': 0},
                'roots_scanned': {'harness': '/run/lease-acceptance', 'public': '/run/public'}, 'roots_missing': ['logs']}
        with self.assertRaisesRegex(P.CoverageError, 'covered no files'):
            P.scan_jetson(site, P.Values(), Jetson({**base, 'files_scanned': 0}))
        with self.assertRaisesRegex(P.CoverageError, 'no harness root'):
            P.scan_jetson(site, P.Values(), Jetson({**base, 'files_scanned': 3, 'roots_missing': ['harness', 'logs']}))
        with self.assertRaisesRegex(P.CoverageError, 'covered no files on: public'):
            P.scan_jetson(site, P.Values(), Jetson({**base, 'files_scanned': 2,
                                                   'files_by_root': {'harness': 2, 'public': 0}}))
        site.data['jetson']['logs_dir'] = '/run/logs'
        with self.assertRaisesRegex(P.CoverageError, 'no logs root'):
            P.scan_jetson(site, P.Values(), Jetson({**base, 'files_scanned': 3}))
        with self.assertRaisesRegex(P.CoverageError, 'covered no files on: logs'):
            P.scan_jetson(site, P.Values(), Jetson({**base, 'files_scanned': 3, 'roots_missing': []}))
        del site.data['jetson']['logs_dir']
        _, scanned = P.scan_jetson(site, P.Values(), Jetson({**base, 'files_scanned': 3}))
        self.assertEqual(scanned['harness_root'], '/run/lease-acceptance')

    def test_privacy_steps_fail_loudly_on_an_empty_scan(self):
        from lab.lease_acceptance.model import RunContext, StepFailed
        from lab.lease_acceptance.steps import privacy as steps
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'runs'
            root.mkdir()
            site = Site(Path(tmp) / 's.json', {'results_root': str(root), 'repository': str(Path(tmp) / 'repo')})
            ctx = RunContext(site=site, params={}, outputs={}, run_dir=Path(tmp), step_dir=Path(tmp),
                             boundaries={}, dry_run=False)
            for step in (steps.repository(), steps.run_records()):
                with self.subTest(step=step.id):
                    with self.assertRaises(StepFailed) as e:
                        step.run(ctx)
                    self.assertFalse(e.exception.side_effect)


class JetsonLayoutTests(unittest.TestCase):
    def site(self, jetson, **extra):
        return Site(Path('/s.json'), {'results_root': '/r', 'repository': '/repo', 'jetson': jetson,
                                      'cell': {'comms_private_key': '/k.json'}, **extra})

    def test_legacy_layout_keeps_its_roots(self):
        cfg = P.jetson_config(self.site({'run_dir': '/home/j/RUN/'}), P.Values())
        self.assertEqual((cfg['harness_root'], cfg['historical_public'], cfg['public_dir'], cfg['logs_dir']),
                         ('/home/j/RUN/lease-acceptance', '/home/j/RUN/public', '/home/j/RUN/public', None))
        self.assertEqual(cfg['provider_databases'], ['/home/j/RUN/provider/state/provider.sqlite'])
        self.assertEqual(cfg['excluded'], ['/home/j/RUN/private'])

    def test_role_layout_roots_and_overrides(self):
        cfg = P.jetson_config(self.site({'root': '/srv/secure-leasing-cell', 'run_dir': '/srv/old'}), P.Values())
        self.assertEqual(cfg['harness_root_candidates'],
                         ['/srv/secure-leasing-cell/data/lease-acceptance', '/srv/old/lease-acceptance'])
        self.assertEqual((cfg['public_dir'], cfg['logs_dir']),
                         ('/srv/secure-leasing-cell/public', '/srv/secure-leasing-cell/logs'))
        self.assertEqual(cfg['provider_databases'][0], '/srv/secure-leasing-cell/data/provider/state/provider.sqlite')
        self.assertIn('/srv/secure-leasing-cell/keys', cfg['excluded'])
        cfg = P.jetson_config(self.site({'root': '/c', 'harness_root': '/x/h', 'public_dir': '/x/p'},
                                        provider={'state_dir': '/x/state'}), P.Values())
        self.assertEqual((cfg['harness_root_candidates'], cfg['public_dir'], cfg['provider_databases']),
                         (['/x/h'], '/x/p', ['/x/state/provider.sqlite']))

    def test_explicit_keys_directory_overrides_role_layout_exclusion(self):
        cfg = P.jetson_config(self.site({'root': '/c', 'keys_dir': '/x/keys/'}), P.Values())
        self.assertEqual(cfg['excluded'], ['/x/keys'])

    def role_tree(self, root: Path):
        harness, public, logs, keys = (root / 'data/lease-acceptance', root / 'public', root / 'logs', root / 'keys')
        for d in (harness / 'run-1', public, logs, keys, root / 'data/provider/state'):
            d.mkdir(parents=True)
        (keys / 'cell-comms-key.json').write_text(json.dumps({'private_key': RESTRICTED.hex()}))
        (keys / 'copy.txt').write_text(RESTRICTED.hex())  # private keys/: never scanned as egress
        (harness / 'run-1' / 'actor-result.json').write_text(json.dumps({'ok': True}))
        (public / 'registration.json').write_text('{}')
        (logs / 'coordinator.log').write_text(f'leak {RESTRICTED.hex()}\n')
        (root / 'data/provider/state/provider.sqlite').write_bytes(RESTRICTED)
        (root / 'home').mkdir()
        cfg = P.jetson_config(self.site({'root': str(root)}, cell={'comms_private_key': str(keys / 'cell-comms-key.json')}),
                              P.Values())
        return {**cfg, 'home': str(root / 'home')}

    def test_role_layout_scan_covers_harness_public_and_logs_but_not_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = self.role_tree(root)
            out = J.scan(cfg)
            self.assertEqual(out['roots_scanned'], {'harness': str(root / 'data/lease-acceptance'),
                                                    'public': str(root / 'public'), 'logs': str(root / 'logs')})
            self.assertEqual(out['files_scanned'], 3)
            self.assertEqual(out['files_by_root'], {'harness': 1, 'public': 1, 'logs': 1})
            places = {r['place'] for r in out['findings']}
            self.assertEqual(places, {str(root / 'logs/coordinator.log')})
            self.assertEqual(out['restricted_stores'], [str(root / 'data/provider/state/provider.sqlite')])
            self.assertNotIn(RESTRICTED.hex(), json.dumps(out))
            # An egress root inside keys/ is refused.
            with self.assertRaisesRegex(ValueError, 'excluded private directory'):
                J.scan({**cfg, 'logs_dir': str(root / 'keys')})

    def test_harness_candidate_falls_back_to_the_legacy_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            legacy = root / 'old' / 'lease-acceptance'
            legacy.mkdir(parents=True)
            (legacy / 'x.json').write_text('{}')
            (root / 'cell' / 'public').mkdir(parents=True)
            key = root / 'k.json'
            key.write_text(json.dumps({'private_key': RESTRICTED.hex()}))
            cfg = P.jetson_config(self.site({'root': str(root / 'cell'), 'run_dir': str(root / 'old')},
                                            cell={'comms_private_key': str(key)}), P.Values())
            out = J.scan({**cfg, 'home': str(root)})
            self.assertEqual(out['roots_scanned']['harness'], str(legacy))
            self.assertEqual(out['roots_missing'], ['logs'])
            self.assertEqual(out['files_scanned'], 1)


class ScenarioTests(unittest.TestCase):
    def test_only_the_jetson_step_is_live_and_the_outcome_needs_zero(self):
        from lab.lease_acceptance.model import Tier
        from lab.lease_acceptance.scenarios import load
        s = load('privacy_data_map')
        self.assertEqual([st.id for st in s.steps if st.tier is Tier.LIVE], ['privacy_jetson'])
        self.assertEqual(dict(s.outcome.expectations), {'privacy_violations': 0, 'privacy_unreviewed': 0})
        self.assertEqual(s.dependency_problems(), [])

    def test_every_policy_destination_names_the_secret_rule(self):
        for dest, rules in P.POLICY.items():
            self.assertIn('secret', rules, dest)

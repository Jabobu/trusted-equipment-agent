"""The customer request is built and posted through the configured boundary."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lab.lease_acceptance.actors import customer_protocol
from lab.lease_acceptance.runner import artifact
from lab.lease_acceptance.steps.opening import build_opening_request
from lab.lease_acceptance.steps.session import post_message
from lab.lease_acceptance.tests.test_scenarios_and_steps import ctx


class OpeningRequestTests(unittest.TestCase):
    def test_build_and_post(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            request = root / 'request.json'
            request.write_text(json.dumps({'opening_request_hex': 'ab' * 256}))
            class Actors:
                customer_root = root
                def customer_workdir(self, run_id, step):
                    d = root / 'customer-helper'
                    d.mkdir(exist_ok=True)
                    return d
                def run_customer_python(self, args, timeout):
                    self.args = args
                    self.options = json.loads(Path(args[args.index('--args-json') + 1]).read_text())
                    Path(self.options['out']).write_text(json.dumps(
                        {'message_type': 'OpeningRequest', 'from_role': 'client', 'run_id': 'run-1', 'deal_id': '01' * 32}))
                    return SimpleNamespace(ok=True, stdout='{}', stderr='')
            class FakeProvider:
                def post(self, message):
                    self.message = message
                    return '7'
            actors, provider = Actors(), FakeProvider()
            context = ctx(root, outputs={'opening_request': artifact(request), 'deal_id': '01' * 32},
                          boundaries={'actors': actors})
            context.site.data['customer'] = {'comms_private_key': '/customer/key.json'}
            output = build_opening_request().run(context)
            self.assertIn('opening-request', actors.args)
            self.assertEqual(actors.options['comms_private_key'], '/customer/key.json')
            context._outputs.update(output)
            def api(ctx, operation, *, message_path, **kwargs):
                return {'request_id': provider.post(json.loads(Path(message_path).read_text()))}
            with patch('lab.lease_acceptance.steps.customer_runtime.call_customer_api', side_effect=api):
                posted = post_message('post_opening_request', name='opening_request_message',
                                      message_type='OpeningRequest', from_role='client').run(context)
            self.assertEqual(provider.message['message_type'], 'OpeningRequest')
            self.assertEqual(posted['post_opening_request_request_id'], '7')

def _provider_db(run_dir, rows=(), availability=None):
    """A provider database at the path the harness reads (S3-1): journal rows and the bootstrap record."""
    import hashlib
    from runtime.cell.provider.store import Store
    db = Path(run_dir) / 'provider' / 'state' / 'provider.sqlite'
    with Store(Path(run_dir) / 'provider' / 'store', db, create=True, require_guard=False) as store:
        if availability is not None:
            store.set_availability(availability)
        counts = {}
        for lease, record in rows:
            counts[lease] = counts.get(lease, 0) + 1
            record = {'sequence': counts[lease], 'action_id': f'a{counts[lease]}', 'input_digest': 'd', **record}
            text = json.dumps(record, sort_keys=True)
            # Raw rows: the release projection is what the reader sees; Store.append would also
            # project these records, which needs full lease state the test does not build.
            store.conn.execute('INSERT INTO journal VALUES (?,?,?,?,?,?,?,?)',
                               (lease, record['sequence'], record['action_id'], record['step'], record['kind'],
                                'd', text, hashlib.sha256(text.encode()).hexdigest()))
    return db


class LatestReleaseTests(unittest.TestCase):
    def test_reads_latest_journal_and_only_public_release_fields(self):
        import subprocess
        from lab.lease_acceptance.steps.opening import cell_records, derive_lease_registration
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            registration = root / 'registration.json'
            registration.write_text(json.dumps({'status': 'CELL_REGISTERED_PRE_DEAL', 'run': {'run_id': 'old'},
                'parties': {'cell_address': 'cell'}, 'deployed': {'registry_address': 'registry'},
                'availability': {'cell_commitment': '05', 'availability_epoch_snapshot': '1'}}))
            rows = []
            for n in (3, 5):
                lease = root / 'store' / 'leases' / str(n)
                lease.mkdir(parents=True)
                manifest = lease / 'released.json'
                manifest.write_text(json.dumps({'status': 'TERMINAL_RELEASED',
                    'parties': {'cell_address': 'cell', 'secret': 'private'},
                    'deployed': {'registry_address': 'registry'},
                    'availability': {'cell_commitment': '05', 'availability_epoch_snapshot': str(n), 'final_mode': 'AVAILABLE'},
                    'release': {'successor_available_epoch': str(n), 'secret': 'private'}}))
                rows.append((str(n), {'step': 'settlement_release_recorded', 'kind': 'result',
                    'evidence': {'manifest': str(manifest), 'next_available_epoch': str(n)}}))
            _provider_db(root / 'run', rows)
            class Jetson:
                def run(self, args, timeout):
                    r = subprocess.run(args, capture_output=True, text=True, check=False)
                    return SimpleNamespace(ok=r.returncode == 0, stdout=r.stdout, stderr=r.stderr)
            c = ctx(root, boundaries={'jetson': Jetson()})
            c.site.data.update({'cell': {'registration_manifest': str(registration)}, 'provider': {'store_dir': str(root / 'store')},
                                'jetson': {**c.site.data.get('jetson', {}), 'run_dir': str(root / 'run')}})
            output = cell_records().run(c)
            projection = Path(output['cell_release_manifest']['artifact']).read_text()
            self.assertNotIn('private', projection)
            c._outputs.update(output)
            self.assertEqual(derive_lease_registration().run(c)['availability_epoch'], '5')

    def _bootstrap_ctx(self, root, record=None):
        import subprocess
        from lab.lease_acceptance.steps.opening import cell_records
        registration = root / 'registration.json'
        registration.write_text(json.dumps({'status': 'CELL_REGISTERED_PRE_DEAL', 'run': {'run_id': 'old'},
            'parties': {'cell_address': 'cell'}, 'deployed': {'registry_address': 'registry'},
            'availability': {'cell_commitment': '05', 'availability_epoch_snapshot': '1'}}))
        store = root / 'store'
        run_dir = root / 'run'
        # A delivery-only journal of an old lease: no release, ignored.
        _provider_db(run_dir, [('ab', {'step': 'admission_delivery', 'kind': 'result', 'evidence': {}})], record)
        class Jetson:
            def run(self, args, timeout):
                r = subprocess.run(args, capture_output=True, text=True, check=False)
                return SimpleNamespace(ok=r.returncode == 0, stdout=r.stdout, stderr=r.stderr)
        c = ctx(root, boundaries={'jetson': Jetson()})
        c.site.data.update({'cell': {'registration_manifest': str(registration)}, 'provider': {'store_dir': str(store)},
                            'jetson': {**c.site.data.get('jetson', {}), 'run_dir': str(run_dir)}})
        return c, cell_records()

    def test_registration_bootstrap_starts_without_a_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            c, step = self._bootstrap_ctx(Path(tmp), {'schema': 'bootstrap_availability/v1', 'source': 'registration',
                                                      'epoch': '1', 'tx_hash': '0x' + 'ab' * 32})
            self.assertIsNone(step.run(c)['cell_release_manifest'])

    def test_a_release_bootstrap_record_is_refused(self):
        from lab.lease_acceptance.model import StepFailed
        with tempfile.TemporaryDirectory() as tmp:
            c, step = self._bootstrap_ctx(Path(tmp), {'schema': 'bootstrap_availability/v1', 'source': 'release',
                                                      'epoch': '0x36', 'tx_hash': '0x' + 'ab' * 32})
            with self.assertRaisesRegex(StepFailed, 'invalid bootstrap availability record'):
                step.run(c)

    def test_store_without_provider_record_is_refused(self):
        from lab.lease_acceptance.model import StepFailed
        with tempfile.TemporaryDirectory() as tmp:
            c, step = self._bootstrap_ctx(Path(tmp))
            with self.assertRaisesRegex(StepFailed, 'no verified availability source'):
                step.run(c)

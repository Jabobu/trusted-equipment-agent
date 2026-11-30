"""Provider observation succeeds only on matching evidence, and times out."""
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from types import SimpleNamespace

from lab.lease_acceptance.model import StepFailed
from lab.lease_acceptance.runner import artifact
from lab.lease_acceptance.steps import observe_provider as o
from lab.lease_acceptance.tests.test_scenarios_and_steps import ctx

KEY = '01' * 32
PUB = '11' * 64
DEAL = '22' * 32


def signed(kind, **fields):
    return {'message_type': kind, 'run_id': 'run-1', 'deal_id': DEAL, 'sender_pubkey': PUB, **fields}


def package():
    fields = {k: '11' * 32 for k in ('opening_request_hash', 'registry_root', 'admission_profile_commitment',
        'registered_cell_leaf', 'cell_commitment', 'device_binding_commitment', 'availability_epoch_snapshot',
        'session_receipt_key_hash', 'platform_evidence_hash', 'cell_commitment_statement_hash', 'chain_context',
        'registry_address')}
    fields.update(opening_request_hex='44' * 256, platform_attestation_evidence_hex='55' * 442,
                  cell_commitment_statement_hex='66' * 266, cell_commitment_statement_signature_hex='77' * 64,
                  commitment_epoch='1', coordinator_tls_host='localhost', coordinator_tls_port='1234',
                  coordinator_tls_cert_pem='-----BEGIN CERTIFICATE-----\na\n-----END CERTIFICATE-----')
    fields['opening_request_hash'] = hashlib.sha256(bytes.fromhex(fields['opening_request_hex'])).hexdigest()
    return signed('OpeningPackage', **fields)


class ProviderMessages:
    def __init__(self, messages=()): self.rows = [{'message': m, 'id': str(i + 1)} for i, m in enumerate(messages)]
    def messages(self, **kwargs): return self.rows


class FakeActors:
    def run_customer_python(self, argv, timeout):
        message = json.loads(Path(argv[argv.index('--message') + 1]).read_text())
        valid = all(message.get(field) == argv[argv.index(flag) + 1] for field, flag in (
            ('run_id', '--run-id'), ('deal_id', '--deal-id'), ('message_type', '--message-type'),
            ('sender_pubkey', '--sender-pubkey')))
        return SimpleNamespace(ok=valid, stdout='{}', stderr='invalid message')


class Jetson:
    def __init__(self, records, public=None): self.records, self.public = records, public
    def run(self, args, timeout):
        self.assert_read_only(args)
        value = self.public if args[2] in (o._RELEASE, o._FINALIZED, o._SLOT) else self.records.get(args[-2])
        return SimpleNamespace(ok=True, stdout=json.dumps(value), stderr='')
    def assert_read_only(self, args):
        assert args[:2] == ['python3', '-c'] and args[2] in (o._JOURNAL, o._RELEASE, o._FINALIZED, o._SLOT)


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.c = ctx(self.root, outputs={'deal_id': DEAL, 'availability_epoch': '1', 'channel_address': '33' * 32})
        self.c.site.data['cell'] = {'comms_public_key': PUB}
        self.c.site.data['jetson'] = {'run_dir': '/run'}
        # The journal reader is given (database, lease, step); the fake answers by lease.
        self.journal = DEAL.lower().removeprefix('0x')
        def api(ctx, operation, **kwargs):
            rows = ctx.boundaries.get('provider_messages', ProviderMessages()).rows
            messages = [r['message'] for r in rows if r['message'].get('run_id') == kwargs['run_id']
                        and r['message'].get('deal_id') == kwargs['deal_id']
                        and r['message'].get('sender_pubkey') == PUB]
            jetson = ctx.boundaries.get('jetson')
            admitted = jetson and jetson.records.get(self.journal)
            return {'messages': messages, 'projection': {'admission_state': 'admitted' if admitted else 'pending'}}
        api_patch = patch('lab.lease_acceptance.steps.customer_runtime.call_customer_api', side_effect=api)
        self.api = api_patch.start()
        self.addCleanup(api_patch.stop)

    def test_opening_package_and_timeout(self):
        msg = package()
        request = self.root / 'request.json'
        request.write_text(json.dumps({'opening_request_hex': msg['opening_request_hex']}))
        self.c._outputs['opening_request'] = artifact(request)
        self.c.boundaries['provider_messages'] = ProviderMessages([msg])
        self.c.boundaries['actors'] = FakeActors()
        result = o.wait_opening_package(timeout=0).run(self.c)
        self.assertEqual(json.loads(Path(result['opening_package']['artifact']).read_text()), msg)
        self.c.boundaries['provider_messages'] = ProviderMessages()
        with self.assertRaisesRegex(StepFailed, 'timed out.*OpeningPackage'):
            o.wait_opening_package(timeout=0).run(self.c)

    def test_admission_and_timeout(self):
        self.c.boundaries['jetson'] = Jetson({self.journal: {'result': {'status': 'admitted'}}})
        self.assertEqual(o.wait_lease_admitted(timeout=0).run(self.c)['lease_admitted']['result']['status'], 'admitted')
        self.c.boundaries['jetson'] = Jetson({})
        with self.assertRaisesRegex(StepFailed, 'timed out.*admission'):
            o.wait_lease_admitted(timeout=0).run(self.c)

    def prepare_open(self):
        channel = self.c.get('channel_address')
        manifest = self.root / 'deposit.json'
        manifest.write_text(json.dumps({'status': 'DEAL_INIT_DEPOSIT_READY', 'deployed': {'channel_address': channel}}))
        receipt = self.c.step_dir / 'Receipt0Ready.json'
        receipt.write_text(json.dumps(signed('Receipt0Ready', channel_address=channel)))
        session_dir = self.root / 'session'
        session_dir.mkdir()
        self.c._outputs.update(deposit_manifest=artifact(manifest), receipt0_ready=artifact(receipt),
                               customer_session={'workdir': str(session_dir)})
        self.c.boundaries['actors'] = SimpleNamespace(run_customer_python=Mock(return_value=SimpleNamespace(ok=True)))
        self.c.boundaries['chain'] = SimpleNamespace(node=Mock(return_value={'status': 'success', 'blockNumber': 42}))
        return session_dir / 'OpenAcceptedNotice.json'

    def test_notice_uses_session_file_while_customer_holds_writer_lock(self):
        from runtime.client.customer.store import CustomerStore

        path = self.prepare_open()
        notice = signed('OpenAcceptedNotice', channel_address='33' * 32, tx_hash='44' * 32, public_inputs_hash='55' * 32)
        path.write_text(json.dumps(notice))
        step = o.wait_open_accepted_notice(timeout=0)
        self.assertIn('customer_session', step.needs)
        self.assertIn('receipt0_ready', step.needs)
        with CustomerStore(self.root / 'customer') as store, store.lease_lock(DEAL):
            output = step.run(self.c)
        self.api.assert_not_called()
        verifier = self.c.boundaries['actors'].run_customer_python
        verifier.assert_called_once_with([
            '-c', o._VERIFY_OPEN_NOTICE, self.c.get('receipt0_ready')['artifact'], json.dumps(notice),
            'run-1', DEAL, PUB,
        ], timeout=20)
        self.c.boundaries['chain'].node.assert_called_once_with('getTxReceipt', notice['tx_hash'])
        self.assertEqual(output['open_tx_hash'], '44' * 32)
        self.assertEqual(output['open_block'], 42)
        self.assertEqual(o.read_json(output['open_accepted_notice']), notice)
        self.assertEqual(o.read_json(output['open_manifest']), {
            'status': 'OPEN_ACCEPTED', 'deployed': {'channel_address': notice['channel_address']},
            'open': {'open_tx_hash': notice['tx_hash'], 'public_inputs_hash': notice['public_inputs_hash']},
        })

    def test_notice_missing_or_partial_and_transaction_pending(self):
        path = self.prepare_open()
        step = o.wait_open_accepted_notice(timeout=0)
        for partial in (None, '{"message_type":'):
            with self.subTest(partial=partial):
                if partial is not None:
                    path.write_text(partial)
                with self.assertRaisesRegex(StepFailed, 'timed out.*OpenAcceptedNotice'):
                    step.run(self.c)
        self.api.assert_not_called()
        self.c.boundaries['actors'].run_customer_python.assert_not_called()
        node = self.c.boundaries['chain'].node
        node.assert_not_called()
        path.write_text(json.dumps(signed('OpenAcceptedNotice', channel_address='33' * 32,
                                          tx_hash='44' * 32, public_inputs_hash='55' * 32)))
        node.return_value = {'status': 'pending'}
        with self.assertRaisesRegex(StepFailed, 'timed out.*OPEN transaction'):
            step.run(self.c)
        node.return_value = {'executionResult': 'reverted', 'blockNumber': 42}
        with self.assertRaisesRegex(StepFailed, 'not successful: reverted'):
            step.run(self.c)

    @unittest.skipUnless(importlib.util.find_spec('ecdsa'), 'requires the customer Python dependencies')
    def test_notice_rejects_wrong_signature_and_bindings(self):
        from protocol.setup.signing import private_key_to_public_key_hex
        from protocol.opening.open_flow import make_open_accepted_notice

        path = self.prepare_open()
        self.c.site.data['cell']['comms_public_key'] = private_key_to_public_key_hex(KEY)

        def customer_python(argv, timeout):
            result = subprocess.run([sys.executable, *argv], capture_output=True, text=True,
                                    timeout=timeout, check=False)
            return SimpleNamespace(ok=result.returncode == 0, stderr=result.stderr, stdout=result.stdout)

        self.c.boundaries['actors'].run_customer_python = customer_python
        step = o.wait_open_accepted_notice(timeout=0)
        values = {'run_id': 'run-1', 'deal_id': DEAL, 'comms_private_key_hex': KEY, 'channel_address': '33' * 32,
                  'tx_hash': '44' * 32, 'public_inputs_hash': '55' * 32}
        good = make_open_accepted_notice(**values)
        mismatches = [make_open_accepted_notice(**(values | change)) for change in (
            {'run_id': 'other-run'}, {'deal_id': '66' * 32}, {'comms_private_key_hex': '02' * 32},
            {'channel_address': '77' * 32},
        )] + [good | {'tx_hash': '88' * 32}]
        node = self.c.boundaries['chain'].node
        for notice in mismatches:
            with self.subTest(notice=notice):
                path.write_text(json.dumps(notice))
                with self.assertRaisesRegex(StepFailed, 'OPEN notice verification failed'):
                    step.run(self.c)

        path.write_text(json.dumps(good))
        manifest = Path(self.c.get('deposit_manifest')['artifact'])
        manifest.write_text(json.dumps({'deployed': {'channel_address': '99' * 32}}))
        with self.assertRaisesRegex(StepFailed, 'different funded channel'):
            step.run(self.c)
        self.api.assert_not_called()
        node.assert_not_called()
        manifest.write_text(json.dumps({'deployed': {'channel_address': values['channel_address']}}))
        self.assertEqual(step.run(self.c)['open_tx_hash'], values['tx_hash'])

    def test_release_and_timeout(self):
        manifest = '/run/provider/store/leases/' + DEAL + '/settlement/terminal-released.json'
        evidence = {'manifest': manifest, 'next_available_epoch': '3', 'tx_hash': '11' * 32}
        public = {'status': 'TERMINAL_RELEASED', 'availability': {'final_mode': 'AVAILABLE',
            'availability_epoch_snapshot': '3'}, 'release': {'successor_available_epoch': '3',
            'terminal_release_batch_tx_hash': '11' * 32}}
        self.c.boundaries['jetson'] = Jetson({self.journal: evidence}, public)
        self.assertEqual(o.wait_release_recorded(timeout=0).run(self.c)['available_epoch'], '3')
        self.c.boundaries['jetson'] = Jetson({})
        with self.assertRaisesRegex(StepFailed, 'timed out.*settlement_release_recorded'):
            o.wait_release_recorded(timeout=0).run(self.c)

    def test_provider_settlement_and_timeout(self):
        self.c._outputs['last_sequence'] = 2
        self.c.boundaries['jetson'] = Jetson({}, {'status': 'FINALIZED', 'settled_sequence': '2', 'tx_hash': '11' * 32})
        self.c.boundaries['chain'] = SimpleNamespace(node=lambda *args: {'status': 'success', 'blockNumber': 42})
        result = o.wait_provider_settlement(sequence_from='last_sequence', timeout=0).run(self.c)
        self.assertEqual(result, {'settled_sequence': 2, 'finalize_channel_block': 42})
        self.c.boundaries['jetson'] = Jetson({}, None)
        with self.assertRaisesRegex(StepFailed, 'timed out.*finalization'):
            o.wait_provider_settlement(sequence_from='last_sequence', timeout=0).run(self.c)

    def test_provider_idle_close_and_timeout(self):
        self.c._outputs.update(run_operations_accepted_sequence=2, challenge_window=10,
                               manager_service={'short_idle': True, 'config': {'policy_file': '/short.json',
                                                                              'lab_settlement_gate': False}})
        self.c.boundaries['chain'] = SimpleNamespace(node=lambda *a: {'status': 'success', 'blockNumber': 40},
                                                    tips=lambda: {'proposed': 41})
        records = {'settlement_close': {'result': {'terminal_receipt': 'aa'}},
                   'actor:settlement_close_channel': {'status': 'done', 'sent': ['tx']},
                   'settlement_closed_seen': {'block': 41}}
        close = {'status': 'CLOSE_PENDING', 'settled_sequence': '2', 'tx_hash': 'tx',
                 'challenge_window': '10', 'close_actor': {'protocol_role': 'cell'}}
        with patch.object(o, '_journal', side_effect=lambda ctx, name: records.get(name)), \
             patch.object(o, '_remote_json', side_effect=lambda ctx, script, *args:
                          {'customer_grace_blocks': 2} if script == o._POLICY_GRACE else close):
            out = o.wait_provider_close(timeout=0).run(self.c)
            self.assertEqual(out['provider_finalize_target'], 54)
            self.assertEqual(out['provider_close_block'], 40)
            records.pop('settlement_closed_seen')
            with self.assertRaisesRegex(StepFailed, 'timed out.*idle close'):
                o.wait_provider_close(timeout=0).run(self.c)
            records['settlement_closed_seen'] = {'block': 41}
            close['settled_sequence'] = '1'
            with self.assertRaisesRegex(StepFailed, 'last co-signed receipt'):
                o.wait_provider_close(timeout=0).run(self.c)

    def test_remaining_finalize_blocks(self):
        self.c._outputs['provider_finalize_target'] = 54
        self.c.boundaries['chain'] = SimpleNamespace(tips=lambda: {'proposed': 43})
        self.assertEqual(o.calculate_finalize_blocks().run(self.c), {'provider_finalize_blocks': 11})
        self.c.boundaries['chain'] = SimpleNamespace(tips=lambda: {'proposed': 60})
        self.assertEqual(o.calculate_finalize_blocks().run(self.c), {'provider_finalize_blocks': 0})

    def test_slot_clear_and_timeout(self):
        self.c.boundaries['jetson'] = Jetson({}, {'held': False})
        self.assertTrue(o.wait_provider_slot_clear(timeout=0).run(self.c)['provider_slot_clear'])
        self.c.boundaries['jetson'] = Jetson({}, {'held': True, 'lease_id': DEAL})
        with self.assertRaisesRegex(StepFailed, 'timed out.*slot'):
            o.wait_provider_slot_clear(timeout=0).run(self.c)
        self.c.boundaries['jetson'] = Jetson({}, {'held': True, 'lease_id': '33' * 32})
        with self.assertRaisesRegex(StepFailed, 'different lease'):
            o.wait_provider_slot_clear(timeout=0).run(self.c)

    def test_available_and_timeout(self):
        self.c._outputs.update(available_epoch='2', registration_input={})
        probe = SimpleNamespace(needs=('registration_input', 'available_epoch'), provides=('probe_after_release_epoch',),
                                perform=lambda ctx: {'probe_after_release_epoch': '2'})
        with patch.object(o, 'probe_cell_availability', return_value=probe):
            self.assertEqual(o.wait_cell_available(timeout=0).run(self.c)['probe_after_release_epoch'], '2')
            probe.perform = lambda ctx: (_ for _ in ()).throw(StepFailed('occupied'))
            with self.assertRaisesRegex(StepFailed, 'timed out.*AVAILABLE'):
                o.wait_cell_available(timeout=0).run(self.c)


if __name__ == '__main__': unittest.main()


class SqliteReaderTests(unittest.TestCase):
    """The journal and slot scripts, run for real against a database written by the store."""

    def test_journal_and_slot_scripts_read_the_provider_database(self):
        import subprocess
        import sys
        from runtime.cell.provider.store import Store
        lease = DEAL.lower().removeprefix('0x')
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / 'provider' / 'state' / 'provider.sqlite'
            with Store(Path(tmp) / 'provider' / 'store', db, create=True, require_guard=False) as store:
                store.append(lease, action_id='a1', step='probe', kind='result', input_digest='d', evidence={'n': 1})
                store.append(lease, action_id='a2', step='probe', kind='result', input_digest='d', evidence={'n': 2})
                run = lambda script, *args: json.loads(subprocess.run(
                    [sys.executable, '-c', script, *map(str, args)], capture_output=True, text=True, check=True).stdout)
                self.assertEqual(run(o._JOURNAL, db, lease, 'probe'), {'n': 2})
                self.assertIsNone(run(o._JOURNAL, db, lease, 'absent'))
                self.assertEqual(run(o._SLOT, db), {'held': False})
                store.reserve(lease)
                self.assertEqual(run(o._SLOT, db), {'held': True, 'lease_id': lease})
                # A tampered row is refused, as SqliteStore.records refuses it.
                store.conn.execute("UPDATE journal SET record_json = replace(record_json, '2', '3') WHERE action_id='a2'")
                store.conn.commit()
                failed = subprocess.run([sys.executable, '-c', o._JOURNAL, str(db), lease, 'probe'],
                                        capture_output=True, text=True)
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('invalid journal', failed.stderr)


class ReleaseProjectionTests(unittest.TestCase):
    """The provider's raw release manifest holds the consumed ticket randomness; only the projection leaves."""
    def test_projection_drops_the_ticket_randomness_and_keeps_the_preflight(self):
        manifest = {'status': 'TERMINAL_RELEASED', 'run': {'run_id': 'r', 'deal_id_hex': 'd'},
                    'parties': {'cell_address': '0xc', 'cell_wallet_alias': 'x'},
                    'deployed': {'registry_address': '0xr', 'channel_address': '0xch'},
                    'availability': {'cell_commitment': 'aa', 'availability_epoch_snapshot': '04', 'final_mode': 'AVAILABLE',
                                     'commitment_epoch': '1'},
                    'release': {'ticket_randomness': 'SECRET', 'successor_available_epoch': '04', 'occupied_epoch': '03',
                                'terminal_release_batch_tx_hash': '0xt', 'live_terminal_release_proof_path': '/p',
                                'onchain_preflight': {'status': '3', 'final_receipt_hash': '0xf',
                                                      'proof_prev_receipt_hash': '0xf', 'registry_root_snapshot': '0xroot'}},
                    'artifact_paths': {'jetson_cell_private_state': '/private'}}
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'm.json'
            src.write_text(json.dumps(manifest))
            text = subprocess.run([sys.executable, '-I', '-B', '-c', o._RELEASE, str(src)], check=True,
                                  capture_output=True, text=True).stdout
        p = json.loads(text)
        self.assertNotIn('SECRET', text)
        self.assertNotIn('/private', text)
        self.assertEqual(set(p), {'schema', 'status', 'run_id', 'source_manifest_sha256', 'parties', 'deployed',
                                  'availability', 'release'})
        self.assertEqual(p['source_manifest_sha256'], hashlib.sha256(json.dumps(manifest).encode()).hexdigest())
        self.assertEqual(p['release']['onchain_preflight'],
                         {'status': '3', 'final_receipt_hash': '0xf', 'proof_prev_receipt_hash': '0xf'})

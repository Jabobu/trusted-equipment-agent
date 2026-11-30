"""The harness holds the manager at its lab gate and releases only that action."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lab.lease_acceptance.model import RunContext, StepFailed
from lab.lease_acceptance.steps import manager_gate as G
from lab.lease_acceptance.tests.test_manager_services import site


class Result:
    ok = True
    stderr = ''


class Jetson:
    def __init__(self):
        self.commands = []
    def run(self, cmd, timeout=None):
        self.commands.append(cmd)
        return Result()


class Chain:
    def node(self, method, tx):
        return {'status': 'success', 'blockNumber': 42}


class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.jetson = Jetson()
        self.ctx = RunContext(site=site(self.tmp.name), params={'sequence_two': 2, 'sequence_one': 1},
                              outputs={'deal_id': '0x' + 'a' * 64, 'dispute_equal_outcome': 'rejected'},
                              run_dir=Path(self.tmp.name), step_dir=Path(self.tmp.name),
                              boundaries={'jetson': self.jetson, 'chain': Chain()}, dry_run=False)
        self.lease = 'a' * 64
        self.pending = {'lease_id': self.lease, 'step': 'settlement_dispute_2', 'sequence': 2}

    def row(self, pending=None):
        pending = pending or self.pending
        path = f'/run/cell/provider/store/lab-gate/{self.lease}.{pending["step"]}.pending.json'
        return {'path': path, 'pending': pending}

    def hold(self):
        with patch.object(G, '_remote_json', return_value=[self.row()]):
            output = G.wait_dispute_gate(timeout=0).perform(self.ctx)
        self.ctx._outputs.update(output)

    def test_gate_and_accepted_dispute(self):
        self.hold()
        report = {'outcome': 'DISPUTED', 'dispute_tx_hash': '0xabc',
                  'after': {'status_label': 'DISPUTED', 'settled_sequence': '2', 'final_receipt_hash': 'f'}}
        with patch.object(G, '_journal', return_value={'status': 'done', 'sent': ['0xabc']}), \
             patch.object(G, '_remote_json', return_value=report):
            out = G.release_dispute_gate(timeout=0).perform(self.ctx)
        self.assertEqual((out['dispute_higher_outcome'], out['dispute_higher_sequence']), ('accepted', 2))
        self.assertIn(self.lease + '.settlement_dispute_2.release', self.jetson.commands[0])

    def test_gate_timeout_and_wrong_pending_are_refused(self):
        with patch.object(G, '_remote_json', side_effect=RuntimeError('not present')):
            with self.assertRaisesRegex(StepFailed, 'timed out.*gate'):
                G.wait_dispute_gate(timeout=0).perform(self.ctx)
        with patch.object(G, '_remote_json', return_value=[self.row({**self.pending, 'sequence': 1})]):
            with self.assertRaisesRegex(StepFailed, 'unexpected'):
                G.wait_dispute_gate(timeout=0).perform(self.ctx)

    def test_discovered_step_is_used_without_reconstructing_its_name(self):
        pending = {**self.pending, 'step': 'settlement_dispute_higher_2'}
        with patch.object(G, '_remote_json', return_value=[self.row(pending)]):
            self.ctx._outputs.update(G.wait_dispute_gate(timeout=0).perform(self.ctx))
        report = {'outcome': 'DISPUTED', 'dispute_tx_hash': '0xabc',
                  'after': {'status_label': 'DISPUTED', 'settled_sequence': '2', 'final_receipt_hash': 'f'}}
        with patch.object(G, '_journal', return_value={'status': 'done', 'sent': ['0xabc']}) as journal, \
             patch.object(G, '_remote_json', return_value=report):
            G.release_dispute_gate(timeout=0).perform(self.ctx)
        self.assertIn(self.lease + '.settlement_dispute_higher_2.release', self.jetson.commands[0])
        self.assertEqual(journal.call_args.args[1], 'actor:settlement_dispute_higher_2')

    def test_pending_listing_excludes_other_leases_and_released_gates(self):
        root = Path(self.tmp.name)
        def write(lease, step):
            path = root / f'{lease}.{step}.pending.json'
            path.write_text(json.dumps({'lease_id': lease, 'step': step, 'sequence': 2}))
        write(self.lease, 'settlement_dispute_old')
        (root / f'{self.lease}.settlement_dispute_old.release').touch()
        write(self.lease, 'settlement_dispute_new')
        write('b' * 64, 'settlement_dispute_other')
        write(self.lease, 'settlement_finalize')
        result = subprocess.run([sys.executable, '-c', G._PENDING, str(root), self.lease],
                                check=True, capture_output=True, text=True)
        rows = json.loads(result.stdout)
        self.assertEqual([row['pending']['step'] for row in rows], ['settlement_dispute_new'])

    def test_multiple_or_invalid_gate_records_are_refused(self):
        with patch.object(G, '_remote_json', return_value=[self.row(), self.row()]):
            with self.assertRaisesRegex(StepFailed, 'multiple pending'):
                G.wait_dispute_gate(timeout=0).perform(self.ctx)
        with patch.object(G, '_remote_json', return_value=[{**self.row(), 'path': '/other/file'}]):
            with self.assertRaisesRegex(StepFailed, 'unexpected'):
                G.wait_dispute_gate(timeout=0).perform(self.ctx)

    def test_dispute_timeout_is_clear(self):
        self.hold()
        with patch.object(G, '_journal', return_value=None):
            with self.assertRaisesRegex(StepFailed, 'timed out.*dispute'):
                G.release_dispute_gate(timeout=0).perform(self.ctx)

    def test_mismatched_transaction_is_not_accepted(self):
        self.hold()
        with patch.object(G, '_journal', return_value={'status': 'done', 'sent': ['0xabc']}), \
             patch.object(G, '_remote_json', return_value={'outcome': 'DISPUTED', 'dispute_tx_hash': 'other'}):
            with self.assertRaisesRegex(StepFailed, 'does not confirm'):
                G.release_dispute_gate(timeout=0).perform(self.ctx)

if __name__ == '__main__':
    unittest.main()

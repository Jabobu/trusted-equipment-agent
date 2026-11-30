"""The prior-run recovery is bounded to one guarded send."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from lab.lease_acceptance.model import RunContext, StepFailed, Tier
from lab.lease_acceptance.runner import artifact
from lab.lease_acceptance.scenarios import all_scenarios, load, recover_stranded_escrow as recovery
from lab.lease_acceptance.site import Site


class StrandedEscrowTests(unittest.TestCase):
    def test_recovery_reuses_the_cancel_or_refund_actor_without_mining(self):
        scenario = load('recover_stranded_escrow')
        self.assertNotIn(scenario, all_scenarios())
        self.assertEqual(scenario.dependency_problems(), [])
        live = [step for step in scenario.steps if step.tier is Tier.LIVE]
        self.assertEqual([step.id for step in live], ['recover_escrow'])
        self.assertEqual(live[0].describe(None)['transactions'], 1)
        self.assertEqual(live[0].describe(None)['actor'], 'apps/client/distributed_client_unopened_recovery.ts')
        self.assertEqual(scenario.steps[2].id, 'confirm_unopened')
        self.assertEqual(scenario.steps[4].id, 'balance_after_recovery')
        self.assertEqual(scenario.steps[-1].id, 'observe_finality')

    def test_window_covers_cancel_refund_and_deadline_boundary(self):
        self.assertEqual(recovery.check_window(681, 682), 'cancel')
        self.assertEqual(recovery.check_window(683, 682), 'refund')
        with self.assertRaises(StepFailed):
            recovery.check_window(682, 682)

    def test_mutated_funding_manifest_is_rejected_before_any_chain_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'normal_paid_lifecycle' / recovery.SOURCE_RUN
            deposit = source / 'steps' / 'deposit-manifest.json'
            deposit.parent.mkdir(parents=True)
            deposit.write_text('{}')
            index = source / 'run-index.json'
            index.write_text(json.dumps({'steps': [{'id': 'fund_channel', 'outputs': {'deposit_manifest': artifact(deposit)}}]}))
            site = Site(root / 'site.json', {'results_root': str(root)})
            chain = Mock()
            ctx = RunContext(site=site, params={}, outputs={}, run_dir=None, step_dir=None,
                             boundaries={'chain': chain}, dry_run=False)
            deposit.write_text('{"changed":true}')
            with patch.object(recovery, 'SOURCE_INDEX_SHA', artifact(index)['sha256']):
                with self.assertRaisesRegex(StepFailed, 'deposit manifest differs'):
                    recovery.load_funding(ctx)
            chain.node.assert_not_called()

    def test_pending_transaction_or_open_channel_blocks_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            step = root / 'step'
            step.mkdir()
            deposit = root / 'deposit.json'
            deposit.write_text('{"deal_terms":{"deal_terms_commitment":"2a"}}')
            channel = {'status': '0x0', 'settled_sequence': '0x0', 'latest_receipt_hash': '0x0',
                       'final_receipt_hash': '0x0', 'acceptance_deadline_block': '0x2aa',
                       'deal_terms_commitment': '0x2a', 'block': 583}
            wallet = root / 'channel.json'
            wallet.write_text(json.dumps(channel))
            chain = Mock()
            chain.node.return_value = 1
            chain.tips.return_value = {'proposed': 583}
            chain.l1.return_value = {'pending': '0x0', 'queued': '0x0'}
            jetson = Mock()
            jetson.run.return_value = Mock(ok=True, stdout=recovery.REFUSAL_JOURNAL_SHA + '  journal.jsonl')
            coordinator = Mock()
            tee = Mock()
            tee.ta_job_state.return_value = {'state': 'idle'}
            ctx = RunContext(site=None, params={}, outputs={'deposit_manifest': artifact(deposit),
                             'acceptance_deadline': 682, 'deal_id': 'a' * 64}, run_dir=root, step_dir=step,
                             boundaries={'chain': chain, 'jetson': jetson, 'coordinator': coordinator, 'tee': tee},
                             dry_run=False)
            status = {'manager': {'up': True, 'fresh': True, 'config': {'store_dir': '/store'}},
                      'coordinator': {'up': True, 'name': 'coord'}, 'controller': {'up': True}}
            with patch.object(recovery.services, 'status', return_value=status), \
                    patch.object(recovery.services, '_manager_slot', return_value=None):
                with self.assertRaisesRegex(StepFailed, 'pending transactions'):
                    recovery.check_recoverable(ctx, root, {})
                chain.node.return_value = 0
                self.assertEqual(recovery.check_recoverable(ctx, root, {})['recovery_action'], 'cancel')
                wallet.write_text(json.dumps({**channel, 'status': '0x1'}))
                with self.assertRaisesRegex(StepFailed, 'unopened channel'):
                    recovery.check_recoverable(ctx, root, {})

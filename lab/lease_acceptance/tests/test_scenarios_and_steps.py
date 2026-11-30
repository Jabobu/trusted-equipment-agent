"""Scenario definitions plan cleanly; local steps behave as specified."""
import json
import tempfile
import unittest
from pathlib import Path

from lab.lease_acceptance import runner as R
from lab.lease_acceptance.model import RunContext, StepFailed, Tier
from lab.lease_acceptance.scenarios import NAMES, all_scenarios, load
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.steps import lease
from lab.lease_acceptance.steps.chain import deadline_guard
from lab.lease_acceptance.steps.opening import derive_lease_registration


class FakeChain:
    def __init__(self, head):
        self.head = head

    def tips(self):
        return {'proposed': self.head, 'checkpointed': self.head, 'proven': self.head, 'finalized': self.head}


def ctx(tmp: Path, outputs=None, params=None, boundaries=None, run_name='run-1'):
    run_dir = tmp / run_name
    step_dir = run_dir / 'steps' / '01-x'
    step_dir.mkdir(parents=True, exist_ok=True)
    site = Site(tmp / 'site.json', {'results_root': str(tmp), 'repository': str(tmp), 'workstation': {}, 'jetson': {},
                                     'chain': {}, 'controller': {}})
    return RunContext(site=site, params=params or {}, outputs=outputs or {}, run_dir=run_dir, step_dir=step_dir,
                      boundaries=boundaries or {}, dry_run=False)


class ScenarioTests(unittest.TestCase):
    def test_every_scenario_plans_without_problems(self):
        for s in all_scenarios():
            with self.subTest(s.name):
                self.assertEqual(R.plan(s, None)['problems'], [])

    def test_scenarios_observe_provider_instead_of_acting_for_it(self):
        removed = {'build_coordinator_context', 'install_lease_context', 'retire_lease_context',
                   'handoff_to_cell', 'handoff_open_inputs', 'handoff_finalized', 'handoff_settlement_receipts',
                   'attest_opening', 'prove_open', 'accept_open', 'build_open_accepted_notice',
                   'post_open_accepted_notice', 'prove_terminal_release', 'terminal_release',
                   'backup_cell_private_state', 'record_cell_release'}
        for scenario in all_scenarios():
            ids = {s.id.removeprefix('next_') for s in scenario.steps}
            with self.subTest(scenario.name):
                self.assertFalse(ids & removed)

    def test_provider_close_scenario_stops_customer_after_accepted_work(self):
        scenario = load('provider_close_release')
        ids = [s.id for s in scenario.steps]
        order = ('configure_manager', 'run_operations', 'finish_customer_session', 'advance_during_idle', 'wait_provider_close',
                 'wait_release_recorded', 'probe_after_release', 'wait_provider_slot_clear',
                 'calculate_finalize_blocks', 'advance_challenge_and_grace', 'wait_provider_settlement',
                 'check_payout', 'restore_manager')
        for a, b in zip(order, order[1:]):
            self.assertLess(ids.index(a), ids.index(b))
        session_step = next(s for s in scenario.steps if s.id == 'start_customer_session')
        self.assertNotIn('--close-job', session_step.describe(None)['uses'])
        self.assertEqual(scenario.outcome.expectations['settled_sequence'], 2)

    def test_names_match_modules(self):
        for name in NAMES:
            self.assertEqual(load(name).name, name)

    def test_every_live_scenario_has_live_steps_and_an_outcome(self):
        for s in all_scenarios():
            with self.subTest(s.name):
                self.assertTrue(s.live)
                self.assertTrue(s.outcome.expectations)

    def test_unopened_scenarios_are_fully_implemented(self):
        for name in ('unopened_cancel', 'unopened_deadline_refund'):
            todo = {s.id: lease.planned_for(s) for s in load(name).steps if not lease.implemented(s)}
            self.assertEqual(todo, {})

    def test_availability_is_probed_before_the_customer_spends(self):
        for s in all_scenarios():
            ids = [st.id for st in s.steps]
            with self.subTest(s.name):
                probe = next(st for st in s.steps if st.id == 'probe_cell_availability')
                self.assertIs(probe.tier, Tier.LOCAL)
                self.assertEqual(probe.describe(None)['transactions'], 0)
                self.assertLess(ids.index('probe_cell_availability'), ids.index('prepare_customer'))

    def test_balances_are_measured_around_funding_and_recovery(self):
        ids = [s.id for s in load('unopened_cancel').steps]
        self.assertLess(ids.index('balance_after_prepare'), ids.index('fund_channel'))
        self.assertLess(ids.index('fund_channel'), ids.index('balance_after_fund'))
        self.assertLess(ids.index('cancel_window'), ids.index('cancel'))
        self.assertEqual(ids.index('cancel_window') + 1, ids.index('cancel'), 'deadline check must directly precede cancel')

    def test_fund_channel_passes_explicit_vk_whitelist(self):
        import hashlib
        import shutil
        from unittest.mock import patch
        from lab.lease_acceptance.steps.opening import fund_channel
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / 'repo'
            cust_root = root / 'cust'
            cust_root.mkdir()
            for name in ('auth-m.json', 'pkg.json', 'auth.json', 'priv.json'):
                (root / name).write_text('{}')
            (root / 'dep.json').write_text(json.dumps({
                'status': 'DEAL_INIT_DEPOSIT_READY',
                'deployed': {'channel_address': '0xchan'},
                'deal_terms': {'acceptance_window': 100},
                'aztec_transactions': [
                    {'label': 'manufacturing_channel_deploy', 'block_number': 10},
                    {'label': 'init_and_deposit', 'block_number': 11},
                ],
            }))

            class FakeActors:
                customer_root = cust_root

                def forwarded(self, role, wd):
                    return []

            c = RunContext(
                site=Site(root / 'site.json', {
                    'results_root': str(root), 'repository': str(repo), 'workstation': {},
                    'jetson': {}, 'chain': {'channel_class_id': '0xclass'},
                    'controller': {}, 'customer': {'account': {'alias': 'cust', 'address': '0x01'}},
                }),
                params={},
                outputs={
                    'authorized_manifest': R.artifact(root / 'auth-m.json'),
                    'opening_package': R.artifact(root / 'pkg.json'),
                    'opening_authorization': R.artifact(root / 'auth.json'),
                    'customer_private_state': str(root / 'priv.json'),
                    'max_transitions': 10, 'acceptance_window': 100, 'challenge_window': 3,
                },
                run_dir=root / 'run', step_dir=root / 'run/steps/15-fund_channel',
                boundaries={'actors': FakeActors()}, dry_run=False,
            )
            c.step_dir.mkdir(parents=True)
            captured = {}

            def fake_stage(context, *, step, args, **kwargs):
                wd = cust_root / 'lease-acceptance/runtime-stages' / hashlib.sha256(context.run_dir.name.encode()).hexdigest() / step
                wd.mkdir(parents=True, exist_ok=True)
                captured['argv'] = args(context, wd)
                shutil.copyfile(root / 'dep.json', wd / 'deposit-manifest.json')
                return None, {'sent': ['0x1', '0x2']}

            with patch('lab.lease_acceptance.steps.customer_runtime.run_customer_stage', side_effect=fake_stage):
                step = fund_channel()
                evidence = step.run(c)
                step.check(c, evidence)

            argv = captured['argv']
            self.assertIn('--vk-whitelist', argv)
            self.assertEqual(argv[argv.index('--vk-whitelist') + 1], str(repo / 'aztec/data/vk_whitelist.json'))
            init_src = (Path(__file__).resolve().parents[3] / 'aztec/apps/client/distributed_client_init_deposit.ts').read_text()
            self.assertIn('--vk-whitelist', init_src)

    def test_wallet_declaration_matches_the_actor_source(self):
        # A step declared to open a wallet gets the account guard, which fails the actor if it
        # never lists accounts; a step declared not to gets no account. Check the source agrees.
        import re
        root = Path(__file__).resolve().parents[3]
        seen = {}
        for s in all_scenarios():
            for st in s.steps:
                d = st.describe(None) if st.describe else {}
                if 'opens_wallet' in d:
                    seen[d['actor']] = d['opens_wallet']
        self.assertTrue(seen)
        for actor, opens in seen.items():
            if actor.startswith('lab_customer:'):
                path = root / 'lab/lease_acceptance/actors' / actor.split(':', 1)[1]
            elif actor.startswith('lease_acceptance:'):
                path = root / 'aztec/scripts/actor_runtime' / actor.split(':', 1)[1]
            else:
                path = root / 'aztec' / actor
            uses = bool(re.search(r'createNativeWallet|EmbeddedWallet|getAccounts|wallet-alias', path.read_text()))
            with self.subTest(actor):
                self.assertEqual(uses, opens)

    def test_balance_reads_cannot_send(self):
        for s in all_scenarios():
            for st in s.steps:
                if st.id.startswith('balance_'):
                    self.assertIs(st.tier, Tier.LOCAL)
                    self.assertEqual(st.describe(None)['transactions'], 0)


class DeadlineGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def check(self, mode, head, deadline):
        step = deadline_guard('g', deadline_from='d', mode=mode)
        return step.run(ctx(Path(self.tmp.name), outputs={'d': deadline}, boundaries={'chain': FakeChain(head)}))

    def test_cancel_reserves_the_inclusion_block(self):
        self.assertEqual(self.check('before', 35, 36)['g_margin'], 1)   # lands at 36: allowed
        with self.assertRaises(StepFailed):
            self.check('before', 36, 36)                                   # would land at 37: too late

    def test_refund_needs_the_deadline_passed(self):
        with self.assertRaises(StepFailed):
            self.check('after', 41, 41)
        self.check('after', 42, 41)


class DeriveRegistrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.registration = {'status': 'CELL_REGISTERED_PRE_DEAL', 'run': {'run_id': 'registration'},
                             'parties': {'cell_address': '0xcell'}, 'deployed': {'registry_address': '0xreg'},
                             'registry': {'registry_root': 'aa'},
                             'availability': {'cell_commitment': '0x05', 'availability_epoch_snapshot': '0x01',
                                              'initial_mode': 'AVAILABLE'}}
        self.release = {'status': 'TERMINAL_RELEASED', 'parties': {'cell_address': '0xcell'},
                        'deployed': {'registry_address': '0xreg'},
                        'availability': {'cell_commitment': '05', 'availability_epoch_snapshot': '02', 'final_mode': 'AVAILABLE'},
                        'release': {'successor_available_epoch': '0x02'}}

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, data):
        p = self.dir / name
        p.write_text(json.dumps(data))
        return R.artifact(p)

    def derive(self, release):
        outputs = {'cell_registration_manifest': self.write('reg.json', self.registration),
                   'cell_release_manifest': self.write('rel.json', release) if release else None}
        return derive_lease_registration().run(ctx(self.dir, outputs=outputs, run_name='lease-7'))

    def test_first_lease_uses_registration_epoch(self):
        out = self.derive(None)
        derived = json.loads(Path(out['registration_input']['artifact']).read_text())
        self.assertEqual(derived['run']['run_id'], 'lease-7')
        self.assertEqual(out['availability_epoch'], '0x01')

    def test_later_lease_takes_the_release_epoch(self):
        out = self.derive(self.release)
        self.assertEqual(out['availability_epoch'], '02')

    def test_rejects_a_release_that_did_not_leave_the_cell_available(self):
        bad = json.loads(json.dumps(self.release))
        bad['availability']['final_mode'] = 'OCCUPIED'
        with self.assertRaises(StepFailed):
            self.derive(bad)

    def test_rejects_a_changed_cell_commitment(self):
        bad = json.loads(json.dumps(self.release))
        bad['availability']['cell_commitment'] = '06'
        with self.assertRaises(StepFailed):
            self.derive(bad)


if __name__ == '__main__':
    unittest.main()

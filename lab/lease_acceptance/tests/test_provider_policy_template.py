"""The lab and public provider policies are kept in step with the approved provider field list,
and the public example interoperates with the public customer example."""
import json
from pathlib import Path
import re
import unittest

from lab.lease_acceptance.scenarios.common import OPENED_TERMS, TERMS
from lab.lease_acceptance.services import LAB_CUSTOMER_GRACE_BLOCKS
from runtime.cell.provider.policy import Policy

CONFIG = Path(__file__).resolve().parents[2] / 'config/lease_acceptance'
REPO = Path(__file__).resolve().parents[3]
FIELDS = {
    'version', 'allowed_scopes', 'allowed_prc_scope_mask', 'min_escrow', 'max_escrow',
    'min_transitions', 'max_transitions', 'accepted_token_classes', 'deadline_margin_blocks',
    'setup_timeout_blocks', 'idle_time_seconds', 'min_challenge_window_blocks', 'customer_grace_blocks',
}
SCOPES = {'state.read', 'job.begin', 'job.open', 'work.submit', 'work.abort', 'job.close'}
LAB_TOKEN_CLASS = '0x067df4ddda0b0872ef604f47f3681d5e8c0de98280ac6b79963851c055ba91e0'


def load(name):
    return json.loads((CONFIG / name).read_text())


def customer_example():
    """The configuration example in the public customer README."""
    text = (REPO / 'runtime/client/customer/README.md').read_text()
    block = re.search(r'```json\n(\{.*?\})\n```', text, re.S)
    assert block, 'customer README has no JSON configuration example'
    return json.loads(block.group(1))


class ProviderPolicyTemplateTests(unittest.TestCase):
    def test_complete_lab_policy_template(self):
        policy = load('provider-policy.lab.example.json')
        self.assertEqual(set(policy), FIELDS)
        self.assertEqual(policy['version'], 1)
        self.assertEqual(set(policy['allowed_scopes']), SCOPES)
        self.assertEqual(policy['allowed_prc_scope_mask'], 3)
        for terms in (TERMS, OPENED_TERMS):
            self.assertEqual(policy['min_escrow'], terms['escrow_amount'])
            self.assertEqual(policy['max_escrow'], terms['escrow_amount'])
            self.assertEqual(policy['min_transitions'], terms['max_transitions'])
            self.assertEqual(policy['max_transitions'], terms['max_transitions'])
            self.assertEqual(policy['min_challenge_window_blocks'], terms['challenge_window'])
        self.assertEqual(policy['min_challenge_window_blocks'], 3)
        self.assertEqual(policy['accepted_token_classes'], [LAB_TOKEN_CLASS])
        self.assertEqual(policy['customer_grace_blocks'], LAB_CUSTOMER_GRACE_BLOCKS)
        for field in ('deadline_margin_blocks', 'setup_timeout_blocks', 'idle_time_seconds'):
            self.assertIs(type(policy[field]), int)
            self.assertGreater(policy[field], 0)
        Policy.from_dict(policy)

    def test_public_policy_has_the_same_fields_and_no_lab_values(self):
        policy = load('provider-policy.example.json')
        lab = load('provider-policy.lab.example.json')
        self.assertEqual(set(policy), set(lab))
        self.assertEqual(set(policy), FIELDS)
        self.assertEqual(policy['version'], 1)
        self.assertEqual(set(policy['allowed_scopes']), SCOPES)
        self.assertEqual(policy['min_challenge_window_blocks'], 20)
        self.assertGreater(policy['min_challenge_window_blocks'], lab['min_challenge_window_blocks'])
        raw = (CONFIG / 'provider-policy.example.json').read_text().lower()
        self.assertNotIn(LAB_TOKEN_CLASS[2:], raw)
        self.assertNotIn('067df4dd', raw)
        # The class list is a placeholder: the provider refuses it until the operator sets a real one.
        self.assertEqual(len(policy['accepted_token_classes']), 1)
        self.assertTrue(policy['accepted_token_classes'][0].startswith('0x...'))
        with self.assertRaisesRegex(ValueError, 'accepted_token_classes'):
            Policy.from_dict(policy)
        for field in ('deadline_margin_blocks', 'setup_timeout_blocks', 'idle_time_seconds',
                      'customer_grace_blocks', 'min_escrow', 'min_transitions'):
            self.assertIs(type(policy[field]), int)
            self.assertGreater(policy[field], 0)

    def test_public_customer_and_provider_examples_interoperate(self):
        from runtime.cell.coordinator.server import LeaseTermsRefusal, _check_terms_policy
        customer = customer_example()
        policy = Policy.from_dict({**load('provider-policy.example.json'), 'accepted_token_classes': ['0x' + '12' * 32]})
        # Manager admission: the channel's challenge window must reach the policy minimum.
        self.assertEqual(customer['challenge_window'], 20)
        self.assertGreaterEqual(customer['challenge_window'], policy.min_challenge_window_blocks)
        # The acceptance window leaves room for the provider's deadline margin and setup timeout.
        self.assertGreater(customer['acceptance_window'],
                           max(policy.deadline_margin_blocks, policy.setup_timeout_blocks))
        self.assertFalse(policy.setup_expired(current_block=0, acceptance_deadline=customer['acceptance_window']))
        # Coordinator T4 check with the customer's transitions and scope and an in-range escrow.
        for escrow in (policy.min_escrow, 1000, policy.max_escrow):
            _check_terms_policy({'prc': {'scope_mask': customer['prc_scope_mask']},
                                 'escrow_amount': hex(escrow), 'max_transitions': hex(customer['max_transitions'])},
                                policy.bounds())
        # The lab policy, by contrast, refuses the public customer's two-transition terms.
        lab = Policy.from_dict(load('provider-policy.lab.example.json'))
        with self.assertRaises(LeaseTermsRefusal) as refused:
            _check_terms_policy({'prc': {'scope_mask': 3}, 'escrow_amount': hex(1000),
                                 'max_transitions': hex(customer['max_transitions'])}, lab.bounds())
        self.assertEqual(refused.exception.reason, 'T4: maximum transitions outside policy')

    def test_install_guide_uses_the_public_policy(self):
        guide = (REPO / 'docs/INSTALL.md').read_text()
        self.assertIn('lab/config/lease_acceptance/provider-policy.example.json', guide)

"""Validly signed malformed-report and binding vectors at the customer's v3 check.

verify_leased_pair is what the customer runs on every dispatched operation
(concordium/py/step1_proof_of_life.py). The scene import guard allows one scene import per
interpreter, so the vectors run in a fresh child process.
"""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCENE = os.environ.get('PRC_SCENE_DIR')
CHILD = 'PRC_LEASED_VECTOR_CHILD'


@unittest.skipUnless(SCENE, 'PRC_SCENE_DIR must identify the separately pinned published scene')
class LeasedVerificationTests(unittest.TestCase):
    def test_vectors_in_a_fresh_interpreter(self):
        result = subprocess.run([sys.executable, '-B', '-m', 'unittest', '-v',
                                 'runtime.prc.test_leased_verification.LeasedVectors'],
                                cwd=ROOT, env=dict(os.environ, **{CHILD: '1'}), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('skipped', result.stderr)


class _LeasedVectors:
    """The cases; a TestCase only in the child process started above."""
    @classmethod
    def setUpClass(cls):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from protocol.prc.lease import (derive_execution_id, derive_operation_id, encode_agreement,
                                        encode_intent, sign)
        from runtime.prc.common import MANIFEST, modules, pinned_scene
        from runtime.prc.lease_policy import build_lease_descriptor, command_template
        pinned_scene(SCENE, MANIFEST)
        cls.protocol, cls.limits, cls.fixture, cls.scene, records, cls.checker_module = modules()
        _, cls.program = cls.scene.read_configuration()
        cls.authority = ec.derive_private_key(72, ec.SECP256R1())
        cls.evidence = ec.derive_private_key(71, ec.SECP256R1())
        der = lambda key: key.public_key().public_bytes(serialization.Encoding.DER,
                                                        serialization.PublicFormat.SubjectPublicKeyInfo)
        cls.descriptor, _ = build_lease_descriptor(cls.protocol, cls.fixture, cls.scene, records,
                                                   der(cls.evidence), der(cls.authority))
        cls.policy = sha256(cls.protocol.encode(cls.descriptor)).digest()
        customer = ec.derive_private_key(1, ec.SECP256R1())
        cls.customer_xy = customer.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]
        cls.job, cls.origin, nonce = b'j' * 32, b'o' * 32, b'n' * 16
        cls.agreement = encode_agreement(job_id=cls.job, customer_xy=cls.customer_xy,
                                         policy_fingerprint=cls.policy, scope_mask=3)
        cls.runtime = b'{"runtime_identity": {"synthetic": true}}'
        cls.binding = dict(cls.descriptor['static_bindings'][0][0], run_id='normal-' + nonce.hex(),
                           runtime_metadata_sha256=sha256(cls.runtime).hexdigest())
        cls.binding_raw = cls.protocol.encode(cls.binding)
        cls.static_sha256 = sha256(cls.descriptor['static_commands'][0]).digest()
        intent = encode_intent(job_id=cls.job, receipt0_hash=cls.origin, customer_xy=cls.customer_xy,
            policy_fingerprint=cls.policy, agreement_hash=sha256(cls.agreement).digest(), receipt_sequence=1,
            operation_id=derive_operation_id(cls.job, cls.origin, 1), run_nonce=nonce, scenario=0,
            operation_index=0, static_command_sha256=cls.static_sha256,
            binding_sha256=sha256(cls.binding_raw).digest(), controller_seq_min=1, controller_seq_max=2,
            max_expiry_ns=100_000_000_000)
        cls.signed_intent = intent + sign(intent, customer)
        cls.execution_id = derive_execution_id(intent)
        cls.command_template = staticmethod(command_template)

    def vector(self, rows=None, signer=None, **command_changes):
        protocol, limits = self.protocol, self.limits
        hello = {'version': 1, 'type': 'HELLO', 'profile': protocol.PROFILE,
                 'robot_id': limits.ROBOT_ID, 'controller_id': limits.CONTROLLER_ID,
                 'config_digest': limits.CONFIG_DIGEST, 'boot_id': b'b' * 32,
                 'challenge': b'c' * 32, 'sequence_floor': 0, 'expires_ns': 100_000_000_000,
                 'evidence_key_id': protocol.key_id(self.evidence.public_key())}
        payload = self.command_template(self.program, 0, hello, self.fixture, self.scene)
        payload['authorization_context_digest'] = sha256(self.binding_raw).digest()
        payload['execution_id'] = self.execution_id
        payload.update(command_changes)
        command = self.fixture.sign_command(payload, signer or self.authority)
        report = {name: payload[name] for name in self.fixture._CONTEXT_FIELDS}
        rows = [] if rows is None else rows
        report.update(version=1, type='EVIDENCE', evidence_key_id=protocol.key_id(self.evidence.public_key()),
                      command_digest=sha256(command).digest(), samples=rows, sample_count=len(rows),
                      expected_sample_count=1 + len(payload['trajectory']) + payload['hold_steps'],
                      terminal_state='ABORTED', partial=True, reason='SENSOR')
        return protocol.encode(hello), command, report

    def check(self, vector, binding_raw=None, evidence_signer=None):
        from runtime.prc.verification import verify_leased_pair
        hello_raw, command, report = vector
        signed_report = self.fixture.sign_command(report, evidence_signer or self.evidence)
        checker = self.checker_module.SceneChecker(self.authority.public_key(), self.evidence.public_key(),
                                                  self.checker_module.load_policy())
        return verify_leased_pair(agreement_raw=self.agreement, signed_intent=self.signed_intent,
            expected_job_id=self.job, expected_origin=self.origin, expected_customer_xy=self.customer_xy,
            expected_policy=self.policy, expected_receipt_sequence=1, expected_binding=self.binding,
            runtime_json=self.runtime, hello_raw=hello_raw, binding_raw=binding_raw or self.binding_raw,
            command_raw=command, report_raw=signed_report, authority_key=self.authority.public_key(),
            evidence_key=self.evidence.public_key(), checker=checker, protocol=self.protocol,
            fixture=self.fixture, scene_checker=self.checker_module, program=self.program,
            expected_static_sha256=self.static_sha256)

    def test_authentic_zero_row_and_final_invalid_partials_remain_inspectable(self):
        for rows in ([], [[0, 0, 0, 0, 0, [0] * 8, [False] + [True] * 7]]):
            with self.subTest(rows=len(rows)):
                result, _, _ = self.check(self.vector(rows=rows))
                self.assertEqual(result['evidence_validation'], 'VALID')
                self.assertEqual(result['motion_verdict'], 'UNKNOWN')

    def test_signed_partial_structure_and_declared_count_are_enforced(self):
        cases = {
            'unknown_reason': lambda report: report.update(reason='UNRECOGNIZED'),
            'wrong_expected_count': lambda report: report.update(expected_sample_count=3),
            'negative_unsigned_scalar': lambda report: report['samples'][0].__setitem__(1, -1),
            'out_of_range_position': lambda report: report['samples'][0][5].__setitem__(0, 2**31),
            'invalid_before_final': lambda report: report['samples'][0][6].__setitem__(0, False),
        }
        for name, alter in cases.items():
            with self.subTest(case=name):
                vector = self.vector(rows=[[i, i, i, i, 0, [0] * 8, [True] * 8] for i in range(2)])
                alter(vector[-1])
                with self.assertRaises(ValueError):
                    self.check(vector)

    def test_substituted_binding_is_rejected(self):
        for changes in ({'schema_version': True, 'operation_index': False}, {'schema_version': 2},
                        {'unexpected': 'field'}, {'operation_index': 1}):
            with self.subTest(changes=changes):
                binding_raw = self.protocol.encode(dict(self.binding, **changes))
                with self.assertRaisesRegex(ValueError, 'Binding differs from independently reconstructed scene'):
                    self.check(self.vector(), binding_raw=binding_raw)

    def test_command_outside_the_intent_is_rejected(self):
        for changes in ({'execution_id': b'x' * 16}, {'authorization_context_digest': b'x' * 32},
                        {'sequence': 3}):
            with self.subTest(changes=list(changes)):
                with self.assertRaisesRegex(ValueError, 'Command freshness or binding differs'):
                    self.check(self.vector(**changes))

    def test_wrong_command_or_evidence_identity_is_rejected(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        other = ec.derive_private_key(73, ec.SECP256R1())
        with self.assertRaises(Exception):
            self.check(self.vector(signer=other))
        with self.assertRaises(Exception):
            self.check(self.vector(), evidence_signer=other)


if SCENE and os.environ.get(CHILD) == '1':
    LeasedVectors = type('LeasedVectors', (_LeasedVectors, unittest.TestCase), {})


if __name__ == '__main__':
    unittest.main()

import json
import unittest
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from protocol.prc.lease import (P256_ORDER, encode_agreement, encode_intent, parse_agreement,
    parse_intent, sign, verify, verify_agreement, verify_intent, verify_scene_binding, verify_receipt0_for_prc,
    derive_operation_id, derive_execution_id)

VECTOR = json.loads((Path(__file__).resolve().parents[2] / 'integration/prc-lease-scope/lease-v1-vectors.json').read_text())

def fields(name):
    return {k: bytes.fromhex(v) if isinstance(v, str) else v for k, v in VECTOR[name]['fields'].items()}

class LeaseContractTest(unittest.TestCase):
    def setUp(self):
        self.a = fields('agreement'); self.i = fields('intent')
        self.araw = bytes.fromhex(VECTOR['agreement']['encoded_hex'])
        self.iraw = bytes.fromhex(VECTOR['intent']['encoded_hex'])
        self.asig = bytes.fromhex(VECTOR['agreement']['signature_hex'])
        self.isig = bytes.fromhex(VECTOR['intent']['signature_hex'])

    def test_signed_public_vectors(self):
        for name, raw, decoded in (('agreement', self.araw, self.a), ('intent', self.iraw, self.i)):
            self.assertEqual(sha256(raw).hexdigest(), VECTOR[name]['sha256'])
            self.assertEqual((parse_agreement if name == 'agreement' else parse_intent)(raw), decoded)
            verify(raw, bytes.fromhex(VECTOR[name]['signature_hex']), self.a['customer_xy'])
        self.assertEqual(encode_agreement(**self.a), self.araw)
        self.assertEqual(encode_intent(**self.i), self.iraw)
        self.assertEqual(derive_operation_id(self.i['job_id'], self.i['receipt0_hash'], self.i['receipt_sequence']), self.i['operation_id'])
        self.assertEqual(derive_execution_id(self.iraw).hex(), VECTOR['intent']['execution_id_hex'])

    def test_scope_is_signed_per_lease(self):
        key = ec.derive_private_key(42, ec.SECP256R1())
        for scope, expected in ((3, True), (1, False)):
            agreement = encode_agreement(**(self.a | {'scope_mask': scope}))
            verify_agreement(agreement, sign(agreement, key), job_id=self.a['job_id'],
                customer_xy=self.a['customer_xy'], policy_fingerprint=self.a['policy_fingerprint'])
            intent = encode_intent(**(self.i | {'agreement_hash': sha256(agreement).digest()}))
            kwargs = dict(job_id=self.i['job_id'], receipt0_hash=self.i['receipt0_hash'],
                customer_xy=self.i['customer_xy'], policy_fingerprint=self.i['policy_fingerprint'], receipt_sequence=2)
            if expected:
                self.assertEqual(verify_intent(intent, sign(intent, key), agreement, **kwargs)['operation_index'], 1)
            else:
                with self.assertRaises(ValueError): verify_intent(intent, sign(intent, key), agreement, **kwargs)

    def test_wrong_session_and_signature_reject(self):
        kw = dict(job_id=self.i['job_id'], receipt0_hash=self.i['receipt0_hash'], customer_xy=self.i['customer_xy'],
                  policy_fingerprint=self.i['policy_fingerprint'], receipt_sequence=2)
        for name, bad in [('job_id', b'\x09'*32), ('receipt0_hash', b'\x09'*32),
                          ('customer_xy', b'\x09'*64), ('policy_fingerprint', b'\x09'*32), ('receipt_sequence', 3)]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                verify_intent(self.iraw, self.isig, self.araw, **(kw | {name: bad}))
        r, s = self.isig[:32], int.from_bytes(self.isig[32:], 'big')
        for bad in (r + (P256_ORDER - s).to_bytes(32, 'big'), self.isig[:-1] + bytes([self.isig[-1] ^ 1])):
            with self.assertRaises(ValueError): verify(self.iraw, bad, self.a['customer_xy'])
        with self.assertRaises(ValueError): verify(self.iraw + b'\0', self.isig, self.a['customer_xy'])

    def test_reject_bad_ranges_and_framing(self):
        boundary = self.i | {'receipt_sequence': 0xfffffffe, 'controller_seq_min': 0x7fffffffffffffff, 'controller_seq_max': 0x7fffffffffffffff}
        boundary['operation_id'] = derive_operation_id(boundary['job_id'], boundary['receipt0_hash'], boundary['receipt_sequence'])
        self.assertEqual(parse_intent(encode_intent(**boundary)), boundary)
        for change in ({'receipt_sequence': 0}, {'receipt_sequence': 2**32}, {'receipt_sequence': 2**32-1}, {'controller_seq_max': 2**63}, {'run_nonce': b'\0'*16},
                       {'operation_id': b'\0'*16}, {'controller_seq_min': 20, 'controller_seq_max': 19},
                       {'max_expiry_ns': 0}, {'scenario': 1, 'operation_index': 1}):
            with self.subTest(change=change), self.assertRaises(ValueError): encode_intent(**(self.i | change))
        for raw in (self.iraw[:-1], self.iraw + b'\0', b'X' + self.iraw[1:]):
            with self.assertRaises(ValueError): parse_intent(raw)

    def test_receipt0_binds_selected_scope_before_cosign(self):
        issuer = ec.derive_private_key(71, ec.SECP256R1())
        from cryptography.hazmat.primitives import serialization
        issuer_xy = issuer.public_key().public_bytes(serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint)[1:]
        raw = bytearray(334)
        raw[:32] = self.a['job_id']
        raw[68:100] = sha256(self.a['job_id'] + self.a['customer_xy']).digest()
        raw[101:133] = sha256(self.araw).digest()
        raw[142:174] = sha256(b'JETSON_MFG_RECEIPT_V2').digest()
        raw[206:270] = sign(bytes(raw[:206]), issuer)
        kw = dict(job_id=self.a['job_id'], customer_xy=self.a['customer_xy'],
                  policy_fingerprint=self.a['policy_fingerprint'], expected_scope_mask=3, receipt_issuer_xy=issuer_xy)
        verify_receipt0_for_prc(bytes(raw), self.araw, self.asig, **kw)
        with self.assertRaises(ValueError):
            verify_receipt0_for_prc(bytes(raw), self.araw, self.asig, **(kw | {'expected_scope_mask': 1}))
        raw[101] ^= 1
        with self.assertRaises(ValueError): verify_receipt0_for_prc(bytes(raw), self.araw, self.asig, **kw)

    def test_runtime_substitution_and_v2_rejected(self):
        # Serialization is supplied by the pinned scene encoder; the function also
        # compares the entire result to the already signed intent digest.
        runtime = b'{"runtime_identity":"fixture"}\n'
        binding = dict(schema_version=3, scenario='normal', run_id='normal-' + self.i['run_nonce'].hex(),
                       operation_index=1, runtime_metadata_sha256=sha256(runtime).hexdigest())
        encoder = lambda b: json.dumps(b, sort_keys=True, separators=(',', ':')).encode()
        intent = self.i | {'binding_sha256': sha256(encoder(binding)).digest()}
        verify_scene_binding(intent, binding, runtime, encoder)
        with self.assertRaises(ValueError): verify_scene_binding(intent, binding, runtime + b' ', encoder)
        with self.assertRaises(ValueError): verify_scene_binding(intent, binding | {'schema_version': 2}, runtime, encoder)
        with self.assertRaises(ValueError): verify_scene_binding(intent, binding | {'operation_index': 0}, runtime, encoder)

if __name__ == '__main__': unittest.main()

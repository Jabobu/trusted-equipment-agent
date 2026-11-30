"""Canonical Stage C lease agreement and pre-HELLO intent.

All values are role-owned protocol material. These functions only encode and
verify authorizations; they do not make a chain-state or motion claim.
"""
from __future__ import annotations

from hashlib import sha256
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

AGREEMENT_DOMAIN = b'PRC-LEASE-AGREEMENT-V1\0'
INTENT_DOMAIN = b'PRC-LEASE-INTENT-V1\0'
P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
SCENARIOS = ('normal', 'missed_grasp', 'obstructed', 'incomplete')
AGREEMENT_SIZE = 152
INTENT_SIZE = 338


def _bytes(value: bytes, size: int, name: str, *, nonzero: bool = True) -> bytes:
    if type(value) is not bytes or len(value) != size or (nonzero and not any(value)):
        raise ValueError(f'{name} must be {size} nonzero bytes')
    return value


def _integer(value: int, size: int, name: str, *, minimum: int = 0) -> bytes:
    if type(value) is not int or not minimum <= value < (1 << (8 * size)):
        raise ValueError(f'{name} is out of range')
    return value.to_bytes(size, 'big')


def encode_agreement(*, job_id: bytes, customer_xy: bytes, policy_fingerprint: bytes,
                     scope_mask: int) -> bytes:
    if type(scope_mask) is not int or scope_mask not in (1, 2, 3):
        raise ValueError('scope_mask must select A and/or B')
    return b''.join((AGREEMENT_DOMAIN, _bytes(job_id, 32, 'job_id'),
                     _bytes(customer_xy, 64, 'customer_xy'),
                     _bytes(policy_fingerprint, 32, 'policy_fingerprint'), bytes([scope_mask])))


def derive_operation_id(job_id: bytes, receipt0_hash: bytes, receipt_sequence: int) -> bytes:
    """Stable unique slot for one lease and advancing receipt sequence."""
    if type(receipt_sequence) is not int or not 0 < receipt_sequence < 0xffffffff:
        raise ValueError('receipt sequence cannot advance safely')
    encoded = (b'PRC-LEASE-OPERATION-ID-V1\0' + _bytes(job_id, 32, 'job_id')
               + _bytes(receipt0_hash, 32, 'receipt0_hash')
               + _integer(receipt_sequence, 4, 'receipt_sequence', minimum=1))
    value = sha256(encoded).digest()[:16]
    if not any(value):
        raise ValueError('invalid zero operation ID')
    return value


def derive_execution_id(intent_body: bytes) -> bytes:
    if type(intent_body) is not bytes or len(intent_body) != INTENT_SIZE:
        raise ValueError('invalid intent body')
    value = sha256(b'PRC-LEASE-EXECUTION-ID-V1\0' + sha256(intent_body).digest()).digest()[:16]
    if not any(value):
        raise ValueError('invalid zero execution ID')
    return value


def encode_intent(*, job_id: bytes, receipt0_hash: bytes, customer_xy: bytes,
                  policy_fingerprint: bytes, agreement_hash: bytes, receipt_sequence: int,
                  operation_id: bytes, run_nonce: bytes, scenario: int, operation_index: int,
                  static_command_sha256: bytes, binding_sha256: bytes,
                  controller_seq_min: int, controller_seq_max: int, max_expiry_ns: int) -> bytes:
    if type(scenario) is not int or not 0 <= scenario < len(SCENARIOS):
        raise ValueError('invalid scenario')
    if type(operation_index) is not int or operation_index not in (0, 1):
        raise ValueError('invalid operation')
    if scenario != 0 and operation_index != 0:
        raise ValueError('fault scenarios contain only operation A')
    if operation_id != derive_operation_id(job_id, receipt0_hash, receipt_sequence):
        raise ValueError('operation ID does not match lease receipt slot')
    low = _integer(controller_seq_min, 8, 'controller_seq_min', minimum=1)
    high = _integer(controller_seq_max, 8, 'controller_seq_max', minimum=1)
    if controller_seq_max > 0x7fffffffffffffff:
        raise ValueError('controller sequence exceeds PRC limit')
    if type(receipt_sequence) is not int or receipt_sequence >= 0xffffffff:
        raise ValueError('receipt sequence cannot advance safely')
    if controller_seq_min > controller_seq_max:
        raise ValueError('invalid controller sequence bounds')
    return b''.join((INTENT_DOMAIN, _bytes(job_id, 32, 'job_id'),
        _bytes(receipt0_hash, 32, 'receipt0_hash'), _bytes(customer_xy, 64, 'customer_xy'),
        _bytes(policy_fingerprint, 32, 'policy_fingerprint'), _bytes(agreement_hash, 32, 'agreement_hash'),
        _integer(receipt_sequence, 4, 'receipt_sequence', minimum=1), _bytes(operation_id, 16, 'operation_id'),
        _bytes(run_nonce, 16, 'run_nonce'), bytes([scenario, operation_index]),
        _bytes(static_command_sha256, 32, 'static_command_sha256'), _bytes(binding_sha256, 32, 'binding_sha256'),
        low, high, _integer(max_expiry_ns, 8, 'max_expiry_ns', minimum=1)))


def parse_agreement(raw: bytes) -> dict:
    if type(raw) is not bytes or len(raw) != AGREEMENT_SIZE or not raw.startswith(AGREEMENT_DOMAIN):
        raise ValueError('invalid agreement framing')
    result = dict(job_id=raw[23:55], customer_xy=raw[55:119], policy_fingerprint=raw[119:151], scope_mask=raw[151])
    if encode_agreement(**result) != raw:
        raise ValueError('invalid agreement')
    return result


def parse_intent(raw: bytes) -> dict:
    if type(raw) is not bytes or len(raw) != INTENT_SIZE or not raw.startswith(INTENT_DOMAIN):
        raise ValueError('invalid intent framing')
    result = dict(job_id=raw[20:52], receipt0_hash=raw[52:84], customer_xy=raw[84:148],
        policy_fingerprint=raw[148:180], agreement_hash=raw[180:212],
        receipt_sequence=int.from_bytes(raw[212:216], 'big'), operation_id=raw[216:232],
        run_nonce=raw[232:248], scenario=raw[248], operation_index=raw[249],
        static_command_sha256=raw[250:282], binding_sha256=raw[282:314],
        controller_seq_min=int.from_bytes(raw[314:322], 'big'),
        controller_seq_max=int.from_bytes(raw[322:330], 'big'), max_expiry_ns=int.from_bytes(raw[330:338], 'big'))
    if encode_intent(**result) != raw:
        raise ValueError('invalid intent')
    return result


def customer_public_key(customer_xy: bytes) -> ec.EllipticCurvePublicKey:
    _bytes(customer_xy, 64, 'customer_xy')
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b'\x04' + customer_xy)


def sign(raw: bytes, private_key: ec.EllipticCurvePrivateKey) -> bytes:
    if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(private_key.curve, ec.SECP256R1):
        raise ValueError('P-256 private key required')
    r, s = utils.decode_dss_signature(private_key.sign(raw, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, 'big') + min(s, P256_ORDER - s).to_bytes(32, 'big')


def verify(raw: bytes, signature: bytes, customer_xy: bytes) -> None:
    _bytes(signature, 64, 'signature')
    r, s = int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:], 'big')
    if not 0 < r < P256_ORDER or not 0 < s <= P256_ORDER // 2:
        raise ValueError('signature is not canonical P-256 low-S')
    try:
        customer_public_key(customer_xy).verify(utils.encode_dss_signature(r, s), raw, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as error:
        raise ValueError('invalid customer signature') from error


def verify_agreement(raw: bytes, signature: bytes, *, job_id: bytes, customer_xy: bytes,
                     policy_fingerprint: bytes) -> dict:
    agreement = parse_agreement(raw)
    if (agreement['job_id'], agreement['customer_xy'], agreement['policy_fingerprint']) != (job_id, customer_xy, policy_fingerprint):
        raise ValueError('agreement does not match protected opening')
    verify(raw, signature, customer_xy)
    return agreement


def verify_intent(raw: bytes, signature: bytes, agreement_raw: bytes, *, job_id: bytes,
                  receipt0_hash: bytes, customer_xy: bytes, policy_fingerprint: bytes,
                  receipt_sequence: int) -> dict:
    agreement = parse_agreement(agreement_raw)
    intent = parse_intent(raw)
    if (agreement['job_id'], agreement['customer_xy'], agreement['policy_fingerprint']) != (job_id, customer_xy, policy_fingerprint):
        raise ValueError('agreement does not match protected session')
    if (intent['job_id'], intent['receipt0_hash'], intent['customer_xy'], intent['policy_fingerprint'],
        intent['agreement_hash'], intent['receipt_sequence']) != (job_id, receipt0_hash, customer_xy,
        policy_fingerprint, sha256(agreement_raw).digest(), receipt_sequence):
        raise ValueError('intent does not match protected session')
    if not agreement['scope_mask'] & (1 << intent['operation_index']):
        raise ValueError('operation outside fixed lease scope')
    verify(raw, signature, customer_xy)
    return intent


def verify_scene_binding(intent: Mapping, binding: Mapping, runtime_json: bytes, canonical_encode) -> bytes:
    """Verify v3 scene fields against a separately authenticated expected binding.

    Caller must first reconstruct the entire expected binding from the measured
    profile/plan, not accept the submitted mapping as policy. runtime_json is
    the exact retained scene runtime file (host provenance, not attestation).
    """
    if type(binding) is not dict or binding.get('schema_version') != 3:
        raise ValueError('leased operations require scene binding v3')
    if type(runtime_json) is not bytes or not runtime_json:
        raise ValueError('missing retained runtime metadata')
    if binding.get('runtime_metadata_sha256') != sha256(runtime_json).hexdigest():
        raise ValueError('runtime metadata digest mismatch')
    scenario = SCENARIOS[intent['scenario']]
    if (binding.get('scenario') != scenario or binding.get('run_id') != scenario + '-' + intent['run_nonce'].hex()
            or binding.get('operation_index') != intent['operation_index']):
        raise ValueError('scene binding does not match intent')
    encoded = canonical_encode(binding)
    if sha256(encoded).digest() != intent['binding_sha256']:
        raise ValueError('scene binding digest mismatch')
    return encoded


def verify_receipt0_for_prc(receipt: bytes, agreement_raw: bytes, agreement_signature: bytes, *,
                            job_id: bytes, customer_xy: bytes, policy_fingerprint: bytes,
                            expected_scope_mask: int, receipt_issuer_xy: bytes) -> None:
    """Customer pre-cosign checks for PRC Receipt0.

    The expected job/customer must come from the verified opening request and
    authorization; the policy and scope must be the customer's independently
    selected terms. Receipt0's issuer key comes from verified attestation.
    This does not replace opening/instance/chain checks.
    """
    agreement = verify_agreement(agreement_raw, agreement_signature, job_id=job_id,
                                 customer_xy=customer_xy, policy_fingerprint=policy_fingerprint)
    if type(expected_scope_mask) is not int or agreement['scope_mask'] != expected_scope_mask:
        raise ValueError('agreement does not match customer-selected lease scope')
    if type(receipt) is not bytes or len(receipt) != 334:
        raise ValueError('invalid ReceiptV2 size')
    if (receipt[:32] != job_id or receipt[32:36] != bytes(4) or receipt[36:68] != bytes(32)
            or receipt[68:100] != sha256(job_id + customer_xy).digest()
            or receipt[100] != 0 or receipt[101:133] != sha256(agreement_raw).digest()
            or receipt[133] != 0 or receipt[142:174] != sha256(b'JETSON_MFG_RECEIPT_V2').digest()
            or receipt[174:206] != bytes(32) or receipt[270:334] != bytes(64)):
        raise ValueError('invalid PRC Receipt0 or agreement binding')
    verify(receipt[:206], receipt[206:270], receipt_issuer_xy)

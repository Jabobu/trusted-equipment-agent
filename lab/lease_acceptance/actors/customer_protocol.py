"""Customer-side protocol helpers run with the workstation's protocol Python.

    python -m lab.lease_acceptance.actors.customer_protocol COMMAND ...

Each command calls the protocol library (``protocol.*``) and writes one output
file with O_EXCL; none sends anything. Private inputs (the customer private
state) are read in place and never copied.

sign-agreement   the customer's signature on the fixed PRC lease agreement
export-terms     the six public PRC terms the cell needs for its open proof
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

BN254 = int('30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001', 16)
TERMS_FIELDS = {'schema_version', 'signed_agreement_hex', 'policy_fingerprint_hex', 'scope_mask',
                'original_rules_cid', 'rules_cid'}


def _private(path: str) -> dict:
    p = Path(path)
    st = p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
        raise SystemExit(f'{p} must be an owner-only regular file')
    return json.loads(p.read_bytes())


def _write_new(path: str, data: bytes) -> str:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    return hashlib.sha256(data).hexdigest()


def sign_agreement(a) -> dict:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from protocol.opening.atomic_protocol import parse_opening_request_v1
    from protocol.prc.lease import encode_agreement, sign

    state = _private(a.private_state)
    if state.get('opening_request_status') != 'OUTSTANDING':
        raise SystemExit('the opening request is not outstanding')
    request = parse_opening_request_v1(bytes.fromhex(state['opening_request_hex']))
    key = ec.derive_private_key(int(state['client_authorization_private_key'], 16), ec.SECP256R1())
    xy = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]
    if xy != request.client_authorization_public_key:
        raise SystemExit('customer authorization key does not match the opening request')
    body = encode_agreement(job_id=request.deal_id, customer_xy=xy,
                            policy_fingerprint=bytes.fromhex(a.policy_fingerprint), scope_mask=a.scope_mask)
    data = body + sign(body, key)
    if len(data) != 216:
        raise SystemExit('agreement framing mismatch')
    return {'signed_agreement_sha256': _write_new(a.out, data), 'deal_id': request.deal_id.hex()}


def export_terms(a) -> dict:
    from protocol.opening.atomic_protocol import parse_opening_request_v1
    from protocol.prc.lease import verify, verify_agreement

    state = _private(a.private_state)
    terms = state.get('prc_lease')
    if state.get('opening_request_status') != 'AUTHORIZED' or not isinstance(terms, dict) or set(terms) != TERMS_FIELDS:
        raise SystemExit('customer state is not authorized with PRC terms')
    if (terms['schema_version'] != 'prc_lease_terms_v1' or terms['scope_mask'] != a.scope_mask
            or terms['policy_fingerprint_hex'] != a.policy_fingerprint or int(terms['original_rules_cid'], 16) != a.rules_cid):
        raise SystemExit('terms differ from the requested scope, policy or rules')
    signed = Path(a.agreement).read_bytes()
    request = parse_opening_request_v1(bytes.fromhex(state['opening_request_hex']))
    if len(signed) != 216 or signed.hex() != terms['signed_agreement_hex']:
        raise SystemExit('signed agreement mismatch')
    verify_agreement(signed[:152], signed[152:], job_id=request.deal_id,
                     customer_xy=request.client_authorization_public_key,
                     policy_fingerprint=bytes.fromhex(terms['policy_fingerprint_hex']))
    if signed[151] != a.scope_mask:
        raise SystemExit('agreement scope mismatch')
    original = int(terms['original_rules_cid'], 16).to_bytes(32, 'big')
    derived = int.from_bytes(hashlib.sha256(b'PRC-LEASE-RULES-V1\0' + original + hashlib.sha256(signed[:152]).digest())
                             .digest(), 'big') % BN254
    manifest = json.loads(Path(a.authorized_manifest).read_bytes())
    auth = json.loads(Path(a.authorization).read_bytes())
    if (int(terms['rules_cid'], 16) != derived or int(manifest['deal_terms']['rules_cid'], 16) != derived
            or manifest.get('execution_profile') != 'prc_lease_v1' or auth.get('execution_profile') != 'prc_lease_v1'
            or int(auth['deal_id'], 16) != int.from_bytes(request.deal_id, 'big')
            or int(auth['deal_terms_commitment'], 16) != int(manifest['deal_terms']['deal_terms_commitment'], 16)):
        raise SystemExit('the authorized opening does not bind the derived PRC rules')
    commitment = int(auth['deal_terms_commitment'], 16).to_bytes(32, 'big')
    verify(b'PRC-LEASE-PROFILE-V1\0' + request.deal_id + commitment,
           bytes.fromhex(auth['execution_profile_signature']), request.client_authorization_public_key)
    encoded = (json.dumps(terms, sort_keys=True, indent=2) + '\n').encode()
    return {'prc_terms_sha256': _write_new(a.out, encoded), 'rules_cid': terms['rules_cid']}


def opening_request(a) -> dict:
    from protocol.setup.messages import make_unsigned_message, sign_message
    from protocol.setup.signing import private_key_to_public_key_hex
    from runtime.client.customer.common import _private_key_hex

    request = json.loads(Path(a.request).read_text())
    encoded = request['opening_request_hex']
    key = _private_key_hex(a.comms_private_key)
    unsigned = make_unsigned_message(
        'OpeningRequest', run_id=a.run_id, deal_id=a.deal_id.lower().removeprefix('0x'),
        sender_pubkey=private_key_to_public_key_hex(key), opening_request_hex=encoded,
        opening_request_hash=hashlib.sha256(bytes.fromhex(encoded)).hexdigest())
    signed = sign_message(unsigned, key)
    return {'message_sha256': _write_new(a.out, (json.dumps(signed, sort_keys=True, separators=(',', ':')) + '\n').encode())}


def verify_message(a) -> dict:
    from protocol.setup.messages import verify_signed_message
    message = json.loads(Path(a.message).read_text())
    digest = verify_signed_message(message, expected_run_id=a.run_id,
        expected_deal_id=a.deal_id.lower().removeprefix('0x'), expected_message_type=a.message_type,
        expected_sender_pubkey=a.sender_pubkey)
    return {'message_sha256': digest}


def package_withdrawal(a) -> dict:
    """Persist a customer-signed withdrawal; retries retain the same bytes.

    Withdrawal only ends provider admission. A funded, unopened channel can
    be cancelled before its acceptance deadline or refunded after it. After
    OPEN, only close and settlement apply.
    """
    from protocol.setup.messages import make_unsigned_message, message_hash_hex, sign_message, verify_signed_message
    from protocol.setup.signing import private_key_to_public_key_hex
    from runtime.client.customer.common import _private_key_hex

    package = json.loads(Path(a.opening_package).read_text())
    verify_signed_message(package, expected_message_type='OpeningPackage',
                          expected_sender_pubkey=a.cell_pubkey)
    state = _private(a.private_state)
    if (state['run_id'] != package['run_id'] or
            state['deal_id'].lower().removeprefix('0x') != package['deal_id'] or
            state['opening_request_hex'] != package['opening_request_hex'] or
            state['opening_request_hash'] != package['opening_request_hash']):
        raise ValueError('customer state does not match the opening package')
    key = _private_key_hex(a.comms_private_key)
    unsigned = make_unsigned_message(
        'PackageWithdrawal', run_id=package['run_id'], deal_id=package['deal_id'],
        sender_pubkey=private_key_to_public_key_hex(key),
        opening_package_hash=message_hash_hex(package),
        opening_request_hash=package['opening_request_hash'], cell_comms_pubkey=a.cell_pubkey)
    out = Path(a.out)
    if out.exists():
        retained = json.loads(out.read_text())
        verify_signed_message(retained, expected_message_type='PackageWithdrawal',
                              expected_sender_pubkey=unsigned['sender_pubkey'])
        if any(retained[k] != v for k, v in unsigned.items() if k != 'generated_at'):
            raise ValueError('retained withdrawal does not match the opening package and customer')
        return {'message_sha256': hashlib.sha256(out.read_bytes()).hexdigest()}
    signed = sign_message(unsigned, key)
    return {'message_sha256': _write_new(a.out, (json.dumps(signed, sort_keys=True, separators=(',', ':')) + '\n').encode())}


def validate_withdrawal_result(package, result, *, client_pubkey):
    """Accept the provider's deciding request hash, including an earlier request."""
    from protocol.setup.messages import message_hash_hex, verify_signed_message

    verify_signed_message(package, expected_message_type='OpeningPackage')
    verify_signed_message(result, expected_message_type='PackageWithdrawalResult',
                          expected_sender_pubkey=package['sender_pubkey'],
                          expected_run_id=package['run_id'], expected_deal_id=package['deal_id'])
    expected = {'opening_package_hash': message_hash_hex(package),
                'opening_request_hash': package['opening_request_hash'],
                'client_comms_pubkey': client_pubkey}
    if any(result[k] != v for k, v in expected.items()):
        raise ValueError('withdrawal result does not match the package and customer')
    return result['withdrawal_hash']


def verify_withdrawal_result(a) -> dict:
    package = json.loads(Path(a.opening_package).read_text())
    result = json.loads(Path(a.result).read_text())
    deciding = validate_withdrawal_result(package, result, client_pubkey=a.client_pubkey)
    return {'withdrawal_hash': deciding, 'withdrawal_outcome': result['outcome']}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog='customer_protocol')
    sub = ap.add_subparsers(dest='command', required=True)
    s = sub.add_parser('sign-agreement')
    s.add_argument('--private-state', required=True)
    s.add_argument('--policy-fingerprint', required=True)
    s.add_argument('--scope-mask', type=int, required=True)
    s.add_argument('--out', required=True)
    e = sub.add_parser('export-terms')
    e.add_argument('--private-state', required=True)
    e.add_argument('--agreement', required=True)
    e.add_argument('--authorized-manifest', required=True)
    e.add_argument('--authorization', required=True)
    e.add_argument('--policy-fingerprint', required=True)
    e.add_argument('--scope-mask', type=int, required=True)
    e.add_argument('--rules-cid', type=int, required=True)
    e.add_argument('--out', required=True)
    o = sub.add_parser('opening-request')
    for name in ('--request', '--run-id', '--deal-id', '--comms-private-key', '--out'):
        o.add_argument(name, required=True)
    v = sub.add_parser('verify-message')
    for name in ('--message', '--run-id', '--deal-id', '--message-type', '--sender-pubkey'):
        v.add_argument(name, required=True)
    w = sub.add_parser('package-withdrawal')
    for name in ('--opening-package', '--private-state', '--comms-private-key', '--cell-pubkey', '--out'):
        w.add_argument(name, required=True)
    r = sub.add_parser('verify-withdrawal-result')
    for name in ('--opening-package', '--result', '--client-pubkey'):
        r.add_argument(name, required=True)
    a = ap.parse_args(argv)
    result = {'sign-agreement': sign_agreement, 'export-terms': export_terms,
              'opening-request': opening_request, 'verify-message': verify_message,
              'package-withdrawal': package_withdrawal, 'verify-withdrawal-result': verify_withdrawal_result}[a.command](a)
    print(json.dumps({'ok': True, **result}))
    return 0


if __name__ == '__main__':
    sys.exit(main())

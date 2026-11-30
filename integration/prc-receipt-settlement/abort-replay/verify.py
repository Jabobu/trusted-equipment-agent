"""Offline verification of the separate synthetic-key PRC abort replay."""
import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from ecdsa.util import sigdecode_string

from protocol.prc import lease
from protocol.abort.pending_abort import Q9AbortPendingAckV1, Q9AbortPendingAuthorizationV1
from protocol.receipts.client_protocol import (ReceiptV2, pubkey_from_raw, receipt_v2_full_hash,
    verify_client_cosig_v2, verify_jetson_sig_v2)
from runtime.prc.common import modules, pinned_scene

HERE = Path(__file__).resolve().parent
digest = lambda value: hashlib.sha256(value).digest()
capture = json.loads((HERE / 'capture.json').read_text())
opening = json.loads((HERE / 'opening.json').read_text())
client = bytes.fromhex(capture['client_pubkey_x'] + capture['client_pubkey_y'])
issuer = bytes.fromhex(capture['jetson_pubkey_x'] + capture['jetson_pubkey_y'])
r0, a = (ReceiptV2.from_hex(item['receipt_hex']) for item in capture['receipts'])
pending = ReceiptV2.from_hex((HERE / 'b-receipt.bin').read_bytes().hex())
events = [json.loads(line) for line in (HERE / 'provider-receipts.jsonl').read_text().splitlines()]
event = next(item for item in events if item['event'] == 'prc_abort_pending_close')
terminal = ReceiptV2.from_hex(event['receipt'])
ack = Q9AbortPendingAckV1.from_bytes(bytes.fromhex(event['q9_abort_ack_v1']))
auth = Q9AbortPendingAuthorizationV1.from_bytes((HERE / 'abort-authorization.bin').read_bytes())
assert all(verify_jetson_sig_v2(receipt, issuer) for receipt in (r0, a, pending, terminal))
assert verify_client_cosig_v2(r0, client) and verify_client_cosig_v2(a, client)
assert pubkey_from_raw(client).verify_digest(auth.client_signature, auth.prehash(), sigdecode=sigdecode_string)
assert pubkey_from_raw(issuer).verify_digest(ack.ta_signature, ack.prehash(), sigdecode=sigdecode_string)
assert r0.sequence == 0 and a.sequence == 1 and pending.sequence == terminal.sequence == 2
assert a.prev_hash == receipt_v2_full_hash(r0) and pending.prev_hash == terminal.prev_hash == receipt_v2_full_hash(a)
assert a.origin_hash == pending.origin_hash == terminal.origin_hash == receipt_v2_full_hash(r0)
assert pending.client_cosig == terminal.client_cosig == bytes(64)
assert pending.accepted and not pending.post_fk_ok and terminal.accepted and not terminal.post_fk_ok
assert terminal.command_digest == terminal.sensor_digest == bytes(32)
assert auth.job_id == pending.job_id == terminal.job_id == r0.job_id
assert auth.origin_hash == pending.origin_hash and auth.pending_sequence == pending.sequence
assert auth.previous_confirmed_receipt_hash == pending.prev_hash
assert auth.pending_receipt_hash == receipt_v2_full_hash(pending)
assert auth.client_auth_pubkey_hash == digest(client)
assert ack.job_id == auth.job_id and ack.origin_hash == auth.origin_hash and ack.abandoned_sequence == auth.pending_sequence
assert ack.reason_code == auth.reason_code and ack.pending_receipt_hash == auth.pending_receipt_hash
assert ack.previous_confirmed_receipt_hash == pending.prev_hash and ack.abort_authorization_hash == auth.hash()
assert ack.terminal_receipt_hash == receipt_v2_full_hash(terminal) and ack.verifier_diagnostic_hash == auth.verifier_diagnostic_hash
command, report = (HERE / 'b-command.bin').read_bytes(), (HERE / 'b-report.bin').read_bytes()
assert pending.command_digest == auth.pending_command_digest == digest(command)
assert pending.sensor_digest == auth.pending_sensor_digest == digest(report)
agreement = bytes.fromhex(opening['agreement_hex']); signature = bytes.fromhex(opening['agreement_signature_hex'])
policy = bytes.fromhex(opening['policy_fingerprint']); job = bytes.fromhex(opening['job_id'])
lease.verify_agreement(agreement, signature, job_id=job, customer_xy=client, policy_fingerprint=policy)
signed_intent = (HERE / 'b-intent.bin').read_bytes()
intent = lease.verify_intent(signed_intent[:338], signed_intent[338:], agreement, job_id=job,
    receipt0_hash=receipt_v2_full_hash(r0), customer_xy=client, policy_fingerprint=policy, receipt_sequence=2)
pinned_scene(os.environ['PRC_SCENE_DIR'])
protocol, _, fixture, _, _, _ = modules()
binding_raw = (HERE / 'b-binding.bin').read_bytes()
binding = protocol.strict_decode(binding_raw, 4096)
assert lease.verify_scene_binding(intent, binding, (HERE / 'runtime.json').read_bytes(), protocol.encode) == binding_raw
command_value = protocol.verify_sign1(command, ec.derive_private_key(72, ec.SECP256R1()).public_key())
evidence = fixture.authenticated_evidence(report, ec.derive_private_key(71, ec.SECP256R1()).public_key())
hello = protocol.strict_decode((HERE / 'b-hello.bin').read_bytes(), 4096)
assert command_value['execution_id'] == lease.derive_execution_id(signed_intent[:338])
assert command_value['authorization_context_digest'] == digest(binding_raw)
assert command_value['boot_id'] == hello['boot_id'] and command_value['challenge'] == hello['challenge']
assert command_value['sequence'] == hello['sequence_floor'] + 1
assert evidence['command_digest'] == digest(command)
print('PASS separate synthetic-key replay: customer authorization, pending B receipt, original signed command/report, terminal and issuer ACK join')

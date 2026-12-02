"""Export and independently check Concordium execution reports with the V1 implementation."""
import argparse
import hashlib
import json
import re
import secrets
import struct
import sys
from pathlib import Path

# Import the standing implementation without writing cache files into V1.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from protocol.receipts import client_protocol as cp
from protocol.receipts import platform_attestation as pa


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(path):
    return json.loads(Path(path).read_text()) if path else {}


def verify(bundle):
    require(bundle["source"] in ("jetson_optee_live", "synthetic_v1_fixture"), "unknown source")
    raws = bundle["receipts"]
    require(isinstance(raws, list) and 0 < len(raws) <= 1024 - ("terminal_receipt" in bundle), "invalid receipt count")
    for raw in raws + ([bundle["terminal_receipt"]] if "terminal_receipt" in bundle else []):
        require(isinstance(raw, str) and re.fullmatch(r"[a-f0-9]{668}", raw), "invalid public receipt")
    att = pa.PlatformAttestationEvidence.from_hex(bundle["platform_attestation_evidence_hex"])
    require(att.purpose == pa.PURPOSE_OPENING, "expected opening attestation")
    receipts = [cp.ReceiptV2.from_hex(raw) for raw in bundle["receipts"]]
    require(receipts and receipts[0].job_id.hex() == bundle["lease_id"].lower(), "lease ID mismatch or empty report")
    require(all(r.to_bytes() == bytes.fromhex(raw) for r, raw in zip(receipts, bundle["receipts"])),
            "noncanonical receipt bytes")
    errors = cp.verify_chain_v2(receipts, att.receipt_public_key)
    require(not errors, ", ".join(errors))
    key = bytes.fromhex(bundle["client_pubkey"])
    require(all(cp.verify_client_cosig_v2(r, key) for r in receipts), "invalid customer co-signature")
    first, last = receipts[0], receipts[-1]
    require(first.command_digest == cp.sha256(first.job_id + key) and first.policy_verdict == 0
            and any(first.sensor_digest) and not first.post_fk_ok, "invalid receipt-0 opening")
    if "prc_agreement" in bundle:
        agreement = bytes.fromhex(bundle["prc_agreement"])
        require(len(agreement) == 216 and first.sensor_digest == cp.sha256(agreement[:152]), "PRC agreement mismatch")
    if "terminal_receipt" in bundle:
        end = cp.ReceiptV2.from_hex(bundle["terminal_receipt"])
        require(end.to_hex() == bundle["terminal_receipt"] and end.sequence == last.sequence + 1
                and end.job_id == last.job_id and end.prev_hash == cp.receipt_v2_full_hash(last)
                and end.origin_hash == cp.receipt_v2_full_hash(first) and not any(end.command_digest)
                and not any(end.client_cosig) and not any(end.sensor_digest) and end.policy_verdict == 0
                and not end.post_fk_ok and cp.verify_jetson_sig_v2(end, att.receipt_public_key), "invalid terminal receipt")
        last = end
    return {"valid": True, "leaseId": receipts[0].job_id.hex(), "receiptCount": len(receipts),
            "latestSequence": last.sequence, "latestReceiptHash": cp.receipt_v2_full_hash(last).hex(),
            "attestationHash": att.evidence_hash.hex(), "taUuid": att.ta_uuid.hex(), "claimed_source": bundle["source"],
            "verification_level": "self_consistent_only", "errors": []}


def fixture(lease, scope):
    job = bytes.fromhex(lease) if lease else secrets.token_bytes(32)
    require(len(job) == 32, "expected 32-byte job")
    ta, ta_pub = cp.generate_keypair()
    att, att_pub = cp.generate_keypair()
    customer, customer_pub = cp.generate_keypair()
    xy = att_pub.to_string()
    transcript = (pa.TRANSCRIPT_DOMAIN + struct.pack(">HIBH", 1, pa.TRANSCRIPT_SIZE, pa.PURPOSE_OPENING, 0)
                  + secrets.token_bytes(64) + pa.compute_attestation_key_id(xy) + ta_pub.to_string()
                  + pa.LEASE_EXECUTION_TA_UUID + secrets.token_bytes(96))
    signature = cp.normalize_low_s(att.sign_digest(cp.sha256(transcript)))
    evidence = transcript + struct.pack(">HH", pa.ALGORITHM_P256_SHA256, 64) + xy + struct.pack(">H", 64) + signature
    prev = bytes(32)
    receipts = []
    for seq in range(2):
        command = cp.sha256(job + customer_pub.to_string()) if seq == 0 else cp.sha256(bytes([scope, seq]))
        r = cp.ReceiptV2(job, seq, prev, command, 0, secrets.token_bytes(32),
                         bool(seq), seq + 1, prev, bytes(64), bytes(64))
        r.jetson_sig = cp.normalize_low_s(ta.sign_digest(cp.receipt_v2_signable_hash(r)))
        r.client_cosig = cp.cosign_receipt_v2(r, customer)
        prev = cp.receipt_v2_full_hash(r)
        receipts.append(r.to_hex())
    return {"source": "synthetic_v1_fixture", "lease_id": job.hex(), "scope_mask": scope,
            "platform_attestation_evidence_hex": evidence.hex(), "client_pubkey": customer_pub.to_string().hex(),
            "receipts": receipts}


def export(args):
    path = Path(args.jsonl)
    lease = path.stem.lower()
    keys = load(args.keys)
    opening = load(args.opening)
    evidence = opening.get("platform_attestation_evidence_hex") or keys.get("platform_attestation_evidence_hex")
    client = keys.get("client_pubkey")
    receipts = {}
    terminal = None
    agreement = opening.get("prc_signed_agreement") or opening.get("prc_agreement")
    if args.agreement:
        supplied = Path(args.agreement).read_bytes().hex()
        require(agreement is None or bytes.fromhex(agreement).hex() == supplied, "conflicting opening agreement")
        agreement = supplied
    with path.open() as log:
        for line in log:
            if not line.strip():
                continue
            event = json.loads(line)
            require(event["job_id"].lower() == lease, "JSONL job ID differs from filename")
            if event.get("client_pubkey"):
                require(client in (None, event["client_pubkey"]), "conflicting customer public keys")
                client = event["client_pubkey"]
            if event.get("platform_attestation_evidence_hex"):
                candidate = event["platform_attestation_evidence_hex"]
                require(evidence in (None, candidate), "conflicting attestations")
                evidence = candidate
            supplied = event.get("prc_signed_agreement")
            if supplied is not None:
                require(agreement in (None, supplied), "conflicting agreement")
                agreement = supplied
            if "receipt" not in event:
                continue
            raw = bytes.fromhex(event["receipt"])
            r = cp.ReceiptV2.from_bytes(raw)
            require(raw == r.to_bytes() and r.job_id.hex() == lease, "invalid receipt for job")
            name = event.get("event")
            if name in ("close_job", "prc_abort_pending_close"):
                require(terminal in (None, raw), "conflicting terminal receipts")
                terminal = raw
            elif name in ("confirm_state", "prc_receipt_confirmed") or any(r.client_cosig):
                require(any(r.client_cosig) and receipts.get(r.sequence, raw) == raw, "conflicting confirmation")
                receipts[r.sequence] = raw
                require(len(receipts) <= 1024, "too many receipts")
    if agreement is not None:
        signed = bytes.fromhex(agreement)
        require(len(signed) == 216 and 0 in receipts and cp.ReceiptV2.from_bytes(receipts[0]).sensor_digest
                == cp.sha256(signed[:152]), "opening agreement mismatch")
    require(evidence and client, "opening attestation and customer public key required")
    if opening.get("platform_evidence_hash"):
        require(hashlib.sha256(bytes.fromhex(evidence)).hexdigest() == opening["platform_evidence_hash"],
                "opening evidence hash mismatch")
    return {"source": "jetson_optee_live", "lease_id": lease, "client_pubkey": client,
            **({"terminal_receipt": terminal.hex()} if terminal is not None else {}),
            "platform_attestation_evidence_hex": evidence, "receipts": [receipts[k].hex() for k in sorted(receipts)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    exp = sub.add_parser("export")
    exp.add_argument("jsonl")
    exp.add_argument("--opening")
    exp.add_argument("--keys")
    exp.add_argument("--agreement", help="buyer-supplied 216-byte signed PRC agreement")
    gen = sub.add_parser("generate-fixture")
    gen.add_argument("--lease-id")
    gen.add_argument("--scope-mask", type=int, choices=[1, 2, 3], default=3)
    ver = sub.add_parser("verify")
    ver.add_argument("bundle")
    for p in (exp, gen):
        p.add_argument("--out")
    args = parser.parse_args()
    if args.command == "verify":
        result = verify(load(args.bundle))
    else:
        result = export(args) if args.command == "export" else fixture(args.lease_id, args.scope_mask)
        verify(result)
    data = json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n"
    if getattr(args, "out", None):
        Path(args.out).write_text(data)
    else:
        sys.stdout.write(data)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, TypeError, KeyError) as exc:
        # JSON decoding can include input snippets. Keep supplied evidence and key files private.
        sys.exit(f"Invalid input or evidence ({type(exc).__name__})")


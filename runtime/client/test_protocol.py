#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""
Tests for client-side protocol: receipt parsing, signing, verification,
and chain integrity.
"""

from __future__ import annotations

import hashlib
import unittest

from ecdsa import NIST256p, SigningKey
from ecdsa.util import sigencode_string, sigdecode_string

from protocol.receipts.client_protocol import (
    HASH_SIZE,
    RECEIPT_SIZE,
    RECEIPT_V2_DOMAIN,
    RECEIPT_V2_SIGNABLE_SIZE,
    RECEIPT_V2_SIZE,
    SIG_SIZE,
    SIGNABLE_SIZE,
    VERDICT_ACCEPT,
    VERDICT_ERROR_OUT_OF_MEMORY,
    VERDICT_REJECT_FK,
    OFF_V2_CLIENT_COSIG,
    OFF_V2_JETSON_SIG,
    OFF_V2_ORIGIN_HASH,
    OFF_V2_RECEIPT_DOMAIN,
    Receipt,
    ReceiptV2,
    bytes32_to_field,
    cosign_receipt,
    cosign_receipt_v2,
    field32,
    generate_keypair,
    pubkey_to_raw,
    normalize_low_s,
    receipt_full_hash,
    receipt_signable_hash,
    receipt_v2_full_hash,
    receipt_v2_open_chain_anchor_field,
    receipt_v2_signable_hash,
    sha256,
    verify_chain,
    verify_client_cosig,
    verify_client_cosig_v2,
    verify_jetson_sig,
    verify_jetson_sig_v2,
)


def _make_keypair():
    sk = SigningKey.generate(curve=NIST256p)
    vk = sk.get_verifying_key()
    return sk, vk


def _sign_receipt_as_jetson(receipt: Receipt, jetson_sk: SigningKey) -> None:
    """Mimic what the TA does: sign SHA-256(signable portion)."""
    digest = receipt_signable_hash(receipt)
    receipt.jetson_sig = jetson_sk.sign_digest(digest, sigencode=sigencode_string)


def _sign_receipt_v2_as_jetson(receipt: ReceiptV2, jetson_sk: SigningKey) -> None:
    digest = receipt_v2_signable_hash(receipt)
    receipt.jetson_sig = normalize_low_s(
        jetson_sk.sign_digest(digest, sigencode=sigencode_string)
    )


def _make_receipt(
    jetson_sk: SigningKey,
    sequence: int = 0,
    prev_hash: bytes = b"\x00" * HASH_SIZE,
    job_id: bytes = b"\xab" * 32,
    verdict: int = VERDICT_ACCEPT,
) -> Receipt:
    r = Receipt(
        job_id=job_id,
        sequence=sequence,
        prev_hash=prev_hash,
        command_digest=b"\xcc" * HASH_SIZE,
        policy_verdict=verdict,
        sensor_digest=b"\xdd" * HASH_SIZE,
        post_fk_ok=True,
        timestamp_ms=1234,
        jetson_sig=b"\x00" * SIG_SIZE,
        client_cosig=b"\x00" * SIG_SIZE,
    )
    _sign_receipt_as_jetson(r, jetson_sk)
    return r


def _make_receipt_v2(
    jetson_sk: SigningKey,
    sequence: int = 0,
    prev_hash: bytes = b"\x00" * HASH_SIZE,
    origin_hash: bytes = b"\x00" * HASH_SIZE,
    job_id: bytes = b"\xab" * 32,
    verdict: int = VERDICT_ACCEPT,
) -> ReceiptV2:
    r = ReceiptV2(
        job_id=job_id,
        sequence=sequence,
        prev_hash=prev_hash,
        command_digest=b"\xcc" * HASH_SIZE,
        policy_verdict=verdict,
        sensor_digest=b"\xdd" * HASH_SIZE,
        post_fk_ok=True,
        timestamp_ms=1234,
        origin_hash=origin_hash,
        jetson_sig=b"\x00" * SIG_SIZE,
        client_cosig=b"\x00" * SIG_SIZE,
    )
    _sign_receipt_v2_as_jetson(r, jetson_sk)
    return r


class TestReceiptSerialize(unittest.TestCase):
    def test_round_trip(self) -> None:
        jetson_sk, _ = _make_keypair()
        r = _make_receipt(jetson_sk)
        wire = r.to_bytes()
        self.assertEqual(len(wire), RECEIPT_SIZE)
        r2 = Receipt.from_bytes(wire)
        self.assertEqual(r.job_id, r2.job_id)
        self.assertEqual(r.sequence, r2.sequence)
        self.assertEqual(r.prev_hash, r2.prev_hash)
        self.assertEqual(r.command_digest, r2.command_digest)
        self.assertEqual(r.policy_verdict, r2.policy_verdict)
        self.assertEqual(r.sensor_digest, r2.sensor_digest)
        self.assertEqual(r.post_fk_ok, r2.post_fk_ok)
        self.assertEqual(r.timestamp_ms, r2.timestamp_ms)
        self.assertEqual(r.jetson_sig, r2.jetson_sig)
        self.assertEqual(r.client_cosig, r2.client_cosig)

    def test_hex_round_trip(self) -> None:
        jetson_sk, _ = _make_keypair()
        r = _make_receipt(jetson_sk)
        hex_str = r.to_hex()
        self.assertEqual(len(hex_str), RECEIPT_SIZE * 2)
        r2 = Receipt.from_hex(hex_str)
        self.assertEqual(r.to_bytes(), r2.to_bytes())


class TestReceiptV2Serialize(unittest.TestCase):
    def test_round_trip_and_offsets(self) -> None:
        jetson_sk, _ = _make_keypair()
        r = _make_receipt_v2(jetson_sk, origin_hash=b"\x11" * HASH_SIZE)
        wire = r.to_bytes()

        self.assertEqual(len(wire), RECEIPT_V2_SIZE)
        self.assertEqual(wire[OFF_V2_RECEIPT_DOMAIN:OFF_V2_ORIGIN_HASH], RECEIPT_V2_DOMAIN)
        self.assertEqual(wire[OFF_V2_ORIGIN_HASH:OFF_V2_JETSON_SIG], b"\x11" * HASH_SIZE)
        self.assertEqual(wire[OFF_V2_JETSON_SIG:OFF_V2_CLIENT_COSIG], r.jetson_sig)
        self.assertEqual(wire[OFF_V2_CLIENT_COSIG:RECEIPT_V2_SIZE], b"\x00" * SIG_SIZE)

        r2 = ReceiptV2.from_bytes(wire)
        self.assertEqual(r.to_bytes(), r2.to_bytes())

    def test_rejects_v1_length_and_wrong_domain(self) -> None:
        jetson_sk, _ = _make_keypair()
        r_v1 = _make_receipt(jetson_sk)
        with self.assertRaisesRegex(ValueError, "334 bytes"):
            ReceiptV2.from_bytes(r_v1.to_bytes())

        r_v2 = _make_receipt_v2(jetson_sk)
        wire = bytearray(r_v2.to_bytes())
        wire[OFF_V2_RECEIPT_DOMAIN] ^= 0x01
        with self.assertRaisesRegex(ValueError, "domain mismatch"):
            ReceiptV2.from_bytes(bytes(wire))

    def test_out_of_memory_verdict_is_distinct_and_nonaccepted(self) -> None:
        jetson_sk, _ = _make_keypair()
        receipt = _make_receipt_v2(jetson_sk, verdict=VERDICT_ERROR_OUT_OF_MEMORY)

        self.assertEqual(receipt.verdict_name, "ERROR_OUT_OF_MEMORY")
        self.assertFalse(receipt.accepted)

    def test_signatures_and_cosign_preimage(self) -> None:
        jetson_sk, jetson_vk = _make_keypair()
        client_sk, client_vk = _make_keypair()

        r = _make_receipt_v2(jetson_sk)
        self.assertTrue(verify_jetson_sig_v2(r, pubkey_to_raw(jetson_vk)))
        self.assertEqual(len(r.to_bytes()[:RECEIPT_V2_SIGNABLE_SIZE]), 206)

        r.client_cosig = cosign_receipt_v2(r, client_sk)
        self.assertTrue(verify_client_cosig_v2(r, pubkey_to_raw(client_vk)))

        tampered = ReceiptV2.from_bytes(r.to_bytes())
        tampered.origin_hash = b"\x01" * HASH_SIZE
        self.assertFalse(verify_jetson_sig_v2(tampered, pubkey_to_raw(jetson_vk)))
        self.assertFalse(verify_client_cosig_v2(tampered, pubkey_to_raw(client_vk)))

    def test_v2_rejects_high_s_signatures(self) -> None:
        jetson_sk, jetson_vk = _make_keypair()
        client_sk, client_vk = _make_keypair()

        r = _make_receipt_v2(jetson_sk)
        r.client_cosig = cosign_receipt_v2(r, client_sk)

        high_s_jetson = ReceiptV2.from_bytes(r.to_bytes())
        jetson_r = high_s_jetson.jetson_sig[:32]
        jetson_s = int.from_bytes(high_s_jetson.jetson_sig[32:], "big")
        high_s_jetson.jetson_sig = (
            jetson_r + (NIST256p.order - jetson_s).to_bytes(32, "big")
        )
        self.assertFalse(
            verify_jetson_sig_v2(high_s_jetson, pubkey_to_raw(jetson_vk))
        )

        high_s_client = ReceiptV2.from_bytes(r.to_bytes())
        client_r = high_s_client.client_cosig[:32]
        client_s = int.from_bytes(high_s_client.client_cosig[32:], "big")
        high_s_client.client_cosig = (
            client_r + (NIST256p.order - client_s).to_bytes(32, "big")
        )
        self.assertFalse(
            verify_client_cosig_v2(high_s_client, pubkey_to_raw(client_vk))
        )

    def test_open_chain_anchor_sequence_rules(self) -> None:
        jetson_sk, _ = _make_keypair()
        client_sk, _ = _make_keypair()

        r0 = _make_receipt_v2(jetson_sk, sequence=0)
        r0.client_cosig = cosign_receipt_v2(r0, client_sk)
        r0_hash = receipt_v2_full_hash(r0)
        self.assertEqual(
            receipt_v2_open_chain_anchor_field(r0),
            bytes32_to_field(r0_hash),
        )

        r1 = _make_receipt_v2(
            jetson_sk,
            sequence=1,
            prev_hash=r0_hash,
            origin_hash=r0_hash,
        )
        self.assertEqual(
            receipt_v2_open_chain_anchor_field(r1),
            bytes32_to_field(r0_hash),
        )

        bad_r0 = _make_receipt_v2(jetson_sk, sequence=0, origin_hash=r0_hash)
        with self.assertRaisesRegex(ValueError, "origin_hash must be zero"):
            receipt_v2_open_chain_anchor_field(bad_r0)


class TestJetsonSigVerification(unittest.TestCase):
    def test_valid_sig_passes(self) -> None:
        jetson_sk, jetson_vk = _make_keypair()
        r = _make_receipt(jetson_sk)
        self.assertTrue(verify_jetson_sig(r, pubkey_to_raw(jetson_vk)))

    def test_wrong_key_fails(self) -> None:
        jetson_sk, _ = _make_keypair()
        _, wrong_vk = _make_keypair()
        r = _make_receipt(jetson_sk)
        self.assertFalse(verify_jetson_sig(r, pubkey_to_raw(wrong_vk)))

    def test_tampered_receipt_fails(self) -> None:
        jetson_sk, jetson_vk = _make_keypair()
        r = _make_receipt(jetson_sk)
        r.sequence = 999  # tamper
        self.assertFalse(verify_jetson_sig(r, pubkey_to_raw(jetson_vk)))


class TestCosigning(unittest.TestCase):
    def test_cosign_and_verify(self) -> None:
        jetson_sk, jetson_vk = _make_keypair()
        client_sk, client_vk = _make_keypair()

        r = _make_receipt(jetson_sk)
        cosig = cosign_receipt(r, client_sk)
        self.assertEqual(len(cosig), SIG_SIZE)
        self.assertLessEqual(
            int.from_bytes(cosig[32:], "big"),
            NIST256p.order // 2,
        )

        r.client_cosig = cosig
        self.assertTrue(verify_client_cosig(r, pubkey_to_raw(client_vk)))

    def test_wrong_client_key_fails(self) -> None:
        jetson_sk, _ = _make_keypair()
        client_sk, _ = _make_keypair()
        _, wrong_vk = _make_keypair()

        r = _make_receipt(jetson_sk)
        cosig = cosign_receipt(r, client_sk)
        r.client_cosig = cosig
        self.assertFalse(verify_client_cosig(r, pubkey_to_raw(wrong_vk)))

    def test_zeros_cosig_returns_false(self) -> None:
        jetson_sk, _ = _make_keypair()
        _, client_vk = _make_keypair()
        r = _make_receipt(jetson_sk)
        self.assertFalse(verify_client_cosig(r, pubkey_to_raw(client_vk)))


class TestChainVerification(unittest.TestCase):
    def test_valid_chain(self) -> None:
        jetson_sk, jetson_vk = _make_keypair()
        client_sk, _ = _make_keypair()

        r0 = _make_receipt(jetson_sk, sequence=0)
        r0.client_cosig = cosign_receipt(r0, client_sk)

        r1 = _make_receipt(
            jetson_sk,
            sequence=1,
            prev_hash=receipt_full_hash(r0),
        )
        r1.client_cosig = cosign_receipt(r1, client_sk)

        r2 = _make_receipt(
            jetson_sk,
            sequence=2,
            prev_hash=receipt_full_hash(r1),
        )

        errors = verify_chain([r0, r1, r2], pubkey_to_raw(jetson_vk))
        self.assertEqual(errors, [])

    def test_broken_chain_detected(self) -> None:
        jetson_sk, jetson_vk = _make_keypair()

        r0 = _make_receipt(jetson_sk, sequence=0)
        r1 = _make_receipt(
            jetson_sk,
            sequence=1,
            prev_hash=b"\xff" * HASH_SIZE,  # wrong hash
        )

        errors = verify_chain([r0, r1], pubkey_to_raw(jetson_vk))
        self.assertTrue(any("chain break" in e for e in errors))

    def test_sequence_gap_detected(self) -> None:
        jetson_sk, jetson_vk = _make_keypair()
        r0 = _make_receipt(jetson_sk, sequence=0)
        r1 = _make_receipt(
            jetson_sk,
            sequence=5,  # skip
            prev_hash=receipt_full_hash(r0),
        )

        errors = verify_chain([r0, r1], pubkey_to_raw(jetson_vk))
        self.assertTrue(any("sequence" in e for e in errors))

    def test_job_id_mismatch_detected(self) -> None:
        jetson_sk, jetson_vk = _make_keypair()
        client_sk, _ = _make_keypair()

        r0 = _make_receipt(jetson_sk, sequence=0, job_id=b"\xaa" * 32)
        r0.client_cosig = cosign_receipt(r0, client_sk)

        r1 = _make_receipt(
            jetson_sk,
            sequence=1,
            prev_hash=receipt_full_hash(r0),
            job_id=b"\xbb" * 32,  # different job
        )

        errors = verify_chain([r0, r1], pubkey_to_raw(jetson_vk))
        self.assertTrue(any("job_id" in e for e in errors))


class TestKeyGeneration(unittest.TestCase):
    def test_generates_valid_keypair(self) -> None:
        sk, vk = generate_keypair()
        raw = pubkey_to_raw(vk)
        self.assertEqual(len(raw), 64)

        # Sign and verify
        msg = b"test"
        sig = sk.sign_digest(sha256(msg), sigencode=sigencode_string)
        vk.verify_digest(sig, sha256(msg), sigdecode=sigdecode_string)


if __name__ == "__main__":
    unittest.main()

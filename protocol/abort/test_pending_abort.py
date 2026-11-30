# SPDX-License-Identifier: BSD-2-Clause
from __future__ import annotations

import hashlib
import struct
import sys
import unittest
from pathlib import Path

from ecdsa import NIST256p, SigningKey
from ecdsa.util import sigdecode_string, sigencode_string

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from protocol.receipts.client_protocol import (
    HASH_SIZE,
    OFF_V2_CLIENT_COSIG,
    RECEIPT_V2_DOMAIN,
    RECEIPT_V2_SIZE,
    SIG_SIZE,
    ReceiptV2,
    normalize_low_s,
    pubkey_to_raw,
    receipt_v2_full_hash,
)
from protocol.abort.pending_abort import (
    Q9_ABORT_ACK_SIGNED_SIZE,
    Q9_ABORT_ACK_SIZE,
    Q9_ABORT_AUTH_SIGNED_SIZE,
    Q9_ABORT_AUTH_SIZE,
    Q9_ABORT_REASON_CLIENT_EVIDENCE_REJECTED,
    Q9AbortPendingAckV1,
    Q9AbortPendingAuthorizationV1,
    canonical_json_hash,
    q9_abort_ack_prehash,
    q9_abort_authorization_prehash,
    sha256,
)


def _receipt_v2(
    *,
    sequence: int = 1,
    verdict: int = 0,
    client_cosig: bytes | None = None,
) -> ReceiptV2:
    wire = bytearray(RECEIPT_V2_SIZE)
    wire[0:32] = b"\x11" * HASH_SIZE
    struct.pack_into("<I", wire, 32, sequence)
    wire[36:68] = b"\x22" * HASH_SIZE
    wire[68:100] = b"\x33" * HASH_SIZE
    wire[100] = verdict
    wire[101:133] = b"\x44" * HASH_SIZE
    wire[142:174] = RECEIPT_V2_DOMAIN
    wire[174:206] = b"\x55" * HASH_SIZE
    wire[206:270] = b"\x66" * SIG_SIZE
    if client_cosig is not None:
        wire[OFF_V2_CLIENT_COSIG:OFF_V2_CLIENT_COSIG + SIG_SIZE] = client_cosig
    return ReceiptV2.from_bytes(bytes(wire))


class Q9PendingAbortTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client_sk = SigningKey.generate(curve=NIST256p)
        self.client_pubkey = pubkey_to_raw(self.client_sk.get_verifying_key())
        self.ta_sk = SigningKey.generate(curve=NIST256p)
        self.receipt = _receipt_v2()
        self.previous_hash = self.receipt.prev_hash

    def _sign_client(self, digest: bytes) -> bytes:
        return normalize_low_s(
            self.client_sk.sign_digest(digest, sigencode=sigencode_string)
        )

    def _sign_ta(self, digest: bytes) -> bytes:
        return normalize_low_s(
            self.ta_sk.sign_digest(digest, sigencode=sigencode_string)
        )

    def test_authorization_round_trip_and_signature_prehash(self) -> None:
        diagnostic_hash = canonical_json_hash({
            "verdict": "Q9_VERIFY_REJECTED",
            "issue_codes": ["receipt.sensor_digest"],
        })
        auth = Q9AbortPendingAuthorizationV1.from_pending_receipt(
            self.receipt,
            previous_confirmed_receipt_hash=self.previous_hash,
            client_auth_pubkey=self.client_pubkey,
            signer=self._sign_client,
            verifier_diagnostic_hash=diagnostic_hash,
            client_nonce=b"\x77" * HASH_SIZE,
            reason_code=Q9_ABORT_REASON_CLIENT_EVIDENCE_REJECTED,
        )

        raw = auth.to_bytes()
        self.assertEqual(len(raw), Q9_ABORT_AUTH_SIZE)
        parsed = Q9AbortPendingAuthorizationV1.from_bytes(raw)
        self.assertEqual(parsed, auth)
        self.assertEqual(auth.pending_receipt_hash, receipt_v2_full_hash(self.receipt))
        self.assertEqual(auth.previous_confirmed_receipt_hash, self.previous_hash)
        self.assertEqual(auth.client_auth_pubkey_hash, hashlib.sha256(self.client_pubkey).digest())
        self.assertEqual(
            q9_abort_authorization_prehash(raw[:Q9_ABORT_AUTH_SIGNED_SIZE]),
            auth.prehash(),
        )
        self.assertTrue(
            self.client_sk.get_verifying_key().verify_digest(
                auth.client_signature,
                auth.prehash(),
                sigdecode=sigdecode_string,
            )
        )

    def test_authorization_rejects_malformed_canonical_fields(self) -> None:
        auth = Q9AbortPendingAuthorizationV1.from_pending_receipt(
            self.receipt,
            previous_confirmed_receipt_hash=self.previous_hash,
            client_auth_pubkey=self.client_pubkey,
            signer=self._sign_client,
        )
        raw = bytearray(auth.to_bytes())

        with self.assertRaisesRegex(ValueError, "must be 420 bytes"):
            Q9AbortPendingAuthorizationV1.from_bytes(bytes(raw[:-1]))

        mutated = bytearray(raw)
        mutated[0:8] = b"BADMAGIC"
        with self.assertRaisesRegex(ValueError, "magic"):
            Q9AbortPendingAuthorizationV1.from_bytes(bytes(mutated))

        mutated = bytearray(raw)
        mutated[85] = 1
        with self.assertRaisesRegex(ValueError, "reserved"):
            Q9AbortPendingAuthorizationV1.from_bytes(bytes(mutated))

        mutated = bytearray(raw)
        mutated[80:84] = b"\x00\x00\x00\x00"
        with self.assertRaisesRegex(ValueError, "pending_sequence"):
            Q9AbortPendingAuthorizationV1.from_bytes(bytes(mutated))

        mutated = bytearray(raw)
        mutated[320:324] = (99).to_bytes(4, "little")
        with self.assertRaisesRegex(ValueError, "unsupported"):
            Q9AbortPendingAuthorizationV1.from_bytes(bytes(mutated))

    def test_authorization_builder_rejects_non_accept_and_sequence_zero(self) -> None:
        with self.assertRaisesRegex(ValueError, "pending_sequence"):
            Q9AbortPendingAuthorizationV1.from_pending_receipt(
                _receipt_v2(sequence=0),
                previous_confirmed_receipt_hash=self.previous_hash,
                client_auth_pubkey=self.client_pubkey,
                signer=self._sign_client,
            )
        with self.assertRaisesRegex(ValueError, "pending_verdict"):
            Q9AbortPendingAuthorizationV1.from_pending_receipt(
                _receipt_v2(verdict=2),
                previous_confirmed_receipt_hash=self.previous_hash,
                client_auth_pubkey=self.client_pubkey,
                signer=self._sign_client,
            )

    def test_ack_round_trip_and_signature_prehash(self) -> None:
        terminal_hash = b"\x88" * HASH_SIZE
        auth_hash = b"\x99" * HASH_SIZE
        ack_unsigned = Q9AbortPendingAckV1(
            job_id=self.receipt.job_id,
            origin_hash=self.receipt.origin_hash,
            abandoned_sequence=self.receipt.sequence,
            reason_code=Q9_ABORT_REASON_CLIENT_EVIDENCE_REJECTED,
            pending_receipt_hash=receipt_v2_full_hash(self.receipt),
            terminal_receipt_hash=terminal_hash,
            previous_confirmed_receipt_hash=self.previous_hash,
            abort_authorization_hash=auth_hash,
            verifier_diagnostic_hash=b"\xaa" * HASH_SIZE,
            elapsed_ms_since_job_start=1234,
            ta_signature=b"\x00" * SIG_SIZE,
        )
        ack = Q9AbortPendingAckV1(
            **{
                **ack_unsigned.__dict__,
                "ta_signature": self._sign_ta(ack_unsigned.prehash()),
            }
        )

        raw = ack.to_bytes()
        self.assertEqual(len(raw), Q9_ABORT_ACK_SIZE)
        parsed = Q9AbortPendingAckV1.from_bytes(raw)
        self.assertEqual(parsed, ack)
        self.assertEqual(
            q9_abort_ack_prehash(raw[:Q9_ABORT_ACK_SIGNED_SIZE]),
            ack.prehash(),
        )
        self.assertTrue(
            self.ta_sk.get_verifying_key().verify_digest(
                ack.ta_signature,
                ack.prehash(),
                sigdecode=sigdecode_string,
            )
        )

    def test_ack_rejects_malformed_canonical_fields(self) -> None:
        ack = Q9AbortPendingAckV1(
            job_id=self.receipt.job_id,
            origin_hash=self.receipt.origin_hash,
            abandoned_sequence=1,
            reason_code=Q9_ABORT_REASON_CLIENT_EVIDENCE_REJECTED,
            pending_receipt_hash=b"\x11" * HASH_SIZE,
            terminal_receipt_hash=b"\x22" * HASH_SIZE,
            previous_confirmed_receipt_hash=b"\x33" * HASH_SIZE,
            abort_authorization_hash=b"\x44" * HASH_SIZE,
            verifier_diagnostic_hash=b"\x55" * HASH_SIZE,
            elapsed_ms_since_job_start=7,
            ta_signature=b"\x66" * SIG_SIZE,
        )
        raw = bytearray(ack.to_bytes())

        with self.assertRaisesRegex(ValueError, "must be 320 bytes"):
            Q9AbortPendingAckV1.from_bytes(bytes(raw[:-1]))

        mutated = bytearray(raw)
        mutated[0:8] = b"BADACK!!"
        with self.assertRaisesRegex(ValueError, "magic"):
            Q9AbortPendingAckV1.from_bytes(bytes(mutated))

        mutated = bytearray(raw)
        mutated[80:84] = b"\x00\x00\x00\x00"
        with self.assertRaisesRegex(ValueError, "abandoned_sequence"):
            Q9AbortPendingAckV1.from_bytes(bytes(mutated))


if __name__ == "__main__":
    unittest.main()

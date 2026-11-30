/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Lease Execution TA header — shared between TA and CA.
 *
 * This TA holds the cell's receipt key and the state of the current lease.
 * It checks the customer's signed authorization, signs each command for the
 * equipment controller, verifies the controller's signed report and signs a
 * numbered receipt for each completed operation.
 */
#ifndef __LEASE_EXECUTION_TA_H__
#define __LEASE_EXECUTION_TA_H__

#include <stdint.h>

/* Frozen PlatformAttestationV1 TA UUID: 877663a7-e7d8-4e3d-82f9-0c1b078f3075 */
#define LEASE_EXECUTION_TA_UUID \
	{ 0x877663a7, 0xe7d8, 0x4e3d, \
		{ 0x82, 0xf9, 0x0c, 0x1b, 0x07, 0x8f, 0x30, 0x75 } }

/* ----------------------------------------------------------------
 * Command IDs
 * ---------------------------------------------------------------- */

/*
 * CMD_GET_PUBKEY — Return the commissioned secp256r1 receipt public key
 *                  (x||y, 64 bytes). Never creates a key.
 *
 * [out] memref[0]   64-byte public key (x[32] || y[32])
 */
#define CMD_GET_PUBKEY      0

/*
 * CMD_GET_STATE — Return the latest signed receipt.
 *
 * [out] memref[0]   Current receipt v2 (MFG_RECEIPT_SIZE bytes)
 */
#define CMD_GET_STATE       3

/*
 * CMD_CONFIRM_STATE — Record client's co-signature on current receipt.
 *
 * [in]  memref[0]   64-byte client co-signature
	* [out] value[1].a  0 = success
 */
#define CMD_CONFIRM_STATE   4

/*
 * CMD_CLOSE_JOB — Finalize job.  Produce final receipt.
 *
 * [out] memref[0]   Final receipt v2 (MFG_RECEIPT_SIZE bytes)
 */
#define CMD_CLOSE_JOB       5

/*
 * CMD_ATTEST — Return one atomic PlatformAttestationV1 envelope.
 *
 * Does NOT require an active lease — call before CMD_PRC_LEASE_BEGIN.
 *
 * [in]  value[0].a  purpose: enrollment=1, registration=2, opening=3
 * [in]  memref[1]   exact 32-byte purpose-specific challenge
 * [out] memref[2]   exact MFG_ATTEST_EVIDENCE_SIZE-byte evidence
 */
#define CMD_ATTEST          6

/*
 * CMD_CELL_COMMITMENT_STATEMENT — derive and certify the TA-owned
 * cell_commitment without exporting the raw secret.
 *
 * Admitted only when the lease state allows a statement. The request supplies
 * only public context; the TA loads its existing canonical nonzero BN254
 * secret, computes
 * Poseidon2(registered_cell_leaf, secret), binds its own receipt-key hash and
 * commitment epoch, and returns CellCommitmentStatementV2 plus a low-s P-256
 * signature. See the fixed request/statement layouts below.
 *
 * [in]  memref[0]   MFG_CELL_COMMITMENT_REQUEST_SIZE bytes
 * [out] memref[1]   MFG_CELL_COMMITMENT_RESPONSE_SIZE bytes
 */
#define CMD_CELL_COMMITMENT_STATEMENT 8

/*
 * CMD_ABORT_PENDING_AND_CLOSE — customer-authorized pending abort and close.
 *
 * This is not CMD_CONFIRM_STATE. It verifies a domain-separated customer
 * authorization over the exact pending ReceiptV2 hash, abandons that unconfirmed
 * receipt without updating prev_receipt_hash or sequence, and returns a normal
 * terminal close receipt chained to the last mutually confirmed receipt plus a
 * signed abort acknowledgement. The wire format keeps its original Q9 names
 * (protocol/abort/pending_abort.py).
 *
 * [in]  memref[0]   Q9AbortPendingAuthorizationV1 (420 bytes)
 * [out] memref[1]   terminal close ReceiptV2 (MFG_RECEIPT_SIZE bytes)
 * [out] memref[2]   Q9AbortPendingAckV1 (320 bytes)
 */
#define CMD_ABORT_PENDING_AND_CLOSE 12

/* Lease commands (same Lease Execution TA UUID).
 * BEGIN input is 152-byte agreement body followed by 64-byte customer
 * signature; output is ReceiptV2. It may precede coordinator OPEN.
 * AUTHORIZE input is five u32 big-endian lengths, followed in order by
 * signed intent (338-byte body + 64-byte signature), canonical HELLO CBOR,
 * canonical scene-v3 binding CBOR, command payload CBOR and runtime.json.
 * Its output is the original signed PRC command wire bytes.
 * VERIFY input is the unchanged signed report; output is the 88-byte PRC
 * authenticated result and, only for COMPLETE, a 334-byte pending ReceiptV2.
 * BEGIN_RUN takes value[0].a scenario 1..4 and returns a 16-byte nonce.
 * Ordinary motions require the coordinator's separate OPEN cache gate.
 */
#define CMD_PRC_LEASE_BEGIN       28u
#define CMD_PRC_LEASE_AUTHORIZE   29u
#define CMD_PRC_LEASE_VERIFY      30u
#define CMD_PRC_LEASE_BEGIN_RUN   31u
/* 200 bytes: LE status, LE sequence, then job/origin/predecessor/command/
 * report/pending-receipt SHA-256 values (32 bytes each). */
#define CMD_PRC_LEASE_PENDING_INFO 32u

/* End an unconfirmed or pending PRC lease without earning.
 * [out] memref[0]   Final receipt v2 (MFG_RECEIPT_SIZE bytes)
 */
#define CMD_PROVIDER_END 33u
#define MFG_PRC_AGREEMENT_BODY_SIZE 152u
#define MFG_PRC_INTENT_BODY_SIZE 338u
#define MFG_PRC_FRAME_FIELDS 5u
#define MFG_PRC_REPORT_RESULT_SIZE 88u

/* Reachable only in explicitly compiled controlled commissioning images;
 * neither command is available in the production image. */
#define CMD_PRC_COMMISSION_IDENTITY 21u
#define CMD_PRC_COMMISSION_CREATE   25u
/* IDENTITY output: command public key x || y, then receipt public key x || y
 * (each 32-byte big-endian coordinates). Both keys must exist. */
#define MFG_PRC_COMMISSION_IDENTITY_SIZE 128u
/* CREATE in the key-commissioning image creates the receipt key, the cell
 * salt and the command key, in that order, only when none of them and no
 * lease state exists; never with overwrite. In the state-commissioning image
 * it creates the lease state and requires the command key. */

/* ----------------------------------------------------------------
 * Receipt policy verdict codes (lease receipts use MFG_VERDICT_ACCEPT)
 * ---------------------------------------------------------------- */
#define MFG_VERDICT_ACCEPT            0
#define MFG_VERDICT_REJECT_FK         1
#define MFG_VERDICT_REJECT_BOUNDS     2
#define MFG_VERDICT_REJECT_VELOCITY   3
#define MFG_VERDICT_REJECT_CONTINUITY 4
#define MFG_VERDICT_REJECT_SIGNATURE  5
#define MFG_VERDICT_ERROR_TIMEOUT     6
#define MFG_VERDICT_REJECT_ACCEL      7
#define MFG_VERDICT_REJECT_JERK       8
#define MFG_VERDICT_ERROR_OUT_OF_MEMORY 9

/* ----------------------------------------------------------------
 * Wire-format sizes
 * ---------------------------------------------------------------- */

/*
 * SignedReceipt v2 — fixed 334 bytes.
 *
 * Layout:
 *   job_id[32] + sequence(4) + prev_hash[32] + command_digest[32]
 *   + policy_verdict(1) + sensor_digest[32] + post_fk_ok(1)
 *   + timestamp_ms(8) + receipt_domain[32] + origin_hash[32]
 *   + jetson_sig[64] + client_cosig[64]
 *   = 334 bytes
 */
#define MFG_RECEIPT_SIZE    334

/* ECDSA secp256r1 public key: uncompressed x||y */
#define MFG_PUBKEY_SIZE     64

/* ECDSA secp256r1 signature: r||s */
#define MFG_SIG_SIZE        64

/* SHA-256 digest */
#define MFG_HASH_SIZE       32

/* Pending-abort control packages (protocol/abort/pending_abort.py) */
#define MFG_Q9_ABORT_AUTH_SIZE        420
#define MFG_Q9_ABORT_AUTH_BODY_SIZE   356
#define MFG_Q9_ABORT_ACK_SIZE         320
#define MFG_Q9_ABORT_ACK_BODY_SIZE    256

/* Job ID */
#define MFG_JOB_ID_SIZE     32

/* Atomic PlatformAttestationV1 wire constants. */
#define MFG_ATTEST_PURPOSE_ENROLLMENT   1
#define MFG_ATTEST_PURPOSE_REGISTRATION 2
#define MFG_ATTEST_PURPOSE_OPENING      3
#define MFG_ATTEST_TRANSCRIPT_SIZE    308
#define MFG_ATTEST_EVIDENCE_SIZE      442

/* TA-internal BN254 commitment secret. Never part of a command output. */
#define MFG_CELL_SALT_SIZE        32

/*
 * CellCommitmentRequestV2 (168 bytes):
 *   purpose(1) || reserved_zero(7) || chain_context(32) ||
 *   registry_address(32) || registered_cell_leaf(32) || challenge(32) ||
 *   policy_context(32)
 */
#define MFG_CELL_COMMITMENT_REQUEST_SIZE 168
#define MFG_CELL_COMMITMENT_REQ_OFF_PURPOSE 0
#define MFG_CELL_COMMITMENT_REQ_OFF_RESERVED 1
#define MFG_CELL_COMMITMENT_REQ_OFF_CHAIN_CONTEXT 8
#define MFG_CELL_COMMITMENT_REQ_OFF_REGISTRY_ADDRESS 40
#define MFG_CELL_COMMITMENT_REQ_OFF_REGISTERED_CELL_LEAF 72
#define MFG_CELL_COMMITMENT_REQ_OFF_CHALLENGE 104
#define MFG_CELL_COMMITMENT_REQ_OFF_POLICY_CONTEXT 136

#define MFG_CELL_COMMITMENT_PURPOSE_REGISTRATION 1
#define MFG_CELL_COMMITMENT_PURPOSE_OPENING 2

/*
 * CellCommitmentStatementV2 signed preimage (266 bytes):
 *   "MFG_CELL_COMMITMENT_V2"(22) || version_u16be(2) || body_len_u16be(2)
 *   || body(240)
 * Body:
 *   purpose(1) || reserved_zero(7) || chain_context(32) ||
 *   registry_address(32) || registered_cell_leaf(32) ||
 *   cell_commitment(32) || commitment_epoch_u64be(8) || challenge(32) ||
 *   receipt_public_key_sha256(32) || policy_context(32)
 */
#define MFG_CELL_COMMITMENT_DOMAIN "MFG_CELL_COMMITMENT_V2"
#define MFG_CELL_COMMITMENT_DOMAIN_SIZE 22
#define MFG_CELL_COMMITMENT_VERSION 2
#define MFG_CELL_COMMITMENT_BODY_SIZE 240
#define MFG_CELL_COMMITMENT_STATEMENT_SIZE 266
#define MFG_CELL_COMMITMENT_RESPONSE_SIZE \
	(MFG_CELL_COMMITMENT_STATEMENT_SIZE + MFG_SIG_SIZE)

#define MFG_CELL_COMMITMENT_BODY_OFF_PURPOSE 0
#define MFG_CELL_COMMITMENT_BODY_OFF_RESERVED 1
#define MFG_CELL_COMMITMENT_BODY_OFF_CHAIN_CONTEXT 8
#define MFG_CELL_COMMITMENT_BODY_OFF_REGISTRY_ADDRESS 40
#define MFG_CELL_COMMITMENT_BODY_OFF_REGISTERED_CELL_LEAF 72
#define MFG_CELL_COMMITMENT_BODY_OFF_CELL_COMMITMENT 104
#define MFG_CELL_COMMITMENT_BODY_OFF_COMMITMENT_EPOCH 136
#define MFG_CELL_COMMITMENT_BODY_OFF_CHALLENGE 144
#define MFG_CELL_COMMITMENT_BODY_OFF_RECEIPT_KEY_HASH 176
#define MFG_CELL_COMMITMENT_BODY_OFF_POLICY_CONTEXT 208

#endif /* __LEASE_EXECUTION_TA_H__ */

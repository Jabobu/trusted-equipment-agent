/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Signed receipt data structures and serialization for the Lease Execution TA.
 *
 * Receipt-v2 layout (334 bytes, fixed size, wire-format):
 *   Offset  Size  Field
 *   ------  ----  -----
 *     0      32   job_id
 *    32       4   sequence (LE)
 *    36      32   prev_hash (SHA-256 of previous receipt)
 *    68      32   command_digest (SHA-256 of SignedCommand)
 *   100       1   policy_verdict
 *   101      32   sensor_digest (SHA-256 of SensorFeedback; zeros if rejected)
 *   133       1   post_fk_ok (1 = actual matched claimed, 0 otherwise)
 *   134       8   timestamp_ms (LE, ms since job start)
 *   142      32   receipt_domain = SHA-256("JETSON_MFG_RECEIPT_V2")
 *   174      32   origin_hash (receipt0 hash; zero sentinel for sequence 0)
 *   206      64   jetson_sig (ECDSA secp256r1 r||s)
 *   270      64   client_cosig (filled by CMD_CONFIRM_STATE; zeros until then)
 *   ---
 *   334 total
 *
 * Ref: whole_pipeline.md section 6
 */
#ifndef __RECEIPT_H__
#define __RECEIPT_H__

#include <stdint.h>
#include <lease_execution_ta.h>

/* In-memory receipt structure (matches the wire layout for simpler serialization) */
typedef struct {
	uint8_t  job_id[MFG_JOB_ID_SIZE];
	uint32_t sequence;
	uint8_t  prev_hash[MFG_HASH_SIZE];
	uint8_t  command_digest[MFG_HASH_SIZE];
	uint8_t  policy_verdict;
	uint8_t  sensor_digest[MFG_HASH_SIZE];
	uint8_t  post_fk_ok;
	uint64_t timestamp_ms;
	uint8_t  receipt_domain[MFG_HASH_SIZE];
	uint8_t  origin_hash[MFG_HASH_SIZE];
	uint8_t  jetson_sig[MFG_SIG_SIZE];
	uint8_t  client_cosig[MFG_SIG_SIZE];
} mfg_receipt_t;

extern const uint8_t MFG_RECEIPT_V2_DOMAIN[MFG_HASH_SIZE];

/*
 * Serialize a receipt to the wire format (334 bytes, little-endian).
 * buf must be at least MFG_RECEIPT_SIZE bytes.
 */
void receipt_serialize(const mfg_receipt_t *r, uint8_t buf[MFG_RECEIPT_SIZE]);

/*
 * Deserialize a receipt from wire format.
 */
void receipt_deserialize(const uint8_t buf[MFG_RECEIPT_SIZE], mfg_receipt_t *r);

/*
 * Compute the "signable payload" — the range of bytes that is hashed
 * before signing.  This is offsets 0..205: the semantic receipt fields plus
 * the signed receipt-v2 domain and origin_hash.
 */
#define RECEIPT_SIGNABLE_SIZE  206

/*
 * Compute SHA-256 of the full serialized receipt (334 bytes).
 * Used for the prev_hash chain link.
 * Returns TEE_SUCCESS or TEE_ERROR_*.
 */
uint32_t receipt_hash(const mfg_receipt_t *r, uint8_t out[MFG_HASH_SIZE]);

#endif /* __RECEIPT_H__ */

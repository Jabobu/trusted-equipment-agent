/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef __ATTEST_H__
#define __ATTEST_H__

#include <tee_internal_api.h>
#include <lease_execution_ta.h>

/*
 * Request the one-signature 442-byte PlatformAttestationV1 envelope. The TA
 * supplies its own receipt key; the PTA derives device ID, key ID, caller UUID,
 * and all three measurements internally before signing the 308-byte transcript.
 */
TEE_Result attest_get_evidence(uint32_t purpose,
			       const uint8_t challenge[MFG_HASH_SIZE],
			       uint8_t evidence[MFG_ATTEST_EVIDENCE_SIZE]);

#endif /* __ATTEST_H__ */

/* SPDX-License-Identifier: BSD-2-Clause */
/* Atomic PlatformAttestationV1 bridge for the Lease Execution TA. */

#include <pta_attestation.h>
#include <string.h>
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>

#include <attest.h>
#include <crypto.h>
#include <lease_execution_ta.h>

static const TEE_UUID pta_attest_uuid = PTA_ATTESTATION_UUID;

TEE_Result attest_get_evidence(uint32_t purpose,
			       const uint8_t challenge[MFG_HASH_SIZE],
			       uint8_t evidence[MFG_ATTEST_EVIDENCE_SIZE])
{
	TEE_TASessionHandle pta_sess = TEE_HANDLE_NULL;
	TEE_Param params[4] = { 0 };
	uint8_t receipt_pubkey[MFG_PUBKEY_SIZE] = { 0 };
	uint32_t ptypes;
	uint32_t eo = 0;
	TEE_Result res;

	if (!challenge || !evidence)
		return TEE_ERROR_BAD_PARAMETERS;
	if (purpose != MFG_ATTEST_PURPOSE_ENROLLMENT &&
	    purpose != MFG_ATTEST_PURPOSE_REGISTRATION &&
	    purpose != MFG_ATTEST_PURPOSE_OPENING)
		return TEE_ERROR_BAD_PARAMETERS;

	/* The receipt key is TA-owned; normal world can neither supply nor replace it. */
	res = crypto_get_pubkey(receipt_pubkey);
	if (res != TEE_SUCCESS)
		goto out;

	res = TEE_OpenTASession(&pta_attest_uuid, TEE_TIMEOUT_INFINITE,
				0, NULL, &pta_sess, &eo);
	if (res != TEE_SUCCESS) {
		EMSG("attest: cannot open atomic PTA: 0x%x (origin=%u)", res, eo);
		goto out;
	}

	ptypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				 TEE_PARAM_TYPE_MEMREF_INPUT,
				 TEE_PARAM_TYPE_MEMREF_INPUT,
				 TEE_PARAM_TYPE_MEMREF_OUTPUT);
	params[0].value.a = purpose;
	params[1].memref.buffer = (void *)challenge;
	params[1].memref.size = MFG_HASH_SIZE;
	params[2].memref.buffer = receipt_pubkey;
	params[2].memref.size = sizeof(receipt_pubkey);
	params[3].memref.buffer = evidence;
	params[3].memref.size = MFG_ATTEST_EVIDENCE_SIZE;

	res = TEE_InvokeTACommand(pta_sess, TEE_TIMEOUT_INFINITE,
				  PTA_ATTESTATION_GET_PLATFORM_EVIDENCE,
				  ptypes, params, &eo);
	if (res != TEE_SUCCESS) {
		EMSG("attest: atomic evidence failed: 0x%x (origin=%u)", res, eo);
		goto out;
	}
	if (params[3].memref.size != MFG_ATTEST_EVIDENCE_SIZE) {
		res = TEE_ERROR_BAD_FORMAT;
		goto out;
	}

	IMSG("attest: atomic purpose=%u evidence=%u bytes",
	     purpose, MFG_ATTEST_EVIDENCE_SIZE);
out:
	memset(receipt_pubkey, 0, sizeof(receipt_pubkey));
	if (res != TEE_SUCCESS)
		memset(evidence, 0, MFG_ATTEST_EVIDENCE_SIZE);
	if (pta_sess != TEE_HANDLE_NULL)
		TEE_CloseTASession(pta_sess);
	return res;
}

/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * lease_execution_ta.c — Lease Execution TA entry points and command dispatch.
 *
 * The TA is built only in its integrated lease profile, or as one of the two
 * controlled commissioning images selected at build time. Lease commands are
 * implemented in prc/prc_lease_session.c and prc/prc_ta.c. This file keeps the
 * shared identity commands:
 *   CMD_GET_PUBKEY                — export the commissioned receipt public key
 *   CMD_ATTEST                    — attestation evidence for receipt-key binding
 *   CMD_CELL_COMMITMENT_STATEMENT — TA-derived commitment certification
 */

#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>
#include <stdint.h>

#include <lease_execution_ta.h>
#include <crypto.h>
#include <attest.h>
#include <salt.h>
#include <poseidon2_bn254.h>
#include <prc_lease_session.h>
#if defined(PRC_KEY_COMMISSION_PROFILE) || defined(PRC_STATE_COMMISSION_PROFILE)
#include <prc_crypto.h>
#include <prc_state.h>
#endif

#if !defined(PRC_KEY_COMMISSION_PROFILE) && !defined(PRC_STATE_COMMISSION_PROFILE)
static bool mfg_all_zero(const uint8_t *p, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		if (p[i] != 0)
			return false;
	}
	return true;
}

/* ----------------------------------------------------------------
 * CMD_ATTEST
 * ---------------------------------------------------------------- */

static TEE_Result cmd_attest(uint32_t ptypes, TEE_Param params[4])
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				       TEE_PARAM_TYPE_MEMREF_INPUT,
				       TEE_PARAM_TYPE_MEMREF_OUTPUT,
				       TEE_PARAM_TYPE_NONE);
	uint32_t purpose;

	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;
	purpose = params[0].value.a;
	if (params[0].value.b != 0 ||
	    (purpose != MFG_ATTEST_PURPOSE_ENROLLMENT &&
	     purpose != MFG_ATTEST_PURPOSE_REGISTRATION &&
	     purpose != MFG_ATTEST_PURPOSE_OPENING))
		return TEE_ERROR_BAD_PARAMETERS;
	if (params[1].memref.size != MFG_HASH_SIZE)
		return TEE_ERROR_BAD_PARAMETERS;
	if (params[2].memref.size < MFG_ATTEST_EVIDENCE_SIZE)
		return TEE_ERROR_SHORT_BUFFER;

	TEE_Result res = attest_get_evidence(purpose,
					     params[1].memref.buffer,
					     params[2].memref.buffer);
	if (res == TEE_SUCCESS)
		params[2].memref.size = MFG_ATTEST_EVIDENCE_SIZE;
	return res;
}

static void mfg_put_be64(uint8_t *p, uint64_t value)
{
	for (size_t i = 0; i < 8; i++) {
		p[7 - i] = (uint8_t)value;
		value >>= 8;
	}
}

static bool mfg_commitment_request_field_valid(const uint8_t *field)
{
	return mfg_bn254_field_is_canonical(field) &&
	       mfg_bn254_field_is_nonzero(field);
}

/* ----------------------------------------------------------------
 * CMD_CELL_COMMITMENT_STATEMENT — TA-confined salt derivation
 * ---------------------------------------------------------------- */

static TEE_Result cmd_cell_commitment_statement(uint32_t ptypes,
						 TEE_Param params[4])
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
				       TEE_PARAM_TYPE_MEMREF_OUTPUT,
				       TEE_PARAM_TYPE_NONE,
				       TEE_PARAM_TYPE_NONE);
	const uint8_t *request;
	uint8_t *response;
	uint8_t *body;
	uint8_t salt[MFG_CELL_SALT_SIZE] = { 0 };
	uint8_t pubkey[MFG_PUBKEY_SIZE] = { 0 };
	uint8_t digest[MFG_HASH_SIZE] = { 0 };
	uint64_t commitment_epoch = 0;
	uint8_t purpose;
	TEE_Result res;

	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;
	if (params[0].memref.size != MFG_CELL_COMMITMENT_REQUEST_SIZE)
		return TEE_ERROR_BAD_PARAMETERS;
	if (params[1].memref.size < MFG_CELL_COMMITMENT_RESPONSE_SIZE)
		return TEE_ERROR_SHORT_BUFFER;
	/* The dispatcher admits this command only when the lease state allows a
	 * statement (prc_lease_require_statement_ready). */

	request = params[0].memref.buffer;
	response = params[1].memref.buffer;
	purpose = request[MFG_CELL_COMMITMENT_REQ_OFF_PURPOSE];
	if (purpose != MFG_CELL_COMMITMENT_PURPOSE_REGISTRATION &&
	    purpose != MFG_CELL_COMMITMENT_PURPOSE_OPENING)
		return TEE_ERROR_BAD_PARAMETERS;
	if (!mfg_all_zero(request + MFG_CELL_COMMITMENT_REQ_OFF_RESERVED, 7))
		return TEE_ERROR_BAD_PARAMETERS;
	if (!mfg_commitment_request_field_valid(
			request + MFG_CELL_COMMITMENT_REQ_OFF_CHAIN_CONTEXT) ||
	    !mfg_commitment_request_field_valid(
			request + MFG_CELL_COMMITMENT_REQ_OFF_REGISTRY_ADDRESS) ||
	    !mfg_commitment_request_field_valid(
			request + MFG_CELL_COMMITMENT_REQ_OFF_REGISTERED_CELL_LEAF) ||
	    !mfg_commitment_request_field_valid(
			request + MFG_CELL_COMMITMENT_REQ_OFF_POLICY_CONTEXT) ||
	    mfg_all_zero(request + MFG_CELL_COMMITMENT_REQ_OFF_CHALLENGE,
			 MFG_HASH_SIZE))
		return TEE_ERROR_BAD_PARAMETERS;

	res = salt_load(salt, &commitment_epoch);
	if (res != TEE_SUCCESS)
		goto out;
	res = crypto_get_pubkey(pubkey);
	if (res != TEE_SUCCESS)
		goto out;

	memset(response, 0, MFG_CELL_COMMITMENT_RESPONSE_SIZE);
	memcpy(response, MFG_CELL_COMMITMENT_DOMAIN,
	       MFG_CELL_COMMITMENT_DOMAIN_SIZE);
	response[22] = 0;
	response[23] = MFG_CELL_COMMITMENT_VERSION;
	response[24] = 0;
	response[25] = MFG_CELL_COMMITMENT_BODY_SIZE;
	body = response + MFG_CELL_COMMITMENT_DOMAIN_SIZE + 4;
	body[MFG_CELL_COMMITMENT_BODY_OFF_PURPOSE] = purpose;
	memcpy(body + MFG_CELL_COMMITMENT_BODY_OFF_CHAIN_CONTEXT,
	       request + MFG_CELL_COMMITMENT_REQ_OFF_CHAIN_CONTEXT,
	       MFG_HASH_SIZE);
	memcpy(body + MFG_CELL_COMMITMENT_BODY_OFF_REGISTRY_ADDRESS,
	       request + MFG_CELL_COMMITMENT_REQ_OFF_REGISTRY_ADDRESS,
	       MFG_HASH_SIZE);
	memcpy(body + MFG_CELL_COMMITMENT_BODY_OFF_REGISTERED_CELL_LEAF,
	       request + MFG_CELL_COMMITMENT_REQ_OFF_REGISTERED_CELL_LEAF,
	       MFG_HASH_SIZE);
	if (mfg_poseidon2_bn254_hash2(
			request + MFG_CELL_COMMITMENT_REQ_OFF_REGISTERED_CELL_LEAF,
			salt,
			body + MFG_CELL_COMMITMENT_BODY_OFF_CELL_COMMITMENT) != 0) {
		res = TEE_ERROR_SECURITY;
		goto out;
	}
	mfg_put_be64(body + MFG_CELL_COMMITMENT_BODY_OFF_COMMITMENT_EPOCH,
		     commitment_epoch);
	memcpy(body + MFG_CELL_COMMITMENT_BODY_OFF_CHALLENGE,
	       request + MFG_CELL_COMMITMENT_REQ_OFF_CHALLENGE,
	       MFG_HASH_SIZE);
	res = crypto_sha256(pubkey, sizeof(pubkey),
			    body + MFG_CELL_COMMITMENT_BODY_OFF_RECEIPT_KEY_HASH);
	if (res != TEE_SUCCESS)
		goto out;
	memcpy(body + MFG_CELL_COMMITMENT_BODY_OFF_POLICY_CONTEXT,
	       request + MFG_CELL_COMMITMENT_REQ_OFF_POLICY_CONTEXT,
	       MFG_HASH_SIZE);

	res = crypto_sha256(response, MFG_CELL_COMMITMENT_STATEMENT_SIZE, digest);
	if (res != TEE_SUCCESS)
		goto out;
	res = crypto_sign(digest,
			  response + MFG_CELL_COMMITMENT_STATEMENT_SIZE);
	if (res != TEE_SUCCESS)
		goto out;
	params[1].memref.size = MFG_CELL_COMMITMENT_RESPONSE_SIZE;
	IMSG("mfg_ta: issued cell commitment statement purpose=%u epoch=%llu",
	     purpose, (unsigned long long)commitment_epoch);
out:
	memset(salt, 0, sizeof(salt));
	memset(pubkey, 0, sizeof(pubkey));
	memset(digest, 0, sizeof(digest));
	if (res != TEE_SUCCESS)
		memset(response, 0, MFG_CELL_COMMITMENT_RESPONSE_SIZE);
	return res;
}

/* ----------------------------------------------------------------
 * CMD_GET_PUBKEY
 * ---------------------------------------------------------------- */

static TEE_Result cmd_get_pubkey(uint32_t ptypes, TEE_Param params[4])
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT,
				       TEE_PARAM_TYPE_NONE,
				       TEE_PARAM_TYPE_NONE,
				       TEE_PARAM_TYPE_NONE);
	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;
	if (params[0].memref.size < MFG_PUBKEY_SIZE)
		return TEE_ERROR_SHORT_BUFFER;

	TEE_Result res = crypto_get_pubkey(params[0].memref.buffer);
	if (res == TEE_SUCCESS)
		params[0].memref.size = MFG_PUBKEY_SIZE;
	return res;
}
#endif /* identity commands */

/* ----------------------------------------------------------------
 * GP Entry Points
 * ---------------------------------------------------------------- */

TEE_Result TA_CreateEntryPoint(void)
{
	IMSG("mfg_ta: create");
	prc_lease_time_reset();
#if defined(PRC_TEST_ONLY_POLICY)
	/* A placeholder-policy image must never be usable on a real target. */
	return TEE_ERROR_SECURITY;
#else
	return TEE_SUCCESS;
#endif
}

void TA_DestroyEntryPoint(void)
{
	IMSG("mfg_ta: destroy");
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t pt __unused,
				    TEE_Param params[4] __unused,
				    void **sess __unused)
{
	IMSG("mfg_ta: session opened");
	return TEE_SUCCESS;
}

void TA_CloseSessionEntryPoint(void *sess __unused)
{
	IMSG("mfg_ta: session closed");
}

#if defined(PRC_KEY_COMMISSION_PROFILE) || defined(PRC_STATE_COMMISSION_PROFILE)
/* Controlled commissioning images expose only key readback and one exclusive
 * creation action. They never sign commands or accept a lease. Loading these
 * same-UUID images is an operational authority requiring separate controls. */
#ifdef PRC_KEY_COMMISSION_PROFILE
/* First-time device setup: the receipt key, the cell salt and the command key,
 * in that order, only when none of them and no lease state exists. Each object
 * is created without overwrite. A failure after an earlier object was created
 * is returned as is and nothing is removed: the operator inspects the device
 * and never repeats CREATE after an uncertain result. */
static TEE_Result prc_commission_create_keys(void)
{
    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    uint8_t salt[MFG_CELL_SALT_SIZE];
    uint64_t epoch = 0;
    TEE_Result result;

    result = crypto_receipt_key_require_absent();
    if (result != TEE_SUCCESS) return result;
    result = salt_require_absent();
    if (result != TEE_SUCCESS) return result;
    result = prc_key_open(&key);
    if (result == TEE_SUCCESS) {
        TEE_CloseObject(key);
        return TEE_ERROR_ACCESS_CONFLICT;
    }
    if (result != TEE_ERROR_ITEM_NOT_FOUND) return result;

    result = crypto_commission_receipt_key();
    if (result != TEE_SUCCESS) return result;
    result = salt_commission(salt, &epoch);
    memset(salt, 0, sizeof(salt));
    if (result != TEE_SUCCESS) return result;
    return prc_key_create();
}
#endif

static TEE_Result prc_commission_command(uint32_t cmd, uint32_t pt, TEE_Param p[4])
{
    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    TEE_Result result;
    /* Command key x || y, then receipt key x || y. */
    uint8_t identity[MFG_PRC_COMMISSION_IDENTITY_SIZE];

    if (cmd == CMD_PRC_COMMISSION_IDENTITY) {
        if (pt != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT, 0, 0, 0) ||
            !p[0].memref.buffer) return TEE_ERROR_BAD_PARAMETERS;
        if (p[0].memref.size < sizeof(identity)) {
            p[0].memref.size = sizeof(identity);
            return TEE_ERROR_SHORT_BUFFER;
        }
        result = TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_WRITE | TEE_MEMORY_ACCESS_ANY_OWNER,
                                             p[0].memref.buffer, sizeof(identity));
        if (result != TEE_SUCCESS) return result;
        result = prc_key_open(&key);
        if (result != TEE_SUCCESS) return result;
        result = prc_key_public(key, identity);
        TEE_CloseObject(key);
        if (result != TEE_SUCCESS) return result;
        /* The same bytes CMD_GET_PUBKEY returns in the production image. */
        result = crypto_get_pubkey(identity + MFG_PUBKEY_SIZE);
        if (result != TEE_SUCCESS) return result;
        TEE_MemMove(p[0].memref.buffer, identity, sizeof(identity));
        p[0].memref.size = sizeof(identity);
        return TEE_SUCCESS;
    }
    if (cmd != CMD_PRC_COMMISSION_CREATE || pt != TEE_PARAM_TYPES(0, 0, 0, 0))
        return TEE_ERROR_NOT_SUPPORTED;
    result = prc_state_require_absent();
    if (result != TEE_SUCCESS) return result;
#ifdef PRC_KEY_COMMISSION_PROFILE
    return prc_commission_create_keys();
#else
    result = prc_key_open(&key);
    if (result != TEE_SUCCESS) return result;
    TEE_CloseObject(key);
    return prc_state_create();
#endif
}
#endif

TEE_Result TA_InvokeCommandEntryPoint(void *sess __unused,
				      uint32_t cmd,
				      uint32_t ptypes,
				      TEE_Param params[4])
{
#if defined(PRC_KEY_COMMISSION_PROFILE) || defined(PRC_STATE_COMMISSION_PROFILE)
    return prc_commission_command(cmd, ptypes, params);
#else
    /* Lease commands and the three identity commands only. There is no
     * actuation, initialization, salt or maintenance endpoint. OPEN remains
     * the coordinator's cache gate. */
    switch (cmd) {
    case CMD_PRC_LEASE_BEGIN: return prc_lease_open(ptypes, params);
    case CMD_PRC_LEASE_AUTHORIZE: return prc_lease_authorize(ptypes, params);
    case CMD_PRC_LEASE_VERIFY: return prc_lease_verify(ptypes, params);
    case CMD_PRC_LEASE_BEGIN_RUN: return prc_lease_begin_run(ptypes, params);
    case CMD_PRC_LEASE_PENDING_INFO: return prc_lease_pending_info(ptypes, params);
    case CMD_CLOSE_JOB: return prc_lease_close(ptypes, params);
    case CMD_PROVIDER_END: return prc_lease_provider_end(ptypes, params);
    case CMD_ABORT_PENDING_AND_CLOSE: return prc_lease_abort(ptypes, params);
    case CMD_GET_STATE: return prc_lease_get(ptypes, params);
    case CMD_CONFIRM_STATE: return prc_lease_confirm(ptypes, params);
    case CMD_CELL_COMMITMENT_STATEMENT: {
        TEE_Result idle = prc_lease_require_statement_ready();
        if (idle != TEE_SUCCESS) return idle;
        return cmd_cell_commitment_statement(ptypes, params);
    }
    case CMD_GET_PUBKEY: return cmd_get_pubkey(ptypes, params);
    case CMD_ATTEST: return cmd_attest(ptypes, params);
    default:
        return TEE_ERROR_NOT_SUPPORTED;
    }
#endif
}

/* SPDX-License-Identifier: BSD-2-Clause */
#include <limits.h>
#include <string.h>
#include <crypto.h>
#include <prc_lease_auth.h>

/* These offsets are fixed by the versioned, big-endian signed wire format. */
enum {
    AGREEMENT_POLICY_OFFSET = 119,
    AGREEMENT_SCOPE_OFFSET = 151,
    INTENT_JOB_OFFSET = 20,
    INTENT_ORIGIN_OFFSET = 52,
    INTENT_CUSTOMER_OFFSET = 84,
    INTENT_POLICY_OFFSET = 148,
    INTENT_AGREEMENT_HASH_OFFSET = 180,
    INTENT_RECEIPT_SEQUENCE_OFFSET = 212,
    INTENT_OPERATION_ID_OFFSET = 216,
    INTENT_RUN_NONCE_OFFSET = 232,
    INTENT_SCENARIO_OFFSET = 248,
    INTENT_OPERATION_OFFSET = 249,
    INTENT_COMMAND_HASH_OFFSET = 250,
    INTENT_BINDING_HASH_OFFSET = 282,
    INTENT_CONTROLLER_MIN_OFFSET = 314,
    INTENT_CONTROLLER_MAX_OFFSET = 322,
    INTENT_EXPIRY_OFFSET = 330,
};

static const uint8_t agreement_domain[] = "PRC-LEASE-AGREEMENT-V1";
static const uint8_t intent_domain[] = "PRC-LEASE-INTENT-V1";
static const uint8_t execution_domain[] = "PRC-LEASE-EXECUTION-ID-V1";
static const uint8_t operation_domain[] = "PRC-LEASE-OPERATION-ID-V1";
_Static_assert(sizeof(agreement_domain) == 23, "agreement domain");
_Static_assert(sizeof(intent_domain) == 20, "intent domain");

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t get64(const uint8_t *p)
{
    return ((uint64_t)get32(p) << 32) | get32(p + 4);
}

static int nonzero(const uint8_t *p, size_t n)
{
    uint8_t value = 0;
    size_t i;

    for (i = 0; i < n; i++)
        value |= p[i];
    return value != 0;
}

TEE_Result prc_lease_check_agreement(const uint8_t *body, size_t body_len,
    const uint8_t *signature, size_t signature_len, const uint8_t job[32],
    const uint8_t customer[64], const uint8_t policy[32],
    uint8_t *scope_out, uint8_t agreement_hash[32])
{
    uint8_t digest[32];
    TEE_Result result;

    if (!body || !signature || !job || !customer || !policy || !scope_out ||
        !agreement_hash || body_len != PRC_LEASE_AGREEMENT_SIZE ||
        signature_len != PRC_LEASE_SIGNATURE_SIZE)
        return TEE_ERROR_BAD_PARAMETERS;

    if (!nonzero(job, 32) || !nonzero(customer, 64) || !nonzero(policy, 32) ||
        memcmp(body, agreement_domain, sizeof(agreement_domain)) ||
        memcmp(body + PRC_AGREEMENT_JOB_OFFSET, job, 32) ||
        memcmp(body + PRC_AGREEMENT_CUSTOMER_OFFSET, customer, 64) ||
        memcmp(body + AGREEMENT_POLICY_OFFSET, policy, 32) ||
        !body[AGREEMENT_SCOPE_OFFSET] || (body[AGREEMENT_SCOPE_OFFSET] & ~3u))
        return TEE_ERROR_SECURITY;

    result = crypto_sha256(body, body_len, digest);
    if (result != TEE_SUCCESS)
        return result;
    result = crypto_verify(customer, digest, signature);
    if (result != TEE_SUCCESS)
        return result;

    memcpy(agreement_hash, digest, sizeof(digest));
    *scope_out = body[AGREEMENT_SCOPE_OFFSET];
    return TEE_SUCCESS;
}

TEE_Result prc_lease_check_intent(const uint8_t *body, size_t body_len,
    const uint8_t *signature, size_t signature_len,
    const struct prc_lease_intent_expected *expected,
    struct prc_lease_intent_bounds *bounds_out)
{
    uint8_t digest[32];
    uint64_t min_sequence, max_sequence, max_expiry;
    TEE_Result result;

    if (!body || !signature || !expected || !bounds_out ||
        body_len != PRC_LEASE_INTENT_SIZE ||
        signature_len != PRC_LEASE_SIGNATURE_SIZE)
        return TEE_ERROR_BAD_PARAMETERS;

    if (!nonzero(expected->job, 32) || !nonzero(expected->origin, 32) ||
        !nonzero(expected->customer_xy, 64) || !nonzero(expected->policy, 32) ||
        !nonzero(expected->agreement_hash, 32) || !nonzero(expected->run_nonce, 16) ||
        !nonzero(expected->static_command_hash, 32) || !nonzero(expected->binding_hash, 32) ||
        expected->operation > 1 || expected->scenario > 3 ||
        (expected->scenario && expected->operation) || !expected->scope_mask ||
        (expected->scope_mask & ~3u) ||
        !(expected->scope_mask & (1u << expected->operation)) ||
        !expected->receipt_sequence || expected->receipt_sequence == UINT32_MAX)
        return TEE_ERROR_SECURITY;

    if (memcmp(body, intent_domain, sizeof(intent_domain)) ||
        memcmp(body + INTENT_JOB_OFFSET, expected->job, 32) ||
        memcmp(body + INTENT_ORIGIN_OFFSET, expected->origin, 32) ||
        memcmp(body + INTENT_CUSTOMER_OFFSET, expected->customer_xy, 64) ||
        memcmp(body + INTENT_POLICY_OFFSET, expected->policy, 32) ||
        memcmp(body + INTENT_AGREEMENT_HASH_OFFSET, expected->agreement_hash, 32) ||
        get32(body + INTENT_RECEIPT_SEQUENCE_OFFSET) != expected->receipt_sequence ||
        !nonzero(body + INTENT_OPERATION_ID_OFFSET, 16) ||
        memcmp(body + INTENT_RUN_NONCE_OFFSET, expected->run_nonce, 16) ||
        body[INTENT_SCENARIO_OFFSET] != expected->scenario ||
        body[INTENT_OPERATION_OFFSET] != expected->operation ||
        memcmp(body + INTENT_COMMAND_HASH_OFFSET, expected->static_command_hash, 32) ||
        memcmp(body + INTENT_BINDING_HASH_OFFSET, expected->binding_hash, 32))
        return TEE_ERROR_SECURITY;

    {
        uint8_t preimage[sizeof(operation_domain) + 32 + 32 + 4];
        uint8_t operation_hash[32];
        size_t offset = 0;

        memcpy(preimage + offset, operation_domain, sizeof(operation_domain));
        offset += sizeof(operation_domain);
        memcpy(preimage + offset, expected->job, 32);
        offset += 32;
        memcpy(preimage + offset, expected->origin, 32);
        offset += 32;
        memcpy(preimage + offset, body + INTENT_RECEIPT_SEQUENCE_OFFSET, 4);
        result = crypto_sha256(preimage, sizeof(preimage), operation_hash);
        if (result != TEE_SUCCESS)
            return result;
        if (!nonzero(operation_hash, 16) ||
            memcmp(body + INTENT_OPERATION_ID_OFFSET, operation_hash, 16))
            return TEE_ERROR_SECURITY;
    }

    min_sequence = get64(body + INTENT_CONTROLLER_MIN_OFFSET);
    max_sequence = get64(body + INTENT_CONTROLLER_MAX_OFFSET);
    max_expiry = get64(body + INTENT_EXPIRY_OFFSET);
    if (!min_sequence || min_sequence > max_sequence ||
        max_sequence > INT64_MAX || !max_expiry)
        return TEE_ERROR_SECURITY;

    result = crypto_sha256(body, body_len, digest);
    if (result != TEE_SUCCESS)
        return result;
    result = crypto_verify(expected->customer_xy, digest, signature);
    if (result != TEE_SUCCESS)
        return result;

    {
        uint8_t preimage[sizeof(execution_domain) + 32];
        uint8_t execution_hash[32];

        memcpy(preimage, execution_domain, sizeof(execution_domain));
        memcpy(preimage + sizeof(execution_domain), digest, sizeof(digest));
        result = crypto_sha256(preimage, sizeof(preimage), execution_hash);
        if (result != TEE_SUCCESS)
            return result;
        if (!nonzero(execution_hash, 16))
            return TEE_ERROR_SECURITY;
        memcpy(bounds_out->execution_id, execution_hash, 16);
    }

    memcpy(bounds_out->operation_id, body + INTENT_OPERATION_ID_OFFSET, 16);
    bounds_out->controller_sequence_min = min_sequence;
    bounds_out->controller_sequence_max = max_sequence;
    bounds_out->max_expiry_ns = max_expiry;
    return TEE_SUCCESS;
}

/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef PRC_LEASE_AUTH_H
#define PRC_LEASE_AUTH_H
#include <stddef.h>
#include <stdint.h>
#include <tee_internal_api.h>
#define PRC_LEASE_AGREEMENT_SIZE 152u
#define PRC_LEASE_INTENT_SIZE 338u
#define PRC_LEASE_SIGNATURE_SIZE 64u
#define PRC_AGREEMENT_JOB_OFFSET 23u
#define PRC_AGREEMENT_CUSTOMER_OFFSET 55u
/* All values in this structure MUST come from the protected active session or
 * be independently reconstructed from the canonical command/binding.  This
 * helper by itself is not an operation endpoint or a persistence mechanism. */
struct prc_lease_intent_expected {
    uint8_t job[32], origin[32], customer_xy[64], policy[32], agreement_hash[32];
    uint8_t run_nonce[16], static_command_hash[32], binding_hash[32];
    uint32_t receipt_sequence;
    uint8_t scope_mask, scenario, operation;
};
struct prc_lease_intent_bounds {
    uint8_t operation_id[16], execution_id[16];
    uint64_t controller_sequence_min, controller_sequence_max, max_expiry_ns;
};
TEE_Result prc_lease_check_agreement(const uint8_t *body,size_t body_len,
    const uint8_t *signature,size_t signature_len,const uint8_t job[32],
    const uint8_t customer[64],const uint8_t policy[32],
    uint8_t *scope_out,uint8_t agreement_hash[32]);
TEE_Result prc_lease_check_intent(const uint8_t *body,size_t body_len,
    const uint8_t *signature,size_t signature_len,
    const struct prc_lease_intent_expected *expected,
    struct prc_lease_intent_bounds *bounds_out);
#endif

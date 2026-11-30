/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef PRC_STATE_H
#define PRC_STATE_H
#include <stdint.h>
#include <tee_internal_api.h>
#define PRC_STATE_IDLE 1u
#define PRC_STATE_ACTIVE 2u
#define PRC_STATE_PENDING 3u
#define PRC_STATE_DONE 4u
#define PRC_STATE_AWAITING_CUSTOMER 5u
#define PRC_STATE_AWAITING_ABORT 6u
#define PRC_LEASE_NONE 0u
#define PRC_LEASE_RECEIPT0_PENDING 1u
#define PRC_LEASE_ACTIVE 2u
#define PRC_LEASE_CLOSED 3u
struct prc_state {
    uint32_t magic, version, status, scenario, next, must_new_boot;
    uint8_t policy[32], run_nonce[16], boot[32], last_execution[16];
    uint64_t last_sequence;
    uint8_t command_digest[32], context_digest[32], report_binding[32];
    uint32_t expected_count;
    /* One versioned object contains both lease and controller transition.
     * It is updated before any signed output is returned to normal world. */
    uint32_t lease_phase, receipt_sequence;
    uint8_t job[32], customer_xy[64], agreement_hash[32], scope_mask;
    uint8_t receipt0_hash[32], previous_receipt_hash[32];
    uint8_t current_receipt[334], operation_id[16];
    uint8_t report_result[88], abort_ack[320], abort_auth_hash[32];
    uint8_t checksum[32];
};
TEE_Result prc_state_create(void);
TEE_Result prc_state_require_absent(void);
TEE_Result prc_state_load(struct prc_state *s);
TEE_Result prc_state_store(struct prc_state *s);
#endif

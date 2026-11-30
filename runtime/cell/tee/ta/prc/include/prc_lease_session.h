/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef PRC_LEASE_SESSION_H
#define PRC_LEASE_SESSION_H
#include <tee_internal_api.h>
#include <receipt.h>
#include <prc_state.h>
TEE_Result prc_lease_authorize(uint32_t pt,TEE_Param p[4]);
TEE_Result prc_lease_begin_run(uint32_t pt,TEE_Param p[4]);
TEE_Result prc_lease_verify(uint32_t pt,TEE_Param p[4]);
TEE_Result prc_lease_require_idle(void);
TEE_Result prc_lease_require_statement_ready(void);
TEE_Result prc_lease_pending_info(uint32_t pt,TEE_Param p[4]);
TEE_Result prc_lease_close(uint32_t pt,TEE_Param p[4]);
TEE_Result prc_lease_provider_end(uint32_t pt,TEE_Param p[4]);
TEE_Result prc_lease_abort(uint32_t pt,TEE_Param p[4]);
TEE_Result prc_lease_get(uint32_t pt,TEE_Param p[4]);
TEE_Result prc_lease_open(uint32_t pt,TEE_Param p[4]);
TEE_Result prc_lease_confirm(uint32_t pt,TEE_Param p[4]);
TEE_Result prc_lease_sign_receipt(mfg_receipt_t *receipt,const struct prc_state *state);
void prc_lease_time_reset(void);
#endif

/* SPDX-License-Identifier: BSD-2-Clause */
/* TA-confined BN254 commitment secret storage. */
#ifndef __MFG_SALT_H__
#define __MFG_SALT_H__

#include <tee_internal_api.h>
#include <lease_execution_ta.h>

/*
 * Ordinary statement path: load and validate the existing record only.
 * ITEM_NOT_FOUND and corrupt records are returned to the caller unchanged;
 * this path never creates or replaces a salt.
 */
TEE_Result salt_load(uint8_t out[MFG_CELL_SALT_SIZE],
		     uint64_t *commitment_epoch);

#ifdef PRC_KEY_COMMISSION_PROFILE
/*
 * Key-commissioning image only. TEE_SUCCESS when no salt object exists,
 * TEE_ERROR_ACCESS_CONFLICT when one exists, otherwise the storage error.
 */
TEE_Result salt_require_absent(void);

/*
 * Key-commissioning image only (CMD_PRC_COMMISSION_CREATE).
 * Explicit commissioning path: create epoch 1 only when the object is absent.
 * The REE-backed store cannot prove that absence means virgin state and cannot
 * detect restoration of a valid old record. Authority approval is therefore
 * an external operational ceremony, not a rollback-resistant TA property.
 */
TEE_Result salt_commission(uint8_t out[MFG_CELL_SALT_SIZE],
			   uint64_t *commitment_epoch);
#endif

#endif /* __MFG_SALT_H__ */

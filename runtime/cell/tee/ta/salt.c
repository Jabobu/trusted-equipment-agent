/* SPDX-License-Identifier: BSD-2-Clause */
/* TA-confined canonical BN254 commitment secret storage. */

#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>

#include <lease_execution_ta.h>
#include <poseidon2_bn254.h>
#include <salt.h>

#define SALT_OBJ_ID      "mfg_ta_cell_salt_v1"
#define SALT_OBJ_ID_LEN  (sizeof(SALT_OBJ_ID) - 1)
#define SALT_RECORD_SIZE (8 + 8 + MFG_CELL_SALT_SIZE)
#define SALT_GENERATION_MAX_ATTEMPTS 128

static const uint8_t SALT_RECORD_MAGIC[8] = {
	'M', 'F', 'G', 'S', 'A', 'L', 'T', '1'
};

static uint64_t get_be64(const uint8_t *p)
{
	uint64_t value = 0;

	for (size_t i = 0; i < 8; i++)
		value = (value << 8) | p[i];
	return value;
}
#ifdef PRC_KEY_COMMISSION_PROFILE
static void put_be64(uint8_t *p, uint64_t value)
{
	for (size_t i = 0; i < 8; i++) {
		p[7 - i] = (uint8_t)value;
		value >>= 8;
	}
}
#endif
static TEE_Result load_salt(uint8_t out[MFG_CELL_SALT_SIZE], uint64_t *epoch)
{
	TEE_ObjectHandle obj = TEE_HANDLE_NULL;
	TEE_Result res;
	uint8_t record[SALT_RECORD_SIZE];
	size_t count = 0;

	res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
				       SALT_OBJ_ID, SALT_OBJ_ID_LEN,
				       TEE_DATA_FLAG_ACCESS_READ, &obj);
	if (res != TEE_SUCCESS)
		return res;

	res = TEE_ReadObjectData(obj, record, sizeof(record), &count);
	TEE_CloseObject(obj);
	if (res != TEE_SUCCESS)
		goto out;
	if (count != sizeof(record) ||
	    TEE_MemCompare(record, SALT_RECORD_MAGIC,
			   sizeof(SALT_RECORD_MAGIC)) != 0) {
		res = TEE_ERROR_CORRUPT_OBJECT;
		goto out;
	}
	*epoch = get_be64(record + 8);
	memcpy(out, record + 16, MFG_CELL_SALT_SIZE);
	if (*epoch == 0 || !mfg_bn254_field_is_canonical(out) ||
	    !mfg_bn254_field_is_nonzero(out)) {
		res = TEE_ERROR_CORRUPT_OBJECT;
		memset(out, 0, MFG_CELL_SALT_SIZE);
		*epoch = 0;
		goto out;
	}
	res = TEE_SUCCESS;
out:
	memset(record, 0, sizeof(record));
	return res;
}
#ifdef PRC_KEY_COMMISSION_PROFILE /* creation exists only in that image */
static TEE_Result create_salt(uint8_t out[MFG_CELL_SALT_SIZE], uint64_t *epoch)
{
	TEE_ObjectHandle obj = TEE_HANDLE_NULL;
	TEE_Result res;
	uint8_t record[SALT_RECORD_SIZE];
	bool generated = false;

	for (size_t attempt = 0; attempt < SALT_GENERATION_MAX_ATTEMPTS;
	     attempt++) {
		TEE_GenerateRandom(out, MFG_CELL_SALT_SIZE);
		if (mfg_bn254_field_is_canonical(out) &&
		    mfg_bn254_field_is_nonzero(out)) {
			generated = true;
			break;
		}
	}
	if (!generated) {
		memset(out, 0, MFG_CELL_SALT_SIZE);
		return TEE_ERROR_SECURITY;
	}

	*epoch = 1;
	memcpy(record, SALT_RECORD_MAGIC, sizeof(SALT_RECORD_MAGIC));
	put_be64(record + 8, *epoch);
	memcpy(record + 16, out, MFG_CELL_SALT_SIZE);

	res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
					 SALT_OBJ_ID, SALT_OBJ_ID_LEN,
					 TEE_DATA_FLAG_ACCESS_WRITE,
					 TEE_HANDLE_NULL,
					 record, sizeof(record), &obj);
	if (res != TEE_SUCCESS) {
		memset(out, 0, MFG_CELL_SALT_SIZE);
		memset(record, 0, sizeof(record));
		*epoch = 0;
		return res;
	}

	TEE_CloseObject(obj);
	memset(record, 0, sizeof(record));
	return TEE_SUCCESS;
}
#endif /* PRC_KEY_COMMISSION_PROFILE */
TEE_Result salt_load(uint8_t out[MFG_CELL_SALT_SIZE],
		     uint64_t *commitment_epoch)
{
	TEE_Result res;

	if (!out || !commitment_epoch)
		return TEE_ERROR_BAD_PARAMETERS;
	*commitment_epoch = 0;
	res = load_salt(out, commitment_epoch);
	if (res == TEE_SUCCESS) {
		IMSG("mfg_ta: loaded sealed commitment secret");
		return TEE_SUCCESS;
	}

	/* An absent ordinary-path record is a hard failure, never a create gate. */
	EMSG("mfg_ta: sealed commitment secret load failed: 0x%x", res);
	return res;
}

#ifdef PRC_KEY_COMMISSION_PROFILE
TEE_Result salt_require_absent(void)
{
	TEE_ObjectHandle obj = TEE_HANDLE_NULL;
	TEE_Result res;

	res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
				       SALT_OBJ_ID, SALT_OBJ_ID_LEN,
				       TEE_DATA_FLAG_ACCESS_READ, &obj);
	if (res == TEE_SUCCESS) {
		TEE_CloseObject(obj);
		return TEE_ERROR_ACCESS_CONFLICT;
	}
	return res == TEE_ERROR_ITEM_NOT_FOUND ? TEE_SUCCESS : res;
}

TEE_Result salt_commission(uint8_t out[MFG_CELL_SALT_SIZE],
			   uint64_t *commitment_epoch)
{
	TEE_Result res;

	if (!out || !commitment_epoch)
		return TEE_ERROR_BAD_PARAMETERS;
	memset(out, 0, MFG_CELL_SALT_SIZE);
	*commitment_epoch = 0;

	res = load_salt(out, commitment_epoch);
	if (res == TEE_SUCCESS) {
		memset(out, 0, MFG_CELL_SALT_SIZE);
		*commitment_epoch = 0;
		EMSG("mfg_ta: commitment secret already commissioned");
		return TEE_ERROR_ACCESS_CONFLICT;
	}
	memset(out, 0, MFG_CELL_SALT_SIZE);
	*commitment_epoch = 0;
	if (res != TEE_ERROR_ITEM_NOT_FOUND) {
		EMSG("mfg_ta: refusing to replace unreadable commitment secret: 0x%x",
		     res);
		return res;
	}

	/*
	 * TEE_CreatePersistentObject() is deliberately called without OVERWRITE.
	 * A concurrent creator therefore loses rather than replacing a lineage.
	 * REE deletion/rollback history remains undetectable by this backend.
	 */
	IMSG("mfg_ta: explicit commissioning of commitment secret epoch 1");
	return create_salt(out, commitment_epoch);
}
#endif /* PRC_KEY_COMMISSION_PROFILE */

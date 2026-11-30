/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * crypto.c — ECDSA secp256r1 receipt key for the Lease Execution TA.
 *
 * The key-commission image creates the receipt key once (first-time setup)
 * in OP-TEE Secure Storage. Every other image only reloads it; an absent or
 * unreadable key fails closed.
 */

#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>
#include <crypto.h>

/*
 * secp256r1 curve order n and half-order n/2 (big-endian, 32 bytes).
 * Noir's ecdsa_secp256r1::verify_signature requires s <= n/2 (low-s,
 * BIP-62 style).  TEE_AsymmetricSignDigest does NOT guarantee this,
 * so we normalize after every sign: if s > n/2, replace s with n - s.
 */
static const uint8_t SECP256R1_ORDER[32] = {
	0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
	0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
};

static const uint8_t SECP256R1_HALF_ORDER[32] = {
	0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00,
	0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42,
	0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8
};

/*
 * Compare two 32-byte big-endian integers.
 * Returns: >0 if a > b, 0 if a == b, <0 if a < b.
 */
static int bn_cmp_32(const uint8_t a[32], const uint8_t b[32])
{
	for (size_t i = 0; i < 32; i++) {
		if (a[i] != b[i])
			return (int)a[i] - (int)b[i];
	}
	return 0;
}

static int bn_is_zero_32(const uint8_t a[32])
{
	for (size_t i = 0; i < 32; i++) {
		if (a[i] != 0)
			return 0;
	}
	return 1;
}

/*
 * The rest of the protocol treats P-256 signatures as canonical raw r||s:
 * 1 <= r < n and 1 <= s <= n/2. Rejecting non-canonical client inputs here
 * prevents the TA from advancing a receipt chain that Noir/Python later reject.
 */
static int signature_is_low_s(const uint8_t sig[MFG_SIG_SIZE])
{
	const uint8_t *r = sig;
	const uint8_t *s = sig + 32;

	if (bn_is_zero_32(r) || bn_is_zero_32(s))
		return 0;
	if (bn_cmp_32(r, SECP256R1_ORDER) >= 0)
		return 0;
	if (bn_cmp_32(s, SECP256R1_HALF_ORDER) > 0)
		return 0;
	return 1;
}

/*
 * Compute result = order - val (mod order), both 32-byte big-endian.
 * Used to flip s to n - s for low-s normalization.
 */
static void bn_sub_order_32(const uint8_t val[32], uint8_t result[32])
{
	int borrow = 0;

	for (int i = 31; i >= 0; i--) {
		int diff = (int)SECP256R1_ORDER[i] - (int)val[i] - borrow;
		if (diff < 0) {
			diff += 256;
			borrow = 1;
		} else {
			borrow = 0;
		}
		result[i] = (uint8_t)diff;
	}
}

/*
 * Normalize signature to low-s form in-place.
 * sig layout: r[32] || s[32].
 * If s > n/2, replaces s with n - s.
 */
static void normalize_low_s(uint8_t sig[MFG_SIG_SIZE])
{
	uint8_t *s = sig + 32;

	if (bn_cmp_32(s, SECP256R1_HALF_ORDER) > 0) {
		uint8_t new_s[32];

		bn_sub_order_32(s, new_s);
		memcpy(s, new_s, 32);
		memset(new_s, 0, 32);
		DMSG("mfg_ta: normalized ECDSA signature to low-s");
	}
}

/* Secure Storage object ID for the keypair */
#define KEY_OBJ_ID		"mfg_ta_ecdsa_key"
#define KEY_OBJ_ID_LEN		16
#define KEY_SIZE_BITS		256

/* Cached keypair handle — lives for the TA's lifetime */
static TEE_ObjectHandle g_keypair = TEE_HANDLE_NULL;

/* ----------------------------------------------------------------
 * Internal: reload the commissioned keypair
 * ---------------------------------------------------------------- */

static TEE_Result load_keypair(void)
{
	TEE_ObjectHandle obj = TEE_HANDLE_NULL;
	TEE_Result res;
	uint8_t buf[32 * 3];
	size_t count;
	TEE_Attribute attrs[4];

	res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
				       KEY_OBJ_ID, KEY_OBJ_ID_LEN,
				       TEE_DATA_FLAG_ACCESS_READ, &obj);
	if (res != TEE_SUCCESS)
		return res;

	res = TEE_ReadObjectData(obj, buf, sizeof(buf), &count);
	TEE_CloseObject(obj);
	if (res != TEE_SUCCESS || count != sizeof(buf))
		return TEE_ERROR_CORRUPT_OBJECT;

	/* Rebuild transient key object */
	res = TEE_AllocateTransientObject(TEE_TYPE_ECDSA_KEYPAIR,
					  KEY_SIZE_BITS, &g_keypair);
	if (res != TEE_SUCCESS)
		goto out;

	TEE_InitRefAttribute(&attrs[0], TEE_ATTR_ECC_PUBLIC_VALUE_X,
			     buf, 32);
	TEE_InitRefAttribute(&attrs[1], TEE_ATTR_ECC_PUBLIC_VALUE_Y,
			     buf + 32, 32);
	TEE_InitRefAttribute(&attrs[2], TEE_ATTR_ECC_PRIVATE_VALUE,
			     buf + 64, 32);
	TEE_InitValueAttribute(&attrs[3], TEE_ATTR_ECC_CURVE,
			       TEE_ECC_CURVE_NIST_P256, 0);

	res = TEE_PopulateTransientObject(g_keypair, attrs, 4);
	if (res != TEE_SUCCESS) {
		TEE_FreeTransientObject(g_keypair);
		g_keypair = TEE_HANDLE_NULL;
	}

out:
	memset(buf, 0, sizeof(buf));
	return res;
}

/* ----------------------------------------------------------------
 * Public API
 * ---------------------------------------------------------------- */

TEE_Result crypto_get_keypair(TEE_ObjectHandle *key_handle)
{
	TEE_Result res;

	if (g_keypair != TEE_HANDLE_NULL) {
		*key_handle = g_keypair;
		return TEE_SUCCESS;
	}

	/* Try loading from Secure Storage */
	res = load_keypair();
	if (res == TEE_SUCCESS) {
		IMSG("mfg_ta: loaded ECDSA key from Secure Storage");
		*key_handle = g_keypair;
		return TEE_SUCCESS;
	}

	/* The commissioned receipt identity is required. Even absence must fail
	 * closed: silently making a new key would sever historical receipt and
	 * settlement bindings. */
	return res;
}

TEE_Result crypto_get_pubkey(uint8_t pubkey[MFG_PUBKEY_SIZE])
{
	TEE_ObjectHandle key;
	TEE_Result res;
	size_t sz;

	res = crypto_get_keypair(&key);
	if (res != TEE_SUCCESS)
		return res;

	/* OP-TEE returns each coordinate in minimal length: left-pad to 32 bytes. */
	for (size_t i = 0; i < 2; i++) {
		uint8_t tmp[32];

		sz = sizeof(tmp);
		res = TEE_GetObjectBufferAttribute(key, i ? TEE_ATTR_ECC_PUBLIC_VALUE_Y :
						   TEE_ATTR_ECC_PUBLIC_VALUE_X, tmp, &sz);
		if (res != TEE_SUCCESS)
			return res;
		if (!sz || sz > sizeof(tmp))
			return TEE_ERROR_BAD_FORMAT;
		memset(pubkey + 32 * i, 0, 32 - sz);
		memcpy(pubkey + 32 * i + 32 - sz, tmp, sz);
	}
	return TEE_SUCCESS;
}

TEE_Result crypto_sign(const uint8_t digest[MFG_HASH_SIZE],
		       uint8_t sig[MFG_SIG_SIZE])
{
	TEE_ObjectHandle key;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	TEE_Result res;
	size_t sig_len = MFG_SIG_SIZE;

	res = crypto_get_keypair(&key);
	if (res != TEE_SUCCESS) return res;

	res = TEE_AllocateOperation(&op, TEE_ALG_ECDSA_P256,
				    TEE_MODE_SIGN, KEY_SIZE_BITS);
	if (res != TEE_SUCCESS) return res;

	res = TEE_SetOperationKey(op, key);
	if (res != TEE_SUCCESS) goto out;

	res = TEE_AsymmetricSignDigest(op, NULL, 0,
				       digest, MFG_HASH_SIZE,
				       sig, &sig_len);
	if (res == TEE_SUCCESS)
		normalize_low_s(sig);
out:
	TEE_FreeOperation(op);
	return res;
}

TEE_Result crypto_verify(const uint8_t pubkey[MFG_PUBKEY_SIZE],
			 const uint8_t digest[MFG_HASH_SIZE],
			 const uint8_t sig[MFG_SIG_SIZE])
{
	TEE_ObjectHandle key = TEE_HANDLE_NULL;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	TEE_Result res;
	TEE_Attribute attrs[3];

	if (!signature_is_low_s(sig)) {
		DMSG("mfg_ta: rejecting non-canonical ECDSA signature");
		return TEE_ERROR_SIGNATURE_INVALID;
	}

	/* Build transient public key */
	res = TEE_AllocateTransientObject(TEE_TYPE_ECDSA_PUBLIC_KEY,
					  KEY_SIZE_BITS, &key);
	if (res != TEE_SUCCESS) return res;

	TEE_InitRefAttribute(&attrs[0], TEE_ATTR_ECC_PUBLIC_VALUE_X,
			     (void *)pubkey, 32);
	TEE_InitRefAttribute(&attrs[1], TEE_ATTR_ECC_PUBLIC_VALUE_Y,
			     (void *)(pubkey + 32), 32);
	TEE_InitValueAttribute(&attrs[2], TEE_ATTR_ECC_CURVE,
			       TEE_ECC_CURVE_NIST_P256, 0);

	res = TEE_PopulateTransientObject(key, attrs, 3);
	if (res != TEE_SUCCESS) goto out;

	res = TEE_AllocateOperation(&op, TEE_ALG_ECDSA_P256,
				    TEE_MODE_VERIFY, KEY_SIZE_BITS);
	if (res != TEE_SUCCESS) goto out;

	res = TEE_SetOperationKey(op, key);
	if (res != TEE_SUCCESS) goto out;

	res = TEE_AsymmetricVerifyDigest(op, NULL, 0,
					 digest, MFG_HASH_SIZE,
					 sig, MFG_SIG_SIZE);
out:
	if (op != TEE_HANDLE_NULL)
		TEE_FreeOperation(op);
	if (key != TEE_HANDLE_NULL)
		TEE_FreeTransientObject(key);
	return res;
}

TEE_Result crypto_sha256(const void *data, uint32_t len,
			 uint8_t out[MFG_HASH_SIZE])
{
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	TEE_Result res;
	size_t hash_len = MFG_HASH_SIZE;

	res = TEE_AllocateOperation(&op, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0);
	if (res != TEE_SUCCESS) return res;

	res = TEE_DigestDoFinal(op, data, len, out, &hash_len);
	TEE_FreeOperation(op);
	return res;
}

#ifdef PRC_KEY_COMMISSION_PROFILE
/* ----------------------------------------------------------------
 * Key-commissioning image only: create the receipt key once
 * ---------------------------------------------------------------- */

#define KEY_GENERATION_MAX_ATTEMPTS 64

/*
 * Export one key attribute as exactly 32 big-endian bytes. OP-TEE returns
 * bignum attributes in their minimal length, so a value with leading zero
 * bytes is shorter than 32 and is left-padded here.
 */
static TEE_Result export_attr_32(TEE_ObjectHandle key, uint32_t attr,
				 uint8_t out[32], size_t *significant)
{
	uint8_t tmp[32];
	size_t sz = sizeof(tmp);
	TEE_Result res;

	memset(out, 0, 32);
	res = TEE_GetObjectBufferAttribute(key, attr, tmp, &sz);
	if (res == TEE_SUCCESS && (!sz || sz > sizeof(tmp)))
		res = TEE_ERROR_BAD_FORMAT;
	if (res == TEE_SUCCESS) {
		memcpy(out + 32 - sz, tmp, sz);
		*significant = sz;
	}
	memset(tmp, 0, sizeof(tmp));
	return res;
}

TEE_Result crypto_receipt_key_require_absent(void)
{
	TEE_ObjectHandle obj = TEE_HANDLE_NULL;
	TEE_Result res;

	res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
				       KEY_OBJ_ID, KEY_OBJ_ID_LEN,
				       TEE_DATA_FLAG_ACCESS_READ, &obj);
	if (res == TEE_SUCCESS) {
		TEE_CloseObject(obj);
		return TEE_ERROR_ACCESS_CONFLICT;
	}
	return res == TEE_ERROR_ITEM_NOT_FOUND ? TEE_SUCCESS : res;
}

TEE_Result crypto_commission_receipt_key(void)
{
	TEE_ObjectHandle key = TEE_HANDLE_NULL;
	TEE_ObjectHandle obj = TEE_HANDLE_NULL;
	TEE_Attribute curve;
	TEE_Result res;
	uint8_t buf[32 * 3]; /* x(32) || y(32) || d(32), as load_keypair reads */
	size_t x_len = 0, y_len = 0, d_len = 0;
	bool generated = false;

	res = crypto_receipt_key_require_absent();
	if (res != TEE_SUCCESS)
		return res;

	TEE_InitValueAttribute(&curve, TEE_ATTR_ECC_CURVE,
			       TEE_ECC_CURVE_NIST_P256, 0);
	/*
	 * Keep only a key whose public coordinates both have 32 significant
	 * bytes, so readers that assume full-length coordinates stay correct
	 * (crypto_get_pubkey pads; earlier releases did not). A short
	 * coordinate has probability about 2^-7 per key.
	 */
	for (size_t attempt = 0; attempt < KEY_GENERATION_MAX_ATTEMPTS;
	     attempt++) {
		res = TEE_AllocateTransientObject(TEE_TYPE_ECDSA_KEYPAIR,
						  KEY_SIZE_BITS, &key);
		if (res != TEE_SUCCESS)
			goto out;
		res = TEE_GenerateKey(key, KEY_SIZE_BITS, &curve, 1);
		if (res == TEE_SUCCESS)
			res = export_attr_32(key, TEE_ATTR_ECC_PUBLIC_VALUE_X,
					     buf, &x_len);
		if (res == TEE_SUCCESS)
			res = export_attr_32(key, TEE_ATTR_ECC_PUBLIC_VALUE_Y,
					     buf + 32, &y_len);
		if (res == TEE_SUCCESS)
			res = export_attr_32(key, TEE_ATTR_ECC_PRIVATE_VALUE,
					     buf + 64, &d_len);
		TEE_FreeTransientObject(key);
		key = TEE_HANDLE_NULL;
		if (res != TEE_SUCCESS)
			goto out;
		if (x_len == 32 && y_len == 32) {
			generated = true;
			break;
		}
		memset(buf, 0, sizeof(buf));
	}
	if (!generated) {
		res = TEE_ERROR_SECURITY;
		goto out;
	}

	/*
	 * Created without the overwrite flag: a concurrent or repeated
	 * creator loses with TEE_ERROR_ACCESS_CONFLICT rather than replacing
	 * the identity.
	 */
	res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
					 KEY_OBJ_ID, KEY_OBJ_ID_LEN,
					 TEE_DATA_FLAG_ACCESS_READ,
					 TEE_HANDLE_NULL,
					 buf, sizeof(buf), &obj);
	if (res == TEE_SUCCESS) {
		TEE_CloseObject(obj);
		IMSG("mfg_ta: commissioned receipt key");
	}
out:
	memset(buf, 0, sizeof(buf));
	return res;
}
#endif /* PRC_KEY_COMMISSION_PROFILE */

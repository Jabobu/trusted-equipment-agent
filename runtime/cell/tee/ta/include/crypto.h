/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * crypto.h — ECDSA secp256r1 key management, signing, and verification.
 */
#ifndef __CRYPTO_H__
#define __CRYPTO_H__

#include <tee_internal_api.h>
#include <lease_execution_ta.h>

/*
 * Load the commissioned ECDSA receipt keypair from Secure Storage.
 * Never creates a key: a missing or corrupt key is returned as an error.
 *
 * key_handle receives the transient object handle (caller must not free
 * it — it is cached globally for the TA lifetime).
 */
TEE_Result crypto_get_keypair(TEE_ObjectHandle *key_handle);

/*
 * Export the public key as x[32] || y[32] (64 bytes).
 */
TEE_Result crypto_get_pubkey(uint8_t pubkey[MFG_PUBKEY_SIZE]);

/*
 * Sign a SHA-256 digest (32 bytes) with the Jetson private key.
 * sig receives r[32] || s[32] (64 bytes).
 */
TEE_Result crypto_sign(const uint8_t digest[MFG_HASH_SIZE],
		       uint8_t sig[MFG_SIG_SIZE]);

/*
 * Verify a signature against a public key.
 * pubkey: x[32]||y[32].  digest: 32 bytes.  sig: r[32]||s[32].
 * Returns TEE_SUCCESS if valid, TEE_ERROR_SIGNATURE_INVALID otherwise.
 */
TEE_Result crypto_verify(const uint8_t pubkey[MFG_PUBKEY_SIZE],
			 const uint8_t digest[MFG_HASH_SIZE],
			 const uint8_t sig[MFG_SIG_SIZE]);

/*
 * Compute SHA-256 of arbitrary data.
 */
TEE_Result crypto_sha256(const void *data, uint32_t len,
			 uint8_t out[MFG_HASH_SIZE]);

#ifdef PRC_KEY_COMMISSION_PROFILE
/*
 * Key-commissioning image only. TEE_SUCCESS when no receipt key object
 * exists, TEE_ERROR_ACCESS_CONFLICT when one exists, otherwise the storage
 * error.
 */
TEE_Result crypto_receipt_key_require_absent(void);

/*
 * Key-commissioning image only: generate a P-256 receipt keypair and store it
 * once as x || y || d (96 bytes), the format crypto_get_keypair() reloads.
 * Never replaces an existing object (TEE_ERROR_ACCESS_CONFLICT).
 */
TEE_Result crypto_commission_receipt_key(void);
#endif

#endif /* __CRYPTO_H__ */

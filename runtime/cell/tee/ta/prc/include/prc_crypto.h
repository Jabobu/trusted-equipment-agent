/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef PRC_CRYPTO_H
#define PRC_CRYPTO_H
#include <tee_internal_api.h>
#include <stdint.h>
#include <stddef.h>
TEE_Result prc_key_open(TEE_ObjectHandle *key);
TEE_Result prc_key_create(void);
TEE_Result prc_key_public(TEE_ObjectHandle key, uint8_t xy[64]);
TEE_Result prc_sign(TEE_ObjectHandle key, const uint8_t digest[32], uint8_t sig[64]);
TEE_Result prc_verify(const uint8_t xy[64], const uint8_t digest[32], const uint8_t sig[64]);
TEE_Result prc_hash(const void *data, size_t len, uint8_t digest[32]);
#endif

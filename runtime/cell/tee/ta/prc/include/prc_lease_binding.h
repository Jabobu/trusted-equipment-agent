/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef PRC_LEASE_BINDING_H
#define PRC_LEASE_BINDING_H
#include <stddef.h>
#include <stdint.h>
#define PRC_LEASE_BINDING_MAX 8192u
#define PRC_LEASE_RUNTIME_MAX 65536u
/* Hash callback returns 1 on success. Inputs must be trusted snapshots. Static
 * hash is over the v3 map with run_id and runtime_metadata_sha256 removed. */
typedef int (*prc_lease_hash_fn)(const uint8_t *, size_t, uint8_t out[32]);
int prc_lease_validate_binding(const uint8_t *binding, size_t binding_len,
    const uint8_t *runtime_json, size_t runtime_len, const uint8_t static_binding_hash[32],
    const uint8_t signed_binding_hash[32], uint8_t scenario, uint8_t operation,
    const uint8_t nonce[16], prc_lease_hash_fn hash);
#endif

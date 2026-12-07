/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef __MFG_POSEIDON2_BN254_H__
#define __MFG_POSEIDON2_BN254_H__

#include <stdbool.h>
#include <stdint.h>

#define MFG_BN254_FIELD_SIZE 32

/* Canonical inputs encode integers strictly below the BN254 scalar-field modulus in 32 big-endian bytes. */
bool mfg_bn254_field_is_canonical(
	const uint8_t value[MFG_BN254_FIELD_SIZE]);

bool mfg_bn254_field_is_nonzero(
	const uint8_t value[MFG_BN254_FIELD_SIZE]);

/*
 * Exact two-field hash used by Noir poseidon v0.2.6 and Barretenberg
 * v4.2.0-aztecnr-rc.2. Inputs and output are canonical 32-byte big-endian
 * BN254 scalar-field elements.
 */
int mfg_poseidon2_bn254_hash2(
	const uint8_t left[MFG_BN254_FIELD_SIZE],
	const uint8_t right[MFG_BN254_FIELD_SIZE],
	uint8_t out[MFG_BN254_FIELD_SIZE]);

#endif /* __MFG_POSEIDON2_BN254_H__ */

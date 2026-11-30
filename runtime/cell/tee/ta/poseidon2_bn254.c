/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Poseidon2 over the BN254 scalar field.
 *
 * The permutation shape and constants are pinned to AztecProtocol/
 * aztec-packages v4.2.0-aztecnr-rc.2. The rate-3/capacity-1 sponge IV is
 * input_length << 64, so the two-input commitment needs one permutation.
 *
 * Field multiplication intentionally uses a fixed 256-step double-and-add
 * schedule. Commitment statements are infrequent, and this compact path is
 * easier to audit across the host KAT and OP-TEE builds than an architecture-
 * specific Montgomery implementation. Secret-dependent choices use masks.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <poseidon2_bn254.h>

typedef struct {
	/* Little-endian 64-bit limbs, always reduced modulo MFG_BN254_MODULUS. */
	uint64_t limb[4];
} mfg_bn254_t;

static const mfg_bn254_t MFG_BN254_MODULUS = {
	{
		UINT64_C(0x43e1f593f0000001),
		UINT64_C(0x2833e84879b97091),
		UINT64_C(0xb85045b68181585d),
		UINT64_C(0x30644e72e131a029),
	}
};

#include "poseidon2_bn254_constants.h"

static uint64_t load_be64(const uint8_t *p)
{
	uint64_t value = 0;

	for (size_t i = 0; i < 8; i++)
		value = (value << 8) | p[i];
	return value;
}

static void store_be64(uint8_t *p, uint64_t value)
{
	for (size_t i = 0; i < 8; i++) {
		p[7 - i] = (uint8_t)value;
		value >>= 8;
	}
}

static int field_cmp(const mfg_bn254_t *left, const mfg_bn254_t *right)
{
	for (size_t i = 4; i > 0; i--) {
		size_t limb = i - 1;

		if (left->limb[limb] < right->limb[limb])
			return -1;
		if (left->limb[limb] > right->limb[limb])
			return 1;
	}
	return 0;
}

static void field_from_be_unchecked(const uint8_t in[MFG_BN254_FIELD_SIZE],
				    mfg_bn254_t *out)
{
	for (size_t i = 0; i < 4; i++)
		out->limb[3 - i] = load_be64(in + i * 8);
}

static void field_to_be(const mfg_bn254_t *in,
			uint8_t out[MFG_BN254_FIELD_SIZE])
{
	for (size_t i = 0; i < 4; i++)
		store_be64(out + i * 8, in->limb[3 - i]);
}

static uint64_t sub_raw(mfg_bn254_t *out, const mfg_bn254_t *left,
			const mfg_bn254_t *right)
{
	uint64_t borrow = 0;

	for (size_t i = 0; i < 4; i++) {
		uint64_t first = left->limb[i] - right->limb[i];
		uint64_t borrow_first = left->limb[i] < right->limb[i];
		uint64_t second = first - borrow;
		uint64_t borrow_second = first < borrow;

		out->limb[i] = second;
		borrow = borrow_first | borrow_second;
	}
	return borrow;
}

static mfg_bn254_t field_add(const mfg_bn254_t *left,
			     const mfg_bn254_t *right)
{
	mfg_bn254_t sum;
	mfg_bn254_t reduced;
	uint64_t carry = 0;
	uint64_t borrow;
	uint64_t use_reduced;

	/* left,right < p and 2p < 2^255, so the final carry is always zero. */
	for (size_t i = 0; i < 4; i++) {
		uint64_t first = left->limb[i] + right->limb[i];
		uint64_t carry_first = first < left->limb[i];
		uint64_t second = first + carry;
		uint64_t carry_second = second < first;

		sum.limb[i] = second;
		carry = carry_first | carry_second;
	}

	borrow = sub_raw(&reduced, &sum, &MFG_BN254_MODULUS);
	use_reduced = UINT64_C(0) - (borrow ^ UINT64_C(1));
	for (size_t i = 0; i < 4; i++) {
		sum.limb[i] = (reduced.limb[i] & use_reduced) |
			      (sum.limb[i] & ~use_reduced);
	}
	return sum;
}

static mfg_bn254_t field_mul(const mfg_bn254_t *left,
			     const mfg_bn254_t *right)
{
	mfg_bn254_t result = { { 0, 0, 0, 0 } };
	mfg_bn254_t addend = *left;

	for (size_t limb = 0; limb < 4; limb++) {
		for (size_t bit = 0; bit < 64; bit++) {
			uint64_t selected =
				UINT64_C(0) - ((right->limb[limb] >> bit) & 1);
			mfg_bn254_t masked;

			for (size_t i = 0; i < 4; i++)
				masked.limb[i] = addend.limb[i] & selected;
			result = field_add(&result, &masked);
			addend = field_add(&addend, &addend);
		}
	}
	return result;
}

static mfg_bn254_t field_sbox5(const mfg_bn254_t *value)
{
	mfg_bn254_t square = field_mul(value, value);
	mfg_bn254_t fourth = field_mul(&square, &square);

	return field_mul(value, &fourth);
}

static void external_matrix(mfg_bn254_t state[4])
{
	mfg_bn254_t t0 = field_add(&state[0], &state[1]);
	mfg_bn254_t t1 = field_add(&state[2], &state[3]);
	mfg_bn254_t t2 = field_add(&state[1], &state[1]);
	mfg_bn254_t t3 = field_add(&state[3], &state[3]);
	mfg_bn254_t t4;
	mfg_bn254_t t5;
	mfg_bn254_t t6;
	mfg_bn254_t t7;

	t2 = field_add(&t2, &t1);
	t3 = field_add(&t3, &t0);
	t4 = field_add(&t1, &t1);
	t4 = field_add(&t4, &t4);
	t4 = field_add(&t4, &t3);
	t5 = field_add(&t0, &t0);
	t5 = field_add(&t5, &t5);
	t5 = field_add(&t5, &t2);
	t6 = field_add(&t3, &t5);
	t7 = field_add(&t2, &t4);

	state[0] = t6;
	state[1] = t5;
	state[2] = t7;
	state[3] = t4;
}

static void internal_matrix(mfg_bn254_t state[4])
{
	mfg_bn254_t original[4];
	mfg_bn254_t sum;

	memcpy(original, state, sizeof(original));
	sum = field_add(&original[0], &original[1]);
	sum = field_add(&sum, &original[2]);
	sum = field_add(&sum, &original[3]);
	for (size_t i = 0; i < 4; i++) {
		mfg_bn254_t product = field_mul(
			&original[i], &MFG_POSEIDON2_INTERNAL_DIAG_MINUS_ONE[i]);

		state[i] = field_add(&product, &sum);
	}
}

static void full_round(mfg_bn254_t state[4], size_t round)
{
	for (size_t i = 0; i < 4; i++) {
		state[i] = field_add(&state[i],
				     &MFG_POSEIDON2_ROUND_CONSTANTS[round][i]);
		state[i] = field_sbox5(&state[i]);
	}
	external_matrix(state);
}

static void poseidon2_permutation(mfg_bn254_t state[4])
{
	external_matrix(state);
	for (size_t round = 0; round < 4; round++)
		full_round(state, round);
	for (size_t round = 4; round < 60; round++) {
		state[0] = field_add(
			&state[0], &MFG_POSEIDON2_ROUND_CONSTANTS[round][0]);
		state[0] = field_sbox5(&state[0]);
		internal_matrix(state);
	}
	for (size_t round = 60; round < 64; round++)
		full_round(state, round);
}

bool mfg_bn254_field_is_canonical(
	const uint8_t value[MFG_BN254_FIELD_SIZE])
{
	mfg_bn254_t field;

	if (!value)
		return false;
	field_from_be_unchecked(value, &field);
	return field_cmp(&field, &MFG_BN254_MODULUS) < 0;
}

bool mfg_bn254_field_is_nonzero(
	const uint8_t value[MFG_BN254_FIELD_SIZE])
{
	uint8_t combined = 0;

	if (!value)
		return false;
	for (size_t i = 0; i < MFG_BN254_FIELD_SIZE; i++)
		combined |= value[i];
	return combined != 0;
}

int mfg_poseidon2_bn254_hash2(
	const uint8_t left[MFG_BN254_FIELD_SIZE],
	const uint8_t right[MFG_BN254_FIELD_SIZE],
	uint8_t out[MFG_BN254_FIELD_SIZE])
{
	mfg_bn254_t state[4] = { 0 };

	if (!left || !right || !out)
		return -1;
	if (!mfg_bn254_field_is_canonical(left) ||
	    !mfg_bn254_field_is_canonical(right))
		return -1;

	field_from_be_unchecked(left, &state[0]);
	field_from_be_unchecked(right, &state[1]);
	/* FieldSponge IV for a two-element input: input_length << 64. */
	state[3].limb[1] = 2;
	poseidon2_permutation(state);
	field_to_be(&state[0], out);
	return 0;
}

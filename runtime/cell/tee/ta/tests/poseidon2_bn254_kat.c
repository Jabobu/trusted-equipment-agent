/* SPDX-License-Identifier: BSD-2-Clause */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include <poseidon2_bn254.h>

struct vector {
	const char *left;
	const char *right;
	const char *expected;
};

static const struct vector VECTORS[] = {
	{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0b63a53787021a4a962a452c2921b3663aff1ffd8d5510540f8e659e782956f1",
	},
	{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000001",
		"0dd6d785caa3fe1ad139a40b6bd26fccbd6c8697573b0e34489c740533db5cc8",
	},
	{
		"0000000000000000000000000000000000000000000000000000000000000001",
		"30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000",
		"1ebf084e691032f70ba6facbde2ceb7ab6b07632160f6ff1c55ca18b995152f1",
	},
	{
		"0000000000000000000000000000000000000000000000000123456789abcdef",
		"02f123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
		"0831064cbadde422f6ea80b7a940fb834ee1d93a1bfd71b1bd4544e4a28c5956",
	},
	{
		"30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000",
		"30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000",
		"16ab2bdbff8e66f191cd6d39f6ad3af51d8a7e41f4c59942dd21713e4aebcc2d",
	},
};

static int nibble(char value)
{
	if (value >= '0' && value <= '9')
		return value - '0';
	if (value >= 'a' && value <= 'f')
		return value - 'a' + 10;
	return -1;
}

static int decode32(const char *hex, uint8_t out[32])
{
	if (strlen(hex) != 64)
		return -1;
	for (size_t i = 0; i < 32; i++) {
		int high = nibble(hex[i * 2]);
		int low = nibble(hex[i * 2 + 1]);

		if (high < 0 || low < 0)
			return -1;
		out[i] = (uint8_t)((high << 4) | low);
	}
	return 0;
}

int main(void)
{
	for (size_t i = 0; i < sizeof(VECTORS) / sizeof(VECTORS[0]); i++) {
		uint8_t left[32];
		uint8_t right[32];
		uint8_t expected[32];
		uint8_t actual[32];

		if (decode32(VECTORS[i].left, left) ||
		    decode32(VECTORS[i].right, right) ||
		    decode32(VECTORS[i].expected, expected) ||
		    mfg_poseidon2_bn254_hash2(left, right, actual) ||
		    memcmp(actual, expected, sizeof(actual))) {
			fprintf(stderr, "Poseidon2 KAT %zu failed\n", i);
			return 1;
		}
	}

	{
		uint8_t modulus[32];
		uint8_t zero[32] = { 0 };
		uint8_t out[32];

		decode32(
			"30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001",
			modulus);
		if (mfg_bn254_field_is_canonical(modulus) ||
		    mfg_poseidon2_bn254_hash2(modulus, zero, out) == 0) {
			fprintf(stderr, "non-canonical modulus was accepted\n");
			return 1;
		}
	}

	puts("POSEIDON2_BN254_C_KAT_OK vectors=5 invalid=1");
	return 0;
}

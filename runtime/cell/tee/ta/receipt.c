/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * receipt.c — Receipt serialization, hashing, and chaining.
 */

#include <tee_internal_api.h>
#include <string.h>
#include <receipt.h>

const uint8_t MFG_RECEIPT_V2_DOMAIN[MFG_HASH_SIZE] = {
	0x1b, 0x1f, 0x26, 0xb3, 0x93, 0x1f, 0x55, 0xcb,
	0xf1, 0xe5, 0x6f, 0x11, 0x1f, 0x6f, 0x7d, 0x28,
	0x45, 0xc5, 0x2e, 0x47, 0x6d, 0xc9, 0x0d, 0x06,
	0x1e, 0xa3, 0x17, 0x1d, 0x16, 0x0b, 0xea, 0x8a
};

/* Little-endian helpers */
static void put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v);
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static uint32_t get_le32(const uint8_t *p)
{
	return (uint32_t)p[0]
	     | ((uint32_t)p[1] << 8)
	     | ((uint32_t)p[2] << 16)
	     | ((uint32_t)p[3] << 24);
}

static void put_le64(uint8_t *p, uint64_t v)
{
	put_le32(p, (uint32_t)v);
	put_le32(p + 4, (uint32_t)(v >> 32));
}

static uint64_t get_le64(const uint8_t *p)
{
	return (uint64_t)get_le32(p)
	     | ((uint64_t)get_le32(p + 4) << 32);
}

void receipt_serialize(const mfg_receipt_t *r, uint8_t buf[MFG_RECEIPT_SIZE])
{
	uint8_t *p = buf;

	memcpy(p, r->job_id, 32);           p += 32;  /*   0 */
	put_le32(p, r->sequence);            p += 4;   /*  32 */
	memcpy(p, r->prev_hash, 32);         p += 32;  /*  36 */
	memcpy(p, r->command_digest, 32);    p += 32;  /*  68 */
	*p++ = r->policy_verdict;                       /* 100 */
	memcpy(p, r->sensor_digest, 32);     p += 32;  /* 101 */
	*p++ = r->post_fk_ok;                           /* 133 */
	put_le64(p, r->timestamp_ms);        p += 8;   /* 134 */
	memcpy(p, r->receipt_domain, 32);    p += 32;  /* 142 */
	memcpy(p, r->origin_hash, 32);       p += 32;  /* 174 */
	memcpy(p, r->jetson_sig, 64);        p += 64;  /* 206 */
	memcpy(p, r->client_cosig, 64);      p += 64;  /* 270 */
	/* p == buf + 334 */
}

void receipt_deserialize(const uint8_t buf[MFG_RECEIPT_SIZE], mfg_receipt_t *r)
{
	const uint8_t *p = buf;

	memcpy(r->job_id, p, 32);            p += 32;
	r->sequence = get_le32(p);            p += 4;
	memcpy(r->prev_hash, p, 32);         p += 32;
	memcpy(r->command_digest, p, 32);     p += 32;
	r->policy_verdict = *p++;
	memcpy(r->sensor_digest, p, 32);      p += 32;
	r->post_fk_ok = *p++;
	r->timestamp_ms = get_le64(p);        p += 8;
	memcpy(r->receipt_domain, p, 32);     p += 32;
	memcpy(r->origin_hash, p, 32);        p += 32;
	memcpy(r->jetson_sig, p, 64);         p += 64;
	memcpy(r->client_cosig, p, 64);       p += 64;
}

uint32_t receipt_hash(const mfg_receipt_t *r, uint8_t out[MFG_HASH_SIZE])
{
	TEE_Result res;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	uint8_t wire[MFG_RECEIPT_SIZE];
	size_t hash_len = MFG_HASH_SIZE;

	receipt_serialize(r, wire);

	res = TEE_AllocateOperation(&op, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0);
	if (res != TEE_SUCCESS)
		return res;

	res = TEE_DigestDoFinal(op, wire, MFG_RECEIPT_SIZE, out, &hash_len);
	TEE_FreeOperation(op);
	return res;
}

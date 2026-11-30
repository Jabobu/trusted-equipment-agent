/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef PRC_CBOR_H
#define PRC_CBOR_H
#include <stddef.h>
#include <stdint.h>

/* A bounded view into a snapshotted canonical CBOR item. */
struct prc_item { const uint8_t *raw, *data; size_t raw_len, len; uint64_t value; unsigned major; };
struct prc_pair { struct prc_item key, value; };
int prc_cbor_item(const uint8_t *raw, size_t len, struct prc_item *item);
int prc_cbor_map(const struct prc_item *map, struct prc_pair *pairs, size_t capacity, size_t *count);
int prc_cbor_array(const struct prc_item *array, struct prc_item *items, size_t capacity, size_t *count);
int prc_cbor_next(const struct prc_item *array, size_t *offset, struct prc_item *item);
const struct prc_item *prc_map_get(const struct prc_pair *p, size_t n, const char *key);
int prc_text_eq(const struct prc_item *v, const char *text);
size_t prc_cbor_head(uint8_t out[9], unsigned major, uint64_t value);
#endif

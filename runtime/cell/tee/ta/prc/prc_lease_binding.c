/* SPDX-License-Identifier: BSD-2-Clause */
/* v3 scene binding validation; host runtime JSON remains untrusted provenance. */
#include <prc_lease_binding.h>
#include <prc_cbor.h>
#include <string.h>

#define BINDING_FIELD_COUNT 14u
#define STATIC_FIELD_COUNT 12u
#define SCENARIO_COUNT 4u
#define NONCE_BYTES 16u
#define HASH_BYTES 32u

static const char *const scenarios[SCENARIO_COUNT] = {
    "normal", "missed_grasp", "obstructed", "incomplete"
};
static const char *const fields[BINDING_FIELD_COUNT] = {
    "schema_version", "run_id", "scenario", "security_config_sha256", "model_sha256",
    "operation_plan_sha256", "operation_count", "operation_index", "object_id",
    "destination", "segment_index", "segment_count", "global_segment_index",
    "runtime_metadata_sha256"
};

static int run_matches(const struct prc_item *run_id, uint8_t scenario,
                       const uint8_t nonce[NONCE_BYTES])
{
    static const char hex[] = "0123456789abcdef";
    char expected[64];
    size_t length = strlen(scenarios[scenario]);
    size_t i;

    memcpy(expected, scenarios[scenario], length);
    expected[length++] = '-';
    for (i = 0; i < NONCE_BYTES; i++) {
        expected[length++] = hex[nonce[i] >> 4];
        expected[length++] = hex[nonce[i] & 15];
    }
    return run_id && run_id->major == 3 && run_id->len == length &&
           !memcmp(run_id->data, expected, length);
}

static int hash_hex_matches(const struct prc_item *value, const uint8_t hash[HASH_BYTES])
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    if (!value || value->major != 3 || value->len != HASH_BYTES * 2)
        return 0;
    for (i = 0; i < HASH_BYTES; i++) {
        if (value->data[2 * i] != (uint8_t)hex[hash[i] >> 4] ||
            value->data[2 * i + 1] != (uint8_t)hex[hash[i] & 15])
            return 0;
    }
    return 1;
}

int prc_lease_validate_binding(const uint8_t *binding, size_t binding_len,
    const uint8_t *runtime_json, size_t runtime_len, const uint8_t expected_static[HASH_BYTES],
    const uint8_t expected_binding[HASH_BYTES], uint8_t scenario, uint8_t operation,
    const uint8_t nonce[NONCE_BYTES], prc_lease_hash_fn hash)
{
    struct prc_item root;
    struct prc_pair pairs[BINDING_FIELD_COUNT];
    const struct prc_item *value;
    size_t count, i, j, position = 0;
    uint8_t digest[HASH_BYTES], projected[PRC_LEASE_BINDING_MAX], head[9];
    size_t head_len;

    if (!binding || !binding_len || binding_len > PRC_LEASE_BINDING_MAX ||
        !runtime_json || !runtime_len || runtime_len > PRC_LEASE_RUNTIME_MAX ||
        !expected_static || !expected_binding || !nonce || !hash ||
        scenario >= SCENARIO_COUNT || operation > 1 || (scenario && operation))
        return 0;
    if (!prc_cbor_item(binding, binding_len, &root) ||
        !prc_cbor_map(&root, pairs, BINDING_FIELD_COUNT, &count) || count != BINDING_FIELD_COUNT)
        return 0;
    for (i = 0; i < count; i++) {
        for (j = 0; j < BINDING_FIELD_COUNT; j++) {
            if (prc_text_eq(&pairs[i].key, fields[j]))
                break;
        }
        if (j == BINDING_FIELD_COUNT)
            return 0;
    }
    value = prc_map_get(pairs, count, "schema_version");
    if (!value || value->major != 0 || value->value != 3)
        return 0;
    if (!prc_text_eq(prc_map_get(pairs, count, "scenario"), scenarios[scenario]) ||
        !run_matches(prc_map_get(pairs, count, "run_id"), scenario, nonce))
        return 0;
    value = prc_map_get(pairs, count, "operation_index");
    if (!value || value->major != 0 || value->value != operation)
        return 0;
    if (!hash(runtime_json, runtime_len, digest) ||
        !hash_hex_matches(prc_map_get(pairs, count, "runtime_metadata_sha256"), digest))
        return 0;
    if (!hash(binding, binding_len, digest) || memcmp(digest, expected_binding, HASH_BYTES))
        return 0;

    /* The measured projection fixes every static field, including schema v3.
     * Only the TA nonce and host-provenance digest are removed. */
    head_len = prc_cbor_head(head, 5, STATIC_FIELD_COUNT);
    memcpy(projected, head, head_len);
    position = head_len;
    for (i = 0; i < count; i++) {
        if (prc_text_eq(&pairs[i].key, "run_id") ||
            prc_text_eq(&pairs[i].key, "runtime_metadata_sha256"))
            continue;
        if (pairs[i].key.raw_len > sizeof(projected) - position)
            return 0;
        memcpy(projected + position, pairs[i].key.raw, pairs[i].key.raw_len);
        position += pairs[i].key.raw_len;
        if (pairs[i].value.raw_len > sizeof(projected) - position)
            return 0;
        memcpy(projected + position, pairs[i].value.raw, pairs[i].value.raw_len);
        position += pairs[i].value.raw_len;
    }
    return hash(projected, position, digest) && !memcmp(digest, expected_static, HASH_BYTES);
}

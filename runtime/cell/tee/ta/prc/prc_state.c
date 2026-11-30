/* SPDX-License-Identifier: BSD-2-Clause */
#include <stddef.h>
#include <string.h>
#include <tee_internal_api.h>
#include <prc_crypto.h>
#include <prc_state.h>
#include <prc_policy.h>
#define MAGIC 0x53365331u
#define STATE_VERSION 2u
static const char object_id[]="lease.prc.state.v1";
TEE_Result prc_state_require_absent(void)
{
    TEE_ObjectHandle o=TEE_HANDLE_NULL;
    TEE_Result r=TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,object_id,
        sizeof(object_id)-1,TEE_DATA_FLAG_ACCESS_READ,&o);
    if(r==TEE_SUCCESS){TEE_CloseObject(o);return TEE_ERROR_ACCESS_CONFLICT;}
    return r==TEE_ERROR_ITEM_NOT_FOUND?TEE_SUCCESS:r;
}
static TEE_Result create(struct prc_state *s)
{
    TEE_ObjectHandle o=TEE_HANDLE_NULL;TEE_Result r;
    r=prc_hash(s,offsetof(struct prc_state,checksum),s->checksum);if(r)return r;
    r=TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,object_id,sizeof(object_id)-1,
      TEE_DATA_FLAG_ACCESS_READ|TEE_DATA_FLAG_ACCESS_WRITE,
      TEE_HANDLE_NULL,s,sizeof(*s),&o);
    if(!r)TEE_CloseObject(o);
    return r;
}
TEE_Result prc_state_create(void)
{
    struct prc_state s;memset(&s,0,sizeof(s));s.magic=MAGIC;s.version=STATE_VERSION;s.status=PRC_STATE_IDLE;
    memcpy(s.policy,PRC_POLICY_FINGERPRINT,32);return create(&s);
}
TEE_Result prc_state_store(struct prc_state *s)
{
    TEE_ObjectHandle o=TEE_HANDLE_NULL;TEE_ObjectInfo info;TEE_Result r;
    r=prc_hash(s,offsetof(struct prc_state,checksum),s->checksum);if(r)return r;
    /* Open an existing object: an absent state must never be recreated here. */
    r=TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,object_id,sizeof(object_id)-1,
                              TEE_DATA_FLAG_ACCESS_READ|TEE_DATA_FLAG_ACCESS_WRITE,&o);
    if(r)return r;
    r=TEE_GetObjectInfo1(o,&info);
    if(!r && info.dataSize!=sizeof(*s))r=TEE_ERROR_CORRUPT_OBJECT;
    if(!r)r=TEE_SeekObjectData(o,0,TEE_DATA_SEEK_SET);
    if(!r)r=TEE_WriteObjectData(o,s,sizeof(*s));
    TEE_CloseObject(o);return r;
}
TEE_Result prc_state_load(struct prc_state *s)
{
    TEE_ObjectHandle o=TEE_HANDLE_NULL;TEE_ObjectInfo info;TEE_Result r;size_t n=0;uint8_t hash[32];
    memset(s,0,sizeof(*s));
    r=TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,object_id,sizeof(object_id)-1,TEE_DATA_FLAG_ACCESS_READ,&o);if(r)return r;
    r=TEE_GetObjectInfo1(o,&info);
    if(!r && info.dataSize!=sizeof(*s))r=TEE_ERROR_CORRUPT_OBJECT;
    if(!r)r=TEE_ReadObjectData(o,s,sizeof(*s),&n);
    TEE_CloseObject(o);if(r)return r;
    if(n!=sizeof(*s) || s->magic!=MAGIC || s->version!=STATE_VERSION || s->status<PRC_STATE_IDLE ||
       s->status>PRC_STATE_AWAITING_ABORT ||
       memcmp(s->policy,PRC_POLICY_FINGERPRINT,32))return TEE_ERROR_CORRUPT_OBJECT;
    if(s->lease_phase>PRC_LEASE_CLOSED || (s->scope_mask & ~3u) ||
       (s->lease_phase==PRC_LEASE_NONE && (s->scope_mask || s->receipt_sequence)) ||
       (s->lease_phase==PRC_LEASE_RECEIPT0_PENDING && (!s->scope_mask || s->receipt_sequence)) ||
       ((s->lease_phase==PRC_LEASE_ACTIVE || s->lease_phase==PRC_LEASE_CLOSED) && (!s->scope_mask || !s->receipt_sequence)) ||
       ((s->status==PRC_STATE_AWAITING_CUSTOMER || s->status==PRC_STATE_AWAITING_ABORT) && s->lease_phase!=PRC_LEASE_ACTIVE))return TEE_ERROR_CORRUPT_OBJECT;
    if(s->must_new_boot>1 || s->next>2 || s->expected_count>3601 || s->last_sequence>INT64_MAX)return TEE_ERROR_CORRUPT_OBJECT;
    if(s->status==PRC_STATE_IDLE && (s->scenario || s->next || s->expected_count))return TEE_ERROR_CORRUPT_OBJECT;
    if(s->status!=PRC_STATE_IDLE && (s->scenario<1 || s->scenario>4))return TEE_ERROR_CORRUPT_OBJECT;
    if((s->status==PRC_STATE_ACTIVE || s->status==PRC_STATE_PENDING) &&
       (s->next>1 || (s->scenario!=1 && s->next)))return TEE_ERROR_CORRUPT_OBJECT;
    if(s->status==PRC_STATE_ACTIVE && !s->next && s->expected_count)return TEE_ERROR_CORRUPT_OBJECT;
    if(s->status==PRC_STATE_ACTIVE && s->next && (!s->expected_count || !s->last_sequence || s->must_new_boot))return TEE_ERROR_CORRUPT_OBJECT;
    if(s->status==PRC_STATE_PENDING && (!s->expected_count || !s->last_sequence || s->must_new_boot))return TEE_ERROR_CORRUPT_OBJECT;
    if(s->status==PRC_STATE_DONE && (!s->expected_count || !s->last_sequence ||
       (s->scenario!=1 && s->next>1)))return TEE_ERROR_CORRUPT_OBJECT;
    r=prc_hash(s,offsetof(struct prc_state,checksum),hash);if(r)return r;
    return memcmp(hash,s->checksum,32)?TEE_ERROR_CORRUPT_OBJECT:TEE_SUCCESS;
}

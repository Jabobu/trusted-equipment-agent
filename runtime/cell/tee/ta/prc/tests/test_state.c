/* SPDX-License-Identifier: BSD-2-Clause */
/* In-memory storage fault double: tests the real state validation, not OP-TEE. */
#include <stdlib.h>
#define CHECK(x) do { if (!(x)) abort(); } while (0)
#include <stddef.h>
#include <string.h>
#include <tee_internal_api.h>
#include <prc_state.h>
#include <prc_crypto.h>

static unsigned char storage[sizeof(struct prc_state)+1];
static size_t storage_size;
static int present, fail_create;
TEE_Result prc_hash(const void *data,size_t len,uint8_t out[32])
{
    const uint8_t *p=data;size_t i;unsigned j;uint32_t h=2166136261u;
    for(i=0;i<len;i++)h=(h^p[i])*16777619u;
    for(j=0;j<32;j++){h=(h^(j+1))*16777619u;out[j]=(uint8_t)(h>>24);}
    return TEE_SUCCESS;
}
TEE_Result TEE_OpenPersistentObject(uint32_t id,const void *name,size_t namelen,uint32_t flags,TEE_ObjectHandle *o)
{ (void)id;(void)name;(void)namelen;(void)flags;if(!present)return TEE_ERROR_ITEM_NOT_FOUND;*o=(TEE_ObjectHandle)storage;return TEE_SUCCESS; }
TEE_Result TEE_CreatePersistentObject(uint32_t id,const void *name,size_t namelen,uint32_t flags,TEE_ObjectHandle attr,const void *data,size_t n,TEE_ObjectHandle *o)
{
    (void)id;(void)name;(void)namelen;(void)attr;if(fail_create)return TEE_ERROR_STORAGE_NOT_AVAILABLE;
    if(present && !(flags&TEE_DATA_FLAG_OVERWRITE))return TEE_ERROR_ACCESS_CONFLICT;
    CHECK(n<=sizeof(storage));memcpy(storage,data,n);storage_size=n;present=1;*o=(TEE_ObjectHandle)storage;return TEE_SUCCESS;
}
TEE_Result TEE_GetObjectInfo1(TEE_ObjectHandle o,TEE_ObjectInfo *info)
{ (void)o;memset(info,0,sizeof(*info));info->dataSize=storage_size;return TEE_SUCCESS; }
TEE_Result TEE_ReadObjectData(TEE_ObjectHandle o,void *p,size_t n,size_t *count)
{ (void)o;if(n>storage_size)n=storage_size;memcpy(p,storage,n);*count=n;return TEE_SUCCESS; }
TEE_Result TEE_WriteObjectData(TEE_ObjectHandle o,const void *p,size_t n)
{ (void)o;if(fail_create)return TEE_ERROR_STORAGE_NOT_AVAILABLE;CHECK(n==storage_size);memcpy(storage,p,n);return TEE_SUCCESS; }
TEE_Result TEE_SeekObjectData(TEE_ObjectHandle o,intmax_t offset,TEE_Whence whence)
{ (void)o;CHECK(offset==0 && whence==TEE_DATA_SEEK_SET);return TEE_SUCCESS; }
void TEE_CloseObject(TEE_ObjectHandle o){(void)o;}
int main(void)
{
    struct prc_state s,old;
    CHECK(prc_state_load(&s)==TEE_ERROR_ITEM_NOT_FOUND);
    CHECK(prc_state_require_absent()==TEE_SUCCESS);
    CHECK(prc_state_create()==TEE_SUCCESS);
    CHECK(prc_state_require_absent()==TEE_ERROR_ACCESS_CONFLICT);
    CHECK(prc_state_create()==TEE_ERROR_ACCESS_CONFLICT);
    CHECK(prc_state_load(&s)==TEE_SUCCESS && s.status==PRC_STATE_IDLE);
    s.status=PRC_STATE_PENDING;s.scenario=1;s.expected_count=2365;s.last_sequence=1;
    CHECK(prc_state_store(&s)==TEE_SUCCESS);
    CHECK(prc_state_load(&old)==TEE_SUCCESS && old.status==PRC_STATE_PENDING);
    fail_create=1;s.status=PRC_STATE_DONE;CHECK(prc_state_store(&s)==TEE_ERROR_STORAGE_NOT_AVAILABLE);
    CHECK(prc_state_load(&s)==TEE_SUCCESS && s.status==PRC_STATE_PENDING);fail_create=0;
    present=0;CHECK(prc_state_store(&s)==TEE_ERROR_ITEM_NOT_FOUND);present=1;
    storage_size++;CHECK(prc_state_load(&s)==TEE_ERROR_CORRUPT_OBJECT);storage_size--;
    storage[offsetof(struct prc_state,status)]^=0x40;CHECK(prc_state_load(&s)==TEE_ERROR_CORRUPT_OBJECT);
    memcpy(storage,&old,sizeof(old));
    old.must_new_boot=2;prc_hash(&old,offsetof(struct prc_state,checksum),old.checksum);
    memcpy(storage,&old,sizeof(old));CHECK(prc_state_load(&s)==TEE_ERROR_CORRUPT_OBJECT);
    /* A valid checksum cannot make state from a different policy current. */
    old.must_new_boot=0;old.policy[0]^=1;
    prc_hash(&old,offsetof(struct prc_state,checksum),old.checksum);
    memcpy(storage,&old,sizeof(old));CHECK(prc_state_load(&s)==TEE_ERROR_CORRUPT_OBJECT);
    /* Lease-phase invariants: a result awaiting the customer needs an active
     * lease, and unknown scope bits are corruption even with a valid checksum. */
    old.policy[0]^=1;old.status=PRC_STATE_AWAITING_CUSTOMER;
    prc_hash(&old,offsetof(struct prc_state,checksum),old.checksum);
    memcpy(storage,&old,sizeof(old));CHECK(prc_state_load(&s)==TEE_ERROR_CORRUPT_OBJECT);
    old.lease_phase=PRC_LEASE_ACTIVE;old.scope_mask=1;old.receipt_sequence=1;
    prc_hash(&old,offsetof(struct prc_state,checksum),old.checksum);
    memcpy(storage,&old,sizeof(old));CHECK(prc_state_load(&s)==TEE_SUCCESS && s.status==PRC_STATE_AWAITING_CUSTOMER);
    old.scope_mask=4;prc_hash(&old,offsetof(struct prc_state,checksum),old.checksum);
    memcpy(storage,&old,sizeof(old));CHECK(prc_state_load(&s)==TEE_ERROR_CORRUPT_OBJECT);
    return 0;
}

/* SPDX-License-Identifier: BSD-2-Clause */
/* Actual lease entry points + state loader; disposable in-memory TEE double. */
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <tee_internal_api.h>
#include <prc_ta.h>
#include <prc_state.h>
#include <prc_crypto.h>
#include <prc_lease_auth.h>
#include <prc_lease_binding.h>
#include <prc_lease_session.h>
#define CHECK(x) do { if (!(x)) abort(); } while (0)
static unsigned char storage[sizeof(struct prc_state)];
static size_t storage_size;
static int present,writes,key_calls;
TEE_Result prc_hash(const void *data,size_t len,uint8_t out[32])
{const uint8_t *p=data;size_t i;unsigned j;uint32_t h=2166136261u;for(i=0;i<len;i++)h=(h^p[i])*16777619u;for(j=0;j<32;j++){h=(h^(j+1))*16777619u;out[j]=(uint8_t)(h>>24);}return TEE_SUCCESS;}
TEE_Result TEE_OpenPersistentObject(uint32_t id,const void *name,size_t len,uint32_t flags,TEE_ObjectHandle *o)
{(void)id;(void)name;(void)len;(void)flags;if(!present)return TEE_ERROR_ITEM_NOT_FOUND;*o=(TEE_ObjectHandle)storage;return TEE_SUCCESS;}
TEE_Result TEE_CreatePersistentObject(uint32_t id,const void *name,size_t len,uint32_t flags,TEE_ObjectHandle a,const void *p,size_t n,TEE_ObjectHandle *o)
{(void)id;(void)name;(void)len;(void)flags;(void)a;if(present)return TEE_ERROR_ACCESS_CONFLICT;CHECK(n==sizeof(storage));memcpy(storage,p,n);storage_size=n;present=1;writes++;*o=(TEE_ObjectHandle)storage;return TEE_SUCCESS;}
TEE_Result TEE_GetObjectInfo1(TEE_ObjectHandle o,TEE_ObjectInfo *i){(void)o;memset(i,0,sizeof(*i));i->dataSize=storage_size;return TEE_SUCCESS;}
TEE_Result TEE_ReadObjectData(TEE_ObjectHandle o,void *p,size_t n,size_t *count){(void)o;CHECK(n==storage_size);memcpy(p,storage,n);*count=n;return TEE_SUCCESS;}
TEE_Result TEE_WriteObjectData(TEE_ObjectHandle o,const void *p,size_t n){(void)o;CHECK(n==storage_size);memcpy(storage,p,n);writes++;return TEE_SUCCESS;}
TEE_Result TEE_SeekObjectData(TEE_ObjectHandle o,intmax_t n,TEE_Whence w){(void)o;(void)n;(void)w;return TEE_SUCCESS;}
void TEE_CloseObject(TEE_ObjectHandle o){(void)o;}
TEE_Result TEE_CheckMemoryAccessRights(uint32_t f,void *p,size_t n){(void)f;return p&&n?TEE_SUCCESS:TEE_ERROR_BAD_PARAMETERS;}
void *TEE_MemMove(void *a,const void *b,size_t n){return memmove(a,b,n);}
void *TEE_Malloc(size_t n,uint32_t f){(void)f;return malloc(n);}
void TEE_Free(void *p){free(p);}
void TEE_GenerateRandom(void *p,size_t n){(void)p;(void)n;abort();}
TEE_Result TEE_AllocateOperation(TEE_OperationHandle *o,uint32_t a,uint32_t m,uint32_t b){(void)o;(void)a;(void)m;(void)b;abort();}
void TEE_FreeOperation(TEE_OperationHandle o){(void)o;abort();}
void TEE_DigestUpdate(TEE_OperationHandle o,const void *p,size_t n){(void)o;(void)p;(void)n;abort();}
TEE_Result TEE_DigestDoFinal(TEE_OperationHandle o,const void *p,size_t n,void *out,size_t *z){(void)o;(void)p;(void)n;(void)out;(void)z;abort();}
TEE_Result prc_key_open(TEE_ObjectHandle *k){(void)k;key_calls++;return TEE_ERROR_SECURITY;}
TEE_Result prc_key_create(void){key_calls++;return TEE_ERROR_SECURITY;}
TEE_Result prc_key_public(TEE_ObjectHandle k,uint8_t p[64]){(void)k;(void)p;abort();}
TEE_Result prc_sign(TEE_ObjectHandle k,const uint8_t d[32],uint8_t s[64]){(void)k;(void)d;(void)s;abort();}
TEE_Result prc_verify(const uint8_t x[64],const uint8_t d[32],const uint8_t s[64]){(void)x;(void)d;(void)s;abort();}
/* The policy check comes first: none of these later stages may be reached. */
TEE_Result prc_lease_check_intent(const uint8_t *b,size_t bn,const uint8_t *g,size_t gn,
    const struct prc_lease_intent_expected *e,struct prc_lease_intent_bounds *o)
{(void)b;(void)bn;(void)g;(void)gn;(void)e;(void)o;abort();}
int prc_lease_validate_binding(const uint8_t *b,size_t bn,const uint8_t *r,size_t rn,const uint8_t s[32],
    const uint8_t h[32],uint8_t sc,uint8_t op,const uint8_t n[16],prc_lease_hash_fn f)
{(void)b;(void)bn;(void)r;(void)rn;(void)s;(void)h;(void)sc;(void)op;(void)n;(void)f;abort();}
TEE_Result prc_lease_sign_receipt(mfg_receipt_t *r,const struct prc_state *s){(void)r;(void)s;abort();}
void receipt_serialize(const mfg_receipt_t *r,uint8_t buf[MFG_RECEIPT_SIZE]){(void)r;(void)buf;abort();}
static void put_be32(unsigned char *p,uint32_t v){p[0]=(unsigned char)(v>>24);p[1]=(unsigned char)(v>>16);p[2]=(unsigned char)(v>>8);p[3]=(unsigned char)v;}
int main(void)
{
    /* A well-formed AUTHORIZE frame: five lengths, intent+signature, then
     * one byte for each of HELLO, binding, command and runtime.json. */
    static unsigned char out[PRC_COMMAND_MAX+MFG_RECEIPT_SIZE],frame[20+PRC_LEASE_INTENT_SIZE+PRC_LEASE_SIGNATURE_SIZE+4];
    struct prc_state state;unsigned char original[sizeof(storage)],in[1]={0};TEE_Param p[4];size_t i;
    put_be32(frame,PRC_LEASE_INTENT_SIZE+PRC_LEASE_SIGNATURE_SIZE);for(i=1;i<5;i++)put_be32(frame+4*i,1);
    CHECK(prc_state_create()==TEE_SUCCESS);CHECK(prc_state_load(&state)==TEE_SUCCESS);
    state.policy[0]^=1;prc_hash(&state,offsetof(struct prc_state,checksum),state.checksum);
    memcpy(storage,&state,sizeof(state));memcpy(original,storage,sizeof(storage));writes=0;
    CHECK(prc_state_load(&state)==TEE_ERROR_CORRUPT_OBJECT);
    /* State from a different policy is refused before any key, write or later stage. */
    memset(p,0,sizeof(p));p[0].value.a=1;p[1].memref.buffer=out;p[1].memref.size=PRC_NONCE_SIZE;
    CHECK(prc_lease_begin_run(TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,TEE_PARAM_TYPE_MEMREF_OUTPUT,0,0),p)==TEE_ERROR_CORRUPT_OBJECT);
    memset(p,0,sizeof(p));p[0].memref.buffer=frame;p[0].memref.size=sizeof(frame);p[1].memref.buffer=out;p[1].memref.size=PRC_COMMAND_MAX;
    CHECK(prc_lease_authorize(TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,TEE_PARAM_TYPE_MEMREF_OUTPUT,0,0),p)==TEE_ERROR_CORRUPT_OBJECT);
    memset(p,0,sizeof(p));p[0].memref.buffer=in;p[0].memref.size=1;p[1].memref.buffer=out;p[1].memref.size=PRC_RESULT_SIZE+MFG_RECEIPT_SIZE;
    CHECK(prc_lease_verify(TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,TEE_PARAM_TYPE_MEMREF_OUTPUT,0,0),p)==TEE_ERROR_CORRUPT_OBJECT);
    CHECK(!writes && !key_calls && !memcmp(storage,original,sizeof(storage)));return 0;
}

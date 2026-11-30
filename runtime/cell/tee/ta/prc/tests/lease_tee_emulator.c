/* Test-only GP API emulator: real TA code performs all sign/verify/state calls.
 * Private scalars 72/73 are public synthetic fixtures, never device keys.
 * The same source is linked into each emulated image (production and the two
 * commissioning images); lease_test_store_export/import move the emulated
 * secure storage between them, as a device keeps its storage across images. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <tee_internal_api.h>
#include <prc_state.h>
#include <prc_lease_session.h>
struct object { int kind; uint32_t type,usage; EC_KEY *key; size_t pos; };
struct operation { uint32_t alg; EVP_MD_CTX *md; struct object *key; };
static struct object command={.kind=1,.type=TEE_TYPE_ECDSA_KEYPAIR,.usage=TEE_USAGE_SIGN};
static struct object state={.kind=2}, receipt_store={.kind=3}, salt_store={.kind=4};
static uint8_t state_data[4096],receipt_data[96],salt_data[64];
static size_t state_len,receipt_len,salt_len;
static int state_present,receipt_present,salt_present;
static uint32_t receipt_open_error;
static unsigned receipt_generates, receipt_creates, receipt_writes;
static unsigned generated_scalars[8], generated_queued;
static uint8_t random_byte=0xa5;
static unsigned command_sign_count;
static TEE_Time test_time={.seconds=1,.millis=0};
void lease_test_set_time(uint32_t seconds,uint32_t millis){test_time.seconds=seconds;test_time.millis=millis;}
void lease_test_time_restart(void){prc_lease_time_reset();}
void TEE_GetSystemTime(TEE_Time *time){*time=test_time;}
unsigned lease_test_command_sign_count(void){return command_sign_count;}
int lease_test_receipt_present(void){return receipt_present;}
void lease_test_receipt_open_error(uint32_t error){receipt_open_error=error;}
unsigned lease_test_receipt_generates(void){return receipt_generates;}
unsigned lease_test_receipt_creates(void){return receipt_creates;}
unsigned lease_test_receipt_writes(void){return receipt_writes;}
/* TEE_GenerateKey returns these synthetic scalars in order, then 73. */
void lease_test_queue_generated_key(unsigned scalar)
{if(generated_queued>=sizeof(generated_scalars)/sizeof(generated_scalars[0]))abort();generated_scalars[generated_queued++]=scalar;}
/* TEE_GenerateRandom fills with this byte (0xa5 is not a canonical BN254 field). */
void lease_test_set_random_byte(uint8_t value){random_byte=value;}
static EC_KEY *bn_key(const BIGNUM *d)
{
    EC_KEY *k=EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_POINT *p=k?EC_POINT_new(EC_KEY_get0_group(k)):NULL;
    if(!k||!p||!EC_KEY_set_private_key(k,d)||
       !EC_POINT_mul(EC_KEY_get0_group(k),p,d,NULL,NULL,NULL)||!EC_KEY_set_public_key(k,p)) abort();
    EC_POINT_free(p); return k;
}
static EC_KEY *scalar_key(unsigned value)
{
    BIGNUM *d=BN_new(); EC_KEY *k;
    if(!d||!BN_set_word(d,value)) abort();
    k=bn_key(d); BN_clear_free(d); return k;
}
/* Emulated secure storage as one fixed record (all images share this source). */
struct lease_test_store {
    uint8_t present[4]; /* command key, receipt key, salt, lease state */
    uint32_t command_usage, receipt_len, salt_len, state_len;
    uint8_t command_scalar[32], receipt[96], salt[64], state[4096];
};
size_t lease_test_store_size(void){return sizeof(struct lease_test_store);}
void lease_test_store_export(void *out)
{
    struct lease_test_store st; memset(&st,0,sizeof(st));
    if(command.key){
        st.present[0]=1;st.command_usage=command.usage;
        if(BN_bn2binpad(EC_KEY_get0_private_key(command.key),st.command_scalar,32)!=32)abort();
    }
    st.present[1]=(uint8_t)receipt_present;st.receipt_len=(uint32_t)receipt_len;memcpy(st.receipt,receipt_data,sizeof(st.receipt));
    st.present[2]=(uint8_t)salt_present;st.salt_len=(uint32_t)salt_len;memcpy(st.salt,salt_data,sizeof(st.salt));
    st.present[3]=(uint8_t)state_present;st.state_len=(uint32_t)state_len;memcpy(st.state,state_data,sizeof(st.state));
    memcpy(out,&st,sizeof(st));
}
/* Replace this image's storage with the selected objects of an exported
 * record (mask bits: 1 command key, 2 receipt key, 4 salt, 8 lease state). */
void lease_test_store_import(const void *in, unsigned mask)
{
    struct lease_test_store st; memcpy(&st,in,sizeof(st));
    EC_KEY_free(command.key);command.key=NULL;command.usage=TEE_USAGE_SIGN;
    receipt_present=salt_present=state_present=0;receipt_len=salt_len=state_len=0;
    memset(receipt_data,0,sizeof(receipt_data));memset(salt_data,0,sizeof(salt_data));memset(state_data,0,sizeof(state_data));
    if((mask&1)&&st.present[0]){
        BIGNUM *d=BN_bin2bn(st.command_scalar,32,NULL);if(!d)abort();
        command.key=bn_key(d);BN_clear_free(d);command.usage=st.command_usage;
    }
    if((mask&2)&&st.present[1]){receipt_present=1;receipt_len=st.receipt_len;memcpy(receipt_data,st.receipt,sizeof(st.receipt));}
    if((mask&4)&&st.present[2]){salt_present=1;salt_len=st.salt_len;memcpy(salt_data,st.salt,sizeof(st.salt));}
    if((mask&8)&&st.present[3]){state_present=1;state_len=st.state_len;memcpy(state_data,st.state,sizeof(st.state));}
}
/* Only the emulator discards its own fixture between independent stores. */
void lease_test_reset(void)
{
    if(!command.key)command.key=scalar_key(72);
    if(!receipt_present) {
        EC_KEY *key=scalar_key(73);
        BIGNUM *x=BN_new(), *y=BN_new();
        if(!x||!y||!EC_POINT_get_affine_coordinates(EC_KEY_get0_group(key),
           EC_KEY_get0_public_key(key),x,y,NULL)||
           BN_bn2binpad(x,receipt_data,32)!=32||
           BN_bn2binpad(y,receipt_data+32,32)!=32||
           BN_bn2binpad(EC_KEY_get0_private_key(key),receipt_data+64,32)!=32) abort();
        BN_free(x);BN_free(y);EC_KEY_free(key);
        receipt_len=sizeof(receipt_data);receipt_present=1;
    }
    prc_lease_time_reset();test_time.seconds=1;test_time.millis=0;
    state_present=0;state_len=0;memset(state_data,0,sizeof(state_data));
    if(prc_state_create()!=TEE_SUCCESS)abort();
}
/* Model the previous on-disk record size without changing its identity. */
void lease_test_truncate_state(void){if(state_len)state_len--;}
size_t lease_test_state_size(void){return state_len;}
void lease_test_state_bytes(void *out){memcpy(out,state_data,state_len);}
void lease_test_fail_next_store(int fail);
static int fail_store;
void lease_test_fail_next_store(int fail){fail_store=fail;}
TEE_Result TEE_CheckMemoryAccessRights(uint32_t flags,void *p,size_t n)
{ (void)flags;return p&&n?TEE_SUCCESS:TEE_ERROR_BAD_PARAMETERS; }
void *TEE_Malloc(size_t n,uint32_t flags){(void)flags;return malloc(n);}
void TEE_Free(void *p){free(p);}
void *TEE_MemMove(void *a,const void *b,size_t n){return memmove(a,b,n);}
void TEE_GenerateRandom(void *p,size_t n){memset(p,random_byte,n);}
void TEE_CloseObject(TEE_ObjectHandle h){(void)h;}
TEE_Result TEE_OpenPersistentObject(uint32_t id,const void *name,size_t n,uint32_t flags,TEE_ObjectHandle *out)
{
    (void)id;(void)flags;
    if(n==25&&!memcmp(name,"lease.prc.command.p256.v1",25)){if(!command.key)return TEE_ERROR_ITEM_NOT_FOUND;*out=(TEE_ObjectHandle)&command;return TEE_SUCCESS;}
    if(n==18&&!memcmp(name,"lease.prc.state.v1",18)){if(!state_present)return TEE_ERROR_ITEM_NOT_FOUND;state.pos=0;*out=(TEE_ObjectHandle)&state;return TEE_SUCCESS;}
    if(n==16&&!memcmp(name,"mfg_ta_ecdsa_key",16)){if(receipt_open_error)return receipt_open_error;if(!receipt_present)return TEE_ERROR_ITEM_NOT_FOUND;receipt_store.pos=0;*out=(TEE_ObjectHandle)&receipt_store;return TEE_SUCCESS;}
    if(n==19&&!memcmp(name,"mfg_ta_cell_salt_v1",19)){if(!salt_present)return TEE_ERROR_ITEM_NOT_FOUND;salt_store.pos=0;*out=(TEE_ObjectHandle)&salt_store;return TEE_SUCCESS;}
    return TEE_ERROR_ITEM_NOT_FOUND;
}
TEE_Result TEE_CreatePersistentObject(uint32_t id,const void *name,size_t n,uint32_t flags,TEE_ObjectHandle attr,const void *data,size_t z,TEE_ObjectHandle *out)
{
    (void)id;
    /* The TA must never replace a persistent object. */
    if(flags&TEE_DATA_FLAG_OVERWRITE)abort();
    if(n==25&&!memcmp(name,"lease.prc.command.p256.v1",25)){
        struct object *src=(struct object *)attr;
        if(command.key)return TEE_ERROR_ACCESS_CONFLICT;if(!src||!src->key||z)return TEE_ERROR_BAD_PARAMETERS;
        command.key=EC_KEY_dup(src->key);if(!command.key)abort();command.usage=src->usage;command.pos=0;
        *out=(TEE_ObjectHandle)&command;return TEE_SUCCESS;
    }
    if(n==19&&!memcmp(name,"mfg_ta_cell_salt_v1",19)){
        if(salt_present)return TEE_ERROR_ACCESS_CONFLICT;if(attr||z>sizeof(salt_data))return TEE_ERROR_BAD_PARAMETERS;
        memcpy(salt_data,data,z);salt_len=z;salt_present=1;salt_store.pos=0;*out=(TEE_ObjectHandle)&salt_store;return TEE_SUCCESS;
    }
    if(n==18&&!memcmp(name,"lease.prc.state.v1",18)){
        if(state_present)return TEE_ERROR_ACCESS_CONFLICT;if(z>sizeof(state_data))return TEE_ERROR_EXCESS_DATA;
        memcpy(state_data,data,z);state_len=z;state_present=1;state.pos=0;*out=(TEE_ObjectHandle)&state;return TEE_SUCCESS;
    }
    if(n==16&&!memcmp(name,"mfg_ta_ecdsa_key",16)){
        receipt_creates++;if(receipt_present)return TEE_ERROR_ACCESS_CONFLICT;
        if(attr||z>sizeof(receipt_data))return TEE_ERROR_BAD_PARAMETERS;
        memcpy(receipt_data,data,z);receipt_present=1;receipt_len=z;receipt_store.pos=0;*out=(TEE_ObjectHandle)&receipt_store;return TEE_SUCCESS;
    }
    return TEE_ERROR_NOT_SUPPORTED;
}
TEE_Result TEE_GetObjectInfo1(TEE_ObjectHandle h,TEE_ObjectInfo *info)
{
    struct object *o=(struct object *)h;memset(info,0,sizeof(*info));
    info->objectType=o->type;info->objectSize=o->key?256:0;info->objectUsage=o->usage;
    info->dataSize=o->kind==2?state_len:o->kind==3?receipt_len:o->kind==4?salt_len:0;return TEE_SUCCESS;
}
TEE_Result TEE_ReadObjectData(TEE_ObjectHandle h,void *buf,size_t n,size_t *count)
{
    struct object *o=(struct object *)h;size_t len=o->kind==2?state_len:o->kind==4?salt_len:receipt_len;
    const uint8_t *src=o->kind==2?state_data:o->kind==4?salt_data:receipt_data;
    if(o->pos>len)return TEE_ERROR_BAD_STATE;if(n>len-o->pos)n=len-o->pos;
    memcpy(buf,src+o->pos,n);o->pos+=n;*count=n;return TEE_SUCCESS;
}
TEE_Result TEE_WriteObjectData(TEE_ObjectHandle h,const void *buf,size_t n)
{
    struct object *o=(struct object *)h;uint8_t *dst=o->kind==2?state_data:receipt_data;
    size_t cap=o->kind==2?sizeof(state_data):sizeof(receipt_data);
    if(o->kind==3)receipt_writes++;
    if(o->kind==2&&fail_store){fail_store=0;return TEE_ERROR_STORAGE_NOT_AVAILABLE;}
    if(o->pos+n>cap)return TEE_ERROR_EXCESS_DATA;memcpy(dst+o->pos,buf,n);o->pos+=n;
    if(o->kind==2)state_len=o->pos;else receipt_len=o->pos;return TEE_SUCCESS;
}
TEE_Result TEE_SeekObjectData(TEE_ObjectHandle h,intmax_t offset,TEE_Whence whence)
{struct object *o=(struct object *)h;if(whence!=TEE_DATA_SEEK_SET||offset<0)return TEE_ERROR_BAD_PARAMETERS;o->pos=(size_t)offset;return TEE_SUCCESS;}
TEE_Result TEE_AllocateTransientObject(TEE_ObjectType t,uint32_t bits,TEE_ObjectHandle *out)
{struct object *o=calloc(1,sizeof(*o));(void)bits;if(!o)return TEE_ERROR_OUT_OF_MEMORY;o->type=t;o->usage=TEE_USAGE_SIGN|TEE_USAGE_EXTRACTABLE;*out=(TEE_ObjectHandle)o;return TEE_SUCCESS;}
void TEE_FreeTransientObject(TEE_ObjectHandle h){struct object *o=(struct object *)h;EC_KEY_free(o->key);free(o);}
TEE_Result TEE_GenerateKey(TEE_ObjectHandle h,uint32_t bits,const TEE_Attribute *a,uint32_t n)
{
    struct object *o=(struct object *)h;unsigned scalar=73;(void)bits;(void)a;(void)n;receipt_generates++;
    if(generated_queued){scalar=generated_scalars[0];memmove(generated_scalars,generated_scalars+1,--generated_queued*sizeof(generated_scalars[0]));}
    EC_KEY_free(o->key);o->key=scalar_key(scalar);return TEE_SUCCESS;
}
TEE_Result TEE_RestrictObjectUsage1(TEE_ObjectHandle h,uint32_t usage)
{struct object *o=(struct object *)h;o->usage&=usage;return TEE_SUCCESS;}
void TEE_InitRefAttribute(TEE_Attribute *a,uint32_t id,const void *buf,size_t n)
{memset(a,0,sizeof(*a));a->attributeID=id;a->content.ref.buffer=(void *)buf;a->content.ref.length=n;}
void TEE_InitValueAttribute(TEE_Attribute *a,uint32_t id,uint32_t x,uint32_t y)
{memset(a,0,sizeof(*a));a->attributeID=id;a->content.value.a=x;a->content.value.b=y;}
TEE_Result TEE_GetObjectValueAttribute(TEE_ObjectHandle h,uint32_t id,uint32_t *a,uint32_t *b)
{(void)h;if(id!=TEE_ATTR_ECC_CURVE)return TEE_ERROR_ITEM_NOT_FOUND;*a=TEE_ECC_CURVE_NIST_P256;*b=0;return TEE_SUCCESS;}
TEE_Result TEE_GetObjectBufferAttribute(TEE_ObjectHandle h,uint32_t id,void *buf,size_t *size)
{
    /* Like OP-TEE, a bignum attribute is returned in its minimal length. */
    struct object *o=(struct object *)h;BIGNUM *x=BN_new(),*y=BN_new();const BIGNUM *v=NULL;int ok;size_t len;
    if(!o->key){BN_free(x);BN_free(y);return TEE_ERROR_BAD_PARAMETERS;}
    ok=EC_POINT_get_affine_coordinates(EC_KEY_get0_group(o->key),EC_KEY_get0_public_key(o->key),x,y,NULL);
    if(id==TEE_ATTR_ECC_PUBLIC_VALUE_X)v=x;else if(id==TEE_ATTR_ECC_PUBLIC_VALUE_Y)v=y;
    else if(id==TEE_ATTR_ECC_PRIVATE_VALUE && (o->usage&TEE_USAGE_EXTRACTABLE))v=EC_KEY_get0_private_key(o->key);
    if(!ok||!v){BN_free(x);BN_free(y);return TEE_ERROR_ACCESS_DENIED;}
    len=(size_t)BN_num_bytes(v);
    if(*size<len){*size=len;BN_free(x);BN_free(y);return TEE_ERROR_SHORT_BUFFER;}
    BN_bn2bin(v,buf);BN_free(x);BN_free(y);*size=len;return TEE_SUCCESS;
}
TEE_Result TEE_PopulateTransientObject(TEE_ObjectHandle h,const TEE_Attribute *attrs,uint32_t n)
{
    struct object *o=(struct object *)h;BIGNUM *x=NULL,*y=NULL,*d=NULL;EC_POINT *p;uint32_t i;int ok;
    for(i=0;i<n;i++){
        if(attrs[i].attributeID==TEE_ATTR_ECC_PUBLIC_VALUE_X)x=BN_bin2bn(attrs[i].content.ref.buffer,attrs[i].content.ref.length,NULL);
        if(attrs[i].attributeID==TEE_ATTR_ECC_PUBLIC_VALUE_Y)y=BN_bin2bn(attrs[i].content.ref.buffer,attrs[i].content.ref.length,NULL);
        if(attrs[i].attributeID==TEE_ATTR_ECC_PRIVATE_VALUE)d=BN_bin2bn(attrs[i].content.ref.buffer,attrs[i].content.ref.length,NULL);
    }
    o->key=EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);p=EC_POINT_new(EC_KEY_get0_group(o->key));
    ok=x&&y&&EC_POINT_set_affine_coordinates(EC_KEY_get0_group(o->key),p,x,y,NULL)&&EC_KEY_set_public_key(o->key,p)&&(!d||EC_KEY_set_private_key(o->key,d));
    EC_POINT_free(p);BN_free(x);BN_free(y);BN_clear_free(d);return ok?TEE_SUCCESS:TEE_ERROR_BAD_PARAMETERS;
}
TEE_Result TEE_AllocateOperation(TEE_OperationHandle *out,uint32_t alg,uint32_t mode,uint32_t bits)
{
    struct operation *o=calloc(1,sizeof(*o));(void)mode;(void)bits;if(!o)return TEE_ERROR_OUT_OF_MEMORY;o->alg=alg;
    if(alg==TEE_ALG_SHA256){o->md=EVP_MD_CTX_new();if(!o->md||!EVP_DigestInit_ex(o->md,EVP_sha256(),NULL))abort();}
    *out=(TEE_OperationHandle)o;return TEE_SUCCESS;
}
void TEE_FreeOperation(TEE_OperationHandle h){struct operation *o=(struct operation *)h;EVP_MD_CTX_free(o->md);free(o);}
TEE_Result TEE_SetOperationKey(TEE_OperationHandle h,TEE_ObjectHandle key){((struct operation *)h)->key=(struct object *)key;return TEE_SUCCESS;}
void TEE_DigestUpdate(TEE_OperationHandle h,const void *data,size_t n){if(!EVP_DigestUpdate(((struct operation *)h)->md,data,n))abort();}
TEE_Result TEE_DigestDoFinal(TEE_OperationHandle h,const void *data,size_t n,void *out,size_t *len)
{unsigned z;if(*len<32)return TEE_ERROR_SHORT_BUFFER;if(n)TEE_DigestUpdate(h,data,n);if(!EVP_DigestFinal_ex(((struct operation *)h)->md,out,&z))return TEE_ERROR_SECURITY;*len=z;return TEE_SUCCESS;}
TEE_Result TEE_AsymmetricSignDigest(TEE_OperationHandle h,const TEE_Attribute *p,uint32_t n,const void *d,size_t dn,void *out,size_t *len)
{
    struct operation *o=(struct operation *)h;ECDSA_SIG *sig;const BIGNUM *r,*s;(void)p;(void)n;
    if(*len<64||!o->key||!(o->key->usage&TEE_USAGE_SIGN))return TEE_ERROR_SECURITY;
    if(o->key==&command)command_sign_count++;
    sig=ECDSA_do_sign(d,dn,o->key->key);if(!sig)return TEE_ERROR_SECURITY;ECDSA_SIG_get0(sig,&r,&s);
    BN_bn2binpad(r,out,32);BN_bn2binpad(s,(uint8_t *)out+32,32);ECDSA_SIG_free(sig);*len=64;return TEE_SUCCESS;
}
TEE_Result TEE_AsymmetricVerifyDigest(TEE_OperationHandle h,const TEE_Attribute *p,uint32_t n,const void *d,size_t dn,const void *signature,size_t sn)
{
    struct operation *o=(struct operation *)h;ECDSA_SIG *sig=ECDSA_SIG_new();int valid;(void)p;(void)n;
    if(sn!=64||!sig)return TEE_ERROR_BAD_PARAMETERS;
    ECDSA_SIG_set0(sig,BN_bin2bn(signature,32,NULL),BN_bin2bn((const uint8_t *)signature+32,32,NULL));
    valid=ECDSA_do_verify(d,dn,sig,o->key->key);ECDSA_SIG_free(sig);return valid==1?TEE_SUCCESS:TEE_ERROR_SIGNATURE_INVALID;
}
int32_t TEE_MemCompare(const void *a,const void *b,size_t n){return memcmp(a,b,n);}
void trace_printf(const char *func,int line,int level,_Bool ok,const char *fmt,...)
{(void)func;(void)line;(void)level;(void)ok;(void)fmt;}
/* Synthetic-fixture readback for independent acceptance assertions. It calls
 * the real protected-state reader and exposes only transition counters. */
TEE_Result lease_test_progress(uint32_t out[4])
{
    struct prc_state s;
    TEE_Result r=prc_state_load(&s);
    if(r)return r;
    out[0]=s.status;out[1]=s.lease_phase;out[2]=s.receipt_sequence;out[3]=s.next;
    return TEE_SUCCESS;
}
/* Read through the production validator, including freshness and chain data. */
TEE_Result lease_test_details(uint32_t out[5], uint8_t hashes[64], uint8_t freshness[56])
{
    struct prc_state s;
    TEE_Result r=prc_state_load(&s);
    if(r)return r;
    out[0]=s.version;out[1]=s.status;out[2]=s.lease_phase;
    out[3]=s.receipt_sequence;out[4]=s.must_new_boot;
    memcpy(hashes,s.receipt0_hash,32);memcpy(hashes+32,s.previous_receipt_hash,32);
    memcpy(freshness,s.boot,32);memcpy(freshness+32,s.last_execution,16);
    memcpy(freshness+48,&s.last_sequence,8);
    return TEE_SUCCESS;
}

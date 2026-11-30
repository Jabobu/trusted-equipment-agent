/* Host mock: production key opening requires a restricted, pinned object. */
#include <stdlib.h>
#include <string.h>
#include <tee_internal_api.h>
#include <prc_crypto.h>
#define CHECK(x) do { if (!(x)) abort(); } while (0)
static int handle, exists, bad_public, extractable, restrict_fails, creates;
static int restricted;
TEE_Result TEE_OpenPersistentObject(uint32_t id,const void *name,size_t len,uint32_t flags,TEE_ObjectHandle *out)
{ (void)id;(void)flags; CHECK(len==25 && !memcmp(name,"lease.prc.command.p256.v1",25)); if(!exists)return TEE_ERROR_ITEM_NOT_FOUND;*out=(TEE_ObjectHandle)&handle;return TEE_SUCCESS; }
TEE_Result TEE_GetObjectInfo1(TEE_ObjectHandle key,TEE_ObjectInfo *info)
{ (void)key;memset(info,0,sizeof(*info));info->objectType=TEE_TYPE_ECDSA_KEYPAIR;info->objectSize=256;info->objectUsage=TEE_USAGE_SIGN|(extractable?TEE_USAGE_EXTRACTABLE:0);return TEE_SUCCESS; }
TEE_Result TEE_GetObjectValueAttribute(TEE_ObjectHandle key,uint32_t attr,uint32_t *a,uint32_t *b)
{ (void)key;(void)attr;*a=TEE_ECC_CURVE_NIST_P256;*b=0;return TEE_SUCCESS; }
TEE_Result TEE_GetObjectBufferAttribute(TEE_ObjectHandle key,uint32_t attr,void *buf,size_t *size)
{ (void)key;(void)attr;CHECK(*size>=32);memset(buf,bad_public?2:1,32);*size=32;return TEE_SUCCESS; }
void TEE_CloseObject(TEE_ObjectHandle key){(void)key;}
TEE_Result TEE_AllocateTransientObject(TEE_ObjectType type,uint32_t size,TEE_ObjectHandle *out)
{ CHECK(type==TEE_TYPE_ECDSA_KEYPAIR && size==256);*out=(TEE_ObjectHandle)&handle;return TEE_SUCCESS; }
void TEE_InitValueAttribute(TEE_Attribute *a,uint32_t id,uint32_t x,uint32_t y)
{ memset(a,0,sizeof(*a));a->attributeID=id;a->content.value.a=x;a->content.value.b=y; }
TEE_Result TEE_GenerateKey(TEE_ObjectHandle key,uint32_t size,const TEE_Attribute *a,uint32_t n)
{ (void)key;(void)a;CHECK(size==256 && n==1);return TEE_SUCCESS; }
TEE_Result TEE_RestrictObjectUsage1(TEE_ObjectHandle key,uint32_t usage)
{ (void)key;CHECK(usage==TEE_USAGE_SIGN);if(restrict_fails)return TEE_ERROR_NOT_SUPPORTED;restricted=1;return TEE_SUCCESS; }
TEE_Result TEE_CreatePersistentObject(uint32_t id,const void *name,size_t len,uint32_t flags,TEE_ObjectHandle attr,const void *data,size_t n,TEE_ObjectHandle *out)
{ (void)id;(void)name;(void)len;(void)flags;(void)attr;(void)data;(void)n;CHECK(restricted);creates++;*out=(TEE_ObjectHandle)&handle;return TEE_SUCCESS; }
void TEE_FreeTransientObject(TEE_ObjectHandle key){(void)key;}
int main(void)
{
    TEE_ObjectHandle key=TEE_HANDLE_NULL;
    restrict_fails=1;CHECK(prc_key_create()==TEE_ERROR_NOT_SUPPORTED && !creates);
    restrict_fails=0;CHECK(prc_key_create()==TEE_SUCCESS && creates==1 && restricted);
    exists=1;extractable=1;CHECK(prc_key_open(&key)==TEE_ERROR_SECURITY && key==TEE_HANDLE_NULL);
    extractable=0;bad_public=1;CHECK(prc_key_open(&key)==TEE_ERROR_SECURITY && key==TEE_HANDLE_NULL);
    bad_public=0;CHECK(prc_key_open(&key)==TEE_SUCCESS && key!=TEE_HANDLE_NULL);
    return 0;
}

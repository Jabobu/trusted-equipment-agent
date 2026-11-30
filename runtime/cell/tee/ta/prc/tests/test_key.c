/* SPDX-License-Identifier: BSD-2-Clause */
/* Mock storage/crypto tests the key-commissioning image's create/open
 * error distinctions (built with PRC_KEY_COMMISSION_PROFILE); no real key. */
#include <stdlib.h>
#include <string.h>
#include <tee_internal_api.h>
#include <prc_crypto.h>
#define CHECK(x) do { if(!(x))abort(); } while(0)
static TEE_Result open_result,info_result,attribute_result;
static int generated,created,bad_type;
static int handle;
TEE_Result TEE_OpenPersistentObject(uint32_t id,const void *name,size_t len,uint32_t flags,TEE_ObjectHandle *out)
{(void)id;(void)name;(void)len;(void)flags;if(open_result)return open_result;*out=(TEE_ObjectHandle)&handle;return TEE_SUCCESS;}
TEE_Result TEE_GetObjectInfo1(TEE_ObjectHandle key,TEE_ObjectInfo *info)
{(void)key;if(info_result)return info_result;memset(info,0,sizeof(*info));info->objectType=bad_type?0:TEE_TYPE_ECDSA_KEYPAIR;info->objectSize=256;info->objectUsage=TEE_USAGE_SIGN;return TEE_SUCCESS;}
TEE_Result TEE_GetObjectValueAttribute(TEE_ObjectHandle key,uint32_t attr,uint32_t *a,uint32_t *b)
{(void)key;(void)attr;if(attribute_result)return attribute_result;*a=TEE_ECC_CURVE_NIST_P256;*b=0;return TEE_SUCCESS;}
void TEE_CloseObject(TEE_ObjectHandle object){(void)object;}
TEE_Result TEE_AllocateTransientObject(TEE_ObjectType type,uint32_t size,TEE_ObjectHandle *out)
{CHECK(type==TEE_TYPE_ECDSA_KEYPAIR && size==256);*out=(TEE_ObjectHandle)&handle;return TEE_SUCCESS;}
void TEE_InitValueAttribute(TEE_Attribute *a,uint32_t id,uint32_t x,uint32_t y)
{memset(a,0,sizeof(*a));a->attributeID=id;a->content.value.a=x;a->content.value.b=y;}
TEE_Result TEE_GenerateKey(TEE_ObjectHandle key,uint32_t size,const TEE_Attribute *a,uint32_t n)
{(void)key;(void)a;CHECK(size==256 && n==1);generated++;return TEE_SUCCESS;}
TEE_Result TEE_CreatePersistentObject(uint32_t id,const void *name,size_t len,uint32_t flags,TEE_ObjectHandle attr,const void *data,size_t n,TEE_ObjectHandle *out)
{(void)id;(void)name;(void)len;(void)attr;(void)data;CHECK(!(flags&TEE_DATA_FLAG_OVERWRITE) && !n);created++;*out=(TEE_ObjectHandle)&handle;return TEE_SUCCESS;}
TEE_Result TEE_RestrictObjectUsage1(TEE_ObjectHandle key,uint32_t usage)
{(void)key;CHECK(usage==TEE_USAGE_SIGN);return TEE_SUCCESS;}
void TEE_FreeTransientObject(TEE_ObjectHandle key){(void)key;}
int main(void)
{
    TEE_ObjectHandle key=TEE_HANDLE_NULL;
    open_result=TEE_ERROR_ITEM_NOT_FOUND;
    CHECK(prc_key_create()==TEE_SUCCESS && generated==1 && created==1);
    generated=created=0;open_result=TEE_SUCCESS;
    CHECK(prc_key_create()==TEE_ERROR_ACCESS_CONFLICT && !generated && !created);
    attribute_result=TEE_ERROR_ITEM_NOT_FOUND;
    CHECK(prc_key_open(&key)==TEE_ERROR_CORRUPT_OBJECT && key==TEE_HANDLE_NULL);
    CHECK(prc_key_create()==TEE_ERROR_CORRUPT_OBJECT && !generated && !created);
    attribute_result=TEE_SUCCESS;bad_type=1;
    CHECK(prc_key_create()==TEE_ERROR_CORRUPT_OBJECT && !generated && !created);
    bad_type=0;info_result=TEE_ERROR_STORAGE_NOT_AVAILABLE;
    CHECK(prc_key_create()==TEE_ERROR_STORAGE_NOT_AVAILABLE && !generated && !created);
    return 0;
}

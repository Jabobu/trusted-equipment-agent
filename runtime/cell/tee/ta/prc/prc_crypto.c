/* SPDX-License-Identifier: BSD-2-Clause */
#include <tee_internal_api.h>
#include <string.h>
#include <prc_crypto.h>
#include <prc_policy.h>
/* The command key's object in the Lease Execution TA namespace. */
static const char key_id[]="lease.prc.command.p256.v1";
TEE_Result prc_key_open(TEE_ObjectHandle *key)
{
    TEE_ObjectInfo info;TEE_Result r;uint32_t curve=0,unused=0;
    r=TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,key_id,sizeof(key_id)-1,
                              TEE_DATA_FLAG_ACCESS_READ,key);
    if(r)return r;
    r=TEE_GetObjectInfo1(*key,&info);
    if(!r && (info.objectType!=TEE_TYPE_ECDSA_KEYPAIR || info.objectSize!=256 ||
              !(info.objectUsage&TEE_USAGE_SIGN) || info.dataSize))r=TEE_ERROR_CORRUPT_OBJECT;
    if(!r)r=TEE_GetObjectValueAttribute(*key,TEE_ATTR_ECC_CURVE,&curve,&unused);
    if(!r && curve!=TEE_ECC_CURVE_NIST_P256)r=TEE_ERROR_CORRUPT_OBJECT;
    /* Public pin is part of the measured production image.  Check the
     * restriction and identity every time the persistent key is opened. */
    if(!r && (info.objectUsage & TEE_USAGE_EXTRACTABLE))r=TEE_ERROR_SECURITY;
#ifndef PRC_KEY_COMMISSION_PROFILE
    if(!r) {
        uint8_t xy[64];
        r=prc_key_public(*key,xy);
        if(!r && memcmp(xy,PRC_POLICY_COMMAND_XY,sizeof(xy)))r=TEE_ERROR_SECURITY;
        memset(xy,0,sizeof(xy));
    }
#endif /* not key commissioning */
    if(r){
        TEE_CloseObject(*key);*key=TEE_HANDLE_NULL;
        /* Only OpenPersistentObject may establish absence. Missing key
         * attributes on an existing object mean corruption, never vacancy. */
        if(r==TEE_ERROR_ITEM_NOT_FOUND)r=TEE_ERROR_CORRUPT_OBJECT;
    }
    return r;
}
TEE_Result prc_key_create(void)
{
    TEE_ObjectHandle transient=TEE_HANDLE_NULL, saved=TEE_HANDLE_NULL, exists=TEE_HANDLE_NULL;
    TEE_Attribute curve; TEE_Result r=prc_key_open(&exists);
    if(r==TEE_SUCCESS){TEE_CloseObject(exists);return TEE_ERROR_ACCESS_CONFLICT;}
    if(r!=TEE_ERROR_ITEM_NOT_FOUND)return r;
    r=TEE_AllocateTransientObject(TEE_TYPE_ECDSA_KEYPAIR,256,&transient);if(r)return r;
    TEE_InitValueAttribute(&curve,TEE_ATTR_ECC_CURVE,TEE_ECC_CURVE_NIST_P256,0);
    r=TEE_GenerateKey(transient,256,&curve,1);if(r)goto done;
    /* A separately controlled provisioning build calls this.  Restrict
     * before persistence so no extractable variant is ever created here. */
    r=TEE_RestrictObjectUsage1(transient,TEE_USAGE_SIGN);if(r)goto done;
    /* No overwrite, no private scalar export, even to the normal-world caller. */
    r=TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,key_id,sizeof(key_id)-1,
       TEE_DATA_FLAG_ACCESS_READ,transient,NULL,0,&saved);
 done:
    if(saved!=TEE_HANDLE_NULL)TEE_CloseObject(saved);
    if(transient!=TEE_HANDLE_NULL)TEE_FreeTransientObject(transient);
    return r;
}
TEE_Result prc_key_public(TEE_ObjectHandle key,uint8_t xy[64])
{
    uint8_t tmp[32];size_t n=sizeof(tmp);TEE_Result r;
    memset(xy,0,64);
    r=TEE_GetObjectBufferAttribute(key,TEE_ATTR_ECC_PUBLIC_VALUE_X,tmp,&n);
    if(r || !n || n>32) return r ? r : TEE_ERROR_BAD_FORMAT;
    memcpy(xy+32-n,tmp,n);n=sizeof(tmp);
    r=TEE_GetObjectBufferAttribute(key,TEE_ATTR_ECC_PUBLIC_VALUE_Y,tmp,&n);
    if(r || !n || n>32) return r ? r : TEE_ERROR_BAD_FORMAT;
    memcpy(xy+64-n,tmp,n);return TEE_SUCCESS;
}
TEE_Result prc_sign(TEE_ObjectHandle key,const uint8_t digest[32],uint8_t sig[64])
{
    TEE_OperationHandle op=TEE_HANDLE_NULL;TEE_Result r;size_t n=64;
    r=TEE_AllocateOperation(&op,TEE_ALG_ECDSA_P256,TEE_MODE_SIGN,256);if(r)return r;
    r=TEE_SetOperationKey(op,key);if(!r)r=TEE_AsymmetricSignDigest(op,NULL,0,digest,32,sig,&n);
    TEE_FreeOperation(op);return (!r && n!=64)?TEE_ERROR_BAD_FORMAT:r;
}
TEE_Result prc_verify(const uint8_t xy[64],const uint8_t digest[32],const uint8_t sig[64])
{
    TEE_ObjectHandle key=TEE_HANDLE_NULL;TEE_OperationHandle op=TEE_HANDLE_NULL;TEE_Attribute a[3];TEE_Result r;
    r=TEE_AllocateTransientObject(TEE_TYPE_ECDSA_PUBLIC_KEY,256,&key);if(r)return r;
    TEE_InitRefAttribute(&a[0],TEE_ATTR_ECC_PUBLIC_VALUE_X,(void *)xy,32);
    TEE_InitRefAttribute(&a[1],TEE_ATTR_ECC_PUBLIC_VALUE_Y,(void *)(xy+32),32);
    TEE_InitValueAttribute(&a[2],TEE_ATTR_ECC_CURVE,TEE_ECC_CURVE_NIST_P256,0);
    r=TEE_PopulateTransientObject(key,a,3);if(r)goto done;
    r=TEE_AllocateOperation(&op,TEE_ALG_ECDSA_P256,TEE_MODE_VERIFY,256);if(r)goto done;
    r=TEE_SetOperationKey(op,key);if(!r)r=TEE_AsymmetricVerifyDigest(op,NULL,0,digest,32,sig,64);
 done:
    if(op!=TEE_HANDLE_NULL)TEE_FreeOperation(op);
    TEE_FreeTransientObject(key);return r;
}
TEE_Result prc_hash(const void *data,size_t len,uint8_t digest[32])
{
    TEE_OperationHandle op=TEE_HANDLE_NULL;TEE_Result r;size_t n=32;
    r=TEE_AllocateOperation(&op,TEE_ALG_SHA256,TEE_MODE_DIGEST,0);if(r)return r;
    r=TEE_DigestDoFinal(op,data,len,digest,&n);TEE_FreeOperation(op);
    return (!r && n!=32)?TEE_ERROR_BAD_FORMAT:r;
}

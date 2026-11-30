/* Test-only callbacks provide SHA-256 and P-256 verification to the C guard. */
#include <stdint.h>
#include <tee_internal_api.h>
typedef uint32_t (*hash_fn)(const void *,uint32_t,uint8_t *);
typedef uint32_t (*verify_fn)(const uint8_t *,const uint8_t *,const uint8_t *);
static hash_fn hash_callback;
static verify_fn verify_callback;
void lease_test_callbacks(hash_fn h,verify_fn v){hash_callback=h;verify_callback=v;}
TEE_Result crypto_sha256(const void *p,uint32_t n,uint8_t *out){return hash_callback(p,n,out);}
TEE_Result crypto_verify(const uint8_t *pub,const uint8_t *hash,const uint8_t *sig){return verify_callback(pub,hash,sig);}

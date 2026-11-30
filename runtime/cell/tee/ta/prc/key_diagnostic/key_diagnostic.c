/* SPDX-License-Identifier: BSD-2-Clause */
/* Trusted, temporary diagnostics of the existing pinned command key. No
 * creation, storage write, arbitrary message, scalar or signature output. */
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <prc_crypto.h>
#include <prc_state.h>
#include <lease_execution_ta.h>

TEE_Result TA_CreateEntryPoint(void) { return TEE_SUCCESS; }
void TA_DestroyEntryPoint(void) {}
TEE_Result TA_OpenSessionEntryPoint(uint32_t pt __unused, TEE_Param p[4] __unused,
                                    void **session __unused) { return TEE_SUCCESS; }
void TA_CloseSessionEntryPoint(void *session __unused) {}
TEE_Result TA_InvokeCommandEntryPoint(void *session __unused, uint32_t cmd,
                                      uint32_t pt, TEE_Param p[4])
{
    static const char message[] = "lease.prc.command.key-selftest.v1";
    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    TEE_ObjectInfo info = {0};
    uint8_t xy[64] = {0}, digest[32] = {0}, signature[64] = {0}, secret[32] = {0};
    size_t size = sizeof(secret);
    TEE_Result r;
    if (cmd != 21 && cmd != 26 && cmd != 27) return TEE_ERROR_NOT_SUPPORTED;
    if (cmd == 21) {
        if (pt != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT, 0, 0, 0) ||
            !p[0].memref.buffer || p[0].memref.size != sizeof(xy)) return TEE_ERROR_BAD_PARAMETERS;
        r = TEE_CheckMemoryAccessRights(TEE_MEMORY_ACCESS_WRITE | TEE_MEMORY_ACCESS_ANY_OWNER,
                                       p[0].memref.buffer, sizeof(xy));
        if (r) return r;
    } else if (pt != TEE_PARAM_TYPES(0, 0, 0, 0)) return TEE_ERROR_BAD_PARAMETERS;
    r = prc_state_require_absent();
    if (r) return r;
    r = prc_key_open(&key); /* Checks type, nonextractability and measured public pin. */
    if (r) return r;
    r = TEE_GetObjectInfo1(key, &info);
    if (r) goto done;
    if (info.objectUsage != TEE_USAGE_SIGN) {
        r = TEE_ERROR_SECURITY;
        goto done;
    }
    r = prc_key_public(key, xy);
    if (r) goto done;
    if (cmd == 21) {
        TEE_MemMove(p[0].memref.buffer, xy, sizeof(xy));
        p[0].memref.size = sizeof(xy);
    } else if (cmd == 26) {
        r = prc_hash(message, sizeof(message) - 1, digest);
        if (!r) r = prc_sign(key, digest, signature);
        if (!r) r = prc_verify(xy, digest, signature);
    } else {
        /* Pinned OP-TEE denies a private attribute of a nonextractable object
         * with BAD_PARAMETERS, which the GP wrapper turns into a TA panic.
         * Expected host result is TARGET_DEAD. Any return is a failed test,
         * even if the API unexpectedly disclosed bytes inside secure world. */
        (void)TEE_GetObjectBufferAttribute(key, TEE_ATTR_ECC_PRIVATE_VALUE, secret, &size);
        TEE_MemFill(secret, 0, sizeof(secret));
        r = TEE_ERROR_SECURITY;
    }
 done:
    TEE_MemFill(secret, 0, sizeof(secret));
    TEE_MemFill(signature, 0, sizeof(signature));
    TEE_CloseObject(key);
    return r;
}

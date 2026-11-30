/* Read-only PTA existence discriminator: no invocation and no storage access. */
#include <stdint.h>
#include <stdio.h>
#include <tee_client_api.h>

int main(void)
{
    TEEC_Context ctx;
    TEEC_Session session;
    const TEEC_UUID uuid = { 0x39800861, 0x182a, 0x4720,
                             {0x9b,0x67,0x2b,0xcd,0x62,0x2b,0xc0,0xb5} };
    uint32_t origin = 0;
    TEEC_Result result = TEEC_InitializeContext(NULL, &ctx);
    if (result != TEEC_SUCCESS) {
        fprintf(stderr, "context=0x%08x\n", result);
        return 1;
    }
    result = TEEC_OpenSession(&ctx, &session, &uuid, TEEC_LOGIN_PUBLIC,
                              NULL, NULL, &origin);
    printf("open=0x%08x origin=%u\n", result, origin);
    if (result == TEEC_SUCCESS) TEEC_CloseSession(&session);
    TEEC_FinalizeContext(&ctx);
    /* The expected policy rejects normal-world callers. A successful session
       is anomalous and is closed without invoking any command. */
    return result == TEEC_SUCCESS ? 1 : 0;
}

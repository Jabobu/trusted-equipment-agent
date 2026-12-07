/* Bounded maintenance and session-exclusion check. No CREATE or lease calls. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <tee_client_api.h>

int main(int argc, char **argv)
{
    static const TEEC_UUID uuid = {0x877663a7,0xe7d8,0x4e3d,
                                  {0x82,0xf9,0x0c,0x1b,0x07,0x8f,0x30,0x75}};
    static const uint32_t ids[] = {21, 25, 26, 27};
    const char *expected_path;
    unsigned char expected[64], actual[64] = {0};
    TEEC_Context ctx; TEEC_Session first, second; TEEC_Operation op = {0};
    TEEC_Result r; uint32_t origin = 0; FILE *f; int rc = 1, first_open = 0;
    if (argc != 2) {
        fputs("usage: production-negative-probe EXPECTED_PUBLIC_XY\n", stderr);
        return 2;
    }
    expected_path = argv[1];
    f = fopen(expected_path, "rb");
    if (!f) { fputs("receipt fixture unavailable\n", stderr); return 1; }
    if (fread(expected, 1, sizeof(expected), f) != sizeof(expected) || fgetc(f) != EOF || ferror(f)) {
        fclose(f); fputs("invalid receipt fixture\n", stderr); return 1;
    }
    if (fclose(f)) return 1;
    r = TEEC_InitializeContext(NULL, &ctx);
    if (r != TEEC_SUCCESS) { fprintf(stderr,"context=0x%08x\n",r); return 1; }
    r = TEEC_OpenSession(&ctx,&first,&uuid,TEEC_LOGIN_PUBLIC,NULL,NULL,&origin);
    if (r != TEEC_SUCCESS) { fprintf(stderr,"first_open=0x%08x origin=%u\n",r,origin); goto out; }
    first_open = 1;
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,TEEC_NONE,TEEC_NONE,TEEC_NONE);
    op.params[0].tmpref.buffer = actual; op.params[0].tmpref.size = sizeof(actual);
    r = TEEC_InvokeCommand(&first,0,&op,&origin);
    if (r != TEEC_SUCCESS || op.params[0].tmpref.size != sizeof(actual) || memcmp(expected,actual,64)) {
        fprintf(stderr,"receipt_check=0x%08x origin=%u\n",r,origin); goto out;
    }
    puts("receipt_identity=match");
    for (unsigned i=0; i<sizeof(ids)/sizeof(ids[0]); i++) {
        memset(&op,0,sizeof(op)); origin=0;
        r=TEEC_InvokeCommand(&first,ids[i],&op,&origin);
        printf("command=%u result=0x%08x origin=%u\n",ids[i],r,origin);
        if (r != TEEC_ERROR_NOT_SUPPORTED || origin != TEEC_ORIGIN_TRUSTED_APP) goto out;
    }
    origin=0;
    r=TEEC_OpenSession(&ctx,&second,&uuid,TEEC_LOGIN_PUBLIC,NULL,NULL,&origin);
    printf("second_open=0x%08x origin=%u\n",r,origin);
    if (r == TEEC_SUCCESS) { TEEC_CloseSession(&second); goto out; }
    if (r != TEEC_ERROR_BUSY) goto out;
    rc=0;
out:
    if (first_open) TEEC_CloseSession(&first);
    TEEC_FinalizeContext(&ctx);
    return rc;
}

/* SPDX-License-Identifier: BSD-2-Clause */
/* Controlled local commissioning only. Never installed in the runtime PATH. */
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <tee_client_api.h>
#include "lease_execution_ta.h"

static int write_all(int fd, const void *data, size_t size)
{
    const unsigned char *p = data;
    while (size) {
        ssize_t n = write(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n; size -= (size_t)n;
    }
    return 0;
}

static int sync_parent(const char *path)
{
    char *copy = strdup(path);
    int fd, rc;
    if (!copy) return -1;
    fd = open(dirname(copy), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    free(copy);
    if (fd < 0) return -1;
    rc = fsync(fd);
    if (close(fd)) rc = -1;
    return rc;
}

int main(int argc, char **argv)
{
    TEEC_UUID uuid = LEASE_EXECUTION_TA_UUID;
    TEEC_Context ctx;
    TEEC_Session session;
    TEEC_Operation op = {0};
    TEEC_Result result;
    uint32_t origin = 0;
    /* Command public key x || y, then receipt public key x || y. */
    unsigned char identity_xy[MFG_PRC_COMMISSION_IDENTITY_SIZE] = {0};
    char outcome[96];
    int create, identity, fd, rc = 1, opened = 0, initialized = 0, invoked = 0;
    uint32_t command;
    if (argc != 3 || (strcmp(argv[1], "identity") && strcmp(argv[1], "create") &&
                     strcmp(argv[1], "self-test") && strcmp(argv[1], "extract-negative"))) {
        fprintf(stderr, "usage: prc_commission_helper identity|create|self-test|extract-negative NEW_OUTPUT\n");
        return 2;
    }
    create = !strcmp(argv[1], "create");
    identity = !strcmp(argv[1], "identity");
    command = create ? CMD_PRC_COMMISSION_CREATE : identity ? CMD_PRC_COMMISSION_IDENTITY :
              !strcmp(argv[1], "self-test") ? 26u : 27u;
    fd = open(argv[2], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) { perror("reserve new output"); return 1; }
    /* Persist an intent marker before any possible exclusive creation. A lost
     * result must never be interpreted as permission to invoke CREATE again. */
    if (create && (write_all(fd, "CREATE_REQUESTED_DO_NOT_RETRY\n",
                             sizeof("CREATE_REQUESTED_DO_NOT_RETRY\n") - 1) ||
                   fsync(fd) || sync_parent(argv[2]))) goto done;
    result = TEEC_InitializeContext(NULL, &ctx);
    if (result != TEEC_SUCCESS) { fprintf(stderr, "context 0x%08x\n", result); goto done; }
    initialized = 1;
    result = TEEC_OpenSession(&ctx, &session, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &origin);
    if (result != TEEC_SUCCESS) { fprintf(stderr, "session 0x%08x origin %u\n", result, origin); goto done; }
    opened = 1;
    if (identity) {
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
        op.params[0].tmpref.buffer = identity_xy;
        op.params[0].tmpref.size = sizeof(identity_xy);
    }
    invoked = 1;
    result = TEEC_InvokeCommand(&session, command, &op, &origin);
    if (!identity) {
        int n = snprintf(outcome, sizeof(outcome), "result=0x%08x origin=%u\n", result, origin);
        if (n < 0 || (size_t)n >= sizeof(outcome) || write_all(fd, outcome, (size_t)n) || fsync(fd)) goto done;
    }
    if (result != TEEC_SUCCESS) { fprintf(stderr, "command 0x%08x origin %u\n", result, origin); goto done; }
    if (identity && (op.params[0].tmpref.size != sizeof(identity_xy) ||
                     write_all(fd, identity_xy, sizeof(identity_xy)) || fsync(fd))) goto done;
    rc = 0;
done:
    if (opened) TEEC_CloseSession(&session);
    if (initialized) TEEC_FinalizeContext(&ctx);
    if (close(fd)) rc = 1;
    if (rc) fprintf(stderr, "%s; preserve output; no automatic creation retry\n",
                    invoked ? "command attempted; inspect retained outcome" : "failed before invocation");
    return rc;
}

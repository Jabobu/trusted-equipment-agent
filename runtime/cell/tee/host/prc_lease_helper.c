/* SPDX-License-Identifier: BSD-2-Clause */
/* File-based transport for the Lease Execution TA. No signing in normal world. */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <tee_client_api.h>
#include "lease_execution_ta.h"
#include "ta_lock.h"

#define INPUT_MAX (512u * 1024u)
#define COMMAND_MAX 65536u
#define REPORT_MAX 262144u
#define RESULT_MAX 4096u

struct buf { unsigned char *p; size_t n; };
static int read_file(const char *name, size_t max, struct buf *b)
{
    struct stat st; ssize_t n; size_t off = 0;
    int fd = open(name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uintmax_t)st.st_size > max) goto bad;
    b->n = (size_t)st.st_size; b->p = malloc(b->n);
    if (!b->p) goto bad;
    while (off < b->n) { n = read(fd, b->p + off, b->n - off); if (n <= 0) goto bad; off += (size_t)n; }
    if (close(fd)) return -1;
    return 0;
bad:
    if (fd >= 0) close(fd);
    free(b->p); b->p = NULL; return -1;
}
static int write_all(int fd, const unsigned char *p, size_t n)
{
    ssize_t z;
    while (n) { z = write(fd, p, n); if (z <= 0) return -1; p += (size_t)z; n -= (size_t)z; }
    return 0;
}
static unsigned int scenario(const char *s)
{
    if (!strcmp(s, "normal")) return 1;
    if (!strcmp(s, "missed_grasp")) return 2;
    if (!strcmp(s, "obstructed")) return 3;
    if (!strcmp(s, "incomplete")) return 4;
    return 0;
}
int main(int argc, char **argv)
{
    TEEC_Context ctx; TEEC_Session sess; TEEC_UUID uuid = LEASE_EXECUTION_TA_UUID;
    TEEC_Operation op = {0}; TEEC_Result r; uint32_t origin = 0, command, sc;
    struct buf in = {0}; unsigned char *out = NULL; size_t cap; const char *path;
    int fd = -1, rc = 1, invoked = 0;
    if (argc == 4 && !strcmp(argv[1], "begin")) {
        command = CMD_PRC_LEASE_BEGIN; cap = 334; path = argv[3];
        if (read_file(argv[2], INPUT_MAX, &in)) goto done;
    } else if (argc == 4 && !strcmp(argv[1], "authorize")) {
        command = CMD_PRC_LEASE_AUTHORIZE; cap = COMMAND_MAX; path = argv[3];
        if (read_file(argv[2], INPUT_MAX, &in)) goto done;
    } else if (argc == 4 && !strcmp(argv[1], "verify")) {
        command = CMD_PRC_LEASE_VERIFY; cap = RESULT_MAX; path = argv[3];
        if (read_file(argv[2], REPORT_MAX, &in)) goto done;
    } else if (argc == 4 && !strcmp(argv[1], "confirm")) {
        command = CMD_CONFIRM_STATE; cap = 1; path = argv[3];
        if (read_file(argv[2], 64, &in) || in.n != 64) goto done;
    } else if (argc == 4 && !strcmp(argv[1], "abort")) {
        command = CMD_ABORT_PENDING_AND_CLOSE; cap = 654; path = argv[3];
        if (read_file(argv[2], 420, &in) || in.n != 420) goto done;
    } else if (argc == 3 && (!strcmp(argv[1], "get") || !strcmp(argv[1], "close") || !strcmp(argv[1], "pending"))) {
        command = !strcmp(argv[1], "get") ? CMD_GET_STATE :
            (!strcmp(argv[1], "close") ? CMD_CLOSE_JOB : CMD_PRC_LEASE_PENDING_INFO);
        cap = command == CMD_PRC_LEASE_PENDING_INFO ? 200 : 334; path = argv[2];
    } else if (argc == 4 && !strcmp(argv[1], "begin-run") && (sc = scenario(argv[2]))) {
        command = CMD_PRC_LEASE_BEGIN_RUN; cap = 16; path = argv[3];
        op.params[0].value.a = sc;
    } else {
        fprintf(stderr, "usage: prc_lease_helper begin|authorize|verify|confirm|abort INPUT OUTPUT | begin-run SCENARIO OUTPUT | get|close|pending OUTPUT\n");
        return 2;
    }
    /* Reserve output before invoking a command which may commit protected state. */
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) goto done;
    out = calloc(1, cap); if (!out) goto done;
    if (command == CMD_GET_STATE || command == CMD_CLOSE_JOB || command == CMD_PRC_LEASE_PENDING_INFO) {
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
        op.params[0].tmpref.buffer = out; op.params[0].tmpref.size = cap;
    } else if (command == CMD_CONFIRM_STATE) {
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_VALUE_OUTPUT, TEEC_NONE, TEEC_NONE);
        op.params[0].tmpref.buffer = in.p; op.params[0].tmpref.size = in.n;
    } else if (command == CMD_ABORT_PENDING_AND_CLOSE) {
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT, TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
        op.params[0].tmpref.buffer = in.p; op.params[0].tmpref.size = in.n;
        op.params[1].tmpref.buffer = out; op.params[1].tmpref.size = 334;
        op.params[2].tmpref.buffer = out + 334; op.params[2].tmpref.size = 320;
    } else {
        op.paramTypes = command == CMD_PRC_LEASE_BEGIN_RUN ?
            TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE) :
            TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE);
        if (command != CMD_PRC_LEASE_BEGIN_RUN) { op.params[0].tmpref.buffer = in.p; op.params[0].tmpref.size = in.n; }
        op.params[1].tmpref.buffer = out; op.params[1].tmpref.size = cap;
    }
    rc = ta_lock(); if (rc) goto done;
    rc = 1;
    r = TEEC_InitializeContext(NULL, &ctx); if (r != TEEC_SUCCESS) { fprintf(stderr, "context 0x%08x\n", r); goto done; }
    r = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &origin);
    if (r != TEEC_SUCCESS) { fprintf(stderr, "session 0x%08x origin %u\n", r, origin); TEEC_FinalizeContext(&ctx); goto done; }
    invoked = 1;
    r = TEEC_InvokeCommand(&sess, command, &op, &origin);
    TEEC_CloseSession(&sess); TEEC_FinalizeContext(&ctx);
    if (r != TEEC_SUCCESS) { fprintf(stderr, "command 0x%08x origin %u; protected state may be pending\n", r, origin); goto done; }
    {
        size_t n = command == CMD_CONFIRM_STATE ? 0 :
            (command == CMD_GET_STATE || command == CMD_CLOSE_JOB || command == CMD_PRC_LEASE_PENDING_INFO ? op.params[0].tmpref.size :
             (command == CMD_ABORT_PENDING_AND_CLOSE ? op.params[1].tmpref.size + op.params[2].tmpref.size : op.params[1].tmpref.size));
        if (n > cap || (command == CMD_ABORT_PENDING_AND_CLOSE && (op.params[1].tmpref.size != 334 || op.params[2].tmpref.size != 320)) ||
            write_all(fd, out, n) || fsync(fd)) goto done;
    }
    rc = 0;
done:
    if (fd >= 0 && close(fd) && !rc) rc = 1;
    if (rc && invoked) fprintf(stderr, "output incomplete; protected state may be pending; do not blindly retry\n");
    else if (rc) fprintf(stderr, "helper failed before command invocation\n");
    free(in.p); free(out); return rc;
}

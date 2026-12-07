/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * tee_helper.c — Linux CA bridging the Python coordinator to the TA.
 *
 * CLI interface: each subcommand makes one TEEC_InvokeCommand call and
 * prints the result as hex to stdout for the Python coordinator to parse.
 *
 * Usage:
 *   tee_helper getpubkey
 *   tee_helper beginjob <job_id_hex_64> <client_pubkey_hex_128>
 *   tee_helper abortpendingclose <abort_authorization_v1_hex>
 *   tee_helper getstate
 *   tee_helper confirm <cosig_hex_128>
 *   tee_helper closejob
 *   tee_helper providerend
 *   tee_helper attest <enrollment|registration|opening> <challenge_hex_64>
 *   tee_helper cellcommitment <registration|opening> <chain_context_hex_64> \
 *               <registry_address_hex_64> <registered_cell_leaf_hex_64> \
 *               <challenge_hex_64> <policy_context_hex_64>
 */

#include <err.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <tee_client_api.h>
#include "ta_lock.h"

/* Must match lease_execution_ta.h */
#define LEASE_EXECUTION_TA_UUID \
	{ 0x877663a7, 0xe7d8, 0x4e3d, \
		{ 0x82, 0xf9, 0x0c, 0x1b, 0x07, 0x8f, 0x30, 0x75 } }

#define CMD_GET_PUBKEY      0
#define CMD_BEGIN_JOB       1
#define CMD_GET_STATE       3
#define CMD_CONFIRM_STATE   4
#define CMD_CLOSE_JOB       5
#define CMD_ATTEST          6
#define CMD_CELL_COMMITMENT_STATEMENT 8
#define CMD_ABORT_PENDING_AND_CLOSE 12
#define CMD_PROVIDER_END 33u

#define MFG_RECEIPT_SIZE    334
#define MFG_PUBKEY_SIZE     64
#define MFG_SIG_SIZE        64
#define MFG_JOB_ID_SIZE     32
#define MFG_HASH_SIZE       32
#define MFG_ATTEST_EVIDENCE_SIZE 442
#define MFG_ATTEST_PURPOSE_ENROLLMENT 1
#define MFG_ATTEST_PURPOSE_REGISTRATION 2
#define MFG_ATTEST_PURPOSE_OPENING 3

#define MFG_CELL_COMMITMENT_REQUEST_SIZE 168
#define MFG_CELL_COMMITMENT_STATEMENT_SIZE 266
#define MFG_CELL_COMMITMENT_RESPONSE_SIZE 330
#define MFG_CELL_COMMITMENT_REQ_OFF_PURPOSE 0
#define MFG_CELL_COMMITMENT_REQ_OFF_CHAIN_CONTEXT 8
#define MFG_CELL_COMMITMENT_REQ_OFF_REGISTRY_ADDRESS 40
#define MFG_CELL_COMMITMENT_REQ_OFF_REGISTERED_CELL_LEAF 72
#define MFG_CELL_COMMITMENT_REQ_OFF_CHALLENGE 104
#define MFG_CELL_COMMITMENT_REQ_OFF_POLICY_CONTEXT 136
#define MFG_CELL_COMMITMENT_PURPOSE_REGISTRATION 1
#define MFG_CELL_COMMITMENT_PURPOSE_OPENING 2

/* Pending-abort control packages (runtime/cell/tee/ta/include/lease_execution_ta.h). */
#define MFG_Q9_ABORT_AUTH_SIZE        420
#define MFG_Q9_ABORT_ACK_SIZE         320

static void print_hex(const uint8_t *buf, size_t len)
{
	for (size_t i = 0; i < len; i++)
		printf("%02x", buf[i]);
	printf("\n");
}

static void print_hex_inline(const uint8_t *buf, size_t len)
{
	for (size_t i = 0; i < len; i++)
		printf("%02x", buf[i]);
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static size_t hex_decode(const char *hex, uint8_t *out, size_t out_max)
{
	size_t hex_len = strlen(hex);
	if (hex_len % 2 != 0)
		return 0;
	size_t byte_len = hex_len / 2;
	if (byte_len > out_max)
		return 0;
	for (size_t i = 0; i < byte_len; i++) {
		int hi = hex_nibble(hex[2 * i]);
		int lo = hex_nibble(hex[2 * i + 1]);
		if (hi < 0 || lo < 0)
			return 0;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return byte_len;
}

static TEEC_Context ctx;
static TEEC_Session sess;

static void tee_open(void)
{
	TEEC_Result res;
	TEEC_UUID uuid = LEASE_EXECUTION_TA_UUID;
	uint32_t eo;
	int lock_rc = ta_lock();

	if (lock_rc)
		exit(lock_rc);

	res = TEEC_InitializeContext(NULL, &ctx);
	if (res != TEEC_SUCCESS)
		errx(1, "TEEC_InitializeContext: 0x%x", res);

	res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC,
			       NULL, NULL, &eo);
	if (res != TEEC_SUCCESS)
		errx(1, "TEEC_OpenSession: 0x%x (origin=%u)", res, eo);
}

static void tee_close(void)
{
	TEEC_CloseSession(&sess);
	TEEC_FinalizeContext(&ctx);
}

static int do_getpubkey(void)
{
	TEEC_Operation op = { 0 };
	uint8_t pubkey[MFG_PUBKEY_SIZE];
	uint32_t eo;
	TEEC_Result res;

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE, TEEC_NONE, TEEC_NONE);
	op.params[0].tmpref.buffer = pubkey;
	op.params[0].tmpref.size = sizeof(pubkey);

	res = TEEC_InvokeCommand(&sess, CMD_GET_PUBKEY, &op, &eo);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr, "getpubkey failed: 0x%x\n", res);
		return 1;
	}

	print_hex(pubkey, MFG_PUBKEY_SIZE);
	return 0;
}

static int do_beginjob(const char *job_id_hex, const char *client_pubkey_hex)
{
	TEEC_Operation op = { 0 };
	uint8_t job_id[MFG_JOB_ID_SIZE];
	uint8_t client_pubkey[MFG_PUBKEY_SIZE];
	uint8_t receipt[MFG_RECEIPT_SIZE];
	uint32_t eo;
	TEEC_Result res;

	if (hex_decode(job_id_hex, job_id, sizeof(job_id)) != MFG_JOB_ID_SIZE)
		errx(1, "job_id must be 64 hex chars (32 bytes)");
	if (hex_decode(client_pubkey_hex, client_pubkey, sizeof(client_pubkey))
	    != MFG_PUBKEY_SIZE)
		errx(1, "client_pubkey must be 128 hex chars (64 bytes)");

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
					 TEEC_MEMREF_TEMP_INPUT,
					 TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE);
	op.params[0].tmpref.buffer = job_id;
	op.params[0].tmpref.size = MFG_JOB_ID_SIZE;
	op.params[1].tmpref.buffer = client_pubkey;
	op.params[1].tmpref.size = MFG_PUBKEY_SIZE;
	op.params[2].tmpref.buffer = receipt;
	op.params[2].tmpref.size = MFG_RECEIPT_SIZE;

	res = TEEC_InvokeCommand(&sess, CMD_BEGIN_JOB, &op, &eo);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr, "beginjob failed: 0x%x\n", res);
		return 1;
	}

	print_hex(receipt, MFG_RECEIPT_SIZE);
	return 0;
}

static int do_abort_pending_close(const char *auth_hex)
{
	TEEC_Operation op = { 0 };
	uint8_t auth[MFG_Q9_ABORT_AUTH_SIZE];
	uint8_t receipt[MFG_RECEIPT_SIZE];
	uint8_t ack[MFG_Q9_ABORT_ACK_SIZE];
	uint32_t eo;
	TEEC_Result res;

	if (hex_decode(auth_hex, auth, sizeof(auth)) != MFG_Q9_ABORT_AUTH_SIZE)
		errx(1, "abort authorization must be %u hex chars (%u bytes)",
		     MFG_Q9_ABORT_AUTH_SIZE * 2, MFG_Q9_ABORT_AUTH_SIZE);

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
					 TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE);
	op.params[0].tmpref.buffer = auth;
	op.params[0].tmpref.size = MFG_Q9_ABORT_AUTH_SIZE;
	op.params[1].tmpref.buffer = receipt;
	op.params[1].tmpref.size = MFG_RECEIPT_SIZE;
	op.params[2].tmpref.buffer = ack;
	op.params[2].tmpref.size = MFG_Q9_ABORT_ACK_SIZE;

	res = TEEC_InvokeCommand(&sess, CMD_ABORT_PENDING_AND_CLOSE, &op, &eo);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr, "abortpendingclose failed: 0x%x\n", res);
		return 1;
	}
	if (op.params[1].tmpref.size != MFG_RECEIPT_SIZE ||
	    op.params[2].tmpref.size != MFG_Q9_ABORT_ACK_SIZE) {
		fprintf(stderr,
			"abortpendingclose invalid output sizes: receipt=%zu ack=%zu\n",
			op.params[1].tmpref.size, op.params[2].tmpref.size);
		return 1;
	}

	printf("{\"terminal_receipt\":\"");
	print_hex_inline(receipt, MFG_RECEIPT_SIZE);
	printf("\",\"q9_abort_ack_v1\":\"");
	print_hex_inline(ack, MFG_Q9_ABORT_ACK_SIZE);
	printf("\",\"status\":\"ABORTED_PENDING_AND_CLOSED\"}\n");
	return 0;
}

static int do_getstate(void)
{
	TEEC_Operation op = { 0 };
	uint8_t receipt[MFG_RECEIPT_SIZE];
	uint32_t eo;
	TEEC_Result res;

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE, TEEC_NONE, TEEC_NONE);
	op.params[0].tmpref.buffer = receipt;
	op.params[0].tmpref.size = MFG_RECEIPT_SIZE;

	res = TEEC_InvokeCommand(&sess, CMD_GET_STATE, &op, &eo);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr, "getstate failed: 0x%x\n", res);
		return 1;
	}

	print_hex(receipt, MFG_RECEIPT_SIZE);
	return 0;
}

static int do_confirm(const char *cosig_hex)
{
	TEEC_Operation op = { 0 };
	uint8_t cosig[MFG_SIG_SIZE];
	uint32_t eo;
	TEEC_Result res;

	if (hex_decode(cosig_hex, cosig, sizeof(cosig)) != MFG_SIG_SIZE)
		errx(1, "cosig must be 128 hex chars (64 bytes)");

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
					 TEEC_VALUE_OUTPUT,
					 TEEC_NONE, TEEC_NONE);
	op.params[0].tmpref.buffer = cosig;
	op.params[0].tmpref.size = MFG_SIG_SIZE;

	res = TEEC_InvokeCommand(&sess, CMD_CONFIRM_STATE, &op, &eo);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr, "confirm failed: 0x%x\n", res);
		return 1;
	}

	printf("ok\n");
	return 0;
}

static int do_terminal_receipt(uint32_t command, const char *name)
{
	TEEC_Operation op = { 0 };
	uint8_t receipt[MFG_RECEIPT_SIZE];
	uint32_t eo;
	TEEC_Result res;

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE, TEEC_NONE, TEEC_NONE);
	op.params[0].tmpref.buffer = receipt;
	op.params[0].tmpref.size = MFG_RECEIPT_SIZE;

	res = TEEC_InvokeCommand(&sess, command, &op, &eo);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr, "%s failed: 0x%x\n", name, res);
		return 1;
	}

	print_hex(receipt, MFG_RECEIPT_SIZE);
	return 0;
}

static int do_attest(const char *purpose_text, const char *challenge_hex)
{
	TEEC_Operation op = { 0 };
	uint8_t challenge[MFG_HASH_SIZE];
	uint8_t evidence[MFG_ATTEST_EVIDENCE_SIZE];
	uint32_t purpose;
	uint32_t eo;
	TEEC_Result res;

	if (strcmp(purpose_text, "enrollment") == 0)
		purpose = MFG_ATTEST_PURPOSE_ENROLLMENT;
	else if (strcmp(purpose_text, "registration") == 0)
		purpose = MFG_ATTEST_PURPOSE_REGISTRATION;
	else if (strcmp(purpose_text, "opening") == 0)
		purpose = MFG_ATTEST_PURPOSE_OPENING;
	else
		errx(1, "attestation purpose must be enrollment, registration, or opening");
	if (hex_decode(challenge_hex, challenge, sizeof(challenge)) != MFG_HASH_SIZE)
		errx(1, "challenge must be 64 hex chars (32 bytes)");

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
					 TEEC_MEMREF_TEMP_INPUT,
					 TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE);
	op.params[0].value.a = purpose;
	op.params[0].value.b = 0;
	op.params[1].tmpref.buffer = challenge;
	op.params[1].tmpref.size = sizeof(challenge);
	op.params[2].tmpref.buffer = evidence;
	op.params[2].tmpref.size = sizeof(evidence);

	res = TEEC_InvokeCommand(&sess, CMD_ATTEST, &op, &eo);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr, "attest failed: 0x%x\n", res);
		return 1;
	}

	if (op.params[2].tmpref.size != MFG_ATTEST_EVIDENCE_SIZE) {
		fprintf(stderr, "attest returned %zu bytes, expected %u\n",
			op.params[2].tmpref.size, MFG_ATTEST_EVIDENCE_SIZE);
		return 1;
	}
	print_hex(evidence, sizeof(evidence));
	return 0;
}

static int do_cellcommitment(const char *purpose_text,
			     const char *chain_context_hex,
			     const char *registry_address_hex,
			     const char *registered_cell_leaf_hex,
			     const char *challenge_hex,
			     const char *policy_context_hex)
{
	TEEC_Operation op = { 0 };
	uint8_t request[MFG_CELL_COMMITMENT_REQUEST_SIZE] = { 0 };
	uint8_t response[MFG_CELL_COMMITMENT_RESPONSE_SIZE];
	uint32_t eo;
	TEEC_Result res;
	struct {
		const char *hex;
		const char *label;
		size_t offset;
	} fields[] = {
		{ chain_context_hex, "chain_context",
		  MFG_CELL_COMMITMENT_REQ_OFF_CHAIN_CONTEXT },
		{ registry_address_hex, "registry_address",
		  MFG_CELL_COMMITMENT_REQ_OFF_REGISTRY_ADDRESS },
		{ registered_cell_leaf_hex, "registered_cell_leaf",
		  MFG_CELL_COMMITMENT_REQ_OFF_REGISTERED_CELL_LEAF },
		{ challenge_hex, "challenge",
		  MFG_CELL_COMMITMENT_REQ_OFF_CHALLENGE },
		{ policy_context_hex, "policy_context",
		  MFG_CELL_COMMITMENT_REQ_OFF_POLICY_CONTEXT },
	};

	if (strcmp(purpose_text, "registration") == 0)
		request[MFG_CELL_COMMITMENT_REQ_OFF_PURPOSE] =
			MFG_CELL_COMMITMENT_PURPOSE_REGISTRATION;
	else if (strcmp(purpose_text, "opening") == 0)
		request[MFG_CELL_COMMITMENT_REQ_OFF_PURPOSE] =
			MFG_CELL_COMMITMENT_PURPOSE_OPENING;
	else
		errx(1, "purpose must be registration or opening");

	for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
		if (hex_decode(fields[i].hex, request + fields[i].offset,
			       MFG_HASH_SIZE) != MFG_HASH_SIZE)
			errx(1, "%s must be 64 hex chars (32 bytes)",
			     fields[i].label);
	}

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
					 TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE, TEEC_NONE);
	op.params[0].tmpref.buffer = request;
	op.params[0].tmpref.size = sizeof(request);
	op.params[1].tmpref.buffer = response;
	op.params[1].tmpref.size = sizeof(response);

	res = TEEC_InvokeCommand(&sess, CMD_CELL_COMMITMENT_STATEMENT, &op, &eo);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr, "cellcommitment failed: 0x%x\n", res);
		return 1;
	}
	if (op.params[1].tmpref.size != MFG_CELL_COMMITMENT_RESPONSE_SIZE) {
		fprintf(stderr, "cellcommitment returned %zu bytes, expected %u\n",
			op.params[1].tmpref.size,
			MFG_CELL_COMMITMENT_RESPONSE_SIZE);
		return 1;
	}

	print_hex(response, sizeof(response));
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr, "Usage:\n");
	fprintf(stderr, "  %s getpubkey\n", prog);
	fprintf(stderr, "  %s beginjob <job_id_hex> <client_pubkey_hex>\n", prog);
	fprintf(stderr, "  %s abortpendingclose <abort_authorization_v1_hex>\n", prog);
	fprintf(stderr, "  %s getstate\n", prog);
	fprintf(stderr, "  %s confirm <cosig_hex>\n", prog);
	fprintf(stderr, "  %s closejob\n", prog);
	fprintf(stderr, "  %s providerend\n", prog);
	fprintf(stderr, "  %s attest <enrollment|registration|opening> "
			"<challenge_hex>\n", prog);
	fprintf(stderr, "  %s cellcommitment <registration|opening> "
			"<chain_context_hex> <registry_address_hex> "
			"<registered_cell_leaf_hex> <challenge_hex> "
			"<policy_context_hex>\n", prog);
}

int main(int argc, char *argv[])
{
	int rc;

	if (argc < 2) {
		usage(argv[0]);
		return 1;
	}

	tee_open();

	if (strcmp(argv[1], "getpubkey") == 0) {
		rc = do_getpubkey();
	} else if (strcmp(argv[1], "beginjob") == 0) {
		if (argc != 4) { usage(argv[0]); rc = 1; }
		else rc = do_beginjob(argv[2], argv[3]);
	} else if (strcmp(argv[1], "abortpendingclose") == 0) {
		if (argc != 3) { usage(argv[0]); rc = 1; }
		else rc = do_abort_pending_close(argv[2]);
	} else if (strcmp(argv[1], "getstate") == 0) {
		rc = do_getstate();
	} else if (strcmp(argv[1], "confirm") == 0) {
		if (argc != 3) { usage(argv[0]); rc = 1; }
		else rc = do_confirm(argv[2]);
	} else if (strcmp(argv[1], "closejob") == 0) {
		rc = do_terminal_receipt(CMD_CLOSE_JOB, "closejob");
	} else if (strcmp(argv[1], "providerend") == 0) {
		if (argc != 2) { usage(argv[0]); rc = 1; }
		else rc = do_terminal_receipt(CMD_PROVIDER_END, "providerend");
	} else if (strcmp(argv[1], "attest") == 0) {
		if (argc != 4) { usage(argv[0]); rc = 1; }
		else rc = do_attest(argv[2], argv[3]);
	} else if (strcmp(argv[1], "cellcommitment") == 0) {
		if (argc != 8) { usage(argv[0]); rc = 1; }
		else rc = do_cellcommitment(argv[2], argv[3], argv[4],
					argv[5], argv[6], argv[7]);
	} else {
		fprintf(stderr, "Unknown command: %s\n", argv[1]);
		usage(argv[0]);
		rc = 1;
	}

	tee_close();
	return rc;
}

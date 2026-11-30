/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef PRC_TA_H
#define PRC_TA_H
#include <stdint.h>
/* Bounds of one PRC command, report and context inside the Lease Execution
 * TA. The generated policy must state the same values (checked at compile
 * time in prc_ta.c). */
#define PRC_COMMAND_MAX 65536u
#define PRC_REPORT_MAX 262144u
#define PRC_CONTEXT_MAX 4096u
#define PRC_NONCE_SIZE 16u
#define PRC_RESULT_SIZE 88u
/* Result: six big-endian uint32s (version, terminal, partial, reason,
 * captured, expected), then command and report SHA-256, 32 bytes each. */
#define PRC_TERMINAL_COMPLETE 1u
#define PRC_TERMINAL_ABORTED 2u
/* Reason IDs in the order below; 0 means NONE. */
enum prc_reason { PRC_REASON_NONE, PRC_REASON_SENSOR, PRC_REASON_TIMING,
    PRC_REASON_OUTPUT_LIMIT, PRC_REASON_INITIAL_STATE, PRC_REASON_INITIAL_SLEW,
    PRC_REASON_START_EXPIRED, PRC_REASON_CLOCK, PRC_REASON_OVERRUN,
    PRC_REASON_BACKEND, PRC_REASON_STOP_FAILED, PRC_REASON_STOP_OVERRUN };
#endif

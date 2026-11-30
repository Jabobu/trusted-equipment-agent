/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef __USER_TA_HEADER_DEFINES_H__
#define __USER_TA_HEADER_DEFINES_H__

#include <lease_execution_ta.h>

#define TA_UUID		LEASE_EXECUTION_TA_UUID
#if defined(PRC_KEY_COMMISSION_PROFILE) || defined(PRC_STATE_COMMISSION_PROFILE)
/* Each controlled image must unload when its sole session closes so the next
 * reviewed same-UUID image can actually load. Production remains keep-alive. */
#define TA_FLAGS TA_FLAG_SINGLE_INSTANCE
#else
/* Multiple sessions could race one protected read-modify-write transition.
 * Helpers open transient sessions; a concurrent opener is refused by OP-TEE. */
#define TA_FLAGS (TA_FLAG_SINGLE_INSTANCE | TA_FLAG_INSTANCE_KEEP_ALIVE)
#endif
#define TA_STACK_SIZE	(16 * 1024)
#define TA_DATA_SIZE	(1024 * 1024)

#endif

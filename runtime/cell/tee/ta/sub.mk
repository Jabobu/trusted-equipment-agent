# Reject ambiguous build modes instead of silently building a different image.
# The integrated lease profile is the only build. PRC_INTEGRATED_PROFILE is
# still accepted (empty or 1) so existing build commands keep working.
ifneq ($(strip $(PRC_INTEGRATED_PROFILE)),)
ifneq ($(PRC_INTEGRATED_PROFILE),1)
$(error PRC_INTEGRATED_PROFILE must be empty or 1)
endif
endif
ifneq ($(strip $(PRC_LAB_MODE)),)
$(error PRC_LAB_MODE was removed with the standalone PRC TA)
endif
ifneq ($(filter-out 0 1,$(PRC_KEY_COMMISSION_PROFILE) $(PRC_STATE_COMMISSION_PROFILE)),)
$(error Commissioning profile values must be empty, 0, or 1)
endif
ifeq ($(PRC_KEY_COMMISSION_PROFILE)$(PRC_STATE_COMMISSION_PROFILE),11)
$(error Select at most one commissioning profile)
endif
ifeq ($(strip $(PRC_POLICY_DIR)),)
$(error PRC_POLICY_DIR is required)
endif

# SPDX-License-Identifier: BSD-2-Clause
TA_INCLUDE_DIRS ?= include
TA_LOCAL_INCLUDE_DIRS := $(filter-out /%,$(TA_INCLUDE_DIRS))
TA_EXTERNAL_INCLUDE_DIRS := $(filter /%,$(TA_INCLUDE_DIRS))

global-incdirs-y += $(TA_LOCAL_INCLUDE_DIRS)
global-incdirs_ext-y += $(TA_EXTERNAL_INCLUDE_DIRS)
global-incdirs-y += prc/include
global-incdirs_ext-y += $(abspath $(PRC_POLICY_DIR))

srcs-y += lease_execution_ta.c
srcs-y += receipt.c
srcs-y += crypto.c
srcs-y += attest.c
srcs-y += salt.c
srcs-y += poseidon2_bn254.c
srcs-y += prc/prc_ta.c
srcs-y += prc/prc_cbor.c
srcs-y += prc/prc_crypto.c
srcs-y += prc/prc_state.c
srcs-y += prc/prc_lease_auth.c
srcs-y += prc/prc_lease_binding.c
srcs-y += prc/prc_lease_session.c

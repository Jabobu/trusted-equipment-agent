# SPDX-License-Identifier: BSD-2-Clause
# Lease Execution TA — UUID must match LEASE_EXECUTION_TA_UUID
BINARY=877663a7-e7d8-4e3d-82f9-0c1b078f3075
lease-ta-src-dir := $(patsubst %/,%,$(abspath $(dir $(lastword $(MAKEFILE_LIST)))))

# The SDK compiles user_ta_header.c outside sub.mk. Profile flags must reach
# that translation unit as well as the dispatcher, or its session/lifetime
# flags silently describe a different image than the selected profile.
ifeq ($(PRC_KEY_COMMISSION_PROFILE),1)
override CPPFLAGS += -DPRC_KEY_COMMISSION_PROFILE
endif
ifeq ($(PRC_STATE_COMMISSION_PROFILE),1)
override CPPFLAGS += -DPRC_STATE_COMMISSION_PROFILE
endif
ifeq ($(PRC_TEST_ONLY_POLICY),1)
override CPPFLAGS += -DPRC_TEST_ONLY_POLICY
endif

include $(TA_DEV_KIT_DIR)/mk/ta_dev_kit.mk

# Path-neutral build: the same sources, dev kit, compiler and policy give the
# same ELF whatever directories they and the output are in. Debug information
# and __FILE__ name these fixed prefixes instead of absolute paths. GCC applies
# the last matching map, so the more specific directories come later (an output
# or policy directory inside the checkout still maps to its own name).
lease-ta-path-map = $(if $(strip $(1)),-ffile-prefix-map=$(1)=$(2))
override CPPFLAGS += \
	$(call lease-ta-path-map,$(abspath $(lease-ta-src-dir)/../../../..),/v1) \
	$(call lease-ta-path-map,$(ta-dev-kit-dir$(sm)),/ta-dev-kit) \
	$(call lease-ta-path-map,$(abspath $(lastword $(nostdinc$(sm)))),/compiler-include) \
	$(call lease-ta-path-map,$(abspath $(PRC_POLICY_DIR)),/prc-policy) \
	$(call lease-ta-path-map,$(abspath $(out-dir)),/ta-build)

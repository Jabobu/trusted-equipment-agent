# SPDX-License-Identifier: BSD-2-Clause
CC := $(CROSS_COMPILE)gcc
CFLAGS += -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -fstack-protector-strong -I../ta/include -I$(OPTEE_CLIENT_EXPORT)/include
LDLIBS += -L$(OPTEE_CLIENT_EXPORT)/lib -lteec
O ?= .

# Lease helper for the Lease Execution TA (the release's prc_lease_helper).
.PHONY: all lease
all: lease
lease: $(O)/prc_lease_helper
$(O)/prc_lease_helper: prc_lease_helper.c ta_lock.h ../ta/include/lease_execution_ta.h
	mkdir -p $(O)
	$(CC) $(CFLAGS) -o $@ prc_lease_helper.c $(LDLIBS)

# Explicit maintenance target; excluded from all and lease runtime packages.
.PHONY: lease-commission
lease-commission: $(O)/prc_commission_helper
$(O)/prc_commission_helper: prc_commission_helper.c ../ta/include/lease_execution_ta.h
	mkdir -p $(O)
	$(CC) $(CFLAGS) -o $@ prc_commission_helper.c $(LDLIBS)

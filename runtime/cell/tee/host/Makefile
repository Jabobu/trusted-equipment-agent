# SPDX-License-Identifier: BSD-2-Clause
O ?= .
DESTDIR ?= .
PREFIX ?= /opt/manufacturing-cell

HOST_DIR := $(patsubst %/,%,$(abspath $(dir $(lastword $(MAKEFILE_LIST)))))
O_ABS := $(abspath $(O))

CC := $(CROSS_COMPILE)gcc

CFLAGS += -Wall -I$(HOST_DIR)/../ta/include -I$(HOST_DIR)/include
CFLAGS += -I$(OPTEE_CLIENT_EXPORT)/include
CFLAGS += -fstack-protector-strong
LDADD += -lteec -L$(OPTEE_CLIENT_EXPORT)/lib

SRCS = $(HOST_DIR)/tee_helper.c
OBJS = $(patsubst $(HOST_DIR)/%.c,$(O_ABS)/%.o,$(SRCS))
BINARY = $(O_ABS)/tee_helper

.PHONY: all install clean
all: $(BINARY) install

$(BINARY): $(OBJS)
	mkdir -p $(dir $@)
	$(CC) -o $@ $< $(LDADD)

$(O_ABS)/%.o: $(HOST_DIR)/%.c
	mkdir -p $(O_ABS)
	$(CC) $(CFLAGS) -c $< -o $@

$(O_ABS)/tee_helper.o: $(HOST_DIR)/ta_lock.h

install: $(BINARY)
	mkdir -p $(DESTDIR)$(PREFIX)/bin
	cp $(BINARY) $(DESTDIR)$(PREFIX)/bin/tee_helper

clean:
	rm -f $(O_ABS)/tee_helper $(O_ABS)/tee_helper.o

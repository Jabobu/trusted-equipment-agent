global-incdirs-y += ../../include ../include
global-incdirs_ext-y += $(abspath $(PRC_POLICY_DIR))
srcs-y += key_diagnostic.c
srcs-y += ../prc_crypto.c
srcs-y += ../prc_state.c

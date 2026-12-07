# Lease commands of the Lease Execution TA

These sources are compiled into the Lease Execution TA (`../sub.mk`); there is
no separate PRC trusted application. They implement the lease: the customer's
signed agreement and per-operation intent (`prc_lease_auth.c`), the scene-v3
binding (`prc_lease_binding.c`), the lease session, receipts, close, provider
end and pending abort (`prc_lease_session.c`), command authorization and
controller report verification (`prc_ta.c`), the protected state record
(`prc_state.c`), the command key (`prc_crypto.c`) and a bounded CBOR reader
(`prc_cbor.c`).

The TA is built with a trusted generated public policy: a trusted operator
verifies the exact scene release and generates `prc_policy.h` with
`python -m runtime.prc.lease_policy`, and `PRC_POLICY_DIR` names that
directory. No private key is passed to the generator. Production rejects
placeholder policy; the test-only header (`tests/policy/`) and
`PRC_TEST_ONLY_POLICY` exist only for mocked tests, and such a TA refuses to
start on a device.

HELLO and binding inputs are each bounded to 4,096 bytes, commands to 65,536
bytes and reports to 262,144 bytes. Authorization validates the exact command
and context before signing and durably records pending state before output.
Verification checks the controller signature, report context and pending
command before consumption. Invalid data, missing or corrupt state, a different
policy fingerprint and uncertain outcomes fail closed.

The receipt key, the cell salt and the command key
(`lease.prc.command.p256.v1`) are created only by the key-commissioning image
(`PRC_KEY_COMMISSION_PROFILE`), and the state record (`lease.prc.state.v1`)
only by the state-commissioning image (`PRC_STATE_COMMISSION_PROFILE`), never
by the production image. Never silently regenerate a key, discard pending
evidence, or delete opaque secure-storage files. No anti-rollback or
root-resistant recovery claim is made.

Host-side synthetic checks are `tests/run_host_tests.sh` (CBOR, state, key,
policy-state rejection, policy-bound build checks) and
`tests/run_lease_dispatch.sh` (the real dispatcher against a GP API
emulator, and the setup of a blank device through the key-commission,
state-commission and production images); see [LEASE_BUILD.md](LEASE_BUILD.md). Set `OPENSSL_INCLUDE_DIR` or install the OpenSSL development headers with pkg-config metadata for the dispatcher emulator. These tests use mocked storage and do
not prove real OP-TEE behavior.

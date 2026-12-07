# Lease Execution TA

The source name is `lease_execution_ta`. Its
admitted caller UUID remains `877663a7-e7d8-4e3d-82f9-0c1b078f3075`; the
OP-TEE binary name therefore remains that UUID. Command IDs, receipt and
attestation encodings, persistent key/salt objects, and protocol domains retain
their existing values. See [the architecture guide](../../../docs/ARCHITECTURE.md)
for the TA naming continuity and measured-build admission requirements.

This directory contains the OP-TEE user TA that holds the cell's receipt key
and the state of the current lease, and the normal-world helpers that call it.

## High-Level Role

- The Jetson worker and coordinator relay bytes and decide
  when to call the TA.
- The TA checks the customer's signed agreement and per-operation intent, signs
  each command for the protected robot controller, verifies the controller's
  signed report, and signs a numbered receipt for each completed operation.
- The attestation PTA in the OP-TEE core (`pta/atomic_attestation_optee/`)
  measures the TA and OP-TEE and signs fresh evidence for registration and
  every lease opening.

The TA enforces the signed scope. The workstation relay holds the lease co-signing key in the testnet rental. The buyer verifies receipts using the hardware key attested before payment.

## Directory Layout

- `ta/`: secure-world implementation.
  - `lease_execution_ta.c`: entry points, the command dispatcher and the
    identity commands (public key, attestation, cell commitment statement).
  - `prc/`: the lease commands: agreement and intent checks
    (`prc_lease_auth.c`), scene binding (`prc_lease_binding.c`), lease
    session and receipts (`prc_lease_session.c`), command authorization and
    report verification (`prc_ta.c`), protected state (`prc_state.c`), the
    command key (`prc_crypto.c`) and a bounded CBOR reader (`prc_cbor.c`).
  - `receipt.c`, `crypto.c`, `attest.c`, `salt.c`, `poseidon2_bn254.c`:
    receipt encoding, the receipt key, the attestation PTA bridge, the
    TA-owned commitment secret and Poseidon2.
- `host/`: normal-world TEEC helpers used by the Jetson relay worker and
  coordinator (`tee_helper`, `prc_lease_helper`) and the separate
  commissioning helper (`prc_commission_helper`).
- `pta/atomic_attestation_optee/`: the attestation PTA overlay for the OP-TEE
  core.

## Build Profiles

The TA is built in one profile: the integrated lease profile, with a reviewed
generated policy (`PRC_POLICY_DIR`). Two controlled commissioning images can
be selected instead; they expose only key readback (`CMD_PRC_COMMISSION_IDENTITY`:
the command public key then the receipt public key, 128 bytes) and one
exclusive creation (`CMD_PRC_COMMISSION_CREATE`), and never sign a command or
accept a lease:

- `PRC_KEY_COMMISSION_PROFILE=1` sets up a blank device: it creates the
  receipt key, the commitment secret (cell salt) and the command key, in that
  order, only when none of them and no lease state exists.
- `PRC_STATE_COMMISSION_PROFILE=1` creates the lease state once the command
  key exists.

No image overwrites an existing object. If CREATE fails after creating an
earlier object, what exists is kept: inspect the device with IDENTITY and never
repeat CREATE after an uncertain result. The production image never creates a
key, the salt or the state.

```sh
export TA_DEV_KIT_DIR=/path/to/export-ta_arm64
export CROSS_COMPILE=/path/to/aarch64-buildroot-linux-gnu-
make -C runtime/cell/tee/ta PRC_POLICY_DIR=/path/to/reviewed/policy O=/path/to/build
```

`ta/prc/tests/build_lease_arm.sh` builds all three images from a synthetic
public policy and checks their TA flags; it never signs or installs anything.

The build is path-neutral: `ta/Makefile` maps the checkout, output, dev kit,
compiler include and policy directories to fixed names
(`-ffile-prefix-map`), so the same inputs give the same unsigned ELF
wherever they are.

## Commands

The dispatcher refuses every other command ID with `TEE_ERROR_NOT_SUPPORTED`.

- Identity: `CMD_GET_PUBKEY` (commissioned receipt public key; never creates
  one), `CMD_ATTEST` (one atomic `PlatformAttestationV1` envelope),
  `CMD_CELL_COMMITMENT_STATEMENT` (signed commitment statement; only when the
  lease state allows it).
- Lease: `CMD_PRC_LEASE_BEGIN` (agreement, Receipt0), `CMD_CONFIRM_STATE`
  (customer co-signature), `CMD_PRC_LEASE_BEGIN_RUN`,
  `CMD_PRC_LEASE_AUTHORIZE` (signed intent to signed controller command),
  `CMD_PRC_LEASE_VERIFY` (signed report to pending receipt),
  `CMD_PRC_LEASE_PENDING_INFO`, `CMD_GET_STATE`, `CMD_CLOSE_JOB`,
  `CMD_PROVIDER_END` and `CMD_ABORT_PENDING_AND_CLOSE` (customer-authorized
  pending abort; wire format in `runtime/cell/tee/ta/include/lease_execution_ta.h`).

See `ta/include/lease_execution_ta.h` for parameters and sizes.

## Receipt Semantics

The TA signs a fixed-size 334-byte receipt-v2 containing `job_id`,
`sequence`, `prev_hash`, `command_digest`, `policy_verdict`, `sensor_digest`,
`post_fk_ok`, `timestamp_ms`, `receipt_domain`, `origin_hash`, `jetson_sig`
and `client_cosig`.

- `prev_hash` is only advanced after `CMD_CONFIRM_STATE` records the customer
  co-signature.
- Receipt zero has `origin_hash = 0`; later receipts carry the final
  co-signed receipt-zero hash as `origin_hash`.
- A terminal receipt has an all-zero command digest; the TA never issues a
  work command with that digest.

## Atomic platform attestation

`CMD_ATTEST` (command ID 6) accepts only enrollment, registration, or opening.
The fixed 308-byte transcript binds purpose, challenge, full-ECID-derived
device ID, attestation-key ID, receipt key, Lease Execution TA UUID, signed-header
measurement, TA runtime measurement, and TEE runtime measurement. The evidence
suffix fixes algorithm `0x0002`, 64-byte `x || y`, and 64-byte low-s `r || s`.
There is no split signature, RSA key, legacy-length parser, or generic signing
surface. See `lease_execution_ta.h` and `protocol/receipts/platform_attestation.py` for the shared
offsets and strict host parser.

**Requires:** `CFG_ATTESTATION_PTA=y` in the OP-TEE build. Without this, the PTA session open will fail with `TEE_ERROR_ITEM_NOT_FOUND`.

## Host Helpers

`host/tee_helper.c` is a small command-line wrapper around the identity and
receipt commands, so the Python coordinator can shell out to a binary instead
of binding libteec: `getpubkey`, `attest`, `cellcommitment`, `getstate`,
`confirm`, `closejob`, `providerend`, `abortpendingclose`, and `beginjob`
(which the lease image refuses; the coordinator begins a lease through
`prc_lease_helper`). `host/prc_lease_helper.c` (`make -f Makefile.prc lease`)
carries the lease commands. Both serialize access with the `/dev/tee0` lock in
`host/ta_lock.h`.

There is no `getcellsalt` or `attestidle` operation.

## Secure-Storage Assurance

The active target profile resolves `TEE_STORAGE_PRIVATE` to REE FS
(`CFG_REE_FS=y`, RPMB and integrity-RPMB disabled). Receipt keys and the
commitment secret are confidential and integrity protected, but rollback and
deletion resistance are not claimed. Secret load failures are fatal; the TA
does not fall back to an ephemeral value or create a missing key or secret.

See the [hardware guide](../../../device-setup/README.md) for the signed TA, private commissioning inputs, host helpers and production probe.

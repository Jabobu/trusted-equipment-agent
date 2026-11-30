# Architecture, protocol and threat model

This document summarizes the V1 architecture, roles, protocol flow, equipment profile model, state machines, privacy surface and security boundaries. Detailed runtime internals live in [`docs/specs/`](specs/).

## 1. Roles and trust boundaries

Accountable equipment leasing separates **equipment execution**, **equipment admission**, **customer verification**, and **private settlement**:

| Role | Responsibility in V1 | Trust boundary |
| --- | --- | --- |
| **Admission authority** | Offline certificate ceremony certifying a unit's hardware-derived pseudonymous identity, equipment profile, and OP-TEE/TA measurements (`aztec/apps/admission_authority/`, `scripts/admission/`). | Trusted at admission time; offline during normal leases. |
| **Lease Execution TA & Attestation PTA** | Runs inside OP-TEE on the Jetson (`runtime/cell/tee/`). Holds the cell's receipt key, command key, commitment secret, and current lease state. Enforces scope and ordering, signs commands to the controller, checks signed reports, and signs numbered 334-byte receipts (`ReceiptV2`). | Secure world. In V1, dev signing key and REE-FS storage mean a privileged host is trusted (see Section 6). |
| **Provider runtime** | Provider manager with its RFC 9421 HTTPS setup API, SQLite journal (`runtime/cell/provider/`), containerized coordinator (`runtime/cell/coordinator/`), and isolated Aztec proving actors. | Untrusted for payment truth: cannot forge customer co-signatures or alter payable receipts, though it can halt or delay a lease. |
| **Equipment controller** | Protected robot controller ([`protected-robot-controller-sim`](https://github.com/Jabobu/protected-robot-controller-sim), pinned in [`integration/prc/dependencies.json`](../integration/prc/dependencies.json)) over direct Ethernet / Fast DDS (`runtime/prc/`). Executes signed commands and signs motion reports. | Trusted to report honestly what the equipment executed. |
| **Customer runtime** | Holds customer keys, SQLite lease journal, and Aztec wallet (`runtime/client/`). Verifies fresh cell attestation, funds escrow, sends signed operation intents, independently verifies controller reports, co-signs receipts, and settles. | Autonomous party; protects its own escrow. |
| **Aztec ledger** | Hosts `DeviceRegistry` (`aztec/registry_contract/`) and `ManufacturingChannel` (`aztec/contract/`), verified by Noir UltraHonk circuits (`aztec/circuit/`). | Enforces certified admission, escrow custody, highest-sequence dispute resolution, and occupancy/release separation. |

## 2. Equipment profile and lease scope model

The architecture treats equipment capabilities as a versioned **equipment profile** rather than free-form remote commands:

1. **Profile definition.** The provider compiles an approved equipment profile (`runtime/prc/lease_policy.py`) from the pinned controller scene, binding the controller's evidence public key, the cell's command public key, the security configuration digest, and the catalog of allowed operations and evidence rules (in V1's robot cell instance, operations `A` and `B`).
2. **Binding into the TA.** The generated policy header (`prc_policy.h`) is compiled into the Lease Execution TA (`877663a7-e7d8-4e3d-82f9-0c1b078f3075`), so the TA's measurement and admission certificate commit to that exact equipment profile. Adding or modifying an operation in V1 requires an approved profile update, a rebuilt TA, and fresh admission.
3. **Per-lease scope selection.** Each lease agreement selects a permitted subset of the profile's operations via a bitmask (`scope_mask`, e.g. `3` for `A + B`, `1` for `A` only). Before signing any command for the controller, the TA verifies the customer's signed intent against the active lease agreement and `scope_mask`; out-of-scope intents are refused before dispatch even when validly signed by the customer.

## 3. Protocol lifecycle

1. **Admission and registration.** The offline admission authority verifies an enrollment `PlatformAttestationV1` envelope signed by the OP-TEE attestation PTA and issues a device certificate and private registration witness. The cell registers on `DeviceRegistry` with a `device_reg` zero-knowledge proof, recording a commitment and `AVAILABLE` epoch `0` without revealing the hardware ECID.
2. **Setup over signed HTTPS.** The customer sends a signed `OpeningRequest` to the provider's TLS 1.3 API (`POST /v1/messages`, RFC 9421 `ecdsa-p256-sha256` pinned via a cell-signed `ProviderEndpoint` record). The provider checks availability, obtains a fresh `opening` attestation from the TA, and returns a signed `OpeningPackage`.
3. **Escrow funding and authorization.** The customer verifies the attestation against the on-chain registry, computes the deal terms commitment, sends `OpeningAuthorization`, deploys and funds a `ManufacturingChannel` escrow, and sends `InitDepositNotice`.
4. **Authenticated begin and atomic OPEN.** Over the coordinator's TLS session (authenticated with a one-use challenge bound to the TLS peer certificate and opening context), the customer sends `begin_job` with the channel decryption key and lease terms. The coordinator checks policy and terms commitment (`T1`–`T5`), calls the TA to issue `Receipt0`, receives the customer's co-signature, and the provider submits `accept_and_open_channel` (proved by `accept_and_open`), atomically opening the channel and marking the cell `OCCUPIED` in `DeviceRegistry`.
5. **Off-chain metered execution.** For each operation:
   - The customer sends a signed intent for the next sequence number and permitted operation index.
   - The coordinator calls the TA (`CMD_PRC_LEASE_AUTHORIZE`), which checks lease phase, sequence, and `scope_mask`, and signs a v3 runtime-bound controller command.
   - The coordinator sends the command over direct Ethernet / ROS 2 (`prc_interfaces/srv/Exchange`) and receives a signed motion report.
   - The TA verifies the report (`CMD_PRC_LEASE_VERIFY`) and signs the next numbered receipt (`ReceiptV2`).
   - The coordinator returns the receipt and signed report; the customer independently verifies the controller report (`runtime/prc/verification.py`) before returning its co-signature (`CMD_CONFIRM_STATE`).
   - On any uncertain dispatch, timeout, or verification mismatch, execution halts fail-closed (`PENDING` / `AWAITING_ABORT`); an uncertain physical command is never retried.
6. **Settlement and release.** Either party can close the channel with its highest co-signed receipt (proved by `receipt_base_cosig_receipt_only`). During the challenge window, a higher co-signed receipt wins a dispute; after the window, finalization pays the provider for accepted operations and refunds the unused escrow to the customer.
   - Independently of payment finalization, once the TA produces a terminal receipt (all-zero command digest) whose predecessor matches the channel's anchored receipt, the provider submits `terminal_release` to free the cell in `DeviceRegistry` and increment its availability epoch.
   - If the channel was funded but never opened, the customer cancels before `acceptance_deadline` or refunds after it.

## 4. State separation and crash safety

Availability, execution access, and payment are tracked as three distinct state machines (see [`docs/specs/PROVIDER_RUNTIME.md`](specs/PROVIDER_RUNTIME.md)):

- **Access (provider manager + coordinator + TA):** `reserved -> activating -> active -> draining -> resolved -> retired` (with fail-closed `blocked` on ambiguous outcomes). Only one lease holds the execution slot at a time.
- **Allocation (`DeviceRegistry`):** `AVAILABLE(epoch) -> OCCUPIED(epoch) -> AVAILABLE(epoch + 1)`.
- **Payment (`ManufacturingChannel`):** `FUNDED -> OPEN -> CLOSING / DISPUTED -> FINALIZED` (or `CANCELLED_UNOPENED` / `REFUNDED_UNOPENED`).

Because availability is decoupled from payment finalization, a cell can be released and begin its next lease while the previous lease's channel is still in its challenge window.

Crash safety follows an **intent-before-side-effect** rule on both sides:
- Both the provider manager (`provider.sqlite`) and customer runtime (`customer.sqlite`) use rollback-journal SQLite (`FULL` sync) and write durable intent records before calling any actor, coordinator, or TA boundary.
- `tee_helper` and `prc_lease_helper` serialize `/dev/tee0` access with an exclusive `flock`; wallet-opening actors serialize persistent wallet access with a directory `flock`.
- Coordinator job state is process-level, backed by persistent activations, receipts, and operation archives, and reconciled against TA state on reconnect or restart.

## 5. Privacy model

- **On-chain surface:** `DeviceRegistry` learns that a cell holds a valid admission certificate without learning its raw ECID or hardware attestation key. `ManufacturingChannel` publishes status transitions, block numbers, `Receipt0` and settled receipt hashes, settled sequence count, per-deal key commitments, terms commitment, and deadlines. Per-deal commitments prevent trivial cross-lease linkability; settled sequence counts and transaction timing remain public on the ledger.
- **Off-chain setup and execution:** Setup messages travel over TLS 1.3 directly between customer and provider (`Provider API`), scoped to the authenticated key owner. Operation payloads, signed commands, motion reports, and individual receipts stay off-chain.
- **Custody boundary:** Cell private state, wallet keys, TLS keys, and SQLite databases stay on their owning host with `0700`/`0600` permissions. The read-only privacy check (`privacy_data_map`, [`docs/specs/PRIVACY_CHECK.md`](specs/PRIVACY_CHECK.md)) verifies that collected secrets and restricted evidence do not leak into public repositories, logs, or egress artifacts.

## 6. Security model and V1 limitations

V1 is a research prototype. The following prototype choices and design assumptions define its security envelope:

1. **Development TA signing key:** On an unfused Jetson Orin Nano dev kit, OP-TEE uses its development TA signing key. Production requires hardware-fused Secure Boot and an offline TA signing key.
2. **REE-backed TA storage (`CFG_REE_FS=y`):** Jetson Orin Nano lacks eMMC RPMB, so TA encrypted storage resides on normal-world disk without hardware rollback or deletion protection. Consequently, **V1 trusts the privileged provider host** not to snapshot/rewind TA state or extract keys. Customer escrow remains protected against the provider because settlement requires the customer's co-signature on every payable receipt, but physical command-execution restrictions do not hold against a compromised root on the Jetson.
3. **Trusted equipment controller:** The controller is trusted to sign truthful reports of executed motion and is simulated in NVIDIA Isaac Sim 6.0 in V1. Production requires tamper-resistant, secure-booted controller hardware.
4. **Lab parameters and token policy:** The lab chain uses short challenge windows, synthetic L1 epoch settlement (`realVerifier: false` in the local Aztec devnet while L2 transaction proofs are real: `realProofs: true`), and accepts escrow tokens by contract class ID rather than an issuer allowlist. Production requires real network parameters and issuer-bound token allowlists.
5. **Single-unit V1 scope:** One execution slot per cell, no registry revocation/retirement workflow, no multi-lease queueing, and no scope-split expiry.
6. **TA and contract identifiers:** The admitted TA is named **Lease Execution TA** (`lease_execution_ta`) and retains its OP-TEE UUID `877663a7-e7d8-4e3d-82f9-0c1b078f3075` and existing ABI/wire domain tags (`MFG_*`, `ManufacturingChannel`, `DeviceRegistry`, `ReceiptV2`) for protocol continuity. The Jetson installs immutable releases under `/opt/manufacturing-cell/releases/`. Any rebuilt TA binary requires fresh measurement derivation and re-admission; UUID continuity alone never admits a changed binary.

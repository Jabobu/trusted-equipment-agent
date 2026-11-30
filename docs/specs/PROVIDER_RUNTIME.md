# V1 runtime specification

This specification defines the implemented V1 runtime behaviour for the provider manager, provider HTTPS API, coordinator, Lease Execution TA boundary, customer runtime, and crash recovery.

## 1. Scope

V1 lets a customer runtime lease one equipment cell under a fixed agreement, submit authorized work, independently verify signed controller reports, and settle on Aztec. Both parties run their own autonomous runtimes; the acceptance harness supplies scenario inputs, injects faults, and observes public outcomes without making protocol decisions for either side.

In scope: one execution slot per cell, sequential leases, off-chain receipt co-signing, dispute settlement, release before prior-lease finalization, and fail-closed crash recovery (Section 7).

Out of scope: lease amendments, multi-lease queueing/scheduling, registry revocation, and containerizing the simulator controller.

## 2. Component ownership

| Component | Owns | Does not establish alone |
| --- | --- | --- |
| **Provider manager** | Admission, slot reservation, provider step ordering, SQLite lease journal, retained inputs, HTTPS setup API | TA state, chain state |
| **Coordinator** | Customer TLS sessions, process-level job state, accepted operations, fencing/draining, persistent activation/receipt/archive stores | Agreement terms, cell availability |
| **Lease Execution TA** | Lease, command, and receipt state transitions; command and receipt signatures | Chain state, physical facts |
| **Cell actors** | Single proof or transaction execution invoked one at a time by the manager | When or whether to act |
| **Customer runtime** | Customer keys, authorization, escrow funding, work requests, report verification, chain checks, settlement, SQLite progress journal | Provider readiness |
| **Aztec chain** | Certified registration, atomic OPEN, occupancy/release, settlement, dispute resolution | Whether physical actuation completed |
| **Provider database** | Durable rollback-journal SQLite storage (`provider.sqlite`) for manager journal, inputs, projections, inbox, and outbox | Decisions (tables are written only by their owning module) |
| **Acceptance harness** | Scenario inputs, fault adapters, lab mining, read-only observation | Any provider or customer protocol step |

```mermaid
flowchart LR
  H["Harness: inputs, faults, observation"] -.-> C["Customer runtime"]
  H -.-> P["Provider manager"]
  C <-->|"HTTPS (TLS 1.3, RFC 9421)"| API["Provider API (in manager process)"]
  API --> D["provider.sqlite"]
  P <--> D
  C <-->|"TLS: authorized work, evidence, receipts"| K["Coordinator"]
  P <-->|"Unix socket: activate, observe, drain, close, retire"| K
  P -->|"one actor at a time"| A["Cell actors"]
  K <--> R["Activation / receipt / archive stores"]
  K --> L["TA lock (/dev/tee0 flock)"]
  A --> L
  L --> T["Lease Execution TA"]
  K <-->|"ROS 2 / Fast DDS"| X["Controller / simulator"]
  A <--> B["Aztec chain"]
  C <--> B
```

## 3. Identities and two-stage admission

Four identities remain distinct: the **lease** (`deal_id`), the **agreement** (hash; V1 has one per lease), the **activation generation** (monotonic counter incremented each time the manager activates a context), and the **action ID** (one per journalled step). A new generation never alters the agreement and never grants a second `begin_job`.

Admission runs in two stages:

1. **Stage 1 (signed HTTPS setup messages):**
   - Customer submits signed `OpeningRequest`, `OpeningAuthorization`, `InitDepositNotice`, and optional `PackageWithdrawal` to `POST /v1/messages`; provider responses (`OpeningPackage`, `OpenAcceptedNotice`, `PackageWithdrawalResult`) are read from `GET /v1/leases/{deal_id}`.
   - The manager verifies signatures, bounds, package match, and deadlines; confirms availability agrees across the on-chain `DeviceRegistry` epoch, the local slot, and coordinator `observe`; reserves the slot; and activates the coordinator context. Nothing touches the TA yet.
2. **Stage 2 (inside authenticated `begin_job` over coordinator TLS):**
   The coordinator checks `T1`–`T5` in order and calls the TA only if all pass:
   - **T1:** Signed PRC agreement matches the request, deal, customer key, configured policy fingerprint, and `scope_mask`.
   - **T2:** `rules_cid` equals the value derived from `original_rules_cid` and the agreement body.
   - **T3:** Recomputed deal terms commitment equals the activation's committed terms hash.
   - **T4:** Agreement `scope_mask`, escrow amount, and max transitions are within provider policy bounds.
   - **T5:** After importing the channel into the cell wallet, the deployed channel's public terms commitment matches the activation and the escrow token's contract class is in `accepted_token_classes`.

   If any check fails, the coordinator returns a generic error, leaves the TA untouched, reports the refusal through `observe`, and the manager retires the lease.

## 4. Provider HTTPS API and SQLite store

- **Provider database (`<run_dir>/provider/state/provider.sqlite`):** Rollback-journal mode with `PRAGMA synchronous = FULL` on the local filesystem. WAL mode is refused. The lease journal is append-only; projections enforce one decision per package and one claim per lease. No transaction is held across an actor, RPC, helper, or coordinator call.
- **Intake pause:** Fresh installations start with intake paused. While paused, the API refuses new submissions and the manager skips issuing, withdrawal, and admission work while continuing settlement watches, retirement, and reads.
- **Provider API:** TLS 1.3 inside the manager process. Customers pin the server certificate via a cell-signed `ProviderEndpoint` record. Every non-health endpoint requires RFC 9421 (`ecdsa-p256-sha256`, `keyid` = customer comms key, nonce, max 60 s validity); reads are scoped to the authenticated owner. `202 Accepted` means durably queued, never admitted. Handlers only store deliveries and read; the manager poll loop alone advances lifecycle state.

## 5. Coordinator control, fencing, and locks

- **Control socket:** Mode-`0700` Unix socket accepting only the provider UID via peer credentials. One JSON request/reply per connection; every mutating call carries lease ID, generation, action ID, and input digest for idempotency and fencing. Operations: `activate`, `observe`, `drain`, `close`, `retire`.
- **Process-level job ownership:** Job state belongs to the lease, not a single TLS connection. A job lock serializes mutating requests; a reconnecting customer sees in-flight or retained results via read-only lookup by execution ID without ever re-dispatching. "Begin used" is persisted in the receipt store before the TA call and reconciled against TA state if interrupted.
- **Separate coordinator files:** Activations (`provider/activations/`), receipts (`provider/receipts/`), and per-instance operation archives (`prc-archive/`, `pxe_queue.jsonl`) stay as files outside `provider.sqlite`; the manager reads them via read-only control-socket queries.
- **TA lock:** `tee_helper` and `prc_lease_helper` acquire an exclusive `flock` on `/dev/tee0` (bind-mounted into the coordinator container so host and container share one inode) with a bounded wait and distinct timeout exit code.
- **Wallet lock:** Every actor opening the persistent cell wallet acquires an exclusive `flock` in the shared wallet directory for the lifetime of the actor container. The customer runtime maintains an analogous customer wallet lock.

## 6. Lifecycles and invariants

| Dimension | States | Authority |
| --- | --- | --- |
| **Access** | `reserved`, `activating`, `active`, `draining`, `resolved`, `retired`, `blocked` | Provider manager + coordinator + TA |
| **Allocation** | `available`, `reserved locally`, `occupied on chain`, `release pending`, `available(epoch + 1)` | Local slot + `DeviceRegistry` |
| **Payment** | `funded`, `open`, `closing` / `disputed`, `finalized`, `cancelled` / `refunded` | `ManufacturingChannel` |

```mermaid
stateDiagram-v2
  [*] --> Reserved: admission passes, slot taken
  Reserved --> Activating: intent journalled
  Activating --> Active: coordinator confirms generation
  Active --> Draining: close, expiry policy, or maintenance
  Draining --> Resolved: no op in flight, TA job closed
  Resolved --> Retired: coordinator confirms
  Reserved --> Retired: never begun (confirmed by observe)
  Active --> Retired: stage-2 begin refused, TA untouched
  Activating --> Blocked: outcome not established
  Active --> Blocked
  Draining --> Blocked
  Blocked --> Draining: reconciliation establishes state
  Retired --> [*]
```

Core invariants:
- **I01:** One lease holds the execution slot per cell, including while blocked or in maintenance.
- **I02:** A consumed begin is never granted again.
- **I03:** An accepted operation and its result stay with the lease; no uncertain physical command is sent twice.
- **I04:** A new reservation requires prior execution resolved, prior access retired, `DeviceRegistry` available at the expected epoch, coordinator ready, and slot free.
- **I05:** A missing log, expired context, or operator assertion never establishes closure or release.
- **I06:** Receipt ordering, customer co-signature acceptance, dispute resolution, and terminal release rules are enforced without exception.
- **I07:** Closing a lease deletes no evidence needed for settlement, disputes, or recovery.
- **I08:** Recovery never renews authority to begin a lease or submit new work.

## 7. Provider-side termination and crash recovery

- **Provider-side termination (`CMD_PROVIDER_END` / `CMD_CLOSE_JOB`):**
  - Funded, never begun: drop reservation after `acceptance_deadline`; customer cancels or refunds.
  - Open, no operation pending: provider closes the TA job without customer signature, anchors the channel at the last co-signed receipt (or disputes a lower close), and submits `terminal_release`.
  - Abandoned after begin (`RECEIPT0_PENDING`) or with an operation pending (`PENDING` / `AWAITING_CUSTOMER` / `AWAITING_ABORT`): provider invokes `CMD_PROVIDER_END` to terminate the TA job without earning further work, returning a terminal receipt anchored at the last co-signed receipt.
- **Authorization expiry:** Context `expires_at` terminates authority for `job.begin` and `work.submit`, while keeping `state.read`, `job.open`, `work.abort`, and `job.close` available until the active lease reaches a terminal state.
- **Recovery matrix:**

| Failure | V1 behaviour |
| --- | --- |
| Customer connection drop | Reconnect, query in-flight operation or TA pending state, resume without re-dispatch |
| Coordinator restart (TA & controller state intact) | Rebuild job from stored activation, receipt store, and TA state; resume only when all three agree |
| Provider manager restart | Replay `provider.sqlite` journal; reconcile uncertain intents against coordinator/chain/TA or block |
| Customer process restart | Resume at command boundaries from `customer.sqlite`; reattach to active coordinator session without re-sending work |
| Device reboot, lost store, or TA/store divergence | Fail closed (`blocked`); require manual operator review; never replay uncertain work |

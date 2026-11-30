# State models and authority boundaries

This note summarizes where V1 holds authoritative state across the Lease Execution TA, coordinator, provider manager, customer runtime, and acceptance harness, and how each layer avoids shadow-state divergence.

## 1. Lease Execution TA (authoritative execution state)

The Lease Execution TA (`runtime/cell/tee/ta/prc/include/prc_state.h`, `prc_state.c`) holds the single persistent, validated execution state machine:

- `status`: `IDLE`, `ACTIVE`, `PENDING`, `DONE`, `AWAITING_CUSTOMER`, `AWAITING_ABORT`
- `lease_phase`: `NONE`, `RECEIPT0_PENDING`, `ACTIVE`, `CLOSED`
- `must_new_boot`: set after an abort or uncertain termination and checked against the controller's signed `boot_id` before any new run starts.

Every TA load validates invariants across these fields before executing a command.

## 2. Coordinator and executor

- **Process-level job state:** The coordinator owns one process-level `CoordinatorJob` per active lease rather than tying lease ownership to a single TLS connection. Disconnecting a customer drops connection ownership, never the job; a new authenticated connection for the same lease reattaches in the phase confirmed by the TA and receipt store.
- **Minimal executor state:** `PrcLeaseExecutor` (`runtime/cell/coordinator/prc_lease.py`) tracks only active dispatch (`READY` / `EXECUTING`), deferring pending/abort/boot-fence enforcement to the TA. A failed `HELLO` (which cannot actuate) never marks an operation pending.
- **Startup reconciliation:** On restart, the coordinator loads stored activation records, the receipt store, and live TA state (`getstate` and `pending`). It rebuilds and resumes a job only when all three agree; otherwise it reports `blocked` through `observe`.

## 3. Provider manager and customer runtime

- **Provider manager (`runtime/cell/provider/`):** Uses `provider.sqlite` as an intent-first journal. Every external action (coordinator control call, chain read, proving actor, transaction submission) is written as an `intent` before execution and reconciled by querying the actual authority (coordinator `observe`, chain transaction hash/effect, or TA state) on restart.
- **Customer runtime (`runtime/client/customer/`):** Tracks leases, setup deliveries, verified provider responses, and chain observations in `customer.sqlite`, resuming at command boundaries and reattaching to live coordinator sessions without repeating dispatched commands.

## 4. Acceptance harness

- **Explicit act/check separation:** Harness steps separate side-effecting `act` steps (live tier, guarded by clean-commit approvals and transaction capture) from pure `check` steps (local tier, re-runnable offline via `replay` or `recheck`).
- **Single-source service state:** `lab/lease_acceptance/services.py` derives service readiness from concrete boundary checks (`services.json` PID/identity, container inspection, coordinator `observe`, and TA enum state) rather than file-presence heuristics.
- **Direct TA enum reading:** `boundaries/tee.py` queries the TA's explicit phase/status enum via `getstate` and `pending` rather than inferring state from receipt layout alone.

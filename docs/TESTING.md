# Testing and acceptance

This repository organizes verification into **host test suites** (no hardware), a **disposable local Aztec chain suite**, and the **live lease acceptance harness** (Jetson + Isaac Sim controller). Every suite maps to invariants in [`lab/lease_acceptance/requirements_map.json`](../lab/lease_acceptance/requirements_map.json).

Run all commands from the repository root with `PYTHON` set to your prepared suites interpreter (see [`docs/REPRODUCE.md`](REPRODUCE.md)). Wrapper scripts do not install dependencies or contact hardware; missing prerequisites fail before tests run.

## 1. Host and local-chain suites

| Suite / Command | Scope and prerequisites |
| --- | --- |
| [`scripts/validate_public.sh`](../scripts/validate_public.sh) | Surface link & Python/shell syntax checks (`validate_surface.py`), portable protocol & source guards (including `device_reg` VK derivation with pinned `bb`), and all `runtime/prc/test_*.py` tests. Requires `PRC_SCENE_DIR`, `PRC_TEST_MANIFEST`, and generated `aztec/` inputs. |
| [`scripts/validate_scene.sh`](../scripts/validate_scene.sh) | Verifies every file of the pinned `protected-robot-controller-sim` checkout against `integration/prc/dependencies.json`, then runs the scene's host suite. Requires the locked scene environment on `PATH`. |
| `python3 scripts/check_prc_manifest.py` | Verifies SHA-256 digests of all PRC integration sources, Dockerfile, requirements, and scripts against `integration/prc/dependencies.json`. |
| **Accountability suite** (`requirements_map.json`: `accountability`) | Coordinator auth/TLS/challenge/scope gates, channel initialization, opening & OPEN gate, attestation & helper parsing, pending abort, client transport & live session, and negative TLS/auth probes. |
| **PRC lease checks** (`requirements_map.json`: `prc_lease_checks`) | `protocol/prc`, `runtime/cell/coordinator/test_prc_lease.py`, fault capture & real-verifier tests, and TA loss-relay / response-withholding helpers (run in separate processes because the trusted scene guard permits one import per interpreter). |
| **Full Python regression suite** | `pytest lab/lease_acceptance/tests tests/source_guards runtime/cell/provider runtime/cell/coordinator runtime/client protocol runtime/cell/installer` — covers provider manager, SQLite store, API, installer, coordinator, customer runtime, protocol, and harness. |
| **Customer HTTPS / RFC 9421 tests** | `runtime.cell.provider.test_api_https_unittest`, `runtime.client.customer.test_https_unittest`, and `runtime.client.customer.test_multi_customer_unittest`, run with the `requirements-customer.txt` interpreter (`http-message-signatures`, `cheroot`, `cryptography`). |
| **Node provider & harness tests** | `node --test runtime/cell/provider/test_chain_read.mjs runtime/cell/provider/test_guards.mjs` and `node --test lab/lease_acceptance/tests/test_capture.mjs` (Node `v24.15.0` + `aztec/node_modules`). |
| **TA host tests** (`ta_host`) | `TA_DEV_KIT_DIR=... runtime/cell/tee/ta/prc/tests/run_host_tests.sh` — bounded CBOR, fail-closed storage/keys, policy-state rejection, and policy-bound build checks. |
| **TA lease auth & dispatch** (`ta_lease`) | `test_lease_auth.py` (real P-256 intent check against C TA code) and `run_lease_dispatch.sh` (lease execution against the GP TEE emulator). Requires `TA_DEV_KIT_DIR`, `PRC_SCENE_DIR`, and `OPENSSL_INCLUDE_DIR`. |
| **Aztec source & witness** (`aztec_source`) | `(cd aztec && ./node_modules/.bin/tsc --noEmit && bash scripts/test_native.sh source)` — contracts, circuits, actors, preflights, and settlement parity. |
| **Aztec native standalone proofs** (`aztec_native_proofs`) | `(cd aztec && bash scripts/run_tsx_aztec_runtime.sh tests/native_standalone_smoke.ts)` — real UltraHonk proof verification, tampered proof/public-input rejection, and WASM refusal. |
| **Aztec chain suite** (`aztec_chain`) | `(cd aztec && bash scripts/test_native.sh chain)` against a fresh disposable local Aztec v6 network (`realProofs: true`, never the persistent lab node). Exercises registration, privacy, `accept_and_open`, disputes, and `terminal_release` (pre- and post-finalization). |
| **Signed-ROS expiry probe** (`ros_expiry`) | Runs `runtime.cell.tee.ta.prc.tests.ros_expiry_probe` on the scene's synthetic rig over isolated ROS domain `94` with a disposable key (no TA). |

The harness can also execute the mapped suites as recorded runs (`original_suites_host`, `original_suites_chain`, `original_suites_controller`) so their outcomes appear in the evidence map.

## 2. Live lease acceptance harness (`lab/lease_acceptance/`)

On a commissioned Jetson + Isaac Sim setup ([`docs/INSTALL.md`](INSTALL.md)), [`lab/lease_acceptance/`](../lab/lease_acceptance/README.md) orchestrates end-to-end scenarios without ever making protocol decisions for either side.

### Workflow

```sh
export LEASE_ACCEPTANCE_SITE=/path/to/site.json
python3 -m lab.lease_acceptance list
python3 -m lab.lease_acceptance doctor
python3 -m lab.lease_acceptance plan <scenario>
python3 -m lab.lease_acceptance approve <scenario> --reviewer NAME
python3 -m lab.lease_acceptance run <scenario> --live [--measure]
python3 -m lab.lease_acceptance replay <run_dir>
python3 -m lab.lease_acceptance evidence [--missing|--json]
```

Every live scenario requires an explicit `approve` recorded against a clean git worktree and the pinned Jetson release. `replay` re-verifies retained public evidence offline.

### Campaign scenarios

| Category | Scenarios |
| --- | --- |
| **Core & scope** | `normal_paid_lifecycle`, `scope_enforcement` (paired A+B `scope_mask=3` lease followed by A-only `scope_mask=1` lease where a valid customer-signed intent for B is refused by the real TA before dispatch), `zero_work_close_release`, `provider_close_release` |
| **Unopened recovery** | `unopened_cancel`, `unopened_deadline_refund`, `withdraw_package` |
| **Dispute & next lease** | `dispute_release_next_lease` (stale-receipt close disputed by higher receipt; cell released and next lease run before prior payment finalizes) |
| **Execution faults & negative checks** | `forged_intent_refused`, `deviated_evidence_abort`, `incomplete_evidence_abort`, `response_loss_pending`, `response_loss_reconnect` |
| **Crash & abandonment recovery** | `coordinator_restart_after_accepted_work`, `abandoned_after_begin`, `abandoned_with_operation_pending`, `manager_kill_between_polls`, `manager_kill_during_attestation` |
| **Read-only & deployment checks** | `deployment_acceptance`, `privacy_data_map` |

## 3. Opt-in measurements (`--measure`)

Passing `--measure` to `lease-acceptance services up` and `lease-acceptance run` enables opt-in, side-effect-free timing and resource capture (disabled by default):

- **Per-step wall durations** (`duration_ms`) recorded in `run-index.json`.
- **Aztec transaction attempts** (`tx_attempt_measurement/v2` via `TX_MEASUREMENT` in `aztec/scripts/lib/tx_measurement.ts`) for customer preparation, customer and provider transactions, and harness-direct Jetson actions such as `dispute`: PXE preparation (which includes PXE proving), submit-to-RPC-return, RPC-return-to-client-observed confirmation, billed gas, fee, payer and payment method. Each attempt is one owner-only file in a `tx_measurements.d` directory with a fresh invocation ID; the lease ID and attempt label are separate fields. Measurement never changes the send. Gas is estimated only against pre-send state: by default no simulation runs and the sample is recorded as `unavailable`; `TX_MEASUREMENT_GAS_SIM=1` opts in to one bounded pre-send simulation (`TX_MEASUREMENT_SIM_TIMEOUT_MS`, default 15000) that runs before the timed window and delays submission by at most that bound; `TX_MEASUREMENT_GAS_SIM=0` records it as skipped. Nothing optional is awaited after the send, and any telemetry failure is reported on stderr as `TX_MEASUREMENT_ERROR`. A submission outside the measured invocation's async context is recorded as `ambiguous` unless the result tx hash matches it. Raw records never enter transaction manifests.
- **Monotonic operation subspans** (`lease_event/v1` via `lab/measurement/event_log.py`) for client and coordinator phases (`prc_hello`, `ta_authorize`, `controller_execute`, `ta_verify`, client dispatch, confirmation and response-loss spans), logging operation indices only—never digests or raw wire bytes. Event logging is best effort and never interrupts protected work.
- **Jetson resources**: read-only `/proc` and `df` snapshots before and after a run, plus bounded CPU and memory samples every `measurement.jetson_sample_seconds` (default 10) during live measured runs; peak memory is a sampled lower bound.
- **Proving time by host** from the numeric timing fields of standalone proof artifacts, **fault-to-recovery** and fault-to-settlement durations for the fault scenarios, and local per-run artifact sizes. Disk I/O, per-process RSS, isolated PXE proving time and independently verified block inclusion time are reported as `unmeasured`.

Collection keeps only the run's own leases (including namespaced second leases) and reports `attribution`: kept and dropped provider records, incomplete files, and the coordinator log segments read for the run. Each coordinator generation (start, restart, new instance) is one segment read from recorded byte offsets with file identity and size checks; truncation, replacement and discontinuity are reported as gaps, and malformed or partial lines are counted. The offsets rely on the exclusive run (`RunLock`): one harness run owns the services during its window.

Aggregate measurements across completed runs read-only:

```sh
python3 -m lab.lease_acceptance --site /path/to/site.json measurements [--json] [RUN_DIR ...]
```

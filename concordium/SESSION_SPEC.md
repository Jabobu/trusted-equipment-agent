# Paid exclusive robot sessions

The deployed rental grants exclusive use of `cell-1` for 0.01 test CCD. A private sponsor pays the network fee. Before signing, the buyer verifies a fresh opening attestation against the operator-endorsed profile and any independently supplied profile. The workstation relay holds the ephemeral ROS co-signing key. The separately supported report purchase is described in [SPEC.md](SPEC.md).

## 1. Deployment constraints

- Follow Cloudflare Workers best practices (`compatibility_date: "2026-12-02"`, `observability.enabled = true`, `observability.traces.enabled = false, observability.logs.invocation_logs = false`, SQLite Durable Objects, bounded response reads, constant-time secret checks, structured JSON logs, zero module-level mutable request state).
- Keep live availability strictly at `/v1/robots/:robotId/status` — NEVER inside the hash-pinned `agent-card.json`.

## 2. State Model (1 SQLite Durable Object per Robot: `RobotBookingDO`)

### Separate Rig Health from Booking State
- **Booking State:** `AVAILABLE -> RESERVED -> IN_USE -> CLOSING -> AVAILABLE`.
  - `AVAILABLE`: Ready to reserve if and only if rig is online (`rig_online === true`) and `ta_state === "idle"`.
  - `RESERVED`: Unpaid exclusive hold for `session_id` / `job_id` (`hold_expires_at = now + 120s`, `payment_state = "unpaid"`). Second visitor requesting a session receives `409 Conflict` before spending anything.
    - If `now > hold_expires_at` and `payment_state === "unpaid"`, the hold expires back to `AVAILABLE`.
    - Once `/pay` begins settlement, `payment_state` transitions atomically to `"settling"` BEFORE calling facilitator `/settle`; settling holds MUST NOT expire until the payment outcome is known.
  - `IN_USE`: Entered ONLY after finalized Concordium transfer + on-chain memo verification succeeds (`payment_state = "settled"`). Enqueues initial command `open_and_move` (Move A, `op = 0`) using the exact `job_id` committed in the x402 memo.
    - While Move A runs, `motion_state = "executing"`. After Move A finishes and receipts are stored, `motion_state = "waiting_for_buyer"` while booking stays `IN_USE` (allowing Buyer 1 to pause, inspect, run Move B, or End Session while Visitor 2 sees `IN_USE`).
  - `CLOSING`: Entered when the session holder requests close (or idle session TTL expires while no motion is executing). Enqueues `close` command for the local relay. Stays `CLOSING` until the relay reports `close` completion with `ta_state === "idle"`. A browser disconnect never releases the booking early.
- **Rig Health (orthogonal):**
  - Updated by `POST /internal/robots/:robotId/poll`.
  - `rig_online = (now - last_heartbeat_at) <= 35000 && controller_ready === true`.
  - When `rig_online === false` during `RESERVED`, `IN_USE`, or `CLOSING`, status reports `rig_online: false` and `rig_label: "Offline · Session still held"` without altering booking state.

## 3. Session-Bound x402 Memo Format
The shared implementation is [session-terms.js](worker/src/browser/session-terms.js). The CLI commits to these fields in this order.
```js
export function sessionPurchaseTerms(origin, robotId, sessionId, jobId, scopeMask, holdExpiresAt, terms, evidence) {
  return {
    v: 2,
    kind: 'robot_session',
    network: 'ccd:4221332d34e1694168c2a0c0b3fd0f27',
    origin,
    robot_id: robotId,
    session_id: sessionId,
    job_id: jobId,
    scope_mask: scopeMask,
    hold_expires_at: holdExpiresAt,
    opening_challenge: evidence.opening_challenge,
    opening_attestation_hash: evidence.opening_attestation_hash,
    hardware_profile_sha256: evidence.hardware_profile_sha256,
    amount: terms.amount,
    asset: terms.asset,
    pay_to: terms.payTo,
    fee_payer: terms.extra.feePayer,
  };
}
```
The CLI memo uses the same CBOR `DataBlob` as execution reports (`"x402:" + sha256(JSON.stringify(fields))`, hex prefix `004bd81858477845`).
The browser sponsor flow commits to the v2 terms in the quote URL and signs a prepared transfer with an `x402r:` receipt hash that binds that URL and the sponsor ticket.
The same 32-byte `job_id` is passed into the Jetson TA's 216-byte signed `PRC-LEASE-AGREEMENT-V1`.

## 4. Worker Endpoints (`concordium/worker/src/`)
- `GET /` — Live self-contained HTML/CSS/JS dashboard (no external CDN scripts):
  - Displays Verified by Concordium badge `#1655` (`JyP9W8fzBUqMm3agL4cpQ`) + verify link, separate Booking State pill and Rig Health pill, price label (`0.01 test CCD · network fee paid by sponsor`, ~10s estimated finality), active session details (CCDExplorer link, job ID, scope, move timeline, verified `ReceiptV2` hashes, SceneChecker verdicts), timestamped snapshot slot (`GET /v1/robots/cell-1/snapshot.jpg`), and recent completed sessions.
  - Polls `/v1/robots/cell-1/status` every 3s when tab is visible (`document.visibilityState === 'visible'`), pauses when hidden.
- `GET /v1/robots/:robotId/status` — Public status JSON (never includes session secrets).
- `POST /v1/robots/:robotId/sessions` — Reserve an exclusive slot (202), then retry for a verified 402 quote:
  - Headers: `X-Session-Secret: <64-hex>` (buyer-generated; `session_id = sha256(bytes(session_secret))`).
  - Body includes `scope_mask` (1 or 3) and `opening_challenge` (32 random bytes, lowercase hex). One attest command per hold.
  - Supports `?tamper_payto=<valid_testnet_addr>` as a read-only demo probe. Its 402 response identifies the tampered recipient and cannot authorize payment.
  - Returns `402` with `PAYMENT-REQUIRED` base64 header + JSON body including `{ session_id, job_id, robot_id, scope_mask, hold_expires_at, resource, accepts: [terms] }`.
- `POST /v1/robots/:robotId/sessions/:sessionId/pay` — Settle x402 payment & start session:
  - Headers: `PAYMENT-SIGNATURE`, `X-Purchase-Commitment`, `X-Session-Secret`.
  - Validates session secret (constant-time), session-bound commitment + signed `TransferWithMemo` memo, facilitator `/verify`, atomic DO transition to `payment_state = "settling"`, facilitator `/settle` (outside DO lock), wallet-proxy finalized check (including memo verification when returned), and atomic DO transition to `IN_USE` + enqueue `open_and_move` (Move A).
  - Only an unpaid, unexpired hold with verified opening evidence can enter settlement. Recover settling payments through session detail.
- `GET /v1/robots/:robotId/sessions/:sessionId` — Public session detail (without secrets): booking/motion state, payment tx & explorer URL, attestation hash, confirmed receipts, terminal receipt, moves list.
- `POST /v1/robots/:robotId/sessions/:sessionId/moves` — Session-holder-only move request:
  - Headers: `X-Session-Secret`.
  - Body: `{ move: "B", idempotency_key: "<string>" }` (validates move `"A"` or `"B"`, checks scope_mask, checks `IN_USE` & no other move executing).
  - Idempotent: repeating `(session_id, idempotency_key)` or an already-queued/completed move returns the existing move record (`idempotentReplay: true`) without dispatching twice.
- `POST /v1/robots/:robotId/sessions/:sessionId/close` — Session-holder-only end session:
  - Headers: `X-Session-Secret`. Idempotent. Transitions `IN_USE -> CLOSING` and enqueues `close` command.
- `POST /internal/robots/:robotId/poll` — Relay combined heartbeat + command poll (requires `Authorization: Bearer <RELAY_TOKEN>`, constant-time check):
  - Updates rig health (`ta_state`, `controller_ready`, `last_heartbeat_at`) and returns `{ ok: true, booking_state, next_poll_ms, command }` where `next_poll_ms` is `5000` when `AVAILABLE` and `2000` when `RESERVED` / `IN_USE` / `CLOSING`.
- `POST /internal/robots/:robotId/result` — Relay reports the signed opening evidence for `attest` or the outcome of `open_and_move`, `move`, or `close` (requires `Authorization: Bearer <RELAY_TOKEN>`).
- `PUT /internal/robots/:robotId/snapshot` (requires `Authorization: Bearer <RELAY_TOKEN>`, max 256 KB JPEG) & `GET /v1/robots/:robotId/snapshot.jpg` — Optional timestamped dashboard snapshot endpoint for Step 3.

## 5. Local Lab Relay (`concordium/py/lab_relay.py`)
- Outbound HTTPS only (`urllib.request`, no inbound ports).
- Visual mode launches the tracked `visual_ros2_server.py` with Isaac Python and ROS 2 Jazzy. Headless snapshots use the same server. Plain headless mode calls the pinned scene’s `tools/run_ros2_native.sh`. The relay streams `jetson_relay_worker.py` over batch SSH to the commissioned Jetson release.
- Adaptive combined poll loop (`POST /internal/robots/cell-1/poll`).
- Before dispatching `open_and_move`, independently verifies the finalized Concordium transaction and memo against `https://wallet-proxy.testnet.concordium.com/v0/submissionStatus/<tx_hash>` (defense in depth).
- Executes `open_and_move` (reuse verified pre-payment evidence or freshly attest after restart → 216-byte signed agreement with the exact x402-committed `job_id` → Receipt 0 → Move A in Isaac Sim → independent `SceneChecker` check → Receipt 1), keeps TA session open in `IN_USE`, handles `move` (Move B → `SceneChecker` → Receipt 2), and handles `close` (`close_job` → terminal receipt → confirm `ta_state === "idle"`).
- Tracks controller sequence monotonically across leases (or cleanly restarts controller on idle close/fault) so back-to-back sessions work reliably.

## 6. Buyer Session CLI (`concordium/src/session-client.mjs`)
- Subcommands:
  - `status` — displays live robot booking state, rig health, and active session.
  - `rent [--scope 3] [--wait]` — verifies provider CIS-8004 badge via hosted MCP, reserves robot (202) and verifies its signed opening evidence (402), checks trusted sponsor & anti-self-sponsorship & spend cap, journals locally, signs session-bound `TransferWithMemo`, settles payment, independently verifies finalized Concordium block item via gRPC (`verifyFinalizedSession`), waits for Move A completion, verifies Jetson `PlatformAttestationV1` + `ReceiptV2` chain (`Receipt 0` + `Receipt 1`), saves local session file (`DATA_DIR/sessions/<sessionId>.json`), and prints clear next steps (`move --move B` or `close`).
  - `move --session <id> --move B [--idempotency-key <k>]` — triggers Move B as session holder, waits for completion, verifies `Receipt 2`.
  - `close --session <id>` — closes session, waits for terminal receipt + `AVAILABLE`, verifies complete chain.
  - `refuse-demo --tamper-payto <addr>` — probes tampered 402 quote and demonstrates `REFUSED_BEFORE_SIGNING` with zero wallet access or signatures.

## 7. Automated Tests (`concordium/test/session-e2e.test.mjs`)
Test all of the following with `node --test`:
1. Booking state machine: `OFFLINE` rejected (`503`), `AVAILABLE -> RESERVED`, second visitor blocked with `409`, unpaid hold expires back to `AVAILABLE`, settling hold does NOT expire during settlement.
2. Full session happy path (`AVAILABLE -> RESERVED -> IN_USE -> Move A -> pause -> Move B -> idempotent Move B retry -> CLOSING -> relay idle confirm -> AVAILABLE`), with real `@concordium/web-sdk` signed `TransferWithMemo` + session memo binding + independent gRPC block-item verification + V1 receipt verification.
3. Security checks: non-holder `403` on Move B / close, wrong `job_id`/`scope_mask` memo rejected before `/verify` & `/settle`, tampered `payTo` triggers `REFUSED_BEFORE_SIGNING` before wallet load, stale heartbeat reports `Offline · Session still held` without dropping `IN_USE`, relay auth rejects invalid/missing `RELAY_TOKEN`.
Run `npm test` inside `concordium/` for session, report, hardware, sponsor and recovery coverage.

# Trusted Equipment Leasing Agent — Buyer Guide

Rent exclusive access to **Robot cell 01** (`cell-1`): an NVIDIA Jetson Orin Nano OP-TEE Trusted Application (`877663a7-e7d8-4e3d-82f9-0c1b078f3075`) enforcing authorized moves in NVIDIA Isaac Sim 6.0, settled with sponsored Concordium x402 payments on testnet.

- **Service Origin:** {{origin}}
- **Pinned Agent Card:** {{origin}}/.well-known/agent-card.json
- **Concordium Network (CAIP-2):** `ccd:4221332d34e1694168c2a0c0b3fd0f27` (Testnet)
- **CIS-8004 Registry:** `12802,0` · Token `#1655` · Badge `{{badgeTokenAddress}}`
- **Public Badge Verification:** https://agent-registry-mcp.concordium.com/v1/check-badge/{{badgeTokenAddress}}
- **Concordium Hosted MCP:** https://agent-registry-mcp.concordium.com/mcp
- **Authorized Payout Wallet (`payTo`):** `{{payTo}}`
- **Sponsored Fee Payer (`feePayer`):** `{{feePayer}}` is {{sponsorHost}}, separate from the payout account (`payTo`).
- **Session Price:** `{{priceCcd}} test CCD` (`{{priceMicroCcd}}` microCCD · network fee paid by sponsor)
- **Source & Buyer CLI:** https://github.com/Jabobu/trusted-equipment-agent

---

## 1. Read-Only Inspection (0 CCD — works even when the rig is offline or occupied)

1. Verify badge `#1655` and the pinned Agent Card SHA-256 against Concordium's public registry:
   - `GET https://agent-registry-mcp.concordium.com/v1/check-badge/{{badgeTokenAddress}}`
   - Confirm `badge_valid: true`, `issues: []`, and `on_chain.owner_account === "{{payTo}}"`.
2. Read live cell status and completed session history:
   - `GET {{origin}}/v1/robots/cell-1/status`
3. Inspect any completed session's on-chain payment link, `SceneChecker` verdicts, and Jetson OP-TEE `ReceiptV2` + `PlatformAttestationV1` bundle:
   - `GET {{origin}}/v1/robots/cell-1/sessions/{session_id}`
4. Optional: fetch the latest bounded JPEG frame:
   - `GET {{origin}}/v1/robots/cell-1/snapshot.jpg`

---

## 2. Worked Example: Rent Move A & Close (Max Spend: {{priceCcd}} test CCD)

**Prerequisites:** Node 22+, a funded Concordium Testnet wallet export (`WALLET_EXPORT`) or signing key (`PRIVATE_KEY`), and `cell-1` reporting `booking_state: "AVAILABLE"` and `rig_online: true`.

From the repository's `concordium/` directory:

```sh
npm ci

# 1. Check live availability (0 CCD)
SERVER_URL={{origin}} node src/session-client.mjs status

# 2. Optional refusal demo. This uses an unpaid hold. Wait for expiry before renting.
SERVER_URL={{origin}} \
  BADGE_TOKEN_ADDRESS={{badgeTokenAddress}} \
  node src/session-client.mjs refuse-demo \
    --tamper-payto 3u5btHyA4CEUnoLuKKNbw7bJu7qWtE6yjowDXAJWcGTGstQrXa

# 3. Authorize max {{priceCcd}} test CCD, rent Move A only (scope 1), and verify Move A receipt
OUT=$(SERVER_URL={{origin}} \
  BADGE_TOKEN_ADDRESS={{badgeTokenAddress}} \
  TRUSTED_FEE_PAYER={{feePayer}} \
  MAX_MICRO_CCD={{priceMicroCcd}} \
  WALLET_EXPORT=/path/to/testnet-buyer.export \
  node src/session-client.mjs rent --scope 1)
echo "$OUT"
SID=$(node -e 'console.log(JSON.parse(process.argv[1]).session_id)' "$OUT")

# 4. Close the hardware lease and verify the terminal Jetson OP-TEE receipt
SERVER_URL={{origin}} \
  BADGE_TOKEN_ADDRESS={{badgeTokenAddress}} \
  node src/session-client.mjs close --session "$SID"
```

- To authorize **both Move A and Move B** under the same `{{priceCcd}} test CCD` payment, pass `--scope 3` to `rent`, run `node src/session-client.mjs move --session "$SID" --move B`, and then run `close --session "$SID"`.
- Before signing, the buyer CLI verifies the CIS-8004 badge via Concordium MCP, checks `payTo` and `feePayer`, enforces `MAX_MICRO_CCD`, and journals the session secret and signed authorization to `DATA_DIR/sessions/<session_id>.json`. Resume an interrupted payment with `node src/session-client.mjs rent --session "$SID"`.

---

## 3. Session HTTP & x402 Protocol

| Step | Endpoint | Notes |
| --- | --- | --- |
| Status | `GET /v1/robots/cell-1/status` | Live `booking_state`, `rig_online`, `ta_state`, `snapshot_at`, `snapshot_kind`, `active_session`, `recent_sessions`. |
| Reserve and attest | `POST /v1/robots/cell-1/sessions` | Header `X-Session-Secret: <64-hex>` (`session_id = sha256(secret)`), send scope 1 or 3 and a fresh 32-byte lowercase hex `opening_challenge`. A 202 reserves the rig for two minutes. Retry with the same secret, scope and challenge for the verified 402 quote, `409` if occupied, `503` if offline. |
| Pay | `POST /v1/robots/cell-1/sessions/{session_id}/pay` | Headers `X-Session-Secret`, `PAYMENT-SIGNATURE`, `X-Purchase-Commitment`. V1 sponsored `TransferWithMemo` commits `x402:<sha256(sessionPurchaseTerms)>` to `origin`, `robot_id`, `session_id`, `job_id`, `scope_mask`, `hold_expires_at`, the opening challenge, evidence SHA-256, hardware profile SHA-256 and payment terms. The browser’s `x402r:` receipt binds the same fields through its immutable quote URL. Finalization triggers Move A. |
| Move B | `POST /v1/robots/cell-1/sessions/{session_id}/moves` | Header `X-Session-Secret`, body `{"move":"B","idempotency_key":"<uuid>"}` (requires `scope_mask: 3`). |
| Close | `POST /v1/robots/cell-1/sessions/{session_id}/close` | Header `X-Session-Secret`. Closes the Jetson OP-TEE TA lease, returns terminal `ReceiptV2`, and releases `cell-1` to `AVAILABLE`. |
| Evidence | `GET /v1/robots/cell-1/sessions/{session_id}` | Public read-only session detail including finalized tx link, `PlatformAttestationV1`, `LeaseAgreementV1`, and co-signed `ReceiptV2` chain. |

---

## 4. Trust & Verification Notes

The registered operator endorses the hardware fingerprint through the CIS-8004 card hash. This endorsement comes from the operator. An independent buyer can bring its own expected profile with `--hardware-profile /path/to/cell-1.json` or `BUYER_HARDWARE_PROFILE_FILE`. The CLI refuses a mismatch before signing.

The Worker serves the browser checkout code. It checks the exact card bytes against the registry, verifies the Jetson’s signature on a fresh buyer challenge and checks the v2 quote before wallet approval, including after refresh. The independent CLI additionally verifies Receipt 0 through the final receipt against the pre-payment attested receipt key. After a relay or controller restart it checks both opening attestations. This establishes pre-payment liveness and receipt-key continuity. The relay holds the ephemeral client key used to co-sign ROS moves.

| Verification level | Evidence verified |
| --- | --- |
| `hardware_pinned_operator` | Card-endorsed profile, buyer nonce and receipt-key continuity |
| `hardware_pinned_buyer` | The same checks plus the buyer’s independently supplied hardware profile |
| `buyer_anchored` | All five per-session buyer anchors and all three measurements |
| `self_consistent_only` | Archived evidence checked without independent opening anchors |

- **Session lifecycle:** Unpaid reservations expire after 2 minutes (cooldown after repeated unpaid holds). Idle paid sessions auto-close after 10 minutes waiting for buyer input.
- **Scope boundary:** In this testnet deployment, Cloudflare `RobotBookingDO` enforces single-writer session booking; it does not replace the upstream V1 Aztec escrow/challenge dispute channel.

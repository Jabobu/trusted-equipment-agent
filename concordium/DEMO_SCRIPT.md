# ≤3-Minute Live Demo Script — Trusted Equipment Leasing Agent

**Target runtime:** ~2m 45s (cleanly under 3 minutes; record the desktop with the standalone Isaac Sim window on one side, browser at `https://trusted-equipment-agent.jabobu.workers.dev/` on the other, and a small terminal for buyer CLI commands).

---

## Pre-Flight Checklist (Before Pressing Record)

1. Confirm Jetson Orin Nano is reachable (`ssh jetson@192.168.55.1 true`) and TA is `idle`.
2. Start the visual lab relay on the NUC (takes ~12s to open the Isaac Sim window and upload the initial `Checked frame` snapshot):
   ```sh
   cd concordium
   set -a && source .env && set +a
   read -r RELAY_TOKEN < .secrets/relay.token && export RELAY_TOKEN
   /home/nuc/Documents/secure-leasing/.s6-local/v1-agents/envs/customer-prc-venv-20261114/bin/python -u py/lab_relay.py --controller-mode visual
   ```
3. Arrange screen layout:
   - **Left:** Standalone Isaac Sim 6.0 viewport (`Viewport`, 1200×900)
   - **Top-right:** Browser tab open to `https://trusted-equipment-agent.jabobu.workers.dev/` showing **`AVAILABLE` · `Online`** and the initial **`Checked frame`** snapshot
   - **Bottom-right:** Terminal in `concordium/` ready for buyer CLI commands
4. Optional: keep a second browser tab ready on the live badge check (`https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9W8fzBUqMm3agL4cpQ`) and CCDExplorer.

---

## Recording Timeline (2m 45s)

### 0:00 – 0:25 | Intro & Live Identity Verification
- **Show:** Browser dashboard (`AVAILABLE` · `Online`, `Verified by Concordium · #1655`, `0.01 test CCD · network fee paid by sponsor`) and click/show the badge check returning `"badge_valid": true`.
- **Say:** *"This is Trusted Equipment Leasing Agent — an autonomous buyer rents exclusive access to a real NVIDIA Jetson OP-TEE + Isaac Sim robot cell. Before spending anything, the buyer verifies the operator's CIS-8004 badge `#1655` and pinned Agent Card hash via Concordium's hosted MCP."*

### 0:25 – 0:45 | Security Demo: Tampered `payTo` Refused Before Signing
- **Run:**
  ```sh
  node --env-file=.env.buyer src/session-client.mjs refuse-demo \
    --tamper-payto 3u5btHyA4CEUnoLuKKNbw7bJu7qWtE6yjowDXAJWcGTGstQrXa
  ```
- **Show:** Instant JSON output:
  ```json
  { "status": "REFUSED_BEFORE_SIGNING", "reason": "Quoted payTo differs from registered wallet" }
  ```
- **Say:** *"If a compromised endpoint tries to redirect payment to another wallet, the buyer catches the mismatch against the on-chain CIS-8004 badge and refuses before even loading its signing key or creating a booking."*

### 0:45 – 1:45 | Live Paid Exclusive Session: Rent + Move A + 1 fps Browser Preview
- **Run:**
  ```sh
  node --env-file=.env.buyer src/session-client.mjs rent --scope 3
  ```
- **Show (while running ~55s):**
  - Dashboard flips **`AVAILABLE` → `RESERVED` → `IN_USE`**, showing the finalized **CCDExplorer link** (`0.01 test CCD`, 0 buyer gas fee, memo-committed to `session_id` + `job_id` + `scope_mask: 3`).
  - Isaac Sim animates **Move A** smoothly on the left (red block `R1` picked and placed into zone `A`).
  - Dashboard updates **`Live preview · <time>`** every second during motion via external XRes/XComposite capture (zero extra physics steps!), then finishes on **`Checked frame · <time>`** with `Move A · completed · SceneChecker CONFORMANT · ReceiptV2 ...`.
- **Say:** *"One sponsored Concordium x402 payment commits to the exact hardware job ID and allowed scope. Our outbound lab relay independently verifies finality on-chain, opens the lease inside the Jetson OP-TEE Trusted Application, runs Move A in Isaac Sim, and streams 1 fps preview frames without touching the signed physics loop."*

### 1:45 – 2:00 | Two-Visitor Exclusivity Lock (Paused After Move A)
- **Run (in terminal while paused in `IN_USE · waiting_for_buyer`):**
  ```sh
  curl -sS -i -X POST https://trusted-equipment-agent.jabobu.workers.dev/v1/robots/cell-1/sessions \
    -H "Content-Type: application/json" \
    -H "X-Session-Secret: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
    -d '{"scope_mask":3}'
  ```
- **Show:** `HTTP/2 409` `{"error":"Session already reserved"}` — and dashboard clearly shows `IN_USE` with Move A done and waiting for the buyer.
- **Say:** *"While the buyer decides whether to run Move B, Cloudflare's SQLite Durable Object holds exclusive access — a second visitor immediately sees `IN_USE` and gets `409 Conflict` before spending a single microCCD."*

### 2:00 – 2:45 | Move B (Same Paid Session) + Hardware Close + Receipts
- **Run (replace `<SESSION_ID>` from the `rent` output — you can speed up the ~48s Move B animation 2× in video editing if desired to stay well under 3:00!):**
  ```sh
  node --env-file=.env.buyer src/session-client.mjs move --session <SESSION_ID> --move B
  node --env-file=.env.buyer src/session-client.mjs close --session <SESSION_ID>
  ```
- **Show:**
  - Move B moves blue block `B1` into zone `B` under the **same** paid session (no second payment), updates the `Checked frame` snapshot and `ReceiptV2` (`seq=2`).
  - `close` produces the Jetson TA terminal `ReceiptV2` (`seq=3`), returns the TA to `idle`, resets the visual cell, and flips the dashboard back to **`AVAILABLE` · `Online`** with the completed session (and CCDExplorer link) recorded under **Recent sessions**.
- **Say:** *"Move B runs under the same paid hardware scope. Closing yields a terminal OP-TEE receipt, releases the cell back to `AVAILABLE`, and leaves an end-to-end verifiable trail from Concordium identity and payment all the way down to signed hardware receipts."*

---

## Live Verified Testnet Links (For Submission Form)

- **Live Dashboard:** https://trusted-equipment-agent.jabobu.workers.dev/
- **Pinned CIS-8004 Agent Card (`d239d3d0...`):** https://trusted-equipment-agent.jabobu.workers.dev/.well-known/agent-card.json
- **Hosted Concordium Badge Check (`VALID`, token `#1655`):** https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9W8fzBUqMm3agL4cpQ
- **CIS-8004 Mint Tx (`12802,0`, token `#1655`):** https://ccdexplorer.io/testnet/transaction/b878776ea9953f734f4fbad7f19c8062342c486705e753576de579a3234cb07a
- **CIS-8004 Agent Card Pin Tx (`setAgentURI`):** https://ccdexplorer.io/testnet/transaction/2277d6248b901f3e7815bf96a845413cf0a019aa61881d3d5178ed4f371aa93f
- **Live Paid Visual Robot Session Tx (Moves A + B + Close, 0.01 test CCD, 0 buyer fee):** https://ccdexplorer.io/testnet/transaction/a058fbd187cf98bac81a1ca1f89d55411bb35eaae8059409fb3f8c9094effda7
- **Live Paid Report Purchase Tx:** https://ccdexplorer.io/testnet/transaction/5cfba96291fd45022956b3f9b34aeb70bec8c1467aa7b0e4a16bd0555d2563f1
- **Public GitHub Repo:** https://github.com/Jabobu/trusted-equipment-agent

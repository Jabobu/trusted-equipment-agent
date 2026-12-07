# ≤3-Minute Live Demo Script — Trusted Equipment Leasing Agent

**Recorded agent run (2m 49s).** A remote OpenAI Codex buyer starts in a folder containing only `buyer-wallet.export` and `hardware-profile.cell-1.json`. One plain-English instruction takes it from discovery through hardware verification, payment, two moves and close. [Watch the video](https://www.youtube.com/watch?v=pL_Bt6ILj4Q)

The timeline below is a 2m 45s live walkthrough. It includes two optional checks for a presenter to show live, a redirected payout quote and a second visitor trying to book the occupied cell.

---

## Pre-Flight Checklist (Before Pressing Record)

1. Confirm Jetson Orin Nano is reachable (`ssh lease-cell true` using the configured SSH alias) and TA is `idle`.
2. Confirm the configured visual lab relay on the NUC has opened the Isaac Sim window and uploaded the initial **Checked frame**. [Relay setup](README.md#outbound-lab-relay--visual-preview)
3. Arrange screen layout:
   - **Left:** Standalone Isaac Sim 6.0 viewport (`Viewport`, 1200×900)
   - **Top-right:** Browser tab open to `https://trusted-equipment-agent.jabobu.workers.dev/` showing **`AVAILABLE` · `Online`** and the initial **`Checked frame`** snapshot
   - **Bottom-right:** Terminal in `concordium/` with a configured testnet buyer and a 10,000 microCCD spend cap. The commands below use the checkout's hardware profile. To reproduce the recorded buyer's independent check, substitute the path to the buyer's previously saved profile. [Buyer configuration](https://trusted-equipment-agent.jabobu.workers.dev/agent-guide.md)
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
  node --env-file=.env.buyer src/session-client.mjs status
  node --env-file=.env.buyer src/session-client.mjs rent --scope 3 --hardware-profile data/hardware-profile.cell-1.json
  ```
- **Show (while running ~55s):**
  - Dashboard flips **`AVAILABLE` → `RESERVED` → `IN_USE`**, showing the finalized **CCDExplorer link** (`0.01 test CCD`, 0 buyer gas fee, memo-committed to `session_id` + `job_id` + `scope_mask: 3`).
  - Isaac Sim animates **Move A** smoothly on the left (red block `R1` picked and placed into zone `A`).
  - Dashboard updates **`Live preview · <time>`** every second during motion via external XRes/XComposite capture (zero extra physics steps!), then finishes on **`Checked frame · <time>`** with `Move A · completed · SceneChecker CONFORMANT · ReceiptV2 ...`.
- **Say:** *"Before signing, the buyer checks the Jetson's signature on a fresh 32-byte challenge against its saved profile. The payment memo commits to the challenge, attestation and profile hashes, job and scope. Once the relay verifies finality, Move A runs in Isaac Sim. The buyer checks its receipt against the key the Jetson attested before payment."*

### 1:45 – 2:00 | Two-Visitor Exclusivity Lock (Paused After Move A)
- **Run (in terminal while paused in `IN_USE · waiting_for_buyer`):**
  ```sh
  curl -sS -i -X POST https://trusted-equipment-agent.jabobu.workers.dev/v1/robots/cell-1/sessions \
    -H "Content-Type: application/json" \
    -H "X-Session-Secret: $(openssl rand -hex 32)" \
    -d "{\"scope_mask\":3,\"opening_challenge\":\"$(openssl rand -hex 32)\"}"
  ```
- **Show:** `HTTP/2 409` `{"error":"Session already reserved"}` — and dashboard clearly shows `IN_USE` with Move A done and waiting for the buyer.
- **Say:** *"While the buyer decides whether to run Move B, Cloudflare's SQLite Durable Object holds exclusive access — a second visitor immediately sees `IN_USE` and gets `409 Conflict` before spending a single microCCD."*

### 2:00 – 2:45 | Move B (Same Paid Session) + Hardware Close + Receipts
- **Run** with `SESSION_ID` set to the `session_id` from the verified Move A result.
  ```sh
  node --env-file=.env.buyer src/session-client.mjs move --session "$SESSION_ID" --move B --hardware-profile data/hardware-profile.cell-1.json
  node --env-file=.env.buyer src/session-client.mjs close --session "$SESSION_ID" --hardware-profile data/hardware-profile.cell-1.json
  ```
- **Show:**
  - Move B moves blue block `B1` into zone `B` under the **same** paid session (no second payment), updates the `Checked frame` snapshot and `ReceiptV2` (`seq=2`).
  - `close` produces the Jetson TA terminal `ReceiptV2` (`seq=3`), returns the TA to `idle`, resets the visual cell, and flips the dashboard back to **`AVAILABLE` · `Online`** with the completed session (and CCDExplorer link) recorded under **Recent sessions**.
- **Say:** *"Move B runs under the same paid hardware scope. Closing yields a terminal OP-TEE receipt, releases the cell back to `AVAILABLE`, and leaves an end-to-end verifiable trail from Concordium identity and payment all the way down to signed hardware receipts."*

---

## Live Verified Testnet Links (For Submission Form)

- **Live Dashboard:** https://trusted-equipment-agent.jabobu.workers.dev/
- **Recorded agent demo (2m 49s)** · [YouTube](https://www.youtube.com/watch?v=pL_Bt6ILj4Q) · [Finalized payment](https://ccdexplorer.io/testnet/transaction/212606fc96e9fad0fe8bacac082d247765c727e336cf312405ffdb656a97fcec) · [Session JSON](https://trusted-equipment-agent.jabobu.workers.dev/v1/robots/cell-1/sessions/5fc8f2c122521244aff97959908f585b396ce61e7c83340a3203455952a8cf44)
- **Recorded terminal receipt** · `4c6e2821d54d2338025983d7af33cc2578c9d45da2f5816b9cb26e57fba1c937`
- **Pinned CIS-8004 Agent Card (`99c9f1410343c023a8666db819e77762e3407f6ab0f4a9b1c4a95332cb40bb8f`):** https://trusted-equipment-agent.jabobu.workers.dev/.well-known/agent-card.json
- **Hosted Concordium Badge Check (`VALID`, token `#1655`):** https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9W8fzBUqMm3agL4cpQ
- **CIS-8004 Mint Tx (`12802,0`, token `#1655`):** https://ccdexplorer.io/testnet/transaction/b878776ea9953f734f4fbad7f19c8062342c486705e753576de579a3234cb07a
- **CIS-8004 Agent Card Pin Tx (`setAgentURI`):** https://ccdexplorer.io/testnet/transaction/318da04834ab9ad74c89db7d0c58813267577213296e55c154fa7215f433fe1b
- **Live Paid Visual Robot Session Tx (Moves A + B + Close, 0.01 test CCD, 0 buyer fee):** https://ccdexplorer.io/testnet/transaction/a058fbd187cf98bac81a1ca1f89d55411bb35eaae8059409fb3f8c9094effda7
- **Live Paid Report Purchase Tx:** https://ccdexplorer.io/testnet/transaction/5cfba96291fd45022956b3f9b34aeb70bec8c1467aa7b0e4a16bd0555d2563f1
- **Public GitHub Repo:** https://github.com/Jabobu/trusted-equipment-agent

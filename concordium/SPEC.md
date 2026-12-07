# Concordium rental and execution report services

The deployed rental grants a buyer exclusive use of `cell-1`. The Worker’s Durable Object owns the booking. A fresh Jetson attestation binds a receipt key and hardware measurements to the buyer’s challenge before payment. The private rental sponsor pays the fee. After finality the visual Isaac controller executes the scoped moves and the relay co-signs them with an ephemeral key. The v2 quote binds the hardware evidence and the lease terms. [Rental protocol and memo encoding](SESSION_SPEC.md)

## 1. Separately supported report purchase

The Agent Card also advertises an archived execution report purchase. The buyer pays for a specific report version and can independently check the included signatures. Receipt-based escrow and execution disputes remain production work.

- **Honest security boundaries:**
  - **Concordium CIS-8004 Agent Registry + Verified by Concordium badge (via MCP)** proves *who* operates the provider agent (on testnet: Concordium testnet identity), pins the SHA-256 hash of its Agent Card, and binds the authorized `agentWallet` payment recipient and service origin.
  - **Jetson evidence** links the 334-byte receipts to the receipt key in the opening attestation. Hardware provenance depends on buyer-held enrollment, opening challenge, expected measurements, customer key and signed PRC agreement. A provider can generate its own keys and claim a live source. The pilot Jetson uses development keys and REE-FS.
  - **Concordium x402 (`exact`, sponsored V1 transactions)** settles a metered payment for the **Verifiable Execution Report Bundle** (buyer pays zero gas; facilitator sponsors fees).
- **Fail-closed trust gate:** Before signing any x402 payment, the customer agent MUST verify the provider's CIS-8004 badge and Agent Card via Concordium's hosted MCP service and confirm that the 402 `payTo` address and endpoint origin match the registered agent. Any mismatch MUST refuse before signing.

## 2. Live Concordium Testnet Constants

- CAIP-2 network ID: `ccd:4221332d34e1694168c2a0c0b3fd0f27`
- Testnet gRPC v2 node: `grpc.testnet.concordium.com:20000` (TLS)
- Hosted CIS-8004 Agent Registry MCP:
  - JSON-RPC 2.0 endpoint: `https://agent-registry-mcp.concordium.com/mcp`
  - REST twins:
    - `GET https://agent-registry-mcp.concordium.com/v1/check-badge/{badge}`
    - `GET https://agent-registry-mcp.concordium.com/v1/verify-agent-card/{badge}`
    - `GET https://agent-registry-mcp.concordium.com/v1/get-badge-JSON/{badge}`
  - CIS-8004 contract on testnet: index `12802`, subindex `0`
- Public report-purchase facilitator: `https://ccd-facilitator.fizzl.eu`
  - `GET /supported` -> `kinds[].extra.feePayer` (`4nkWEqH5534jL4LkSQAuL6zZdZugaU171DXqVvWB7uHbecuYS6`)
  - `POST /verify` -> `{ x402Version: 2, paymentPayload, paymentRequirements }`
  - `POST /settle` -> `{ x402Version: 2, paymentPayload, paymentRequirements }` -> `{ success, transaction, network, payer }`
- Explorer URL format: `https://ccdexplorer.io/testnet/transaction/<txHash>`

## 3. Report service modules (`concordium/`)

### 3.1 `concordium/src/config.mjs`
Central constants, env parsing, CAIP-2 helpers, CCDExplorer URL builders, safe validation of addresses and URLs.

### 3.2 `concordium/src/v1-receipts.mjs`
Pure Node.js (`node:crypto`) strict parser & cryptographic verifier matching `protocol/receipts/client_protocol.py` and `protocol/receipts/platform_attestation.py` byte-for-byte:
- `RECEIPT_V2_SIZE = 334`, `RECEIPT_V2_DOMAIN = sha256("JETSON_MFG_RECEIPT_V2")`, low-S P-256 ECDSA verification:
  - `parseReceiptV2(hexOrBytes)`
  - `receiptV2SignableDigest(receipt)` (SHA-256 of bytes `[0,206)`)
  - `receiptV2FullHash(receipt)` (SHA-256 of all 334 completed bytes, used for `prev_hash` chaining. The customer signs SHA-256 of all 334 bytes with the co-signature field `[270,334)` zeroed)
  - `verifyReceiptV2(receipt, { jetsonPubkeyHex, clientPubkeyHex, requireCosig })`
  - `verifyReceiptChain(receipts, { jetsonPubkeyHex, clientPubkeyHex })` (checks `job_id` consistency, sequential `sequence` starting at 0, `prev_hash == receiptV2FullHash(prev)` for `seq > 0`, valid TA sig and customer cosig)
- `PlatformAttestationV1` (`EVIDENCE_SIZE = 442`, `TRANSCRIPT_SIZE = 308`, domain `MFG_PLATFORM_ATTESTATION_V1`, TA UUID `877663a7e7d84e3d82f90c1b078f3075`):
  - `parsePlatformAttestationV1(hexOrBytes)` — validates header, TA UUID, `attestation_key_id = sha256("MFG_ATTESTATION_KEY_V1" || 00 02 00 40 || pubkey)`, low-S P-256 signature over `sha256(transcript)`.
- `createSyntheticV1Bundle({ leaseIdHex, scopeMask })` — generates a real P-256 TA keypair, real P-256 attestation keypair, real P-256 customer keypair, a valid 442-byte `PlatformAttestationV1`, and a valid 2-receipt (`seq=0`, `seq=1`) `ReceiptV2` chain, explicitly tagged `source: "synthetic_v1_fixture"`.
- `verifyExecutionReportBundle(bundle)` — runs all cryptographic checks on a report bundle and returns structured `{ valid, leaseId, receiptCount, latestSequence, latestReceiptHash, taUuid, attestationHash, claimed_source, verification_level, errors }`.

### 3.3 `concordium/py/v1_bundle.py`
Python bridge using the repository's actual `protocol.receipts.client_protocol` and `protocol.receipts.platform_attestation` modules:
- `export` subcommand: reads a V1 coordinator `ReceiptStore` JSONL (`<job_id>.jsonl`) + optional opening attestation / keys JSON and emits a canonical Verifiable Execution Report Bundle JSON (`source: "jetson_optee_live"`).
- `verify` subcommand: independently verifies a Verifiable Execution Report Bundle JSON using V1's exact Python verifiers and exits non-zero on any failure.
- `generate-fixture` subcommand: emits a `synthetic_v1_fixture` bundle using V1's Python protocol structs so cross-language parity with `v1-receipts.mjs` can be tested.

### 3.4 `concordium/src/mcp-client.mjs`
Client for Concordium's hosted CIS-8004 Agent Registry MCP service:
- Calls JSON-RPC 2.0 `POST /mcp` (`tools/call`) with `Accept: application/json, text/event-stream`, parsing either plain JSON or SSE `data:` payloads cleanly.
- Helpers:
  - `callMcpTool(name, args, { mcpUrl, fetchImpl })`
  - `checkBadge(badgeOrAccount, { network, mcpUrl, fetchImpl })`
  - `verifyAgentCard(tokenIdOrBadge, { network, mcpUrl, fetchImpl })`
  - `getAgentByTokenAddress(tokenAddress, { network, mcpUrl, fetchImpl })`
  - `verifyProviderTrust({ badgeTokenAddress, expectedOrigin, quotedPayTo, network, mcpUrl, fetchImpl })`:
    - Verifies badge is valid and `Active` (not revoked).
    - Verifies off-chain Agent Card SHA-256 matches on-chain `metadata_hash`.
    - Extracts authorized payment wallet (`agentWallet` from on-chain/badge, falling back to `owner` only if `agentWallet` is unset).
    - Reads the report origin from the on-chain `agent_uri`.
    - Strictly compares `quotedPayTo === authorizedWallet` and `expectedOrigin` matches the registered origin.
    - Returns `{ trusted: boolean, reason?: string, badge, authorizedWallet, registeredOrigin, cardSha256, tokenId, raw }` — fail-closed on any missing/mismatched field.

### 3.5 `concordium/src/purchase-store.mjs`
Durable, atomic (write-temp + fsync + rename) JSON/SQLite purchase ledger at `dataDir/purchases.json`:
- Stores settled purchases keyed by `(leaseId, receiptHash, payer)` and indexed by `transactionHash` and `purchaseId`.
- Requires the buyer session on every paid or recovery request. Ensures **idempotency**: replaying the original authorized purchase or `X-Purchase-Id` / `X-Purchase-Tx` returns the exact persisted bundle + transaction hash without calling `/settle` again or double-charging.
- Rejects replay of a `PAYMENT-SIGNATURE` header for a *different* lease or receipt hash.

### 3.6 `concordium/src/report-server.mjs`
HTTP server (Node built-in `node:http`) exposing the Verifiable Execution Report API:
- `GET /health` -> server status, network, badge token address, `payTo`, facilitator URL, report count.
- `GET /.well-known/agent-card.json` -> serves the exact canonical Agent Card JSON bytes (with `Content-Type: application/json` and `X-Card-Sha256`).
- `GET /v1/reports` -> lists available lease reports (metadata only: `lease_id`, `claimed_source`, `verification_level`, `latest_sequence`, `latest_receipt_hash`, `price_micro_ccd`).
- `GET /v1/reports/:leaseId`:
  - Validates `leaseId` (64 hex chars). Recovery resolves the immutable ledger entry before consulting the current price or report.
  - Authenticates the buyer session and checks idempotent lookup (`X-Purchase-Tx` header or `?tx=` query matching persisted purchase for this `leaseId` + `receiptHash`): if found, returns `200 OK` with `idempotentReplay: true` and the saved payment record + report bundle.
  - If no `PAYMENT-SIGNATURE` header: returns `402 Payment Required` with:
    - `PAYMENT-REQUIRED` header: base64-encoded x402 v2 JSON `{ x402Version: 2, error: "Payment required", resource: { url, description, mimeType: "application/json" }, accepts: [paymentRequirements] }`
    - `paymentRequirements`: `{ scheme: "exact", network, amount, asset: "CCD", payTo, maxTimeoutSeconds: 120, extra: { feePayer } }` (supports optional `--tamper-payto <addr>` demo flag to simulate a malicious/mismatched payment redirect!).
  - If `PAYMENT-SIGNATURE` header is present:
    - Decodes base64 JSON `paymentPayload`.
    - Validates `x402Version === 2`, `accepted` matches `paymentRequirements` (`network`, `scheme`, `asset`, `amount`, `payTo`, `extra.feePayer`).
    - Checks the purchase commitment, memo, exact authorization digest and on-chain sender credential before reserving. Releases the ledger lock before either upstream call.
    - Calls facilitator `POST /verify`, then `POST /settle`.
    - On failure, returns `402` (or `502` on upstream facilitator error) with structured error reason and never leaks keys.
    - On success, persists purchase record in `PurchaseStore`, returns `200 OK` with `PAYMENT-RESPONSE` base64 header and the complete Verifiable Execution Report Bundle + `concordium_payment` + `concordium_agent`.
- Exports `createReportServer(options)` for programmatic testing AND has a CLI entrypoint (`node src/report-server.mjs ...`).

### 3.7 `concordium/src/customer-agent.mjs`
Autonomous Customer Agent CLI & library:
- Exports `runCustomerFlow(options)` and runs as CLI (`node src/customer-agent.mjs ...`).
- Steps:
  1. Probes `GET <serverUrl>/v1/reports/<leaseId>` to read the `402` challenge and decode `PAYMENT-REQUIRED`.
  2. Queries Concordium MCP (`verifyProviderTrust`) for the provider's CIS-8004 badge, checking `Active` status, on-chain card SHA-256 hash match, endpoint origin match, and `quotedPayTo === authorizedWallet`.
  3. **Fail-closed refusal**: if `verifyProviderTrust` fails, prints a clear `REFUSED_BEFORE_SIGNING` structured report and returns/exits non-zero without ever touching the buyer's signing key.
  4. If `--mode badge-only` (fallback mode), outputs the verified badge + V1 attestation/receipt status without paying.
  5. For a new purchase, check the microCCD cap and buyer-pinned sponsor or trusted facilitator's exact/v2/testnet capability. Reject self-sponsorship including aliases. Sign a sponsored memo transfer using the SDK. Journal the exact authorization before transmission.
  6. Recover existing journal entries with the original buyer session. Verify finalized success and transfer events over trusted testnet gRPC. Reconstruct the fully signed block item using the original authorization and finalized sponsor signature, then compare SHA-256 of its tagged serialization with the settlement hash. Save the full verified bundle and payment receipt.

#### Purchase commitment and session

The buyer generates a random 32-byte session secret. The purchase ID is lowercase hex SHA-256 of the secret bytes. The buyer sends the secret as hex in `X-Purchase-Session` only to the registered report origin. The signed transfer commits to the purchase ID. Recovery by transaction hash, purchase ID or a previously seen authorization requires that same session.

The canonical memo input is a compact UTF-8 JSON object with fields in this order:

```
v, network, origin, lease_id, receipt_hash, amount, asset, pay_to, fee_payer, purchase_id
```

Version is the integer 1. All other fields are strings. The origin is the exact URL origin, asset is CCD, amount is decimal microCCD and hashes are lowercase hex. The transfer memo is a CBOR text string containing `x402:` followed by the lowercase SHA-256 hex digest of those JSON bytes. SDK 12.1.0 builds it with `Transaction.transfer(payload, DataBlob)`. The canonical fields plus `tx_hash` travel as base64 JSON in `X-Purchase-Commitment`. The server recomputes `tx_hash` as the Concordium V1 sign digest of the transaction containing the memo. Keeping this derived field outside the memo avoids a circular hash. The buyer signature authenticates that digest and all memo fields. The final explorer hash becomes available after the facilitator adds its sponsor signature. The facilitator receives only the standard payment envelope and requirements. [Exact scheme](https://github.com/x402-foundation/x402/blob/main/specs/schemes/exact/scheme_exact_concordium.md) · [Fizzl transfer checks](https://github.com/Fizzl13/x402-examples/blob/main/concordium-facilitator/src/scheme.js)

Receipt zero has zero sequence, predecessor and origin, an ACCEPT verdict, a false FK flag, command digest SHA-256(job ID || 64-byte customer public key) and a nonzero agreement commitment. When supplied, the signed agreement's first 152 bytes must hash to the sensor digest. Confirmed receipts require both low-S P-256 signatures. The optional TA-signed `terminal_receipt` has the next sequence and links to the confirmed tip and receipt zero. Its command, sensor digest and customer signature are zero. The quoted version hash covers the terminal receipt when present. The 1,024-receipt limit includes it. Bundle verification reports `buyer_anchored` only when every buyer expectation matches. Otherwise verified internal signatures establish `self_consistent_only`.


### 3.8 `concordium/src/register-agent.mjs` & `concordium/src/wallet-tools.mjs`
Testnet operations CLI:
- `wallet-tools.mjs`:
  - `parse-export <file.export>` / env loader: reads Concordium Browser Wallet JSON export (`value.accountKeys.keys["0"].keys["0"].signKey` + `value.address`) OR `ADDRESS` + `PRIVATE_KEY` env vars cleanly without logging secrets.
  - `check`: queries `grpc.testnet.concordium.com:20000` for account balance, next nonce, credential info, AND checks `https://ccd-facilitator.fizzl.eu/supported`, `/health`, and `/fees?payTo=...`.
  - `faucet <address>`: calls `PUT https://wallet-proxy.testnet.concordium.com/v0/testnetGTUDrop/<address>` to request free testnet CCD.
- `register-agent.mjs`:
  - `build-card`: calls Concordium MCP `build_agent_card` (or `build_agent_badge` once minted) to generate the canonical `agent-card.json` + SHA-256.
  - `register`: calls Concordium MCP `build_register` for testnet CIS-8004 (`12802,0`), signs and submits an `AccountTransactionType.Update` (`UpdateContractPayload`) via `@concordium/web-sdk` `ConcordiumGRPCNodeClient`, waits for finalization, decodes the minted token ID from the finalized CIS-2 Mint event and resolves its badge via MCP `token_address`. The CLI prints the locally computed transaction link before submission.
  - `pin-card`: calls Concordium MCP `build_set_agent_uri` with the hosted `agent_uri` + `metadata_hash_hex`, submits the contract update, waits for finalization, and immediately runs `check_badge` + `verify_agent_card` to confirm `VALID`!

## 4. Test Suite Requirements (`concordium/test/`)
Using `node --test`:
1. `test/v1-receipts.test.mjs`: tests `ReceiptV2` parsing, low-S P-256 signing/verification, chain linking, tampered byte detection, `PlatformAttestationV1` parsing/verification, and full `verifyExecutionReportBundle` pass/fail cases.
2. `test/mcp-client.test.mjs`: tests JSON-RPC & SSE parsing, `verifyProviderTrust` happy path, revoked badge refusal, card SHA-256 mismatch refusal, origin mismatch refusal, and `payTo` mismatch refusal.
3. `test/e2e-x402.test.mjs`: spins up a real local mock facilitator + real `createReportServer` + real `runCustomerFlow`:
   - Happy path: MCP verification -> 402 -> signed payload -> `/verify` -> `/settle` -> 200 -> V1 receipt bundle cryptographic verification -> persisted purchase record.
   - Idempotency: retrying returns the same `transaction` hash and bundle without calling `/settle` a second time.
   - Refusal case (`tamperPayTo` enabled on server): customer agent detects mismatched `payTo` vs CIS-8004 badge and aborts **before** signing (asserts signer was called 0 times and facilitator `/settle` was called 0 times).
   - Replay attack: sending the same `PAYMENT-SIGNATURE` for a different `leaseId` is rejected.
   - Fallback badge-only mode works cleanly without a facilitator.
4. Cross-language check: `v1_bundle.py` syntax/structure check (and cryptographic parity test when `ecdsa` is available).

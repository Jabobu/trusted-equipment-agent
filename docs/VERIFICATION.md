# Inspect the Recorded Lease

One filmed two-move lease on `cell-1` demonstrates the full accountability chain from the registered Concordium operator down to the Jetson OP-TEE terminal receipt. You can inspect every link in the chain without a wallet or an available rig, even while the live cell is busy or offline.

- **2m 49s agent-driven recording:** https://www.youtube.com/watch?v=pL_Bt6ILj4Q
- **Live dashboard:** https://trusted-equipment-agent.jabobu.workers.dev/
- **Finalized payment (CCDExplorer):** https://ccdexplorer.io/testnet/transaction/212606fc96e9fad0fe8bacac082d247765c727e336cf312405ffdb656a97fcec
- **Public signed session (JSON):** https://trusted-equipment-agent.jabobu.workers.dev/v1/robots/cell-1/sessions/5fc8f2c122521244aff97959908f585b396ce61e7c83340a3203455952a8cf44

### Expected Digests (Reference Filmed Lease)

| Artifact | Expected SHA-256 |
| --- | --- |
| Pinned Agent Card (`/.well-known/agent-card.json`) | `99c9f1410343c023a8666db819e77762e3407f6ab0f4a9b1c4a95332cb40bb8f` |
| Canonical `cell-1` hardware profile | `f09a402cd545af45cd200a0f9e538e9989ab65c9635725f52ea390ea53de924c` |
| Opening `PlatformAttestationV1` (`opening_attestation_hash`) | `dbacb7b611c79fe45d9bb9cc6e7fc35d09db6eb7f4b23f8e8647a552ee9a0eed` |
| Terminal close `ReceiptV2` (`terminal_receipt_hash`, seq 3) | `4c6e2821d54d2338025983d7af33cc2578c9d45da2f5816b9cb26e57fba1c937` |

## The Four Accountability Checks

In a shared-manufacturing lease, neither side should rely on blind trust. The recorded evidence answers four questions in execution order:

### 1. Who offered the cell, and who gets paid?

Concordium's CIS-8004 Agent Registry (`12802,0`, token `#1655`) ties the registered operator account to the service origin, the authorized payout wallet (`payTo`), and the exact SHA-256 digest of the A2A Agent Card (`/.well-known/agent-card.json`). Before a buyer agent loads its signing key, it queries Concordium's hosted Agent Registry MCP to confirm the badge is `Active`, the served Agent Card bytes match the on-chain hash, and the quoted `payTo` address matches the registered payout wallet. If a quote redirects payment elsewhere, the buyer stops with `REFUSED_BEFORE_SIGNING`.

- **Check badge & card pin:** [Hosted Concordium badge check](https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9W8fzBUqMm3agL4cpQ) (`badge_valid: true`, `issues: []`)
- **Inspect pinned service metadata:** [Agent Card](https://trusted-equipment-agent.jabobu.workers.dev/.well-known/agent-card.json) (`agentWallet` and operator-endorsed `cell-1` hardware profile)
- **On-chain registry proofs:** [Badge mint transaction](https://ccdexplorer.io/testnet/transaction/b878776ea9953f734f4fbad7f19c8062342c486705e753576de579a3234cb07a) · [Card pin (`setAgentURI`)](https://ccdexplorer.io/testnet/transaction/318da04834ab9ad74c89db7d0c58813267577213296e55c154fa7215f433fe1b)

### 2. Did the expected hardware and software answer before payment?

Before signing payment, the buyer opens an unpaid hold and sends a fresh 32-byte challenge. The lab relay forwards that challenge to the idle **NVIDIA Jetson Orin Nano OP-TEE Trusted Application** (`877663a7-e7d8-4e3d-82f9-0c1b078f3075`), which returns a P-256 signed `PlatformAttestationV1`. That quote binds the buyer's challenge, the device and attestation key identities, three software measurements (`ta_shdr_measurement`, `ta_runtime_measurement`, `tee_runtime_measurement`), and the public key that will sign the lease's receipts.

- **Expected hardware profile:** [cell-1 hardware profile JSON](https://trusted-equipment-agent.jabobu.workers.dev/hardware-profile.cell-1.json) (also viewable in the dashboard's hardware profile drawer)
- **Signed opening attestation:** Inside the [recorded session JSON](https://trusted-equipment-agent.jabobu.workers.dev/v1/robots/cell-1/sessions/5fc8f2c122521244aff97959908f585b396ce61e7c83340a3203455952a8cf44) (`opening_challenge`, `opening_attestation_hex`, `attested_receipt_public_key`)

A reviewer inspecting the recording verifies the cryptographic signature and measurements against the tracked profile. During a live lease, the buyer additionally knows it just generated the challenge and can supply an independently obtained profile with `--hardware-profile`.

### 3. What did the buyer authorize and pay for?

One Concordium V1 sponsored `TransferWithMemo` pays `0.01` test CCD (`10000` microCCD) to the registered operator (`3t5ZygKT7hodMz2hSTVC3tS6xbGRsp7w2x9j8DZtdmpKgyjL4w`), while the lab's self-hosted sponsor (`3ARKipqpXXYXbEzC4oqAyh5prtVESbV5qUsEdktbBGGcMkEYWw`) pays the network fee over a private Cloudflare Workers VPC connection.

For the filmed CLI run, the on-chain `x402:` memo hashes the ordered `v: 2` lease terms—binding the origin, robot ID, session ID, job ID, `scope_mask: 3` (Moves A and B), hold expiry, opening challenge, opening attestation hash, hardware profile hash, amount, payee, and sponsor. The lab relay independently checks finalized transaction status and memo via Concordium's wallet proxy before dispatching any motion. (Browser-wallet checkout binds the same terms through its immutable quote URL and `x402r:` sponsor receipt.)

- **Finalized transfer:** [CCDExplorer transaction](https://ccdexplorer.io/testnet/transaction/212606fc96e9fad0fe8bacac082d247765c727e336cf312405ffdb656a97fcec)
- **Finalized memo & sponsor details:** [Concordium wallet-proxy submission status](https://wallet-proxy.testnet.concordium.com/v0/submissionStatus/212606fc96e9fad0fe8bacac082d247765c727e336cf312405ffdb656a97fcec) · [Advertised sponsor (`/supported`)](https://trusted-equipment-agent.jabobu.workers.dev/supported)

### 4. Did the agreed work actually run, and how did the lease end?

The same `job_id` connects the on-chain payment memo to the signed 216-byte PRC scope agreement (`scope_mask: 3`) and the hardware-signed `ReceiptV2` chain:

- **Receipt 0 (open):** Binds the job ID, client key, and signed scope agreement.
- **Receipt 1 (Move A) & Receipt 2 (Move B):** Each move receipt links to the hash of its predecessor and receipt 0. The Jetson TA enforces scope, signs the ROS 2 command sent to Isaac Sim 6.0, authenticates the controller's signed report, and co-signs the receipt with the relay-held client key. The workstation's `SceneChecker` reports both moves as `CONFORMANT`.
- **Receipt 3 (terminal close):** Signed solely by the Jetson TA using the same `receipt_public_key` attested *before* payment. The booking Durable Object releases `cell-1` back to `AVAILABLE` only after the relay confirms the terminal receipt and an idle TA.

- **Signed receipts & verdicts:** [Recorded session JSON](https://trusted-equipment-agent.jabobu.workers.dev/v1/robots/cell-1/sessions/5fc8f2c122521244aff97959908f585b396ce61e7c83340a3203455952a8cf44)
- **Visual execution:** [2m 49s filmed run](https://www.youtube.com/watch?v=pL_Bt6ILj4Q)

## Testnet Trust Boundaries

To keep claims clear between what the testnet demo proves today and what production requires:

- **Hardware endorsement:** The Agent Card's hardware pin is the **operator's** endorsement. Buyers can supply an independent profile with `--hardware-profile`. Production adds OEM or independent auditor enrollment certificates.
- **Co-signing key custody:** In the demo, the buyer signs the Concordium payment while the lab relay holds the ephemeral client key that signs per-move intents and co-signs receipts 0–2. Moving move co-signing into buyer custody is a production gate.
- **Board security & storage:** The testnet cell runs on an unfused Jetson Orin Nano with development TA keys and REE-FS storage. Production moves to an RPMB-capable Jetson AGX Orin with Secure Boot and rollback-resistant lease state.
- **Settlement & mainnet rollout:** The testnet pilot settles upfront upon finality. Moving to mainnet starts with production hardware security, mainnet KYB, OEM enrollment, fee-sponsored CCD or active regulated stablecoin settlement, and a clear refund policy—adding buyer-custodied move keys, independent auditor witnessing, and receipt-backed escrow as dynamic control and outside operators come online. See [Architecture](ARCHITECTURE.md) and [Go-live plan](CONCORDIUM_GO_LIVE_PLAN.md).

<details>
<summary>Reproduce the cryptographic check locally (Node 24, no wallet needed)</summary>

From the repository root, install Node dependencies once (`npm --prefix concordium ci`) and run the read-only verifier against the filmed recording (or pass `-- <session_id>` for another session):

```sh
npm --prefix concordium ci
npm --prefix concordium run verify-session
```

The command checks all four layers independently and reports each result and provenance source:

1. **Registry & Agent Card:** Verifies badge `#1655` via Concordium's hosted MCP, hashes the live served Agent Card bytes, and confirms the registered payout wallet.
2. **Hardware attestation:** Verifies the Jetson's P-256 `PlatformAttestationV1` signature, device/key identities, and measurements against the hardware profile (`--hardware-profile <path>` to supply your own).
3. **Finalized payment & memo:** Reconstructs the `v: 2` `x402:` memo from the session terms and confirms finalized transfer, payee, sponsor, amount, and memo against Concordium's wallet proxy. *(For browser-wallet `x402r:` sessions, the public record omits the buyer's sponsor prepare ticket, so the memo check is reported as unavailable rather than assumed.)*
4. **Agreement & receipt chain:** Verifies the signed PRC scope agreement, all co-signed receipts, predecessor/origin hash links, receipt-key continuity from the opening attestation, and the TA-signed terminal close receipt.

</details>

## Run a Live Paid Lease

When the [live dashboard](https://trusted-equipment-agent.jabobu.workers.dev/) shows **AVAILABLE · Online**, you can run a new `0.01` test CCD lease (network fee sponsored):

- **Browser wallet:** Select **Connect Concordium Wallet** with Concordium Wallet for Web on testnet, pick **Moves A + B**, and click **Rent**. After Move A finishes, select **Run Move B (included)**, then **End session & release robot**.
- **Autonomous agent:** Select **Copy rental prompt** on the dashboard and provide a funded testnet wallet export plus the saved `cell-1` hardware profile, following the [buyer guide](https://trusted-equipment-agent.jabobu.workers.dev/agent-guide.md).

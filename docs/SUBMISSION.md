# Encode × Concordium Trusted Agents Hackathon

## Project name

Trusted Equipment Leasing Agent

## Submission links

| Item | Public URL |
| --- | --- |
| Code repository (`main`) | https://github.com/Jabobu/trusted-equipment-agent |
| Demo video (2m 49s, agent-driven cold start) | https://www.youtube.com/watch?v=pL_Bt6ILj4Q |
| Recorded rental payment on CCDExplorer | https://ccdexplorer.io/testnet/transaction/212606fc96e9fad0fe8bacac082d247765c727e336cf312405ffdb656a97fcec |
| Recorded session and signed receipts (JSON) | https://trusted-equipment-agent.jabobu.workers.dev/v1/robots/cell-1/sessions/5fc8f2c122521244aff97959908f585b396ce61e7c83340a3203455952a8cf44 |
| CIS-8004 badge mint on CCDExplorer | https://ccdexplorer.io/testnet/transaction/b878776ea9953f734f4fbad7f19c8062342c486705e753576de579a3234cb07a |
| Current Agent Card pin on CCDExplorer (`setAgentURI`) | https://ccdexplorer.io/testnet/transaction/318da04834ab9ad74c89db7d0c58813267577213296e55c154fa7215f433fe1b |
| Live dashboard and browser checkout | https://trusted-equipment-agent.jabobu.workers.dev/ |
| Public buyer guide | https://trusted-equipment-agent.jabobu.workers.dev/agent-guide.md |
| Path to production | https://github.com/Jabobu/trusted-equipment-agent/blob/main/docs/CONCORDIUM_GO_LIVE_PLAN.md |

## Project description (form-ready)

A robotics lab rents exclusive time on a test cell to autonomous buyers. In the demo, OpenAI Codex starts with one plain-English instruction and two local files, `buyer-wallet.export` and `hardware-profile.cell-1.json`. It discovers the service through its A2A Agent Card and uses Concordium’s hosted Agent Registry MCP to verify the **Verified by Concordium** badge (#1655), the exact card hash pinned in the CIS-8004 Agent Registry, and the registered payout wallet.

Before signing, the buyer checks availability and challenges a real NVIDIA Jetson Orin Nano OP-TEE Trusted Application with a fresh 32-byte nonce. It checks the signed response against its saved hardware profile and retains the attested receipt key. One Concordium V1 sponsored x402 transfer pays 0.01 test CCD. Its `v: 2` memo commitment binds the lease scope, job ID, challenge, opening attestation hash and hardware profile hash. A self-hosted sponsor on the lab’s NUC pays the network fee over a private Cloudflare Workers VPC connection.

After finality, the Jetson enforces the scope for Move A and Move B in NVIDIA Isaac Sim 6.0. The dashboard shows a 1 fps preview and a checked frame after each move. The buyer verifies Move A’s receipt before requesting Move B under the same payment. At close, it verifies the terminal `ReceiptV2` with the key attested before payment, and the cell returns to `AVAILABLE`. The payment and signed session record let a reviewer reconstruct which job was authorized and what ran, supporting the record-keeping objective of EU AI Act Article 12. [Article 12](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-12)

The card’s hardware pin is the operator’s endorsement. A buyer can supply an independently obtained profile with `--hardware-profile`. Production requires OEM or auditor certification. The challenge and receipts establish pre-payment liveness and receipt-key continuity. The relay holds the ephemeral key that co-signs ROS commands. A SQLite Durable Object enforces exclusive booking. Receipt-based escrow and dispute resolution are production gates.

## How judges can verify in 60 seconds (0 CCD, no wallet needed)

1. **Identity (15s).** Look for token #1655, `badge_valid: true` and `issues: []`. Match the registered payout wallet to `3t5ZygKT7hodMz2hSTVC3tS6xbGRsp7w2x9j8DZtdmpKgyjL4w`. The pinned SHA-256 of the exact Agent Card bytes is `99c9f1410343c023a8666db819e77762e3407f6ab0f4a9b1c4a95332cb40bb8f`. [Hosted badge check](https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9W8fzBUqMm3agL4cpQ) · [Agent Card](https://trusted-equipment-agent.jabobu.workers.dev/.well-known/agent-card.json)
2. **Payment (15s).** In CCDExplorer, check the finalized 0.01 test CCD transfer to that wallet. The fee payer is `3ARKipqpXXYXbEzC4oqAyh5prtVESbV5qUsEdktbBGGcMkEYWw`. Compare it with the sponsor advertised by the service. [Recorded transaction](https://ccdexplorer.io/testnet/transaction/212606fc96e9fad0fe8bacac082d247765c727e336cf312405ffdb656a97fcec) · [Sponsor discovery](https://trusted-equipment-agent.jabobu.workers.dev/supported)
3. **Execution (30s).** Open the recorded session JSON. Match its `transaction` to CCDExplorer, find `scope_mask: 3` and both completed moves, then check the three values below. Compare the top-level `attested_receipt_public_key` with the receipt key decoded from `bundle.platform_attestation_evidence_hex` (bytes 132–195 inclusive, or hex characters 264–391 counting from zero). The buyer verifies the opening signature against its challenge and saved profile, then checks the receipt chain through terminal sequence 3 with that key. [Recorded session JSON](https://trusted-equipment-agent.jabobu.workers.dev/v1/robots/cell-1/sessions/5fc8f2c122521244aff97959908f585b396ce61e7c83340a3203455952a8cf44)

| Session field | Expected SHA-256 |
| --- | --- |
| `hardware_profile_sha256` | `f09a402cd545af45cd200a0f9e538e9989ab65c9635725f52ea390ea53de924c` |
| `opening_attestation_hash` | `dbacb7b611c79fe45d9bb9cc6e7fc35d09db6eb7f4b23f8e8647a552ee9a0eed` |
| `terminal_receipt_hash` | `4c6e2821d54d2338025983d7af33cc2578c9d45da2f5816b9cb26e57fba1c937` |

For a cryptographic check of the recording, run this from the repository root with Node 24. It only fetches the public session and uses the tracked hardware profile. The verifier checks the signed agreement, both signatures on each confirmed receipt, the links between receipts and the TA signature on close.

```sh
node --input-type=module <<'JS'
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { hardwareProfileHash, verifyOpeningQuote, verifyRelayBundle } from './concordium/worker/src/browser/attestation.js';

const id = '5fc8f2c122521244aff97959908f585b396ce61e7c83340a3203455952a8cf44';
const response = await fetch('https://trusted-equipment-agent.jabobu.workers.dev/v1/robots/cell-1/sessions/' + id);
assert.equal(response.status, 200);
const session = await response.json();
const profile = JSON.parse(readFileSync('concordium/data/hardware-profile.cell-1.json'));
const pin = await hardwareProfileHash(profile);
assert.equal(pin, 'f09a402cd545af45cd200a0f9e538e9989ab65c9635725f52ea390ea53de924c');
const opening = await verifyOpeningQuote(session, session.opening_challenge, { profile, hardware_profile_sha256: pin });
assert.equal(opening.receipt_public_key, session.attested_receipt_public_key);
await verifyRelayBundle(session.bundle, session, profile);
assert.equal(session.bundle.receipts.length, 3);
const terminal = createHash('sha256').update(Buffer.from(session.bundle.terminal_receipt, 'hex')).digest('hex');
assert.equal(terminal, '4c6e2821d54d2338025983d7af33cc2578c9d45da2f5816b9cb26e57fba1c937');
assert.equal(terminal, session.terminal_receipt_hash);
console.log('Opening and receipt chain verified through terminal sequence 3.');
JS
```

## Try it live with an agent or browser wallet

For a paid run, wait for **AVAILABLE · Online** and use a funded Concordium testnet buyer account. One 0.01 test CCD rental covers both moves. The sponsor pays the network fee.

- **Agent.** Select **Copy rental prompt** on the dashboard. Give the agent that instruction, a local buyer wallet export and your saved hardware profile. Follow the buyer guide with `rent --scope 3 --hardware-profile /path/to/hardware-profile.cell-1.json`, verify Move A, request Move B and close the session. [Dashboard](https://trusted-equipment-agent.jabobu.workers.dev/) · [Buyer guide](https://trusted-equipment-agent.jabobu.workers.dev/agent-guide.md)
- **Browser.** Select **Connect Concordium Wallet** with Concordium Wallet for Web on testnet. Choose **Moves A + B** and **Rent**. The Worker-served checkout verifies the fresh Jetson signature against the operator’s pinned profile before wallet approval. After Move A completes, select **Run Move B (included)**, then **End session & release robot**. [Browser checkout](https://trusted-equipment-agent.jabobu.workers.dev/)

## Path from testnet to production (form-ready summary)

Robotics and hardware-in-the-loop labs would offer metered access to autonomous engineering teams that need repeatable tests and signed results. The first production cell needs a Jetson AGX Orin with Secure Boot and RPMB-backed lease state, plus an OEM or independent auditor’s enrollment certificate binding the device key to approved measurements. The operator must complete mainnet KYB, mint and pin a mainnet CIS-8004 badge and card, and reconcile sponsored EURR protocol-level token (PLT) payments. Before higher-value or multi-cell rentals, move ROS co-signing to the buyer, tie escrow and dispute resolution to the receipt chain, and rehearse per-cell enrollment, monitoring and crash recovery. [Production gates and acceptance evidence](CONCORDIUM_GO_LIVE_PLAN.md)

# Rent the Concordium robot cell

The deployed buyer pays 0.01 test CCD for one exclusive session. The SQLite Durable Object allocates the cell and the private rental sponsor pays the network fee. Inspect the recorded rental for free or follow the buyer guide for live checkout. [Recorded lease verification](../docs/VERIFICATION.md) · [Buyer guide](https://trusted-equipment-agent.jabobu.workers.dev/agent-guide.md)

## Run the checks

Follow the [clean-clone setup](../README.md#clean-clone-checks) for Node 24+, Linux `flock`, `python3` on `PATH` and an absolute `V1_PYTHON` with `ecdsa` and `cryptography`. Inside `concordium/` use `npm run build` and `npm test`. A guide change updates the embedded asset and upload manifest. Publishing that text requires a Worker release and the public guide may be cached for five minutes. The build reads the three tracked public inputs. The report bridge also supports a read-only offline check.

```sh
"$V1_PYTHON" py/v1_bundle.py verify data/step1-20261202-214853/report.json
```

## Paid robot sessions

Run the Worker from `concordium/worker` with the SQLite bindings and migrations in
`wrangler.jsonc`. Configure `PAY_TO`, `FEE_PAYER`, `BADGE_TOKEN_ADDRESS` and
the `RELAY_TOKEN` Worker secret. The live dashboard is at `/` (`https://trusted-equipment-agent.jabobu.workers.dev/`),
and live booking/rig status is at `/v1/robots/cell-1/status`.

### Self-hosted rental sponsor

The Node 24 rental facilitator uses an operator-hosted Concordium testnet account separate from the registry payout account. Buyers can pin its address with `TRUSTED_FEE_PAYER` or discover it at the Worker’s `GET /supported`. The operator controls this discovery endpoint. Independent pinning requires obtaining the address through a trusted channel. Report purchases and report sponsor discovery continue to use the configured report facilitator (Fizzl by default).

From `concordium/`, build with `docker build -f facilitator/Dockerfile .`. The Dockerfile-specific ignore file admits only the public runtime inputs. For operation after review:

1. Fund a dedicated single-signature testnet account and configure its public address as `RENTAL_FEE_PAYER` in the Worker and facilitator. Copy `facilitator/.env.example` to `.secrets/facilitator.env` (0600). Set the canonical Worker origin, price, payout, spending limits and a high-entropy `RENTAL_SPONSOR_TOKEN`. Set the same token as a Worker secret. Provision a separate random 32-byte hex `RENTAL_HOLD_KEY` in the facilitator and relay environments only.
2. Mount its testnet browser-wallet export at `.secrets/sponsor.export` with mode 0400 and ownership mapped to the container’s node user (UID 1000). For direct key injection, omit the export mount and configure `SPONSOR_PRIVATE_KEY` instead of `SPONSOR_EXPORT`. The service checks the key against its on-chain credential at startup. Compose initializes the persistent `sponsor-data` volume from the image’s node-owned `/data`. If upgrading an existing bind-mounted database, keep that bind mount or migrate the entire directory with the service stopped before switching volumes.
3. The existing `.secrets/cloudflared.env` supplies `TUNNEL_TOKEN`. Compose connects both containers on a private bridge with outbound access and no published ports. Start the reviewed stack with `docker compose -f facilitator/compose.yml up -d --build`. The `RENTAL_SPONSOR` Workers VPC service routes to `http://ccd-sponsor:8080`. Its `/healthz` endpoint requires the bearer token and reports the available balance and readiness.
4. For cutover, pause new holds with Worker `RENTAL_INTAKE=paused`, drain existing sessions, then align the relay’s `FEE_PAYER` and any rental buyer pins with `RENTAL_FEE_PAYER`. Resume intake once health, sponsor discovery and pins agree. For rollback, drain again, remove the VPC binding and rental sponsor override, and restore the relay and buyer pins. The public fallback uses the legacy facilitator without the private bearer token.

The facilitator verifies each new opening against the bundled hardware profile and permits one sponsored authorization per opening challenge. The relay authenticates the session, scope, deadline, opening evidence and locally configured payment terms when it observes an idle cell. SQLite reserves one transfer per sender identity across CLI and browser paths. Rolling limits count issued authorizations, including unused tickets. Fee limits cover pending reservations and finalized charges, including announced exchange-rate increases effective within the transaction lifetime. The service retains ambiguous reservations during node outages and reconciles expired browser tickets against finalized sender nonce history. Use a gRPC node with historical state access.

The sponsor paid 6.032202 test CCD in network fees for the 0.01 test CCD rental linked below. Size fee caps using the network’s current rates. The defaults allow up to 100 test CCD in fees and 60 authorizations per rolling hour, and 500 test CCD and 240 authorizations per rolling day. A fee cap below the cost of one transfer produces `rate_limited`.

From `concordium/`, run `docker compose -f facilitator/compose.yml logs ccd-sponsor` to see `sponsor_refused` with its reason code, or `sponsor_unauthorized` for an authentication failure. The Worker forwards recognized refusal codes to buyers.

### Live Testnet Deployment

| Resource | Live Testnet Value |
| --- | --- |
| Dashboard & API | https://trusted-equipment-agent.jabobu.workers.dev/ |
| Buyer Guide (Markdown) | https://trusted-equipment-agent.jabobu.workers.dev/agent-guide.md |
| Pinned Agent Card | https://trusted-equipment-agent.jabobu.workers.dev/.well-known/agent-card.json (`99c9f141...`) |
| Verified Badge (`#1655`, `VALID`) | https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9W8fzBUqMm3agL4cpQ |
| CIS-8004 Mint Tx (`12802,0`) | https://ccdexplorer.io/testnet/transaction/b878776ea9953f734f4fbad7f19c8062342c486705e753576de579a3234cb07a |
| CIS-8004 Card Pin Tx (`setAgentURI`) | https://ccdexplorer.io/testnet/transaction/318da04834ab9ad74c89db7d0c58813267577213296e55c154fa7215f433fe1b |
| Live Paid Visual Session Tx (A + B + Close) | https://ccdexplorer.io/testnet/transaction/a058fbd187cf98bac81a1ca1f89d55411bb35eaae8059409fb3f8c9094effda7 |
| Self-hosted rental sponsor | [Finalized testnet payment](https://ccdexplorer.io/testnet/transaction/27f4fe34e26a2a9ef4111c162ee3f52ccd56cbd1b0a8439fdc025cc2a0b8f031) · [Move A, Move B and terminal receipt](https://trusted-equipment-agent.jabobu.workers.dev/v1/robots/cell-1/sessions/b0829493742a89351957edfa7df7616220daa107caeccddc2f784c345321d44e) |
| Live Paid Execution Report Tx | https://ccdexplorer.io/testnet/transaction/5cfba96291fd45022956b3f9b34aeb70bec8c1467aa7b0e4a16bd0555d2563f1 |

### Outbound Lab Relay & Visual Preview

Keep the private site JSON outside Git. Set `--site` to its path, set `LEASE_ACCEPTANCE_SITE`, or place it at `~/secure-leasing-workstation/config/site.json`, in that order of precedence. Fill the deployment-specific paths and pins in the [site example](systemd/site.example.json).

On the lab workstation, activate the configured Python environment and export
`SERVER_URL` (the HTTPS Worker origin), `PAY_TO`, `FEE_PAYER`, `RENTAL_HOLD_KEY` and the same
`RELAY_TOKEN`. Run `python py/lab_relay.py --controller-mode visual` from `concordium/`
(or `--controller-mode headless-snapshots` / `headless` when no X11 `DISPLAY` is attached).

- **Visual viewport (`py/visual_ros2_server.py`):** Launches Isaac Sim 6.0 with the pinned
  restricted `VisualGuard` (zero modification to the pinned scene checkout) and captures
  checked RGB JPEGs (`<= 256 KB`, `physics_advanced: false`) before `PRC_ROS_READY` and
  after each completed move.
- **1 fps live preview (`py/window_preview.py`):** During Move A / Move B only, captures the
  kernel-authenticated (`libXRes`) Isaac Sim X11 window via a pinned XComposite pixmap and
  GStreamer at 640×480 @ 1 fps outside Isaac Sim. Uploads are single-flight and tagged with
  monotonic `X-Snapshot-Seq` + `X-Snapshot-Kind` (`preview` vs `checked`) so a delayed preview
  can never overwrite the authoritative post-move checked frame.
- **Crash recovery:** The relay checks the testnet wallet proxy independently. Its mode-0600
  `data/relay/cell-1/commands.sqlite` stores the lease signing key, confirmed receipts,
  pending command, snapshot sequence, and results awaiting delivery. On restart it reconciles
  against the Jetson TA before accepting new work.
- **24/7 operation (`systemd --user`):** See [`systemd/trusted-equipment-relay.service.example`](systemd/trusted-equipment-relay.service.example)
  for a user service unit that keeps `lab_relay.py --controller-mode visual` running under
  `graphical-session.target` with `Restart=on-failure` and a mode-0600 `.secrets/relay.env`.

See the [2m 49s recorded run](https://www.youtube.com/watch?v=pL_Bt6ILj4Q) and [recorded lease verification](../docs/VERIFICATION.md) for the end-to-end walkthrough.

In the buyer environment, set the registered Worker origin, badge and wallet
as for the report buyer. Run these commands from `concordium/` with Node 24.

```sh
npm run session -- status
npm run session -- rent --scope 3 --hardware-profile data/hardware-profile.cell-1.json
npm run session -- move --session SESSION_ID --move B
npm run session -- close --session SESSION_ID
npm run session -- refuse-demo --tamper-payto OTHER_TESTNET_ADDRESS
```

`refuse-demo` requests a deliberately mismatched payee quote. The buyer returns `REFUSED_BEFORE_SIGNING` before wallet access, and the probe leaves the booking state unchanged. If `rent` reports the cell is busy, recheck `status` or pass `--wait` to retry temporary unavailability.

The Agent Card at `/.well-known/agent-card.json` advertises the read-only A2A 0.3 JSON-RPC endpoint at `/a2a`. A `message/send` request returns the report index and, on the Worker, booking status, reservation and buyer-guide URLs.

### Pre-payment hardware verification

A reservation includes a buyer-generated 32-byte opening challenge. The first request returns 202. Matching retries return 202 while the relay obtains one signed attestation from the idle Jetson. The Worker verifies it against the commissioned profile before issuing a 402 quote. The v2 CLI memo and browser quote URL bind the challenge, evidence hash and profile hash. Unpaid reservations expire after two minutes. Confirmed payments use the existing settlement reconciliation path.

Badge #1655 binds the exact served card bytes to the registered operator. The hardware extension is the operator’s endorsement of a fingerprint. Independent buyers should supply their expected profile from a trusted source. Run `npm run session -- rent --scope 3 --hardware-profile /path/to/cell-1.json` or set `BUYER_HARDWARE_PROFILE_FILE`. A mismatch produces `REFUSED_BEFORE_SIGNING`. The browser runs Worker-served code and checks the badge, card bytes, signed challenge and quote URL again before a resumed wallet approval.

The independent CLI journals the challenge, evidence, profile and attested receipt key before signing. It verifies Receipt 0 through the latest receipt against that key, including through a relay or controller restart. The relay holds the ephemeral client key that co-signs ROS moves. Receipt verification establishes pre-payment liveness and continuity of the hardware receipt key. It reports `hardware_pinned_buyer` for an independent profile or `hardware_pinned_operator` for the card pin. A complete `BUYER_ANCHORS_FILE` additionally verifies the five per-session anchors and three measurements for `buyer_anchored`. Unanchored archived inspection reports `self_consistent_only`.

Resume an interrupted rent with `npm run session -- rent --session SESSION_ID`. The private journal lives under `DATA_DIR/sessions`. A buyer-confirmed unused authorization is recorded as `unused`. A paid session requests close after ten minutes waiting for buyer input. The relay confirms an idle TA before releasing the rig.

## Separately supported report purchase

The report facilitator settles payment for the quoted receipt hash. The report purchase grants access to the archived bundle.

### Prepare a report

Run subsequent commands from `concordium/`. For a demo, generate a fresh fixture and copy its public `lease_id` into the buyer's configuration.

```sh
mkdir -p data
python3 py/v1_bundle.py generate-fixture --out data/report.json
python3 py/v1_bundle.py verify data/report.json
```

For a live lease, supply the coordinator's `<job_id>.jsonl` and the opening package. The bridge reads `client_pubkey` from the job's events. Optionally pass `--keys public-keys.json` with a `client_pubkey` and/or `platform_attestation_evidence_hex` when absent elsewhere. Supply the original signed PRC agreement with `--agreement /path/to/agreement.bin` to check its commitment against receipt zero. The exporter omits the agreement bytes.

```sh
python3 py/v1_bundle.py export "$JOB_JSONL" \
  --opening /path/to/opening-package.json --out data/report.json
python3 py/v1_bundle.py verify data/report.json
```

Export uses the confirmed copy of each numbered receipt. Pending work is excluded. Conflicting confirmations and sequence gaps fail verification. The optional TA-signed terminal receipt identifies a closed report version. The server also accepts a JSON array of bundles, one per lease.

**Wire compatibility.** The TA signs the SHA-256 of bytes `[0,206)`. The customer signs the SHA-256 of all 334 bytes with `[270,334)` zeroed. The previous-receipt link hashes all 334 completed bytes. Every later receipt binds the hash of completed receipt zero. The attestation key ID hashes the ASCII domain, the two big-endian 16-bit fields (algorithm 2 and length 64), and the 64-byte public key.

**Evidence interpretation.** A successful verification binds the chain to the receipt key in the opening attestation and verifies both parties' signatures. The source label describes how the exporter obtained the evidence. Device enrollment, expected opening challenge, approved measurements, customer authorization and the signed PRC scope agreement still require the V1 opening records. The demo's `scope_mask` is fixture metadata.

### Buy, refuse and recover

Give the buyer the badge address through a trusted channel. In a separate buyer environment configure its own wallet, `SERVER_URL`, `LEASE_ID`, `BADGE_TOKEN_ADDRESS` and `DATA_DIR`. A quote of 10,000 microCCD costs 0.01 CCD. The default per-purchase cap is 100,000 microCCD. The testnet facilitator sponsors the fee.

```sh
node --env-file=.env.buyer src/customer-agent.mjs --mode x402 --verify-idempotency
node --env-file=.env.buyer src/customer-agent.mjs --mode badge-only --bundle data/report.json
```

The buyer accepts the sponsor pinned by `TRUSTED_FEE_PAYER` or `--trusted-fee-payer`. Without a pin it checks its configured facilitator's `/supported`. It rejects its own account and aliases. The first command prints `PAID_VERIFIED` only after independent testnet finalization and evidence verification. Check `evidence.verification_level` for the provenance result. Use `--anchors buyer-opening.json` or `BUYER_ANCHORS_FILE` with the buyer's independently retained hex values for `expectedDeviceId`, `expectedAttestationKeyId`, `expectedOpeningChallenge`, `expectedClientPubkey`, `expectedAgreementHash` and `expectedMeasurements`. The measurements object contains `ta_shdr_measurement`, `ta_runtime_measurement` and `tee_runtime_measurement`. The agreement hash covers the first 152 bytes of the signed PRC agreement. Badge-only verifies the supplied local evidence against the quoted receipt hash. With both the local bundle option and BUNDLE_FILE unset it reports `bundle_unavailable`. Both modes use the hosted registry.

To demonstrate refusal, restart the provider on the **same registered origin**, replacing the placeholder with a valid second testnet account, and rerun the buyer. The buyer prints `REFUSED_BEFORE_SIGNING` and exits nonzero before loading its wallet. Restart the provider without the flag to restore its registered quote.

```sh
node --env-file=.env src/report-server.mjs --tamper-payto "$SECOND_TESTNET_ADDRESS"
node --env-file=.env.buyer src/customer-agent.mjs --mode x402
```

`GET /health` reports configuration. `GET /v1/reports` lists public metadata. `GET /v1/reports/<leaseId>` quotes one report version.

The buyer saves its authorization and private recovery session in `DATA_DIR/customer/` before sending the signed transaction. Run the same command to recover, or pass `--receipt-hash <original-hash>` after a version change. The server requires `X-Purchase-Session` with `X-Purchase-Id`, `X-Purchase-Tx` or `?tx=` and serves the immutable purchase. Protect the buyer journal as a bearer credential. After verification, `DATA_DIR/customer/<finalized-tx>.json` contains the full bundle and payment receipt.

The provider stores reservations in `DATA_DIR/purchases.json`. Its short-lived kernel locks release on process exit. Definite facilitator refusals free the reservation. Unknown settlement outcomes retain the authorization and any candidate hash. Authenticated recovery checks the candidate or locates the finalized block that consumed the payer nonce. The buyer independently checks finalized history before replacing a disclosed authorization. Keep both ledgers on persistent local storage. [Payment and dispute recovery](../docs/CONCORDIUM_GO_LIVE_PLAN.md)

For a settled purchase created before memo commitments, the buyer recognizes its existing transaction summary and signs a one-use recovery challenge with the original payer account. The recovered report is saved as `DATA_DIR/customer/legacy-<tx>.json`. Its settlement status is `SETTLEMENT_UNVERIFIED` because the original transfer lacks a signed report commitment.

## Fresh operator registration and card pinning

Use a new operator account and origin. From `concordium/`, create a scratch card path and export it in both the server and owner shells. Generation and registry operations belong to a new deployment.

```sh
card_dir=$(mktemp -d)
export CARD_FILE="$card_dir/agent-card.json"
```

1. Copy `.env.example` to `.env`. Set `SERVER_URL` to the public HTTPS origin and configure a reverse proxy to the loopback report server. Set `ADDRESS` and `PAY_TO` to the provider's public testnet account. For a distinct payout wallet, complete the registry's owner-authorized `setAgentWallet` procedure before pinning the card.
2. Load the owner's signing key only in the registration process. Use `WALLET_EXPORT` pointing to a protected Browser Wallet export or inject `PRIVATE_KEY` through your secret manager. The single-signature CLI uses credential 0, key 0. The service and badge verifier need public settings only.
3. Build the initial card and mint on testnet contract `12802,0`. Record the finalized transaction link, `tokenId` and `tokenAddress`. Put the last two values in `TOKEN_ID` and `BADGE_TOKEN_ADDRESS` in the public configuration.

```sh
node src/wallet-tools.mjs parse-export /protected/provider.export
node --env-file=.env src/wallet-tools.mjs check
node --env-file=.env src/wallet-tools.mjs faucet
node --env-file=.env src/register-agent.mjs build-card
node --env-file=.env src/register-agent.mjs register
```

4. With `TOKEN_ID` set, rebuild the card to embed the minted badge. The server reads the canonical file verbatim on each card request. Start it behind the configured HTTPS origin, then pin and verify from the owner shell.

```sh
node --env-file=.env src/register-agent.mjs build-card
node --env-file=.env src/report-server.mjs
# In the owner shell, with the same absolute CARD_FILE
node --env-file=.env src/register-agent.mjs pin-card
node --env-file=.env src/register-agent.mjs verify
```

The registered badge must return `VALID`. For a second registration use a fresh card path and clear the prior token settings. If finalization or a registry read times out after submission, inspect the printed transaction link before attempting another mint. The CLI obtains the token ID from the finalized CIS-2 mint event and resolves the corresponding badge through MCP. [Hosted registry schema](https://agent-registry-mcp.concordium.com/openapi.json)

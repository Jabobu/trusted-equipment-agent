# Concordium execution reports

A customer buys the evidence for one equipment lease at a quoted receipt hash. The provider's CIS-8004 badge binds its operator, Agent Card and payment wallet. The report contains the opening platform attestation and the customer-co-signed Jetson receipt chain. The x402 transfer pays for the report. The V1 Aztec channel continues to handle equipment escrow and execution disputes.

## Run the checks

Use Node 22 or newer, Linux util-linux `flock`, and Python with the repository's pinned `ecdsa` and `cryptography` dependencies. From the repository root run these commands. Set `V1_PYTHON` to the path of the Python environment containing both packages when it is outside the default Python environment. The suite requires two-way interoperability.

```sh
npm --prefix concordium ci
npm --prefix concordium test
python3 -m py_compile concordium/py/v1_bundle.py
```

The end-to-end test starts loopback services, verifies a real SDK-generated sender signature, and exercises recovery, replay rejection and refusal. No funded account is needed.

## Prepare a report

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

## Register and host a testnet provider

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
# In the owner shell
node --env-file=.env src/register-agent.mjs pin-card
node --env-file=.env src/register-agent.mjs verify
```

The registered badge must return `VALID`. For a second registration use a fresh card path and clear the prior token settings. If finalization or a registry read times out after submission, inspect the printed transaction link before attempting another mint. The CLI obtains the token ID from the finalized CIS-2 mint event and resolves the corresponding badge through MCP. [Hosted registry schema](https://agent-registry-mcp.concordium.com/openapi.json)

## Buy, refuse and recover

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

## Paid robot sessions

Run the Worker from `concordium/worker` with the SQLite bindings and migrations in
`wrangler.jsonc`. Configure `PAY_TO`, `FEE_PAYER`, `BADGE_TOKEN_ADDRESS` and
the `RELAY_TOKEN` Worker secret. The dashboard is at `/`. The live booking
and rig status are available at `/v1/robots/cell-1/status`.

On the lab workstation, activate the Step 1 Python environment and export
`SERVER_URL` (the HTTPS Worker origin), `PAY_TO`, `FEE_PAYER`, and the same
`RELAY_TOKEN`. Run `python py/lab_relay.py` from `concordium/`. The relay uses
the Step 1 site configuration, Jetson SSH connection and headless controller.
The relay checks the testnet wallet proxy independently. Its mode-0600
`data/relay/cell-1/commands.sqlite` contains the lease signing key, confirmed
receipts, pending command and results awaiting delivery. On restart it checks
the job and receipt against the TA. A confirmed session can continue with its
original controller. An uncertain dispatch stays blocked for inspection. The
relay delivers the terminal receipt before replacing the controller. A fresh
ready heartbeat enables the next reservation.

In the buyer environment, set the registered Worker origin, badge and wallet
as for the report buyer. Run these commands from `concordium/` with Node 24.

```sh
npm run session -- status
npm run session -- rent --scope 3 --wait
npm run session -- move --session SESSION_ID --move B
npm run session -- close --session SESSION_ID
npm run session -- refuse-demo --tamper-payto OTHER_TESTNET_ADDRESS
```

The CLI writes the secret and signed authorization to a private file under
`DATA_DIR/sessions` before submitting payment. Resume an interrupted rent with
`npm run session -- rent --session SESSION_ID`. Supply `BUYER_ANCHORS_FILE` to
require a complete set of buyer anchors. The `--require-anchors` flag also
requires those pins. Move and close verdicts report either `buyer_anchored` or
`self_consistent_only`. An expired authorization that the buyer confirms unused
is journaled as `unused`.
The unpaid reservation lasts two minutes. A paid session requests close after
ten minutes waiting for buyer input. The relay must still confirm an idle TA.

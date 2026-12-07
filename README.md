# Trusted Equipment Leasing Agent

An autonomous buyer agent discovers a hardware-enforced robot cell (`cell-1`), verifies the operator's **Verified by Concordium** CIS-8004 badge via Concordium's hosted MCP, pays once via **sponsored Concordium x402** (`0.01 test CCD · network fee paid by sponsor`), gains exclusive access coordinated by a **Cloudflare Workers SQLite Durable Object**, executes **Move A** and **Move B** in **NVIDIA Isaac Sim 6.0** enforced by a real **NVIDIA Jetson Orin Nano OP-TEE Trusted Application**, watches live 1 fps progress in the browser, and verifies the resulting hardware-signed **`ReceiptV2`** + **`PlatformAttestationV1`** chain.

## Live Testnet Deployment & On-Chain Proof

- **Free inspection in 60 seconds.** Check the badge, payment and signed session without a wallet. [Judge instructions](docs/SUBMISSION.md#how-judges-can-verify-in-60-seconds-0-ccd-no-wallet-needed)
- **Demo Video (2m 49s, Agent-Driven Run):** https://www.youtube.com/watch?v=pL_Bt6ILj4Q
- **Recorded agent lease** · [Finalized 0.01 test CCD payment](https://ccdexplorer.io/testnet/transaction/212606fc96e9fad0fe8bacac082d247765c727e336cf312405ffdb656a97fcec) · [Public session JSON with opening attestation, both moves and terminal receipt](https://trusted-equipment-agent.jabobu.workers.dev/v1/robots/cell-1/sessions/5fc8f2c122521244aff97959908f585b396ce61e7c83340a3203455952a8cf44)
- **Live Dashboard:** https://trusted-equipment-agent.jabobu.workers.dev/
- **Pinned CIS-8004 Agent Card (`99c9f141...`):** https://trusted-equipment-agent.jabobu.workers.dev/.well-known/agent-card.json
- **Hosted Concordium Badge Check (`VALID`, token `#1655`):** https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9W8fzBUqMm3agL4cpQ
- **CIS-8004 Mint Tx (`12802,0`, token `#1655`):** https://ccdexplorer.io/testnet/transaction/b878776ea9953f734f4fbad7f19c8062342c486705e753576de579a3234cb07a
- **CIS-8004 Card Pin Tx (`setAgentURI`):** https://ccdexplorer.io/testnet/transaction/318da04834ab9ad74c89db7d0c58813267577213296e55c154fa7215f433fe1b
- **Live Paid Visual Robot Session Tx (Moves A + B + Close):** https://ccdexplorer.io/testnet/transaction/a058fbd187cf98bac81a1ca1f89d55411bb35eaae8059409fb3f8c9094effda7
- **Self-hosted rental sponsor** · [Finalized testnet payment](https://ccdexplorer.io/testnet/transaction/27f4fe34e26a2a9ef4111c162ee3f52ccd56cbd1b0a8439fdc025cc2a0b8f031) · [Move A, Move B and terminal receipt](https://trusted-equipment-agent.jabobu.workers.dev/v1/robots/cell-1/sessions/b0829493742a89351957edfa7df7616220daa107caeccddc2f784c345321d44e)
- **Live Paid Execution Report Tx:** https://ccdexplorer.io/testnet/transaction/5cfba96291fd45022956b3f9b34aeb70bec8c1467aa7b0e4a16bd0555d2563f1

```mermaid
flowchart LR
  Buyer["Buyer Agent CLI<br/>(badge check + x402 + verifier)"] -->|"1. Check badge #1655"| MCP["Concordium Agent Registry MCP<br/>(CIS-8004 12802,0)"]
  Buyer -->|"2. Reserve / Pay / Move A,B / Close"| Worker["Cloudflare Worker + RobotBookingDO<br/>(exclusive lock + live dashboard)"]
  Worker -->|"3. Verify & Settle over private Workers VPC (0 buyer gas)"| Sponsor["Self-hosted x402 Rental Sponsor<br/>(NUC Docker + outbound Cloudflare Tunnel)"]
  Sponsor -->|"Co-sign + submit V1 sponsored tx"| Chain["Concordium Testnet"]
  Relay["Outbound Lab Relay (NUC)<br/>(zero inbound ports + 1 fps XRes preview)"] -->|"4. Adaptive HTTPS poll + snapshots"| Worker
  Relay -->|"5. Verify finality"| Proxy["Concordium Testnet Wallet Proxy"]
  Relay -->|"6. Open lease + co-sign ReceiptV2"| Jetson["Jetson Orin Nano OP-TEE TA<br/>(877663a7-...)"]
  Jetson <-->|"7. Signed ROS 2 over Ethernet"| Isaac["Isaac Sim 6.0 + VisualGuard<br/>(Move A / Move B, 0 extra steps)"]
```

The registered operator endorses the hardware profile. The relay holds the ephemeral key that co-signs ROS moves and receipts. Receipt-based escrow and dispute resolution are production gates. [Architecture](docs/ARCHITECTURE.md) · [Go-live plan](docs/CONCORDIUM_GO_LIVE_PLAN.md)

## Clean-clone checks

Use Linux, Node 24 or newer, Git, util-linux `flock`, GnuPG and OpenSSL. Put Python 3.11+ on `PATH`. For both preview tests install Xvfb (`xvfb-run`), xauth, xprop, XRes, XComposite, GStreamer with X11 and JPEG plugins, and Pillow. From the repository root run

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-prc.txt Pillow
export V1_PYTHON="$VIRTUAL_ENV/bin/python"
npm --prefix concordium ci
npm --prefix concordium run build
npm --prefix concordium test
python -m pytest
python -B scripts/check_prc_manifest.py
python -B scripts/validate_surface.py
```

Inside `concordium/` use `npm test`. The Node suite starts local services and calls both Python receipt verifiers and relay tests. Root pytest runs the portable protocol, executor, image-staging, installer, logging and TA source tests. The scene suite has its own prerequisites. [PRC checks](runtime/prc/README.md)

## Directory map

| Path | Contents |
| --- | --- |
| [concordium/](concordium/README.md) | Buyer CLI, browser checkout, Worker, fee sponsor, report service and workstation relay |
| [protocol/](protocol/) | Signed PRC agreements and receipt and attestation formats |
| [runtime/](runtime/) | Lease Execution TA, host helpers, coordinator executor and controller verification |
| [integration/](integration/) and [docker/](docker/) | Public vectors, source pins, DDS examples and the Jetson PRC image recipe |
| [device-setup/](device-setup/README.md) | Blank-board preparation and physical commissioning prerequisites |
| [tests/](tests/), [scripts/](scripts/) and [lab/measurement/](lab/measurement/) | Host checks, validation entry points and optional event logging |

The equipment runtime derives from [Accountable Equipment Leasing](https://github.com/Jabobu/accountable-equipment-leasing). The equipment code uses the [BSD 2-Clause license](LICENSE). The separate [robot controller](https://github.com/Jabobu/protected-robot-controller-sim) uses the MIT license. Dependencies retain their own licenses.

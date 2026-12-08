# Trusted Equipment Leasing Agent

## Vision: Shared Manufacturing & On-Demand Physical Services

Industrial robotic cells, test benches, and specialized manufacturing equipment sit idle for large stretches of the day while other companies, workshops, and independent teams wait for capacity. Shared manufacturing turns that spare capacity into an open, on-demand network: a customer tells their AI agent what needs to be done, and the agent discovers an available machine, leases it, and completes the job.

The same foundation unlocks entirely new physical services. Specialized providers can publish equipment and turnkey capabilities—from precision fabrication cells to containerized robotic units dispatched on site to perform specialized work or assemble a small structure—and let buyers' agents discover, lease, and pay for them without custom bilateral contracts for every job.

Making autonomous equipment leasing practical requires **mutual accountability**:

- **For the equipment owner:** verified payment before execution, exclusive scheduling so two renters never collide, and hard limits on what a renter is allowed to run.
- **For the customer:** knowing who stands behind the service and receives payment, verifying before paying that the remote hardware and software match expectations, and receiving hardware-signed execution records establishing what the TA authorized and what the keyed controller reported (paired with workstation conformance checks in simulation).

## What This Demo Built

This repository demonstrates one working vertical slice of that vision on **Concordium testnet**. Starting from a funded testnet wallet and a saved hardware profile, an autonomous buyer agent discovers `cell-1`, verifies the operator's on-chain identity, challenges a real **NVIDIA Jetson Orin Nano** running an **OP-TEE Trusted Application**, pays `0.01` test CCD once with the network fee sponsored, executes **Move A** (red block) and **Move B** (blue block) in **NVIDIA Isaac Sim 6.0**, verifies Move A's hardware-signed receipt before ordering Move B under the same lease, and verifies the signed terminal close.

- **Watch the 2m 49s agent-driven run:** https://www.youtube.com/watch?v=pL_Bt6ILj4Q
- **Live dashboard & browser checkout:** https://trusted-equipment-agent.jabobu.workers.dev/
- **Inspect the recorded lease:** [Verification guide](docs/VERIFICATION.md)

## How the Pieces Work Together

The demo combines Concordium's identity, discovery, and payment primitives with hardware-enforced execution on the Jetson so neither party relies on blind trust:

1. **Operator identity & discovery (Concordium CIS-8004 + MCP):** The service publishes a hash-pinned A2A Agent Card (`/.well-known/agent-card.json`) linked to active **Verified by Concordium** badge `#1655` on testnet registry `12802,0`. Before signing anything, the buyer agent queries Concordium's hosted Agent Registry MCP to confirm badge validity, exact Agent Card SHA-256, service origin, and authorized payout wallet—refusing tampered quotes before loading its wallet (`REFUSED_BEFORE_SIGNING`).
2. **Pre-payment hardware & software check (Jetson OP-TEE TA):** After reserving an exclusive hold, the buyer sends a fresh 32-byte challenge. The Jetson Orin Nano OP-TEE Trusted Application (`877663a7-e7d8-4e3d-82f9-0c1b078f3075`) returns a P-256 signed `PlatformAttestationV1` binding that challenge, its device and key identities, its measured software (`ta_shdr`, `ta_runtime`, `tee_runtime`), and the receipt public key for the session. The buyer checks this response against the operator-endorsed profile or its own independently obtained profile (`--hardware-profile`).
3. **Sponsored payment with lease commitment (Concordium x402):** One Concordium V1 sponsored `TransferWithMemo` pays `0.01` test CCD to the registered operator while a self-hosted sponsor covers the network fee over a private Cloudflare Workers VPC link. The CLI's `v: 2` `x402:` memo binds the job ID, authorized move scope (`scope_mask`), opening challenge, attestation hash, hardware profile hash, and payment terms on-chain. Browser checkout binds the same quote through its `x402r:` sponsor receipt and immutable quote URL.
4. **Exclusive scheduling & outbound lab isolation (Cloudflare Durable Object + Relay):** One SQLite Durable Object (`RobotBookingDO`) per cell enforces `AVAILABLE → RESERVED → IN_USE → CLOSING → AVAILABLE` and rejects concurrent renters with `409 Conflict`. The lab's outbound relay on the NUC runs with zero inbound ports and independently verifies payment finality via Concordium's wallet proxy before dispatching motion.
5. **Hardware-enforced execution & receipt chain (OP-TEE TA + Isaac Sim):** The Jetson TA enforces the signed PRC scope agreement, signs ROS 2 commands sent over Ethernet to the Isaac Sim 6.0 controller, authenticates signed controller reports, and signs chained `ReceiptV2` proofs from opening (`Receipt 0`) through each move (`Receipt 1`, `Receipt 2`) to the TA-signed terminal close (`Receipt 3`). Together, the Concordium identity, on-chain payment commitment, and signed receipt chain create a tamper-evident audit trail from an accountable operator to signed execution outputs.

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

**Testnet trust boundaries:** On testnet, the registered operator endorses the cell's hardware profile (production adds OEM or independent auditor enrollment), the lab relay holds the ephemeral key that co-signs ROS moves and receipts 0–2, the development Jetson uses unfused development keys with REE-FS storage, and payment settles upfront rather than through receipt-based escrow. See [Architecture](docs/ARCHITECTURE.md) and [Go-live plan](docs/CONCORDIUM_GO_LIVE_PLAN.md).

## Live Dashboard & Recorded Proof

The [live dashboard](https://trusted-equipment-agent.jabobu.workers.dev/) displays real-time booking state and rig health, a 1 fps XRes/XComposite live preview during motion followed by an authoritative post-move `Checked frame`, an expandable view of the pinned `cell-1` hardware profile, browser wallet checkout, copyable agent prompts, and recent completed sessions.

### Reference recorded lease (2m 49s video)

- **Badge & Agent Card:** [Hosted Concordium badge check (`VALID`, `#1655`)](https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9W8fzBUqMm3agL4cpQ) · [Pinned Agent Card](https://trusted-equipment-agent.jabobu.workers.dev/.well-known/agent-card.json)
- **Registry transactions:** [CIS-8004 mint (`12802,0`, `#1655`)](https://ccdexplorer.io/testnet/transaction/b878776ea9953f734f4fbad7f19c8062342c486705e753576de579a3234cb07a) · [Agent Card pin (`setAgentURI`)](https://ccdexplorer.io/testnet/transaction/318da04834ab9ad74c89db7d0c58813267577213296e55c154fa7215f433fe1b)
- **Filmed agent lease:** [Finalized 0.01 test CCD payment](https://ccdexplorer.io/testnet/transaction/212606fc96e9fad0fe8bacac082d247765c727e336cf312405ffdb656a97fcec) · [Public session JSON (opening attestation, Moves A & B, terminal receipt)](https://trusted-equipment-agent.jabobu.workers.dev/v1/robots/cell-1/sessions/5fc8f2c122521244aff97959908f585b396ce61e7c83340a3203455952a8cf44)

### Ways to inspect or run a lease

- **Inspect the recorded lease (read-only):** Walk through the four accountability checks—or run the read-only local cryptographic verifier—in [docs/VERIFICATION.md](docs/VERIFICATION.md).
- **Rent in browser:** Open the [live dashboard](https://trusted-equipment-agent.jabobu.workers.dev/) when `cell-1` is **AVAILABLE · Online**, connect Concordium Wallet for Web on testnet, choose **Moves A + B**, and approve `0.01` test CCD (network fee sponsored).
- **Rent with an autonomous agent:** Copy the rental prompt from the dashboard and follow the [public buyer guide](https://trusted-equipment-agent.jabobu.workers.dev/agent-guide.md) with a funded testnet wallet and saved `cell-1` hardware profile.

Additional earlier testnet transactions and the separately supported execution-report purchase flow are documented in [concordium/README.md](concordium/README.md).

## Clean-Clone Checks

Use Linux, Node 24 or newer, Git, util-linux `flock`, GnuPG and OpenSSL. Put Python 3.11+ on `PATH`. For both preview tests install Xvfb (`xvfb-run`), xauth, xprop, XRes, XComposite, GStreamer with X11 and JPEG plugins, and Pillow. From the repository root run:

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

## Directory Map

| Path | Contents |
| --- | --- |
| [concordium/](concordium/README.md) | Buyer CLI, session verifier, browser checkout, Worker, fee sponsor, report service and workstation relay |
| [docs/](docs/VERIFICATION.md) | Recorded lease verification guide, [architecture](docs/ARCHITECTURE.md), and [go-live plan](docs/CONCORDIUM_GO_LIVE_PLAN.md) |
| [protocol/](protocol/) | Signed PRC agreements and receipt and attestation formats |
| [runtime/](runtime/) | Lease Execution TA, host helpers, coordinator executor and controller verification |
| [integration/](integration/) and [docker/](docker/) | Public vectors, source pins, DDS examples and the Jetson PRC image recipe |
| [device-setup/](device-setup/README.md) | Blank-board preparation and physical commissioning prerequisites |
| [tests/](tests/), [scripts/](scripts/) and [lab/measurement/](lab/measurement/) | Host checks, validation entry points and optional event logging |

The equipment runtime derives from [Accountable Equipment Leasing](https://github.com/Jabobu/accountable-equipment-leasing). The equipment code uses the [BSD 2-Clause license](LICENSE). The separate [robot controller](https://github.com/Jabobu/protected-robot-controller-sim) uses the MIT license. Dependencies retain their own licenses.

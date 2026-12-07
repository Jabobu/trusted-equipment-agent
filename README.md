# Trusted Equipment Leasing Agent (Concordium Trusted Agents)

> **Concordium Trusted Agents Hackathon Submission** — Built on top of the [Accountable Equipment Leasing V1](https://github.com/Jabobu/accountable-equipment-leasing) Jetson OP-TEE + Isaac Sim architecture (all V1 paths `aztec/`, `runtime/`, `protocol/`, `lab/`, `tests/` are preserved untouched; all Concordium additions live under [`concordium/`](concordium/) and [`docs/CONCORDIUM_GO_LIVE_PLAN.md`](docs/CONCORDIUM_GO_LIVE_PLAN.md)).

An autonomous buyer agent discovers a hardware-enforced robot cell (`cell-1`), verifies the operator's **Verified by Concordium** CIS-8004 badge via Concordium's hosted MCP, pays once via **sponsored Concordium x402** (`0.01 test CCD · network fee paid by sponsor`), gains exclusive access coordinated by a **Cloudflare Workers SQLite Durable Object**, executes **Move A** and **Move B** in **NVIDIA Isaac Sim 6.0** enforced by a real **NVIDIA Jetson Orin Nano OP-TEE Trusted Application**, watches live 1 fps progress in the browser, and verifies the resulting hardware-signed **`ReceiptV2`** + **`PlatformAttestationV1`** chain.

### Live Testnet Deployment & On-Chain Proof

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

- **Quickstart & Full Documentation:** [`docs/SUBMISSION.md`](docs/SUBMISSION.md) · [`concordium/README.md`](concordium/README.md) · [`concordium/SESSION_SPEC.md`](concordium/SESSION_SPEC.md) · [`concordium/DEMO_SCRIPT.md`](concordium/DEMO_SCRIPT.md) · [`docs/CONCORDIUM_GO_LIVE_PLAN.md`](docs/CONCORDIUM_GO_LIVE_PLAN.md)
- **Run the Concordium checks** with Node 24 and the [Python test dependencies](concordium/README.md#run-the-checks). The suite uses test wallets and local payment fixtures.
  ```sh
  npm --prefix concordium ci
  npm --prefix concordium test
  ```

---

## Upstream V1 Architecture: Accountable Equipment Leasing

An architecture for leasing a piece of equipment so that both sides can check what happened. An equipment owner (the **provider**) rents a verified unit to a **customer** for one job. The customer can be a person or a software agent acting within a budget. The customer pays only for work they have checked and accepted. The provider is paid for every operation the customer accepted, even if the customer later disappears. Neither side has to trust the other's word. Secure hardware on the equipment and a private blockchain payment channel enforce it.

The architecture is not tied to one kind of equipment. A robot cell, a machine tool or a test bench fits the same roles: the provider compiles an approved **equipment profile** declaring the controller, signing keys, allowed operations and evidence rules; each lease selects a subset of those operations via a scope mask, and the TA enforces that scope before signing any command. Adding or changing an operation in V1 requires an approved equipment profile update and fresh admission.

This repository is **V1**, an implementation of the architecture for one unit and one lease at a time. It covers the full path from opening a lease to final payout and returning the equipment to use. We tested it on a robot cell with one simulated robotic arm, using the [protected robot controller simulation](https://github.com/Jabobu/protected-robot-controller-sim) as the equipment's controller (see [Tested instance](#tested-instance)).

## How it works

Four things make the lease trustworthy:

- **Certified admission.** Before any lease, an admission authority certifies the unit: its device identity, its equipment profile and the measurements of its secure software. The unit then registers on the ledger with a zero-knowledge proof, so the ledger learns that the unit is certified but not its hardware identity. Before paying, the customer checks a fresh attestation from the unit against that registration. The customer therefore knows which machine and which software will run its job.
- **A trusted application on the equipment.** In V1 the equipment's computer is an NVIDIA Jetson board. Its OP-TEE secure environment runs a small program, the *Lease Execution TA*, alongside an *attestation PTA* built into the OP-TEE core itself. The attestation PTA measures the TA and OP-TEE and signs fresh evidence of them for registration and for every lease opening; this is why the unit needs a custom OP-TEE core. The TA holds the cell's keys and the state of the current lease. It enforces the agreed scope, signs every command sent to the equipment's controller, checks every signed report that comes back, and signs a numbered **receipt** for each completed operation. Ordinary software on the cell, including the provider's own programs, cannot forge these signatures or rewind the receipt count (see the limitations below for what a provider with full control of the board could do).
- **Customer-side checking.** The equipment's controller signs a report of what it actually did. The customer's own software verifies that report against what was authorized. Only then does the customer **co-sign** the receipt. A receipt signed by both sides is proof that the operation happened and was accepted.
- **A private payment channel.** Payment runs through a channel contract on [Aztec](https://aztec.network), a blockchain network with private transactions. The customer locks the payment in escrow before work starts. At the end, either side closes the channel with the latest receipt both have signed. The contract pays the provider for the accepted operations and refunds the rest. If the two disagree, the receipt with the higher number wins. There is no blockchain transaction per operation: receipts stay off-chain until the lease is settled.

A registry contract on the same network lists the certified units and shows whether each is free or leased. When a lease ends, the unit is released and becomes available again. Availability is kept separate from payment, so the unit can be leased again while the previous payment can still be challenged.

The figures below show the tested instance, a robot cell.

### Who runs what

```mermaid
flowchart LR
  subgraph CUST["Customer's computer"]
    CR["Customer runtime<br/>keys, payment, checks evidence,<br/>co-signs receipts"]
  end
  subgraph CELL["Robot cell (Jetson)"]
    PM["Provider manager<br/>admission, lease journal,<br/>settlement, HTTPS API"]
    CO["Coordinator<br/>lease sessions, receipt store"]
    TA["Lease Execution TA<br/>(secure world)<br/>signs commands and receipts"]
    PM <-->|"local control socket"| CO
    CO <--> TA
  end
  subgraph CHAIN["Aztec network"]
    REG["Device registry<br/>certified cell, free or leased"]
    CH["Payment channel<br/>escrow, close, dispute, payout"]
  end
  subgraph ROBOT["Robot"]
    RC["Protected robot controller<br/>signs a report of each motion<br/>(simulated in V1)"]
  end
  CR -->|"signed setup messages (HTTPS)"| PM
  CR <-->|"work requests, evidence, receipts (TLS)"| CO
  CO <-->|"signed command and signed report (ROS 2 over Ethernet)"| RC
  CR <-->|"fund, check, close"| CH
  PM <-->|"open, close, release"| CH
  PM -->|"register the cell, read its status"| REG
  CH -.->|"opening marks the cell leased, release frees it"| REG
```

### A lease from start to finish

```mermaid
sequenceDiagram
  autonumber
  participant C as Customer runtime
  participant P as Provider (manager and coordinator)
  participant T as Lease Execution TA
  participant R as Robot controller
  participant N as Aztec network
  C->>P: Signed opening request
  P->>C: Opening package, proving the cell's identity
  C->>N: Lock the payment in escrow
  C->>P: Begin the job (authenticated session)
  P->>T: Begin
  T-->>P: Receipt 0
  P->>C: Receipt 0, which the customer checks and co-signs
  P->>N: Open the channel and mark the cell as leased
  loop Each operation
    C->>P: Request the next authorized operation
    P->>T: Authorize
    T-->>P: Signed command
    P->>R: Signed command
    R-->>P: Signed report of the motion
    P->>T: Verify the report
    T-->>P: Receipt n
    P->>C: Receipt n, with the signed report
    C->>C: Check the report independently
    C->>P: Co-signed receipt n (or refuse)
  end
  C->>N: Close the channel with the last co-signed receipt (either side may)
  Note over N: Challenge window: a higher co-signed receipt wins a dispute
  N-->>C: Refund of the unused escrow
  N-->>P: Payment for the accepted operations
  P->>N: Release the cell, so it is free again
```

If something goes wrong, the protocol stops rather than guessing. A lost response, a report that doesn't match the authorized motion, or a crash of the provider's software all lead to the same rule: an uncertain command is never sent twice. The lease is closed at the last receipt both sides accepted. The provider's software keeps a journal of every step, so after a crash it resumes or stops at a clearly recorded point.

## Tested instance

The architecture defines roles; V1 fills each role with one concrete choice:

| Role | What V1 uses |
| --- | --- |
| Admission authority | An offline certificate ceremony with a lab authority key |
| Protected execution | The Lease Execution TA and the attestation PTA in OP-TEE (Arm TrustZone) on an NVIDIA Jetson Orin Nano |
| Provider runtime | The provider manager with its HTTPS API, the coordinator and the proving actors, with a SQLite store, all on the Jetson |
| Customer runtime | The customer runtime with its own store, driven by a script |
| Equipment controller | The [protected robot controller](https://github.com/Jabobu/protected-robot-controller-sim), over ROS 2 and direct Ethernet |
| Equipment | One simulated robotic arm in NVIDIA Isaac Sim 6.0 |
| Ledger and proofs | A local Aztec 6.0.0 network, with Noir circuits for registration, opening, settlement and release |

Another instance would change the right-hand column: a different secure environment, a CNC or PLC controller, a physical machine. The roles and their guarantees stay the same.

## What is in this repository

| Folder | Contents |
| --- | --- |
| [`aztec/`](aztec) | Payment channel and device registry contracts, zero-knowledge circuits (Noir), and the scripts that build proofs and send transactions |
| [`runtime/cell/`](runtime/cell) | Everything that runs on the cell: the Lease Execution TA and its host helpers (`tee/`), the coordinator, the provider manager and API (`provider/`), and the installer |
| [`runtime/client/`](runtime/client) | The customer runtime |
| [`runtime/prc/`](runtime/prc) | The bridge to the protected robot controller |
| [`protocol/`](protocol) | Message formats, receipts, opening and authorization rules, shared by both sides |
| [`lab/lease_acceptance/`](lab/lease_acceptance) | The acceptance harness. It sets up test leases, injects faults (crashes, lost responses, bad evidence) and checks the outcomes. It never makes a protocol decision for either side |
| [`device-setup/`](device-setup) | First-time setup of a Jetson cell: firmware, secure environment, keys and registration |
| [`docs/`](docs) | Architecture, installation, testing and operation |


## V1 release identity

| Field | Value |
| --- | --- |
| Release directory | `release-57007e1f7538df5a5701111f665f0ace7f177f64ae7d93728e4c2637282b4588` |
| `source_manifest_sha256` | `ff6456a827f611ed6360883886373ff23ca6039a0e629c828f330ced20fe6d82` |
| `dependency_manifest_sha256` | `7d1cadbe4b0e7c8be177270d292d031ca9830f1312eba1219f67cacd6bc584a9` |

The release suffix is SHA-256 over the two lowercase hex manifest digests concatenated in that order. The source package, ARM64 dependency inventory and their verification commands are described in the [reproduction guide](docs/REPRODUCE.md) and [installation guide](docs/INSTALL.md).

## Requirements

**To build and run the tests (no hardware):** Linux on x86-64 or ARM64, CPython 3.11 or newer (tested: 3.14) as `python3`, Node.js 24.15.0 with Yarn 1.22.22, the Noir 1.0.0-rc.3 toolchain, Aztec 6.0.0 (including its Docker image and the Barretenberg prover), and Docker. Exact versions and checksums are in [`aztec/native-toolchain.json`](aztec/native-toolchain.json) and the lock files.

**To run real leases:**
- a Jetson Orin Nano developer kit that has completed first-time setup ([`device-setup/`](device-setup));
- a workstation with NVIDIA Isaac Sim 6.0.0 and ROS 2 Jazzy for the robot controller;
- a direct Ethernet link between the two;
- an Aztec network for the contracts.

## Getting started

### Clean-machine verification

1. Start from the frozen source in a clean checkout at a new path, with fresh results, wallet and dependency directories and a private Step 3 site. Use an independent home directory without lab mounts or prior caches. Acquire the pinned public inputs, including both CRS sets before compiling. Rebuild the circuits, contract bytecode and ABIs, VKs and applicable unsigned TA inputs and compare their identities with the reviewed build. TA signatures can vary across builds. [Public acquisition and neutral rebuild](docs/REPRODUCE.md)
2. Configure `candidate.frozen_receipt` with the reviewed receipt for this tree and fill in the locked suite environment, including `TA_DEV_KIT_DIR` and `OPENSSL_INCLUDE_DIR` for TA host checks. Prepare a disposable real-proof chain using the startup and proof-check commands in the [local chain procedure](docs/REPRODUCE.md#4-disposable-local-aztec-network-aztec_chain-no-hardware). Set `suites.env.AZTEC_NODE_URL`, `suites.env.NATIVE_NOIR_EXECUTE` and `suites.env.NATIVE_PXE_THREADS` for that disposable chain, and set `suites.env.AZTEC_CHAIN_GENERATION_ID` to a fresh identifier for this chain instance. The chain run records it, and the Step 3 export requires the chain record's `generation_id` to match. Keep the disposable endpoint distinct from any persistent site endpoint.
3. Run the host and chain suites once from the clean checkout to record their results. The chain approval is tailored to the clean-machine suites and needs no Jetson access.

   ```sh
   SITE=/absolute/step3-site.json
   python3 -m lab.lease_acceptance --site "$SITE" suites-env setup
   python3 -m lab.lease_acceptance --site "$SITE" run original_suites_host
   python3 -m lab.lease_acceptance --site "$SITE" approve original_suites_chain --reviewer NAME
   python3 -m lab.lease_acceptance --site "$SITE" run original_suites_chain --live
   ```

4. Check the run indexes for expected and passed rows including `aztec_chain`. Stop the disposable chain. Retain the candidate tree and payload/recipe identities, parity checks, group/run IDs and chain identity in the Step 3 receipt for later evidence import. Run the controller suite with the device acceptance campaign. [Step 3 receipt and evidence commands](lab/lease_acceptance/README.md)

### Install a cell and run leases

Initialize fresh owner-only role roots from the clean checkout on their respective hosts:

```sh
umask 077
# Workstation
python3 -m lab.lease_acceptance init --role workstation --root /absolute/secure-leasing-workstation
# Jetson
python3 -m lab.lease_acceptance init --role cell --root /absolute/secure-leasing-cell
```

Keep the private site under the workstation's `config/`, derive the cell projection from it, and put backups in separate sibling directories. Follow the installation guide to build and audit the release, register the commissioned cell, and verify readiness before opening intake. Then use the acceptance harness for normal leases and fault cases. [Site template](lab/config/lease_acceptance/site.example.json) · [Installation](docs/INSTALL.md) · [Acceptance campaign](docs/TESTING.md)

## Security model and limitations

V1 is a research prototype. It is not production-ready. What it guarantees, and what it relies on, is set out in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

**Choices made to keep development simple.** A production deployment would change each of these.

| V1 choice | Why | What production needs |
| --- | --- | --- |
| The TA is signed with OP-TEE's public development key | No keys are burned into the development board | Secure boot with the board's keys fused, and OP-TEE built with an offline TA-signing key, so only the owner's TA can run and read the TA's stored keys |
| The TA's encrypted storage lives on the normal disk, without hardware rollback protection | The development board has no storage that provides it | Rollback-protected storage (for example an eMMC RPMB partition), so the TA's state cannot be wound back to an older copy |
| A lab admission authority signs the certificates | One test unit | A manufacturer, integrator or certification body |
| Short challenge window and idle grace, on a local chain | Fast test runs | Values chosen for the real network and for how quickly each party can respond |
| Tokens are accepted by their contract code | Test tokens are deployed per run | Accepting only known token issuers |

With the first two choices, someone with full control of the board could copy the TA's keys or wind its state back. V1 therefore trusts the provider's host: the customer's escrow stays safe, because payment needs the customer's co-signature, but the TA's control over what the equipment executes does not hold against the provider. The Jetson Orin Nano itself has no eMMC storage, so rollback protection needs different hardware, and enabling secure boot means permanently fusing keys.

**Assumptions of the design.**

- The equipment's controller is trusted to report what the equipment did. A production unit would need the same protections on the controller side: tamper-resistant hardware and secure boot. V1 does not test this.
- The provider's host can stop or delay a lease, but it cannot change what is payable.
- V1 builds only what leasing needs: for example, the registry has no way to retire a unit that is out of service.

## Documentation

- [Architecture, protocol and threat model](docs/ARCHITECTURE.md)
- [Install and operate a cell](docs/INSTALL.md)
- [Reproduce the results](docs/REPRODUCE.md)
- [Testing](docs/TESTING.md)
- [Backup and restore](docs/BACKUP.md)
- [Network setup](docs/NETWORK.md)
- [Detailed specifications](docs/specs/)

## License

BSD-2-Clause; see [LICENSE](LICENSE). Dependencies keep their own licenses. The robot controller project is MIT-licensed.

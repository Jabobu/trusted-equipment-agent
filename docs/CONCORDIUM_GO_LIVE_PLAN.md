# Path to Production: Trusted Equipment Leasing Agent

## The Vision

Robotic cells and specialized equipment sit idle much of the time, while other companies, labs, and independent teams need access to them. Our goal is to make shared robotics and on-demand physical services easy to discover, lease, and control through autonomous agents—with clear operator identity, simple stablecoin or CCD payments on Concordium, and hardware-backed proof of what ran.

## Three-Step Product Rollout

Rather than trying to launch an open factory marketplace on day one, we build up through three practical service tiers. Each step is monetized on Concordium—buyers pay in CCD or an active, redeemable regulated stablecoin, with network fees sponsored so buyers never handle gas (and standard invoicing available for human teams):

### 1. Simulation Space (`SIM`)
Customers rent hosted simulation environments—and can commission custom digital twins for different robots, machinery, or use cases—to test their solutions (VLAs, LLM-generated trajectories, classical motion planners, or custom control policies) over one consistent lease-and-control interface.

- **How it earns revenue:** Pay-per-run or pay-per-batch simulation access, plus custom digital-twin setup for specialized environments.
- **Role of Concordium:** Verified operator identity (CIS-8004 badge and pinned Agent Card), fee-sponsored payments, and on-chain timestamps anchoring execution summaries so results can be shared and audited across teams. *(Simulation-only runs are operator-signed rather than hardware-attested.)*

### 2. Hardware-in-the-Loop (`HIL` — building on today's testnet demo)
Customers run the same leasing flow through our real **Jetson Trusted Execution Environment (TEE)** hardware connected to simulated environments. This lets teams test end-to-end hardware attestation, policy enforcement, and signed execution receipts before touching physical machinery.

- **Key product upgrades from the demo:** Move beyond the demo's two fixed moves by adding modular support for new robots and environments, letting buyers submit dynamic trajectories checked inside the enclave with forward-kinematics and workspace boundary checks before any command is signed.
- **How it earns revenue:** Metered hardware-in-the-loop runs and evaluation batches—where even a failed run that catches a bug in a buyer's algorithm is a valuable, billable deliverable.

### 3. Real Physical Robotic Cell (`REAL` — starting as our own OEM)
We build, enroll, and operate a first real physical robotic cell—equipped with full local safety controls and calibrated sensors, paired with its digital twin—and open it for live leasing.

- **Why start as our own OEM:** Operating Cell #1 ourselves lets us prove the real hardware, commissioning flow, and unit economics first, while clearly disclosing that we own and operate it.
- **How it scales:** Once the physical cell works reliably, we have multiple ways to grow—adding more specialized cells ourselves, selling turnkey pre-enrolled cells to customers, or onboarding outside labs, workshops, factory cells, and future specialized physical service providers (such as containerized or mobile robotic units) onto the same Concordium registry and payment rails.

## What It Takes to Go from Testnet to Mainnet

Today's testnet demo proves the core loop end to end—verified badge `#1655`, pre-payment Jetson attestation, fee-sponsored x402 payment with a lease commitment, exclusive booking, two moves in Isaac Sim, and a hardware-signed receipt chain ([demo video](https://www.youtube.com/watch?v=pL_Bt6ILj4Q) · [verification guide](VERIFICATION.md)). Across that rollout, going live on Concordium mainnet requires six concrete steps:

1. **Production hardware security:** Move from the development Jetson Orin Nano (unfused keys, normal-world storage) to a production Jetson module with Secure Boot and hardware rollback-resistant storage (such as Jetson AGX Orin with eMMC RPMB) so receipt keys and lease counters cannot be rolled back.
2. **Mainnet identity & enrollment:** Complete Concordium business verification (KYB) with an approved identity provider, mint and pin our mainnet CIS-8004 badge and Agent Card, and enroll each cell under a protected OEM signing root (adding independent auditor witnessing as outside operators join).
3. **Mainnet settlement & on-chain anchors:** Move from test CCD to mainnet CCD or an active, redeemable regulated stablecoin, with network fees sponsored for buyers. Add post-close on-chain anchors so closing records can be checked against the mainnet ledger.
4. **Local physical safety:** On real hardware, enforce physical safety strictly locally with independent emergency stops, safety interlocks, and hardware-enforced motion limits that never depend on cloud connectivity.
5. **Buyer key control & real-world evidence:** Move per-move authorization keys from our relay into buyer custody so an operator cannot authorize moves alone, and include tested software digests plus calibrated sensor metadata in execution records.
6. **Refunds & escrow:** Start with a clear refund/redelivery policy while we operate our own cells (completed tests that expose a buyer bug are billable; hardware aborts or non-delivery are refunded or re-run), then add receipt-backed escrow and dispute resolution before onboarding third-party operators and higher-value leases.

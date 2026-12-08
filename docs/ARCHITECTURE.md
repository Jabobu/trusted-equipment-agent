# How a rental is authorized and verified

The Concordium transfer pays for exclusive time on one simulated robot arm. One SQLite Durable Object per robot owns the booking. The physical trust boundary consists of a Jetson Orin Nano running OP-TEE, a separately commissioned controller identity, and a workstation running the pinned Isaac Sim scene. [Recorded rental and verification inputs](VERIFICATION.md)

| Stage | Decision and evidence |
| --- | --- |
| Discover | The buyer checks badge #1655, the exact Agent Card bytes, the service origin and payout wallet against Concordium’s hosted registry. The badge identifies the operator. The operator endorses the hardware profile, and a buyer may supply an independently obtained profile. |
| Reserve | The Durable Object grants a single unpaid hold. The buyer chooses a fresh challenge. The relay obtains a signed `PlatformAttestationV1` from the idle Jetson. The buyer verifies the challenge, measurements and receipt key before signing. |
| Pay | One sponsored transfer pays 0.01 test CCD to the operator. The CLI’s v2 memo commitment binds the job, scope, opening evidence, profile and payment terms. The browser binds the same quote through its sponsor receipt. The Worker reaches the fee-paying sponsor through its private VPC binding. The relay checks finalized transaction details through the wallet proxy before dispatch. |
| Execute | The relay holds the ephemeral key that signs lease intents and co-signs receipts. The TA checks the signed scope, issues a signed ROS command and authenticates the controller’s signed report. The workstation checks the scene evidence. The buyer verifies the receipt against the key attested before payment. |
| Close | The terminal receipt binds the preceding sequence. The booking returns to `AVAILABLE` after the relay confirms the TA is idle. The relay’s private journal supports recovery after an interrupted dispatch. |

The tracked visual server runs Move A and optionally Move B in Isaac Sim 6.0. Checked frames accompany the verified move results. A separate X11 capture shows progress without advancing simulation. The archived execution report service has its own facilitator and sells access to a specific receipt hash. [Session protocol](../concordium/SESSION_SPEC.md) · [Report protocol](../concordium/SPEC.md)

## Lease Execution TA identity

The historical “Manufacturing TA” and the Lease Execution TA have the same admitted caller UUID, `877663a7-e7d8-4e3d-82f9-0c1b078f3075`. The source name is `lease_execution_ta`. The binary uses its UUID as its filename. The signed image, measurements, persistent objects and wire domains determine continuity. A rebuilt image requires measurement and admission against the site policy. [Source pins and naming record](../integration/prc/dependencies.json) · [TA commands and profiles](../runtime/cell/tee/README.md)

## What the evidence establishes

With the tracked public inputs, a reviewer can verify the archived signatures and chain offline. With a downloaded session, the opening challenge, buyer-held profile and terminal hash bind the recorded rental to its receipt key. Current badge status and transaction finality require registry and ledger access. The board’s development signing key and REE-backed storage limit protection against a privileged operator and rollback. Moving to mainnet adds production hardware security (Secure Boot and rollback-resistant storage), mainnet KYB and OEM enrollment, fee-sponsored CCD or active regulated stablecoin settlement with post-close anchors, buyer custody of move-signing keys, and receipt-backed escrow as outside operators join. [Go-live plan](CONCORDIUM_GO_LIVE_PLAN.md)

Physical dispatch requires a commissioned board, a signed TA, controller keys, a pinned scene, Isaac and ROS. The public source manifest describes the approved inputs. A private deployment manifest records the installed identities. The remote release and the workstation checkout have separate lifecycles. [Board prerequisites](../device-setup/README.md) · [Site configuration example](../concordium/systemd/site.example.json)

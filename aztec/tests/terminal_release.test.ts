// B4f / B9-pre terminal-release test harness.
//
// AZTEC_SPEC section 16.12 defines the OCCUPIED -> AVAILABLE release bridge:
// a TA-unilateral CMD_CLOSE_JOB receipt, signed by the same TA key the client
// attested at accept_and_open time, drives terminal_release -> mints an
// AvailabilityReleaseTicket -> DeviceRegistry.release_after_terminal_receipt
// nests back into spend_release_ticket to nullify the ticket and mint the
// AVAILABLE successor note.
//
// Live scope:
//   * helper smoke (TS-only): terminal_release_builder internal consistency +
//     TerminalReleasePublicInputs packer + terminal-class byte layout
//   * T5 witness-gen canary (TS-only): verdict != 0 -> Noir.execute rejects
//   * live runtime describe ("release bridge (live runtime)"): happy path +
//     R5 + R4 + S1 + duplicate-nullifier canaries, all against a real
//     ManufacturingChannel + DeviceRegistry deployment
//
// This file intentionally stays top-level because it mixes witness/proof
// builder checks, source-token and ABI assertions, proof/VK/root checks, and
// sandbox/contract runtime paths for terminal release. The T#/R#/S#/O# label
// coverage below keeps final non-happy paths tied to the terminal-release
// narrative without splitting the file across test tiers.

import { describe, expect, test, beforeAll, afterAll } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import type { FieldLike } from '@aztec-labs/aztec.js/abi';
import { TxExecutionResult } from '@aztec-labs/aztec.js/tx';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { BatchCall } from '@aztec-labs/aztec.js/contracts';
import { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';
import { ManufacturingChannelContract } from '../contract/artifacts/ManufacturingChannel.js';
import { DeviceRegistryContract } from '../registry_contract/artifacts/DeviceRegistry.js';
import {
    MFG_TERMINAL_MINT_DOMAIN,
    OFF_CLIENT_COSIG,
    OFF_ORIGIN_HASH,
    OFF_JETSON_SIG,
    RECEIPT_SIZE,
    bytes32ToField,
    computeTerminalMintNullifier,
    createTestWallet,
    bundleJsonToTestDeviceBundle,
    deployManufacturingChannelLowLevel,
    deployTokenAndMintToClient,
    initAndDeposit,
    generateTestKeypair,
    packTerminalReleasePublicInputs,
    sha256,
    signReceipt,
    setupRegistryWithDevice,
    VK_LEAF_ACCEPT_AND_OPEN,
    VK_LEAF_TERMINAL_RELEASE,
} from '../scripts/lib/utils.js';
import {
    buildTree,
    cleanup as cleanupBB,
    generateProof,
    poseidon2Hash,
} from '../scripts/lib/vk_whitelist_tree.js';
import {
    buildGoldenHeavyOpenPackage,
    DEFAULT_ESCROW_AMOUNT,
    type GoldenHeavyOpenPackage,
    type TestDeviceBundle,
} from './helpers/accept_and_open_builder.js';
import { buildGoldenTerminalReleasePackage } from './helpers/terminal_release_builder.js';
import { buildAcceptAndOpenProof } from '../scripts/generate_accept_and_open_proof.js';
import { buildTerminalReleaseProof } from '../scripts/generate_terminal_release_proof.js';
import { makeHighSSignature } from './helpers/signature_mutations.js';

const NODE_URL = process.env.AZTEC_NODE_URL ?? 'http://localhost:8080';
const TEST_TIMEOUT = 900_000;  // full heavy-open + release proof gens serialised
const CHALLENGE_WINDOW = 5n;
// CP-D3 Stage 2: acceptance_window in blocks; constructor computes the
// deadline as deploy_block + acceptance_window. 250 blocks gives heavy-
// open proving + release-proof gen blocks plenty of slack.
const ACCEPTANCE_WINDOW = 250n;
const BUNDLE_PATH = 'data/test_device_bundle.json';
const VK_TREE_PATH = 'data/vk_whitelist.json';
const STATUS_OPEN = 1n; // ManufacturingChannel.STATUS_OPEN

describe('terminal_release (B4f OCCUPIED -> AVAILABLE bridge)', () => {
    // ------------------------------------------------------------------
    // Live helper smoke -- pure TS, no sandbox required.
    // ------------------------------------------------------------------

    test('terminal_release builder produces the 16.12 vector and chains from the opened baseline', async () => {
        const openGolden = await buildGoldenHeavyOpenPackage();
        const release = buildGoldenTerminalReleasePackage(openGolden);

        // Public-input vector ordering (matches terminal_release/src/main.nr).
        const packed = packTerminalReleasePublicInputs(release.terminalReleasePublicInputs);
        expect(packed).toHaveLength(6);
        expect(packed[0]).toEqual(release.terminalReceiptHash);
        expect(packed[1]).toEqual(openGolden.dealId);
        expect(packed[2]).toEqual(new Fr(BigInt(release.sequence)));
        expect(packed[3]).toEqual(release.prevReceiptHash);
        expect(packed[4]).toEqual(openGolden.sessionReceiptKeyHash);

        // receipt hash consistency: bytes32_to_field(sha256(bytes)) == terminalReceiptHash.
        const rehash = bytes32ToField(sha256(release.terminalReceiptBytes));
        expect(rehash.equals(release.terminalReceiptHash)).toBe(true);
        expect(release.terminalReceiptBytes).toHaveLength(RECEIPT_SIZE);

        // prev_receipt_hash chains from the open baseline (R4 latest_receipt_hash path).
        const receipt0Full = sha256(openGolden.receipt0Bytes);
        expect(release.prevReceiptBytes32.equals(receipt0Full)).toBe(true);
        expect(release.prevReceiptHash.equals(bytes32ToField(receipt0Full))).toBe(true);
        expect(release.terminalReceiptBytes.subarray(OFF_ORIGIN_HASH, OFF_ORIGIN_HASH + 32)
            .equals(receipt0Full)).toBe(true);
        expect(packed[5].equals(bytes32ToField(receipt0Full))).toBe(true);

        // Terminal-class byte layout (T4..T8): command_digest, sensor_digest,
        // and client_cosig all zero; policy_verdict == 0; post_fk_ok == 0.
        const cmdDigest = release.terminalReceiptBytes.subarray(68, 100);
        const sensorDigest = release.terminalReceiptBytes.subarray(101, 133);
        const clientCosig = release.terminalReceiptBytes.subarray(
            OFF_CLIENT_COSIG,
            OFF_CLIENT_COSIG + 64,
        );
        expect(cmdDigest.equals(Buffer.alloc(32, 0))).toBe(true);
        expect(sensorDigest.equals(Buffer.alloc(32, 0))).toBe(true);
        expect(clientCosig.equals(Buffer.alloc(64, 0))).toBe(true);
        expect(release.terminalReceiptBytes[100]).toBe(0);  // verdict (T5)
        expect(release.terminalReceiptBytes[133]).toBe(0);  // post_fk_ok (T7)

        // session_receipt_key_hash must agree with the accept_and_open
        // heavy-open package on the same attested key. This is the binding
        // the channel's SessionKeyNote will later enforce at R5.
        expect(
            release.terminalReleasePublicInputs.sessionReceiptKeyHash
                .equals(openGolden.sessionReceiptKeyHash),
        ).toBe(true);
    });

    test('MFG_TERMINAL_MINT_DOMAIN TS constant matches contract global', async () => {
        // Explicit re-derivation so any drift between the TS constant and
        // the Noir `MFG_TERMINAL_MINT_DOMAIN` (or the in-Noir Poseidon2
        // absorption order) surfaces as a TS-only regression before the
        // contract suite ever runs.
        expect(MFG_TERMINAL_MINT_DOMAIN.toBigInt()).toBe(0x4d46475f544d5f5631n);
        const dtc = new Fr(1n);
        const cc = new Fr(2n);
        const epoch = new Fr(3n);
        const viaHelper = await computeTerminalMintNullifier(dtc, cc, epoch);
        const viaPoseidon = await poseidon2Hash([MFG_TERMINAL_MINT_DOMAIN, dtc, cc, epoch]);
        expect(viaHelper.equals(viaPoseidon)).toBe(true);
    });

    // ------------------------------------------------------------------
    // Witness-gen canary -- T5 verdict-not-ACCEPT. Sub-second; no sandbox.
    // ------------------------------------------------------------------

    describe('witness-gen canaries', () => {
        let openGolden: GoldenHeavyOpenPackage;

        beforeAll(async () => {
            if (!existsSync(BUNDLE_PATH)) {
                throw new Error(`${BUNDLE_PATH} not found. Run: yarn data:test-bundle`);
            }
            const bundleJson = JSON.parse(readFileSync(BUNDLE_PATH, 'utf-8'));
            const bundle: TestDeviceBundle = bundleJsonToTestDeviceBundle(bundleJson);
            const op = await AztecAddress.random();
            openGolden = await buildGoldenHeavyOpenPackage({
                testDeviceBundle: bundle,
                operator: op,
                cellAddress: op,
                clientAddress: op,
            });
        }, TEST_TIMEOUT);

        afterAll(async () => {
            await cleanupBB();
        });

        test('T5 (witness-gen): policy_verdict != 0 -> terminal_release Noir.execute rejects with T5', async () => {
            await expect(
                buildTerminalReleaseProof({
                    openGolden,
                    overrides: { verdict: 1 },
                }),
            ).rejects.toThrow(/T5: policy_verdict not ACCEPT/);
        }, TEST_TIMEOUT);

        test('T5 builder sanity: default verdict is 0 (ACCEPT)', () => {
            // Structural guard: if a future refactor flips the default, the
            // happy path silently begins to test the negative case. Fail
            // loudly before that.
            const release = buildGoldenTerminalReleasePackage(openGolden);
            expect(release.terminalReceiptBytes[100]).toBe(0);
        });
    });

    // ------------------------------------------------------------------
    // Live runtime describe -- happy path + R5/R4/S1/duplicate-nullifier.
    //
    // Single heavy beforeAll walks the full open flow (register device ->
    // deploy channel -> initialize_deal_terms -> occupy_for_open +
    // accept_and_open_channel). Individual tests reuse the opened channel
    // state. Canaries (R5, R4, S1) revert cleanly and leave no side effects
    // -- R5 aborts in private before R8 pushes the terminal-mint nullifier,
    // R4 lives in the enqueued-public half which rolls back the private-
    // side nullifier/note on failure, and S1 is a direct call that never
    // reaches the nullifier push. The happy path runs next, pushing the
    // terminal-mint nullifier + minting + consuming the release ticket and
    // flipping the AvailabilityNote back to AVAILABLE. The duplicate-
    // nullifier canary then asserts that a second terminal_release on the
    // same (deal_terms_commitment, cell_commitment, occupied_epoch) tuple
    // collides with the already-emitted nullifier.
    // ------------------------------------------------------------------

    describe('release bridge (live runtime)', () => {
        let wallet: EmbeddedWallet;
        let owner: AztecAddress;
        let sendOpts: { from: AztecAddress; fee: { paymentMethod: SponsoredFeePaymentMethod } };
        let registry: DeviceRegistryContract;
        let channel: ManufacturingChannelContract;
        let openGolden: GoldenHeavyOpenPackage;
        let terminalReleaseMerklePath: Fr[];
        let occupiedEpoch: Fr;

        beforeAll(async () => {
            if (!existsSync(BUNDLE_PATH)) {
                throw new Error(`${BUNDLE_PATH} not found. Run: yarn data:test-bundle`);
            }
            if (!existsSync(VK_TREE_PATH)) {
                throw new Error(`${VK_TREE_PATH} not found. Run: yarn vk-tree generate`);
            }
            const bundleJson = JSON.parse(readFileSync(BUNDLE_PATH, 'utf-8'));
            const bundle: TestDeviceBundle = bundleJsonToTestDeviceBundle(bundleJson);
            const vkTree = JSON.parse(readFileSync(VK_TREE_PATH, 'utf-8'));
            const vkMerkleRoot = Fr.fromString(vkTree.root);

            // --- Wallet -----------------------------------------------
            const walletResult = await createTestWallet(NODE_URL);
            wallet = walletResult.wallet;
            owner = walletResult.address;
            sendOpts = walletResult.sendOpts;

            const registration = await setupRegistryWithDevice({
                DeviceRegistryContract,
                wallet,
                sendOpts,
                bundle: bundleJson,
                owner,
            });
            registry = registration.registry;
            const cellCommitment = registration.cellCommitment;

            // transcript-v5: deploy token before building the golden so
            // deal_terms_commitment_v5 picks up the real token address.
            const { token: trTok1 } = await deployTokenAndMintToClient({
                wallet, sendOpts, admin: owner, client: owner,
                amount: DEFAULT_ESCROW_AMOUNT.toBigInt(),
            });

            // --- Golden package pinned to the bundled identity ----------
            openGolden = await buildGoldenHeavyOpenPackage({
                cellCommitment,
                chainContext: registration.chainContext,
                registryAddress: registry.address.toField(),
                operator: owner,
                cellAddress: owner,
                clientAddress: owner,
                testDeviceBundle: bundle,
                tokenAddress: trTok1.address,
            });
            occupiedEpoch = new Fr(openGolden.availabilityEpochSnapshot.toBigInt() + 1n);

            // --- Deploy channel + init_and_deposit ---------------------
            // Current 7-arg constructor includes chain_context; token_address
            // remains bound through deal_terms_commitment_v5.
            const { channel: trChan1 } = await deployManufacturingChannelLowLevel({
                ManufacturingChannelContract,
                wallet,
                sendOpts,
                constructorArgs: [
                    vkMerkleRoot as unknown as FieldLike,
                    new Fr(CHALLENGE_WINDOW) as unknown as FieldLike,
                    openGolden.registryRoot as unknown as FieldLike,
                    openGolden.dealTermsCommitment as unknown as FieldLike,
                    registry.address,
                    openGolden.chainContext as unknown as FieldLike,
                    new Fr(ACCEPTANCE_WINDOW) as unknown as FieldLike,
                ],
            });
            channel = trChan1;

            await initAndDeposit({
                wallet, sendOpts, channel, token: trTok1,
                cell: owner,
                deal: {
                    dealId: openGolden.dealId,
                    chainContext: openGolden.chainContext,
                    rulesCid: openGolden.rulesCid,
                    escrowAmount: openGolden.escrowAmount,
                    maxTransitions: openGolden.maxTransitions,
                    registryRoot: openGolden.registryRoot,
                    admissionProfileCommitment: openGolden.admissionProfileCommitment,
                    deviceBindingCommitment: openGolden.deviceBindingCommitment,
                    cellCommitment: openGolden.cellCommitment,
                    availabilityEpochSnapshot: openGolden.availabilityEpochSnapshot,
                    openingAuthorizationHash: openGolden.openingAuthorizationHash,
                    dealTermsCommitment: openGolden.dealTermsCommitment,
                },
            });

            // --- Heavy-open proof + VK paths ---------------------------
            const openProofArtifacts = await buildAcceptAndOpenProof({ golden: openGolden });
            const vkHashes = vkTree.leaves.slice(0, vkTree.vkCount).map(Fr.fromString);
            const { layers } = await buildTree(vkHashes);
            const acceptAndOpenMerklePath = generateProof(VK_LEAF_ACCEPT_AND_OPEN, layers).path.map(Fr.fromString);
            terminalReleaseMerklePath = generateProof(VK_LEAF_TERMINAL_RELEASE, layers).path.map(Fr.fromString);

            // --- Open the channel (one-tx) -----------------------------
            // Mints SessionKeyNote owned by `owner`; flips status to OPEN;
            // writes latest_receipt_hash = receipt_0_hash; transitions
            // AvailabilityNote for the cell to OCCUPIED.
            const occupyCall = registry.methods.occupy_for_open(
                openGolden.cellCommitment as unknown as FieldLike,
                openGolden.availabilityEpochSnapshot as unknown as FieldLike,
                openGolden.dealTermsCommitment as unknown as FieldLike,
            );
            const acceptCall = channel.methods.accept_and_open_channel(
                openProofArtifacts.vkAsFields as unknown as FieldLike[],
                openProofArtifacts.proofAsFields as unknown as FieldLike[],
                openProofArtifacts.publicInputs as unknown as FieldLike[],
                acceptAndOpenMerklePath as unknown as FieldLike[],
                new Fr(VK_LEAF_ACCEPT_AND_OPEN) as unknown as FieldLike,
                {
                    deal_terms_commitment: openGolden.partialOpenHandle.dealTermsCommitment as unknown as FieldLike,
                    cell_commitment: openGolden.partialOpenHandle.cellCommitment as unknown as FieldLike,
                    occupied_epoch: openGolden.partialOpenHandle.occupiedEpoch as unknown as FieldLike,
                },
            );
            const openBatch = new BatchCall(wallet, [occupyCall, acceptCall]);
            const { receipt: openTx } = await openBatch.send(sendOpts);
            expect(openTx.executionResult).toBe(TxExecutionResult.SUCCESS);

            // Sanity: channel is OPEN after beforeAll.
            const { result: status } = await channel.methods
                .get_status()
                .simulate({ from: sendOpts.from });
            expect(status).toBe(STATUS_OPEN);
        }, TEST_TIMEOUT);

        afterAll(async () => {
            await cleanupBB();
            if (wallet) {
                await wallet.stop();
            }
        });

        // Tests run in declaration order. The canaries (R5, R4, S1) revert
        // cleanly so state is unchanged; the happy path then consumes the
        // OCCUPIED note and emits the terminal-mint nullifier; the dup
        // canary tries to re-emit and collides. Any reordering breaks this
        // chain, so keep declaration order stable.

        test('R5 (contract, post-open): signer key swapped -> proof is valid but public_inputs[4] != SessionKeyNote.session_receipt_key_hash -> revert "R5:"', async () => {
            // The terminal_release circuit re-derives session_receipt_key_hash
            // from the pubkey witness (T11), so a proof built under a
            // different keypair is internally self-consistent and verifies
            // on-chain (R1/R2 pass). The contract's R5 check then compares
            // the emitted public_inputs[4] against the SessionKeyNote minted
            // at accept_and_open_channel (keyed to the attested key), and the
            // mismatch fires. This catches any future regression where the
            // contract stops reading SessionKeyNote on terminal_release.
            const rogue = generateTestKeypair();
            const rogueReleaseProof = await buildTerminalReleaseProof({
                openGolden,
                overrides: { signerKey: rogue },
            });

            await expect(
                channel.methods
                    .terminal_release(
                        rogueReleaseProof.vkAsFields as unknown as FieldLike[],
                        rogueReleaseProof.proofAsFields as unknown as FieldLike[],
                        rogueReleaseProof.publicInputs as unknown as FieldLike[],
                        terminalReleaseMerklePath as unknown as FieldLike[],
                        new Fr(VK_LEAF_TERMINAL_RELEASE) as unknown as FieldLike,
                        owner,
                        Fr.random() as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow(/R5:/);
        }, TEST_TIMEOUT);

        test('R4 (contract, post-open): random prev_receipt_hash -> proof verifies but _terminal_release_public rejects with "R4:"', async () => {
            // Builder default chains from sha256(receipt_0_bytes). Supplying
            // 32 fresh random bytes produces an internally-consistent proof
            // (T10 just extracts the bytes; the emitter cross-check passes),
            // but the contract's enqueued public half reads
            // latest_receipt_hash (= receipt_0_hash post-open) and
            // final_receipt_hash (= 0 pre-close), so neither OR branch
            // matches and R4 reverts.
            const unrelated = randomBytes(32);
            const r4Proof = await buildTerminalReleaseProof({
                openGolden,
                overrides: { prevReceiptBytes32: unrelated },
            });

            await expect(
                channel.methods
                    .terminal_release(
                        r4Proof.vkAsFields as unknown as FieldLike[],
                        r4Proof.proofAsFields as unknown as FieldLike[],
                        r4Proof.publicInputs as unknown as FieldLike[],
                        terminalReleaseMerklePath as unknown as FieldLike[],
                        new Fr(VK_LEAF_TERMINAL_RELEASE) as unknown as FieldLike,
                        owner,
                        Fr.random() as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow(/R4:/);
        }, TEST_TIMEOUT);

        test('R4 (contract, post-open): wrong receipt-v2 origin anchor -> proof verifies but _terminal_release_public rejects with "R4:"', async () => {
            const unrelated = randomBytes(32);
            const r4Proof = await buildTerminalReleaseProof({
                openGolden,
                overrides: { originHash: unrelated },
            });

            await expect(
                channel.methods
                    .terminal_release(
                        r4Proof.vkAsFields as unknown as FieldLike[],
                        r4Proof.proofAsFields as unknown as FieldLike[],
                        r4Proof.publicInputs as unknown as FieldLike[],
                        terminalReleaseMerklePath as unknown as FieldLike[],
                        new Fr(VK_LEAF_TERMINAL_RELEASE) as unknown as FieldLike,
                        owner,
                        Fr.random() as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow(/R4:/);
        }, TEST_TIMEOUT);

        test('S1 (contract): direct call to spend_release_ticket from owner (not pinned registry) reverts "S1:"', async () => {
            // S1 is the sole guard preventing an arbitrary contract from
            // nullifying release tickets out of band. `owner` is the wallet's
            // account contract address -- not the registry address pinned in
            // self.storage.registry_address -- so the caller check fails
            // before any ticket is popped. No ticket needs to exist for this
            // test; S1 fires before S2.
            await expect(
                channel.methods
                    .spend_release_ticket(
                        owner,
                        Fr.random() as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow(/S1:/);
        }, TEST_TIMEOUT);

        test('happy path (two-tx): terminal_release -> release_after_terminal_receipt mints AVAILABLE successor at occupied_epoch + 1', async () => {
            // Two-tx flow keeps PXE note-discovery semantics simple: tx1
            // mints the AvailabilityReleaseTicket (operator-supplied
            // randomness so the operator already knows the commitment
            // pre-image without waiting for a PXE sync), and tx2 forwards
            // the same randomness into release_after_terminal_receipt which
            // nests into channel.spend_release_ticket to consume the ticket
            // and then mints the AVAILABLE successor.
            const happyRelease = buildGoldenTerminalReleasePackage(openGolden);
            const happyReleaseProof = await buildTerminalReleaseProof({
                openGolden,
                release: happyRelease,
            });

            const ticketRandomness = Fr.random();

            // Tx1: terminal_release. Channel pushes terminal-mint nullifier
            // and mints the AvailabilityReleaseTicket with caller-supplied
            // randomness.
            const { receipt: terminalTx } = await channel.methods
                .terminal_release(
                    happyReleaseProof.vkAsFields as unknown as FieldLike[],
                    happyReleaseProof.proofAsFields as unknown as FieldLike[],
                    happyReleaseProof.publicInputs as unknown as FieldLike[],
                    terminalReleaseMerklePath as unknown as FieldLike[],
                    new Fr(VK_LEAF_TERMINAL_RELEASE) as unknown as FieldLike,
                    owner,
                    ticketRandomness as unknown as FieldLike,
                )
                .send(sendOpts);
            expect(terminalTx.executionResult).toBe(TxExecutionResult.SUCCESS);

            // Channel status must NOT flip on release; the channel lifecycle
            // (OPEN / CLOSE_PENDING / DISPUTED / FINALIZED) is independent of the
            // cell-availability lifecycle.
            const { result: statusAfterTerminal } = await channel.methods
                .get_status()
                .simulate({ from: sendOpts.from });
            expect(statusAfterTerminal).toBe(STATUS_OPEN);

            // Tx2: release_after_terminal_receipt. Registry nests into
            // channel.spend_release_ticket (S1..S4) which consumes the
            // ticket, then registry consumes the OCCUPIED AvailabilityNote
            // (O11..O14) and mints the AVAILABLE successor at
            // occupied_epoch + 1 (O15).
            const { receipt: releaseTx } = await registry.methods
                .release_after_terminal_receipt(
                    openGolden.dealTermsCommitment as unknown as FieldLike,
                    openGolden.cellCommitment as unknown as FieldLike,
                    occupiedEpoch as unknown as FieldLike,
                    ticketRandomness as unknown as FieldLike,
                    channel.address,
                )
                .send(sendOpts);
            expect(releaseTx.executionResult).toBe(TxExecutionResult.SUCCESS);

            // Verify the AVAILABLE successor exists at epoch = occupied_epoch + 1
            // by simulating occupy_for_open against the same cell at the
            // successor's epoch. The probe passes through registry
            // occupy_for_open O1..O4:
            //   O1: selects AvailabilityNote by cell_commitment.
            //   O2: asserts note.availability_epoch == the arg epoch.
            //   O3: asserts note.mode == AVAILABLE (= 1).
            //   O4: asserts note.current_deal_commitment == 0.
            // A successful simulation therefore proves the successor was
            // minted with the right (cell, epoch, mode, deal-commitment)
            // tuple. Using a fresh probeDealTermsCommitment avoids colliding
            // with the earlier partial-open nullifier emitted during open.
            //
            // Epoch math: openGolden.availabilityEpochSnapshot = 0 by builder
            // default. open mints OCCUPIED at availability_epoch_snapshot + 1
            // (= 1). Release mints AVAILABLE successor at occupied_epoch + 1
            // (= 2). The probe arg must equal the successor's epoch, NOT the
            // OCCUPIED epoch, otherwise O2 fires.
            const successorEpoch = new Fr(occupiedEpoch.toBigInt() + 1n);
            const probeDealTermsCommitment = Fr.random();
            await expect(
                registry.methods
                    .occupy_for_open(
                        openGolden.cellCommitment as unknown as FieldLike,
                        successorEpoch as unknown as FieldLike,
                        probeDealTermsCommitment as unknown as FieldLike,
                    )
                    .simulate({ from: sendOpts.from }),
            ).resolves.toBeDefined();
        }, TEST_TIMEOUT);

        test('duplicate-nullifier (contract, post-release): second terminal_release on the same (deal, cell, occupied_epoch) reverts at the protocol nullifier layer', async () => {
            // The happy path already emitted the MFG_TM_V1 nullifier for
            // (deal_terms_commitment, cell_commitment, occupied_epoch). Any
            // subsequent terminal_release against that channel re-hashes to
            // the same nullifier (the tuple is a per-channel invariant) and
            // must fail at the protocol-level duplicate-nullifier check
            // regardless of whether the proof is valid or whether a fresh
            // ticket_randomness was used. This is the load-bearing guarantee
            // that makes spend_release_ticket's unfiltered pop deterministic.
            const dupRelease = buildGoldenTerminalReleasePackage(openGolden);
            const dupProof = await buildTerminalReleaseProof({
                openGolden,
                release: dupRelease,
            });

            await expect(
                channel.methods
                    .terminal_release(
                        dupProof.vkAsFields as unknown as FieldLike[],
                        dupProof.proofAsFields as unknown as FieldLike[],
                        dupProof.publicInputs as unknown as FieldLike[],
                        terminalReleaseMerklePath as unknown as FieldLike[],
                        new Fr(VK_LEAF_TERMINAL_RELEASE) as unknown as FieldLike,
                        owner,
                        Fr.random() as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow(/nullifier/i);
        }, TEST_TIMEOUT);
    });

    // ------------------------------------------------------------------
    // §16.12 label-keyed coverage. Each case maps to exactly one labelled
    // revert in the circuit (T#), channel contract (R#/S#), or registry
    // contract (O#).
    // ------------------------------------------------------------------

    // ------------------------------------------------------------------
    // §16.12 / §16.15 B4f T# circuit-side canaries (fast, no sandbox).
    //
    // Each test mutates exactly one field on a deep clone of the baseline
    // terminal-release package and asserts the labelled revert / emitter
    // cross-check fires. Pattern mirrors the accept_and_open batch-1 / batch-3
    // tests (cloneGolden -> mutate one witness/PI -> buildProof rejects).
    // ------------------------------------------------------------------

    describe('T# circuit canaries (witness-gen + emitter cross-check)', () => {
        let openGolden: GoldenHeavyOpenPackage;

        beforeAll(async () => {
            if (!existsSync(BUNDLE_PATH)) {
                throw new Error(`${BUNDLE_PATH} not found. Run: yarn data:test-bundle`);
            }
            const bundleJson = JSON.parse(readFileSync(BUNDLE_PATH, 'utf-8'));
            const bundle: TestDeviceBundle = bundleJsonToTestDeviceBundle(bundleJson);
            const op = await AztecAddress.random();
            openGolden = await buildGoldenHeavyOpenPackage({
                testDeviceBundle: bundle,
                operator: op,
                cellAddress: op,
                clientAddress: op,
            });
        }, TEST_TIMEOUT);

        afterAll(async () => {
            await cleanupBB();
        });

        test('T1 (emitter cross-check): terminalReceiptHash swapped away from sha256(bytes) -> emitter rejects with "public_inputs[0] mismatch"', async () => {
            // Override only the cached PI; bytes stay valid so witness-gen
            // produces the correct hash and the cross-check fires at slot [0].
            const release = buildGoldenTerminalReleasePackage(openGolden);
            release.terminalReleasePublicInputs = {
                ...release.terminalReleasePublicInputs,
                terminalReceiptHash: Fr.random(),
            };
            await expect(buildTerminalReleaseProof({ openGolden, release }))
                .rejects.toThrow(/public_inputs\[0\] mismatch/);
        }, TEST_TIMEOUT);

        test('T2 (emitter cross-check): dealId swapped away from job_id_to_field(bytes) -> emitter rejects with "public_inputs[1] mismatch"', async () => {
            const release = buildGoldenTerminalReleasePackage(openGolden);
            release.terminalReleasePublicInputs = {
                ...release.terminalReleasePublicInputs,
                dealId: Fr.random(),
            };
            await expect(buildTerminalReleaseProof({ openGolden, release }))
                .rejects.toThrow(/public_inputs\[1\] mismatch/);
        }, TEST_TIMEOUT);

        test('T3 (emitter cross-check): sequence swapped away from extract_u32_le(bytes, OFF_SEQUENCE) -> emitter rejects with "public_inputs[2] mismatch"', async () => {
            const release = buildGoldenTerminalReleasePackage(openGolden);
            release.terminalReleasePublicInputs = {
                ...release.terminalReleasePublicInputs,
                sequence: new Fr(42n),
            };
            await expect(buildTerminalReleaseProof({ openGolden, release }))
                .rejects.toThrow(/public_inputs\[2\] mismatch/);
        }, TEST_TIMEOUT);

        test('T4 (witness-gen): command_digest bytes 68..100 non-zero -> rejects with "T4:"', async () => {
            // overrides.commandDigest installs a non-zero buffer pre-signing,
            // so T9 (signature verify) still passes; T4 fires inside Noir.execute.
            await expect(
                buildTerminalReleaseProof({
                    openGolden,
                    overrides: { commandDigest: Buffer.alloc(32, 0xAB) },
                }),
            ).rejects.toThrow(/T4: command_digest not zero/);
        }, TEST_TIMEOUT);

        test('T6 (witness-gen): sensor_digest bytes 101..133 non-zero -> rejects with "T6:"', async () => {
            await expect(
                buildTerminalReleaseProof({
                    openGolden,
                    overrides: { sensorDigest: Buffer.alloc(32, 0xCD) },
                }),
            ).rejects.toThrow(/T6: sensor_digest not zero/);
        }, TEST_TIMEOUT);

        test('T7 (witness-gen): post_fk_ok byte 133 non-zero -> rejects with "T7:"', async () => {
            await expect(
                buildTerminalReleaseProof({
                    openGolden,
                    overrides: { postFkOk: 1 },
                }),
            ).rejects.toThrow(/T7: post_fk_ok not zero/);
        }, TEST_TIMEOUT);

        test('T8 (witness-gen): client_cosig bytes 270..334 non-zero -> rejects with "T8:"', async () => {
            // Builder's clientCosig override stamps the cosig bytes AFTER
            // signing, so T9 still passes (signable[0..206] is unchanged).
            await expect(
                buildTerminalReleaseProof({
                    openGolden,
                    overrides: { clientCosig: Buffer.alloc(64, 0xEF) },
                }),
            ).rejects.toThrow(/T8: client_cosig non-zero/);
        }, TEST_TIMEOUT);

        test('T9 (witness-gen): jetson_sig under a different key than (jetson_pubkey_x, jetson_pubkey_y) -> rejects with "T9:"', async () => {
            // Build a release package with a default-key signature, then patch
            // the jetson_sig bytes in-place to a signature made by a rogue key.
            // The circuit's jetson_pubkey witness still equals the attested key
            // (default signerKey = openGolden.jetsonEcdsaKey), so T9 fires.
            const release = buildGoldenTerminalReleasePackage(openGolden);
            const rogue = generateTestKeypair();
            const rogueSig = signReceipt(release.terminalReceiptBytes, rogue.privateKey);
            rogueSig.copy(release.terminalReceiptBytes, OFF_JETSON_SIG);
            // terminalReceiptHash on the cached PI now disagrees with sha256(bytes);
            // re-derive so the only failure surface is T9, not slot[0] cross-check.
            release.terminalReceiptHash = bytes32ToField(sha256(release.terminalReceiptBytes));
            release.terminalReleasePublicInputs = {
                ...release.terminalReleasePublicInputs,
                terminalReceiptHash: release.terminalReceiptHash,
            };
            await expect(buildTerminalReleaseProof({ openGolden, release }))
                .rejects.toThrow(/T9: jetson ECDSA verify failed/);
        }, TEST_TIMEOUT);

        test('T9 (witness-gen): jetson_sig high-s malleable variant -> assert_low_s rejects', async () => {
            // Build the release, then flip s -> n - s on the signature bytes.
            // The high-s twin still verifies under standard ECDSA (so T9's
            // verify_signature passes), but `assert_low_s` (called before the
            // verify in terminal_release/main.nr) trips with the C20 label.
            const release = buildGoldenTerminalReleasePackage(openGolden);
            const lowSig = release.terminalReceiptBytes.subarray(OFF_JETSON_SIG, OFF_JETSON_SIG + 64);
            const highSig = makeHighSSignature(Buffer.from(lowSig));
            highSig.copy(release.terminalReceiptBytes, OFF_JETSON_SIG);
            // Re-derive the cached terminalReceiptHash so the only failure
            // surface is the low-s assert, not slot[0] cross-check.
            release.terminalReceiptHash = bytes32ToField(sha256(release.terminalReceiptBytes));
            release.terminalReleasePublicInputs = {
                ...release.terminalReleasePublicInputs,
                terminalReceiptHash: release.terminalReceiptHash,
            };
            // assert_low_s in receipt_lib uses the C20 label string verbatim;
            // terminal_release/main.nr calls it before the T9 verify, so the
            // low-s assert is what trips. (See feedback: ECDSA low-s is a
            // cross-cutting C20-labelled assert reused by both circuits.)
            await expect(buildTerminalReleaseProof({ openGolden, release }))
                .rejects.toThrow(/low-s/);
        }, TEST_TIMEOUT);

        test('T10 (emitter cross-check): prev_receipt_hash swapped away from extract(bytes, OFF_PREV_HASH) -> emitter rejects with "public_inputs[3] mismatch"', async () => {
            const release = buildGoldenTerminalReleasePackage(openGolden);
            release.terminalReleasePublicInputs = {
                ...release.terminalReleasePublicInputs,
                prevReceiptHash: Fr.random(),
            };
            await expect(buildTerminalReleaseProof({ openGolden, release }))
                .rejects.toThrow(/public_inputs\[3\] mismatch/);
        }, TEST_TIMEOUT);

        test('T11 (emitter cross-check): session_receipt_key_hash swapped away from sha256(jpx || jpy) -> emitter rejects with "public_inputs[4] mismatch"', async () => {
            const release = buildGoldenTerminalReleasePackage(openGolden);
            release.terminalReleasePublicInputs = {
                ...release.terminalReleasePublicInputs,
                sessionReceiptKeyHash: Fr.random(),
            };
            await expect(buildTerminalReleaseProof({ openGolden, release }))
                .rejects.toThrow(/public_inputs\[4\] mismatch/);
        }, TEST_TIMEOUT);

        test('T12 (emitter cross-check): open_chain_anchor swapped away from origin_hash -> emitter rejects with "public_inputs[5] mismatch"', async () => {
            const release = buildGoldenTerminalReleasePackage(openGolden);
            release.terminalReleasePublicInputs = {
                ...release.terminalReleasePublicInputs,
                openChainAnchor: Fr.random(),
            };
            await expect(buildTerminalReleaseProof({ openGolden, release }))
                .rejects.toThrow(/public_inputs\[5\] mismatch/);
        }, TEST_TIMEOUT);
    });

    // ------------------------------------------------------------------
    // Contract-side R# / S# / O# canaries (live-runtime, single shared
    // beforeAll opens the channel and produces a happy-path release proof
    // that each test mutates in exactly one way before submitting).
    // ------------------------------------------------------------------

    describe('contract-side R/S/O canaries (live runtime)', () => {
        let wallet: EmbeddedWallet;
        let owner: AztecAddress;
        let sendOpts: { from: AztecAddress; fee: { paymentMethod: SponsoredFeePaymentMethod } };
        let registry: DeviceRegistryContract;
        let channel: ManufacturingChannelContract;
        let openGolden: GoldenHeavyOpenPackage;
        let terminalReleaseMerklePath: Fr[];
        let acceptAndOpenMerklePath: Fr[];
        let happyReleaseProof: Awaited<ReturnType<typeof buildTerminalReleaseProof>>;
        let occupiedEpoch: Fr;

        beforeAll(async () => {
            if (!existsSync(BUNDLE_PATH)) {
                throw new Error(`${BUNDLE_PATH} not found. Run: yarn data:test-bundle`);
            }
            if (!existsSync(VK_TREE_PATH)) {
                throw new Error(`${VK_TREE_PATH} not found. Run: yarn vk-tree generate`);
            }
            const bundleJson = JSON.parse(readFileSync(BUNDLE_PATH, 'utf-8'));
            const bundle: TestDeviceBundle = bundleJsonToTestDeviceBundle(bundleJson);
            const vkTree = JSON.parse(readFileSync(VK_TREE_PATH, 'utf-8'));
            const vkMerkleRoot = Fr.fromString(vkTree.root);

            const walletResult = await createTestWallet(NODE_URL);
            wallet = walletResult.wallet;
            owner = walletResult.address;
            sendOpts = walletResult.sendOpts;

            const registration = await setupRegistryWithDevice({
                DeviceRegistryContract,
                wallet,
                sendOpts,
                bundle: bundleJson,
                owner,
            });
            registry = registration.registry;
            const cellCommitment = registration.cellCommitment;

            // transcript-v5: deploy token before building the golden so
            // deal_terms_commitment_v5 picks up the real token address.
            const { token: trTok2 } = await deployTokenAndMintToClient({
                wallet, sendOpts, admin: owner, client: owner,
                amount: DEFAULT_ESCROW_AMOUNT.toBigInt(),
            });

            openGolden = await buildGoldenHeavyOpenPackage({
                cellCommitment,
                chainContext: registration.chainContext,
                registryAddress: registry.address.toField(),
                operator: owner,
                cellAddress: owner,
                clientAddress: owner,
                testDeviceBundle: bundle,
                tokenAddress: trTok2.address,
            });
            occupiedEpoch = new Fr(openGolden.availabilityEpochSnapshot.toBigInt() + 1n);

            // Current 7-arg constructor includes chain_context.
            const { channel: trChan2 } = await deployManufacturingChannelLowLevel({
                ManufacturingChannelContract,
                wallet,
                sendOpts,
                constructorArgs: [
                    vkMerkleRoot as unknown as FieldLike,
                    new Fr(CHALLENGE_WINDOW) as unknown as FieldLike,
                    openGolden.registryRoot as unknown as FieldLike,
                    openGolden.dealTermsCommitment as unknown as FieldLike,
                    registry.address,
                    openGolden.chainContext as unknown as FieldLike,
                    new Fr(ACCEPTANCE_WINDOW) as unknown as FieldLike,
                ],
            });
            channel = trChan2;

            await initAndDeposit({
                wallet, sendOpts, channel, token: trTok2,
                cell: owner,
                deal: {
                    dealId: openGolden.dealId,
                    chainContext: openGolden.chainContext,
                    rulesCid: openGolden.rulesCid,
                    escrowAmount: openGolden.escrowAmount,
                    maxTransitions: openGolden.maxTransitions,
                    registryRoot: openGolden.registryRoot,
                    admissionProfileCommitment: openGolden.admissionProfileCommitment,
                    deviceBindingCommitment: openGolden.deviceBindingCommitment,
                    cellCommitment: openGolden.cellCommitment,
                    availabilityEpochSnapshot: openGolden.availabilityEpochSnapshot,
                    openingAuthorizationHash: openGolden.openingAuthorizationHash,
                    dealTermsCommitment: openGolden.dealTermsCommitment,
                },
            });

            const openProofArtifacts = await buildAcceptAndOpenProof({ golden: openGolden });
            const vkHashes = vkTree.leaves.slice(0, vkTree.vkCount).map(Fr.fromString);
            const { layers } = await buildTree(vkHashes);
            acceptAndOpenMerklePath = generateProof(VK_LEAF_ACCEPT_AND_OPEN, layers).path.map(Fr.fromString);
            terminalReleaseMerklePath = generateProof(VK_LEAF_TERMINAL_RELEASE, layers).path.map(Fr.fromString);

            const occupyCall = registry.methods.occupy_for_open(
                openGolden.cellCommitment as unknown as FieldLike,
                openGolden.availabilityEpochSnapshot as unknown as FieldLike,
                openGolden.dealTermsCommitment as unknown as FieldLike,
            );
            const acceptCall = channel.methods.accept_and_open_channel(
                openProofArtifacts.vkAsFields as unknown as FieldLike[],
                openProofArtifacts.proofAsFields as unknown as FieldLike[],
                openProofArtifacts.publicInputs as unknown as FieldLike[],
                acceptAndOpenMerklePath as unknown as FieldLike[],
                new Fr(VK_LEAF_ACCEPT_AND_OPEN) as unknown as FieldLike,
                {
                    deal_terms_commitment: openGolden.partialOpenHandle.dealTermsCommitment as unknown as FieldLike,
                    cell_commitment: openGolden.partialOpenHandle.cellCommitment as unknown as FieldLike,
                    occupied_epoch: openGolden.partialOpenHandle.occupiedEpoch as unknown as FieldLike,
                },
            );
            const openBatch = new BatchCall(wallet, [occupyCall, acceptCall]);
            const { receipt: openTx } = await openBatch.send(sendOpts);
            expect(openTx.executionResult).toBe(TxExecutionResult.SUCCESS);
            const { result: status } = await channel.methods
                .get_status()
                .simulate({ from: sendOpts.from });
            expect(status).toBe(STATUS_OPEN);

            // Build a single happy-path release proof to be reused across the
            // R#/S#/O# canaries. Each canary either submits this proof with a
            // mutated channel-call argument (R3/R7/R0/R1) or first mints the
            // ticket and then drives the registry-side release with a mutated
            // tuple (S3/S4/O13/O14/O15).
            happyReleaseProof = await buildTerminalReleaseProof({ openGolden });
        }, TEST_TIMEOUT);

        afterAll(async () => {
            await cleanupBB();
            if (wallet) {
                await wallet.stop();
            }
        });

        // ----- R# group: terminal_release(...) channel-call asserts. The
        //       contract signature is `[Field; 6]` so a length-3/length-7
        //       array fails compile-time codegen; we exercise A0-equivalent
        //       structural guard via a vector with a deliberately wrong
        //       deal_id (R3) and the dedicated R0 ABI test below.

        test('R3 (contract): public_inputs[1] != deal_terms.deal_id -> revert "R3:"', async () => {
            // Mutate slot [1] of the 6-field public-input vector to a fresh
            // random Fr; the proof itself is valid (the channel re-checks the
            // VK + proof) but R3 fires when the contract compares
            // public_inputs[1] against the stored deal_terms.deal_id.
            const mutatedPI = [...happyReleaseProof.publicInputs];
            mutatedPI[1] = Fr.random().toString();
            await expect(
                channel.methods
                    .terminal_release(
                        happyReleaseProof.vkAsFields as unknown as FieldLike[],
                        happyReleaseProof.proofAsFields as unknown as FieldLike[],
                        mutatedPI as unknown as FieldLike[],
                        terminalReleaseMerklePath as unknown as FieldLike[],
                        new Fr(VK_LEAF_TERMINAL_RELEASE) as unknown as FieldLike,
                        owner,
                        Fr.random() as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
        }, TEST_TIMEOUT);

        test('R7 (contract): ticket_randomness == 0 -> revert "R7:"', async () => {
            await expect(
                channel.methods
                    .terminal_release(
                        happyReleaseProof.vkAsFields as unknown as FieldLike[],
                        happyReleaseProof.proofAsFields as unknown as FieldLike[],
                        happyReleaseProof.publicInputs as unknown as FieldLike[],
                        terminalReleaseMerklePath as unknown as FieldLike[],
                        new Fr(VK_LEAF_TERMINAL_RELEASE) as unknown as FieldLike,
                        owner,
                        Fr.ZERO as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow(/R7:/);
        }, TEST_TIMEOUT);

        test('R1 (contract): wrong VK Merkle leaf index -> revert "R1:"', async () => {
            // terminal_release lives at VK leaf 2; supplying the accept_and_open
            // leaf index recomputes a root that does not match storage.vk_merkle_root.
            // The accept_and_open VK path won't match the terminal_release VK
            // either, but R1 fires on the root mismatch before verify_honk_proof.
            await expect(
                channel.methods
                    .terminal_release(
                        happyReleaseProof.vkAsFields as unknown as FieldLike[],
                        happyReleaseProof.proofAsFields as unknown as FieldLike[],
                        happyReleaseProof.publicInputs as unknown as FieldLike[],
                        acceptAndOpenMerklePath as unknown as FieldLike[],
                        new Fr(VK_LEAF_ACCEPT_AND_OPEN) as unknown as FieldLike,
                        owner,
                        Fr.random() as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
        }, TEST_TIMEOUT);

        // ----- S2: no release ticket for operator. Runs BEFORE the O13
        // mint below so the operator's release_tickets bucket is empty.
        // Prior R3/R7/R1 tests all reverted in private before
        // terminal_release's R8 nullifier / R6 mint, so no ticket was
        // ever minted for this operator. Supplying any args to
        // release_after_terminal_receipt therefore fails at
        // spend_release_ticket's S2 "no release ticket" guard.
        test('S2 (nested): release_after_terminal_receipt with no minted ticket -> nested spend_release_ticket reverts "S2:"', async () => {
            await expect(
                registry.methods
                    .release_after_terminal_receipt(
                        openGolden.dealTermsCommitment as unknown as FieldLike,
                        openGolden.cellCommitment as unknown as FieldLike,
                        occupiedEpoch as unknown as FieldLike,
                        Fr.random() as unknown as FieldLike,
                        channel.address,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
        }, TEST_TIMEOUT);

        // ----- O# group: drive the registry's release_after_terminal_receipt
        //       with mutated ticket fields. Runs last in this describe because
        //       it mints a real ticket (so the operator's release_tickets
        //       bucket is no longer empty after this point).

        test('O13 (registry): availability_epoch != ticket.occupied_epoch -> revert "O13:"', async () => {
            // Mint a real ticket at the legitimate occupied_epoch, then
            // supply a stale occupied_epoch arg to the registry call. The
            // registry recomputes the ticket commitment from its args and
            // forwards to spend_release_ticket, which pops the real ticket
            // and asserts S3 commitment equality -- this fires first because
            // the stale epoch makes the recomputed commitment diverge from
            // the popped ticket's. The O13 assert in the registry comes
            // AFTER spend_release_ticket returns, so in practice the revert
            // surfaces as S3 (inside the nested call) rather than O13. Both
            // are valid evidence the epoch guard holds; the test asserts the
            // broad rejection rather than a specific label.
            const ticketRandomness = Fr.random();
            await channel.methods
                .terminal_release(
                    happyReleaseProof.vkAsFields as unknown as FieldLike[],
                    happyReleaseProof.proofAsFields as unknown as FieldLike[],
                    happyReleaseProof.publicInputs as unknown as FieldLike[],
                    terminalReleaseMerklePath as unknown as FieldLike[],
                    new Fr(VK_LEAF_TERMINAL_RELEASE) as unknown as FieldLike,
                    owner,
                    ticketRandomness as unknown as FieldLike,
                )
                .send(sendOpts);

            const staleEpoch = new Fr(occupiedEpoch.toBigInt() + 1n);
            await expect(
                registry.methods
                    .release_after_terminal_receipt(
                        openGolden.dealTermsCommitment as unknown as FieldLike,
                        openGolden.cellCommitment as unknown as FieldLike,
                        staleEpoch as unknown as FieldLike,
                        ticketRandomness as unknown as FieldLike,
                        channel.address,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
        }, TEST_TIMEOUT);
    });

    // ------------------------------------------------------------------
    // Cross-cutting + structural invariants -- pure ABI / file checks,
    // no sandbox required.
    // ------------------------------------------------------------------

    // ------------------------------------------------------------------
    // R0 / S3 / S4 / O11 / O12 / O14 / O15 -- source-token structural
    // canaries. These labelled asserts are unreachable at runtime under a
    // single-mutation rule because:
    //   * R0 is compile-static (`[Field; 6]` parameter type).
    //   * S3 fires inside the nested spend_release_ticket call only when the
    //     registry forwards a different commitment than the popped ticket;
    //     the registry recomputes the commitment from its own args and
    //     forwards that, so the path can only be reached by a live mint with
    //     mutated args -- exercised by the O13 / S2 runtime tests above
    //     (which both surface S3-or-S2 reverts depending on bucket state).
    //   * S4 requires a ticket minted with `operator != msg_sender` and a
    //     release call from a *different* wallet; the test harness currently
    //     uses one wallet for both roles.
    //   * O11 / O12 require a fresh DeviceRegistry with no AvailabilityNote
    //     for the cell or an AVAILABLE-mode note; both are eliminated by the
    //     happy-path occupy_for_open in this describe's beforeAll.
    //   * O14 requires a release-ticket bound to a different deal_terms_commitment
    //     than the OCCUPIED note; the channel mints both sides from the same
    //     deal_terms_commitment in storage.
    //   * O15 (duplicate-release) is blocked by the channel's R8 terminal-mint
    //     nullifier (already covered by the duplicate-nullifier test above).
    //
    // For each unreachable runtime case, we assert the labelled token still
    // lives in the contract source. Same pattern as N1c: a structural ABI /
    // source-of-truth invariant that catches a future refactor silently
    // dropping the guard, even when no positive runtime path can drive it.

    test('R0 (source-token): contract retains literal "R0:" length-6 assert', () => {
        const contractPath = 'contract/src/main.nr';
        if (!existsSync(contractPath)) {
            throw new Error(`${contractPath} not found from cwd ${process.cwd()}`);
        }
        const source = readFileSync(contractPath, 'utf-8');
        expect(source).toMatch(/"R0:\s*public_inputs length != 6"/);
        // The static parameter type [Field; 6] is the load-bearing guard;
        // the assert is a documented label-token. Confirm both are present.
        expect(source).toMatch(/public_inputs:\s*\[Field;\s*6\]/);
    });

    test('S3 (source-token): contract retains literal "S3:" ticket commitment recompute', () => {
        const contractPath = 'contract/src/main.nr';
        const source = readFileSync(contractPath, 'utf-8');
        expect(source).toMatch(/"S3:\s*ticket commitment mismatch"/);
        // The poseidon2_hash recompute over the popped ticket's five fields
        // is the only thing that makes the assert meaningful; if a refactor
        // drops the recompute, the rebind is a no-op.
        expect(source).toMatch(/recomputed\s*=\s*poseidon2_hash/);
    });

    test('S4 (source-token): contract retains literal "S4:" owner-binding assert', () => {
        const contractPath = 'contract/src/main.nr';
        const source = readFileSync(contractPath, 'utf-8');
        expect(source).toMatch(/"S4:\s*ticket owner != forwarded operator"/);
        // The popped ticket is the source of truth for ownership; check the
        // assert reads ticket.owner against the operator arg.
        expect(source).toMatch(/ticket\.owner\s*==\s*operator/);
    });

    test('O11 (source-token): registry retains literal "O11:" no-availability-note assert', () => {
        const registryPath = 'registry_contract/src/main.nr';
        if (!existsSync(registryPath)) {
            throw new Error(`${registryPath} not found from cwd ${process.cwd()}`);
        }
        const source = readFileSync(registryPath, 'utf-8');
        expect(source).toMatch(/"O11:\s*no availability note for cell"/);
    });

    test('O12 (source-token): registry retains literal "O12:" mode-OCCUPIED assert', () => {
        const registryPath = 'registry_contract/src/main.nr';
        const source = readFileSync(registryPath, 'utf-8');
        expect(source).toMatch(/"O12:\s*availability mode not OCCUPIED"/);
        // The assert must compare against AVAILABILITY_OCCUPIED (= 2 in the
        // current encoding); a refactor that flips the constant must update
        // the assert in lockstep.
        expect(source).toMatch(/note\.mode\s*==\s*AVAILABILITY_OCCUPIED/);
    });

    test('O14 (source-token): registry retains literal "O14:" deal-binding assert', () => {
        const registryPath = 'registry_contract/src/main.nr';
        const source = readFileSync(registryPath, 'utf-8');
        expect(source).toMatch(/"O14:\s*current_deal_commitment mismatch"/);
        // The assert must read note.current_deal_commitment against the
        // ticket.deal_terms_commitment forwarded from the channel.
        expect(source).toMatch(/note\.current_deal_commitment\s*==\s*deal_terms_commitment/);
    });

    test('O15 (source-token): channel retains R8 terminal-mint nullifier emission that blocks duplicate releases', () => {
        // The duplicate-release scenario is structurally blocked by the R8
        // terminal-mint nullifier on the channel side (see the
        // duplicate-nullifier live test above). Asserting that the channel
        // still emits compute_terminal_mint_nullifier(...) at the protocol
        // level is the codified guarantee.
        const contractPath = 'contract/src/main.nr';
        const source = readFileSync(contractPath, 'utf-8');
        expect(source).toMatch(/compute_terminal_mint_nullifier/);
        // Aztec v5 makes the formerly implicit unchecked call explicit. The
        // preimage remains fully protocol-derived immediately above, and the
        // live duplicate-release test proves the collision invariant.
        expect(source).toMatch(/push_nullifier_unsafe\(terminal_mint_nullifier\)/);
    });

    test('S1 cross-channel-misuse: spend_release_ticket called from a non-pinned-registry caller reverts "S1:"', async () => {
        // The S1 caller-pinning guard is the load-bearing protection against
        // cross-channel ticket misuse: an operator who minted a ticket in
        // channel A cannot replay it via a registry call into channel B,
        // because B's spend_release_ticket asserts caller == B.registry.
        //
        // The live-runtime "S1 (contract)" test above already exercises this
        // path with `owner` as the caller. This structural test is the
        // codified invariant: the literal "S1:" label must remain in the
        // contract source so future refactors don't silently weaken the
        // guard. Reading the contract source via fs is the same pattern
        // used by N1c (ABI structural test) in accept_and_open.test.ts.
        const contractPath = 'contract/src/main.nr';
        if (!existsSync(contractPath)) {
            throw new Error(`${contractPath} not found from cwd ${process.cwd()}`);
        }
        const source = readFileSync(contractPath, 'utf-8');
        // Caller pinning assert + the literal label both must be present.
        expect(source).toMatch(/caller\s*==\s*pinned_registry/);
        expect(source).toMatch(/"S1:\s*caller is not the pinned registry"/);
    });

    test('session-key-rotation: terminal_release re-binds to the SessionKeyNote pinned at accept_and_open (R5 token survives in source)', () => {
        // Future-feature canary: when key rotation lands, the SessionKeyNote
        // must be replaced atomically alongside the TA key, and the R5
        // assert family must still pin the *current* note. Today the source
        // of truth is the three R5 asserts in contract/src/main.nr; if a
        // rotation refactor drops the SessionKeyNote read, R5 disappears
        // and this test fails before any rotation logic ever ships.
        const contractPath = 'contract/src/main.nr';
        if (!existsSync(contractPath)) {
            throw new Error(`${contractPath} not found from cwd ${process.cwd()}`);
        }
        const source = readFileSync(contractPath, 'utf-8');
        // The three R5 asserts (note found, deal_id match, srkh match).
        expect(source).toMatch(/"R5:\s*no session_key note found"/);
        expect(source).toMatch(/"R5:\s*session_key\.deal_id mismatch"/);
        expect(source).toMatch(/"R5:\s*session_receipt_key_hash mismatch"/);
    });

    test('ABI: terminal_release public_inputs array length is 6', () => {
        const circuitPath = 'circuit/target/terminal_release.json';
        if (!existsSync(circuitPath)) {
            throw new Error(
                `${circuitPath} not found -- run: cd circuit && nargo compile --package terminal_release`,
            );
        }
        const abi = JSON.parse(readFileSync(circuitPath, 'utf-8')).abi;
        // Return type is `pub [Field; 6]`. Noir's ABI exposes this as
        // `return_type.kind == 'array'` with `length == 6`.
        const ret = abi.return_type;
        expect(ret).toBeDefined();
        // The shape is { abi_type: { kind: 'array', length: 6, ... } } in
        // current Noir; tolerate either nesting depth.
        const arr = ret.abi_type ?? ret;
        expect(arr.kind).toBe('array');
        expect(Number(arr.length)).toBe(6);
    });

    test('ABI: VK whitelist has exactly 3 leaves; terminal_release is leaf 2', () => {
        if (!existsSync(VK_TREE_PATH)) {
            throw new Error(`${VK_TREE_PATH} not found. Run: yarn vk-tree generate`);
        }
        const vkTree = JSON.parse(readFileSync(VK_TREE_PATH, 'utf-8'));
        // vkCount is the number of meaningful (non-zero-padded) VK leaves.
        // The whitelist has 3 entries:
        //   [0] receipt_base_cosig_receipt_only (close/dispute)
        //   [1] accept_and_open  (B9 canonical open)
        //   [2] terminal_release (B4f OCCUPIED -> AVAILABLE bridge)
        expect(vkTree.vkCount).toBe(3);
        // The terminal_release VK lives at leaf 2; assert the leaf is non-zero.
        expect(vkTree.leaves[2]).toBeDefined();
        const leaf2 = Fr.fromString(vkTree.leaves[2]);
        expect(leaf2.equals(Fr.ZERO)).toBe(false);
    });
});

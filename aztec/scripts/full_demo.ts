/**
 * B11 Full-Lifecycle Headline Demo
 *
 * Exercises the full ManufacturingChannel + DeviceRegistry surface in one
 * sandbox run, end-to-end, and prints a per-phase wall-clock summary
 * suitable for the paper's latency table:
 *
 *   1. Deploy DeviceRegistry + register the bundled Jetson device.
 *   2. Build the heavy-open admission package via `computeAdmissionPackage`.
 *   3. Deploy ManufacturingChannel + materialize the private deal note.
 *   4. Off-chain: load real Jetson receipts (data/real_receipts.json) and
 *      surface them as a sanity-check "what the off-chain channel would
 *      have processed" side-channel. Falls back to synthetic if the file
 *      is absent.
 *   5. Generate the heavy-open proof (~58k ACIR).
 *   6. BatchCall([occupy_for_open, accept_and_open_channel]) -> OPEN.
 *   7. Generate a receipt-only settlement proof (3,938 ACIR) bound to the same
 *      dealId.
 *   8. close_channel(...).
 *   9. Mine challenge_window blocks and finalize().
 *  10. Build + submit the terminal-release flow in BOTH flavours:
 *      - First channel run uses the same-tx BatchCall pattern (default).
 *      - A second channel/wallet/registry run repeats the open + release in
 *        the two-tx flavour so the demo proves both code paths in one
 *        invocation. The two-tx run is shorter (no close/finalize).
 *
 * Usage:
 *   yarn full-demo                     # default sandbox at http://localhost:8080
 *   yarn full-demo --node URL          # override
 *   yarn full-demo --skip-two-tx       # skip the second (two-tx release) run
 *
 * Prerequisites for the current receipt-only lifecycle:
 *   1. Aztec sandbox running on the chosen URL
 *   2. yarn ccc                  (compile contract + codegen)
 *   3. yarn ccc:reg              (compile registry contract + codegen)
 *   4. cd circuit && nargo compile
 *   5. yarn vk-tree generate     (VK whitelist incl. accept_and_open + terminal_release)
 *   6. yarn data:test-bundle     (atomic P-256 registration fixture + proof)
 */

import { Fr } from '@aztec-labs/aztec.js/fields';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';

import type { FieldLike } from '@aztec-labs/aztec.js/abi';
import { ManufacturingChannelContract } from '../contract/artifacts/ManufacturingChannel.js';
import { DeviceRegistryContract } from '../registry_contract/artifacts/DeviceRegistry.js';
import {
    advanceBlocksByDeploy,
    bytes32ToField,
    computeAvailabilityReleaseTicketCommitment,
    computeTerminalMintNullifier,
    createTestWallet,
    deployManufacturingChannel,
    initAndDeposit,
    deployTokenAndMintToClient,
    receiptMetric,
    bundleJsonToTestDeviceBundle,
    loadSettlementBundle,
    loadVkWhitelistTree,
    phaseTimer,
    readChannelStatus,
    readLatestReceiptHash,
    readSettledSequence,
    runCanonicalOpen,
    runTerminalReleaseBatch,
    runTerminalReleaseTwoTx,
    setupRegistryWithDevice,
    sha256,
    statusLabel,
    STATUS_FINALIZED,
    STATUS_OPEN,
    VK_LEAF_ACCEPT_AND_OPEN,
    VK_LEAF_SETTLEMENT,
    VK_LEAF_TERMINAL_RELEASE,
    SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME,
    SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH,
    SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA,
    OFF_CLIENT_COSIG,
    OFF_JETSON_SIG,
    assertSettlementVkSlot,
    buildMockReceipt,
    cosignReceipt,
    fieldToJobIdBytes,
    signReceipt,
    type ReceiptMetric,
} from './lib/utils.js';
import {
    buildTree,
    cleanup as cleanupBB,
    generateProof,
} from './lib/vk_whitelist_tree.js';
import {
    buildGoldenHeavyOpenPackage,
    DEFAULT_ESCROW_AMOUNT,
    type GoldenHeavyOpenPackage,
    type TestDeviceBundle,
} from './lib/accept_and_open_builder.js';
import { buildGoldenTerminalReleasePackage } from './lib/terminal_release_builder.js';
import { buildAcceptAndOpenProof } from './generate_accept_and_open_proof.js';
import { buildTerminalReleaseProof } from './generate_terminal_release_proof.js';
import { runSettlementProofCore } from './lib/settlement_proof_core.js';

// ============================================================================
// Constants + CLI
// ============================================================================

const CHALLENGE_WINDOW = 5n;
const REAL_RECEIPTS_PATH = 'data/real_receipts.json';

function parseArgs() {
    const args = process.argv.slice(2);
    let nodeUrl = process.env.AZTEC_NODE_URL ?? 'http://localhost:8080';
    let skipTwoTx = false;
    for (let i = 0; i < args.length; i++) {
        if (args[i] === '--node' && args[i + 1]) {
            nodeUrl = args[i + 1];
            i++;
        } else if (args[i] === '--skip-two-tx') {
            skipTwoTx = true;
        }
    }
    return { nodeUrl, skipTwoTx };
}

interface RealReceiptsJson {
    captured_at: string;
    source: string;
    job_id: string;
    receipt_count: number;
    receipts: Array<{
        sequence: number;
        receipt_hex: string;
        verdict?: string;
        prev_hash: string;
    }>;
}

function loadRealReceiptsOrNull(): RealReceiptsJson | null {
    if (!existsSync(REAL_RECEIPTS_PATH)) return null;
    return JSON.parse(readFileSync(REAL_RECEIPTS_PATH, 'utf-8'));
}

/**
 * Verify the off-chain channel's receipt chain hashes properly. This does not
 * touch on-chain state -- it is an audit-style sanity check that the
 * captured receipts actually chain together (each receipt's prev_hash equals
 * sha256(previous receipt bytes)). Demonstrates the off-chain "what the
 * channel processed" side of the state-channel pattern.
 *
 * Returns a short summary suitable for printing.
 */
function inspectRealReceipts(real: RealReceiptsJson): {
    count: number;
    chainOk: boolean;
    finalReceiptHash: string;
} {
    let prevHashHex = '0'.repeat(64);
    let chainOk = true;
    let finalReceiptHash = '';
    for (const r of real.receipts) {
        if (r.prev_hash.toLowerCase() !== prevHashHex.toLowerCase()) {
            chainOk = false;
        }
        const bytes = Buffer.from(r.receipt_hex, 'hex');
        finalReceiptHash = sha256(bytes).toString('hex');
        prevHashHex = finalReceiptHash;
    }
    return { count: real.receipts.length, chainOk, finalReceiptHash };
}

// ============================================================================
// Per-channel helper -- one full open flow ready for either close/finalize or
// terminal release.
// ============================================================================

interface FreshChannel {
    wallet: any;
    sendOpts: any;
    owner: AztecAddress;
    registry: any;
    channel: any;
    golden: GoldenHeavyOpenPackage;
    admissionAuthorityKeyHash: Fr;
    deviceRegVkHash: Fr;
    settlementMerkleProof: { path: string[]; leafIndex: number };
    terminalReleaseMerklePath: Fr[];
    occupiedEpoch: Fr;
    txHashes: { open: string; close?: string; finalize?: string };
    txMetrics: ReceiptMetric[];
}

interface BootResult extends FreshChannel {
    timings: Record<string, number>;
    heavyOpenProvingMs: number;
}

/**
 * Boot a fresh wallet+registry+channel and run the canonical open. Returns
 * everything the caller needs to drive close/finalize/terminal-release.
 *
 * The settlement + terminal-release VK Merkle paths are pre-computed here so the
 * per-flow callers don't pay the (negligible) tree-rebuild cost twice.
 */
async function bootOpenedChannel(opts: {
    nodeUrl: string;
    label: string;
    bundle: TestDeviceBundle;
    bundleJson: ReturnType<typeof loadSettlementBundle>;
    vkTree: ReturnType<typeof loadVkWhitelistTree>;
}): Promise<BootResult> {
    const t = phaseTimer();
    const { nodeUrl, label, bundle, bundleJson, vkTree } = opts;

    console.log(`\n--- ${label}: opening channel ---`);
    t.start('wallet_setup');
    const { wallet, address: owner, sendOpts, accountDeployReceipt } =
        await createTestWallet(nodeUrl);
    t.end('wallet_setup');
    console.log(`   Account: ${owner}`);
    const txMetrics: ReceiptMetric[] = accountDeployReceipt
        ? [receiptMetric(`${label}_account_deploy`, accountDeployReceipt)]
        : [];

    const dealId = Fr.random();
    console.log(`   dealId: ${dealId.toString().slice(0, 18)}...`);

    t.start('registry_setup');
    const {
        registry,
        cellCommitment,
        chainContext,
        admissionAuthorityKeyHash,
        deviceRegVkHash,
        txMetrics: registryTxMetrics,
    } =
        await setupRegistryWithDevice({
            DeviceRegistryContract, wallet, sendOpts, bundle: bundleJson, owner,
        });
    txMetrics.push(...registryTxMetrics.map((metric) => ({
        ...metric,
        label: `${label}_${metric.label}`,
    })));
    t.end('registry_setup');
    console.log(`   Registry: ${registry.address}`);

    t.start('channel_deploy');
    // CP-D3 Stage 2: deploy fixture token + mint privately to client.
    // transcript-v4: token deploy must happen BEFORE the golden builder so
    // deal_terms_commitment_v5 binds the real token address.
    const { token: demoToken, txMetrics: tokenTxMetrics } = await deployTokenAndMintToClient({
        wallet, sendOpts, admin: owner, client: owner,
        amount: DEFAULT_ESCROW_AMOUNT.toBigInt(),
    });
    txMetrics.push(...tokenTxMetrics.map((metric) => ({
        ...metric,
        label: `${label}_${metric.label}`,
    })));

    const golden = await buildGoldenHeavyOpenPackage({
        dealId,
        cellCommitment,
        chainContext,
        registryAddress: registry.address.toField(),
        testDeviceBundle: bundle,
        operator: owner,
        cellAddress: owner,
        clientAddress: owner,
        tokenAddress: demoToken.address,
    });

    const { result: onChainRoot } = await registry.methods
        .get_registry_root()
        .simulate({ from: sendOpts.from });
    if (!new Fr(onChainRoot as bigint).equals(golden.registryRoot)) {
        throw new Error('Registry root drift: on-chain vs. golden package disagree');
    }

    const demoDeal = {
        dealId: golden.dealId,
        rulesCid: golden.rulesCid,
        escrowAmount: golden.escrowAmount,
        maxTransitions: golden.maxTransitions,
        registryRoot: golden.registryRoot,
        admissionProfileCommitment: golden.admissionProfileCommitment,
        deviceBindingCommitment: golden.deviceBindingCommitment,
        cellCommitment: golden.cellCommitment,
        availabilityEpochSnapshot: golden.availabilityEpochSnapshot,
        openingAuthorizationHash: golden.openingAuthorizationHash,
        dealTermsCommitment: golden.dealTermsCommitment,
        chainContext: golden.chainContext,
    };
    const { channel, txMetric: channelDeployMetric } = await deployManufacturingChannel({
        ManufacturingChannelContract,
        wallet, sendOpts,
        vkMerkleRoot: vkTree.root,
        challengeWindow: CHALLENGE_WINDOW,
        registry,
        deal: demoDeal,
        acceptanceWindow: 250n,
    });
    txMetrics.push({ ...channelDeployMetric, label: `${label}_${channelDeployMetric.label}` });
    const initTx = await initAndDeposit({
        wallet, sendOpts, channel, token: demoToken,
        cell: owner,
        deal: demoDeal,
    });
    txMetrics.push({ ...initTx.txMetric, label: `${label}_${initTx.txMetric.label}` });
    t.end('channel_deploy');
    console.log(`   Channel: ${channel.address}`);

    // Pre-compute Merkle paths for the leaves we'll need below.
    const vkHashes = vkTree.leaves.slice(0, vkTree.vkCount).map(Fr.fromString);
    const { layers } = await buildTree(vkHashes);
    const acceptPath = generateProof(VK_LEAF_ACCEPT_AND_OPEN, layers).path.map(Fr.fromString);
    const settlementMerkleProof = generateProof(VK_LEAF_SETTLEMENT, layers);
    const terminalReleaseMerklePath =
        generateProof(VK_LEAF_TERMINAL_RELEASE, layers).path.map(Fr.fromString);

    console.log(`   Generating heavy-open proof (58,396 ACIR)...`);
    t.start('heavy_open_proving');
    const openProof = await buildAcceptAndOpenProof({ golden });
    const heavyOpenProvingMs = t.end('heavy_open_proving');
    console.log(`     proving: ${(heavyOpenProvingMs / 1000).toFixed(1)}s`);

    console.log(`   BatchCall([occupy_for_open, accept_and_open_channel])`);
    t.start('open_tx');
    const openTx = await runCanonicalOpen({
        wallet, sendOpts, registry, channel,
        open: {
            cellCommitment: golden.cellCommitment,
            availabilityEpochSnapshot: golden.availabilityEpochSnapshot,
            dealTermsCommitment: golden.dealTermsCommitment,
            partialOpenHandle: golden.partialOpenHandle,
            proof: openProof,
            vkMerklePath: acceptPath,
        },
    });
    txMetrics.push({ ...openTx.txMetric, label: `${label}_${openTx.txMetric.label}` });
    t.end('open_tx');
    console.log(`     open tx: ${openTx.txHash}`);

    const status = await readChannelStatus(channel, owner);
    if (status !== STATUS_OPEN) {
        throw new Error(`open did not flip status to OPEN (got ${statusLabel(status)})`);
    }
    const latest = await readLatestReceiptHash(channel, owner);
    if (!latest.equals(golden.receipt0Hash)) {
        throw new Error('latest_receipt_hash != receipt_0_hash after canonical open');
    }
    console.log(`     status: ${statusLabel(status)}`);

    const occupiedEpoch = new Fr(golden.availabilityEpochSnapshot.toBigInt() + 1n);

    return {
        wallet, sendOpts, owner, registry, channel, golden,
        admissionAuthorityKeyHash, deviceRegVkHash,
        settlementMerkleProof, terminalReleaseMerklePath, occupiedEpoch,
        txHashes: { open: openTx.txHash },
        txMetrics,
        timings: t.summary(),
        heavyOpenProvingMs,
    };
}

// ============================================================================
// Main demo
// ============================================================================

interface DemoSummary {
    nodeUrl: string;
    sameTx: {
        openTxHash: string;
        closeTxHash?: string;
        finalizeBlocksMined?: number;
        terminalReleaseTxHash: string;
        finalStatus: string;
        settledSequence: string;
        timings: Record<string, number>;
        txMetrics: ReceiptMetric[];
    };
    twoTx?: {
        openTxHash: string;
        terminalTxHash: string;
        releaseTxHash: string;
        timings: Record<string, number>;
        txMetrics: ReceiptMetric[];
    };
    realReceipts: { found: boolean; count: number; chainOk: boolean } | null;
}

async function buildReceiptOnlySettlementProof(opts: {
    golden: GoldenHeavyOpenPackage;
    sequence: number;
}): Promise<{
    vkAsFields: string[];
    proofAsFields: string[];
    publicInputs: string[];
    vkHash: string;
    provingTimeMs: number;
    verifyTimeMs: number;
    metadata: Record<string, unknown>;
}> {
    const { golden, sequence } = opts;
    if (sequence !== 1) {
        throw new Error('full_demo receipt-only settlement currently expects sequence 1');
    }
    if (!existsSync(SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH)) {
        throw new Error(
            `${SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH} not found; ` +
            `run: cd circuit && nargo compile --package ${SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME}`,
        );
    }

    const originHash = sha256(golden.receipt0Bytes);
    const receipt = buildMockReceipt({
        jobId: fieldToJobIdBytes(golden.dealId),
        sequence,
        prevHash: originHash,
        originHash,
        commandDigest: sha256(Buffer.from('receipt-only-full-demo-seq-1')),
        timestampMs: 1_700_000_000_001n,
    });
    signReceipt(receipt, golden.jetsonEcdsaKey.privateKey).copy(receipt, OFF_JETSON_SIG);
    cosignReceipt(receipt, golden.clientEcdsaKey.privateKey).copy(receipt, OFF_CLIENT_COSIG);

    const circuitJson = JSON.parse(readFileSync(SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH, 'utf-8'));
    const result = await runSettlementProofCore({
        sequence,
        receiptBytes: receipt,
        receipt0Bytes: golden.receipt0Bytes,
        jetsonPubkeyX: golden.jetsonEcdsaKey.pubkeyX,
        jetsonPubkeyY: golden.jetsonEcdsaKey.pubkeyY,
        clientPubkeyX: golden.clientEcdsaKey.pubkeyX,
        clientPubkeyY: golden.clientEcdsaKey.pubkeyY,
        circuitJson,
        schemaVersion: SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA,
        circuitName: SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME,
        backendLabel: 'native-unix-socket',
        threads: 1,
    });
    const artifact = result.artifact as {
        vkAsFields: string[];
        proofAsFields: string[];
        publicInputs: string[];
        vkHash: string;
        metadata: Record<string, unknown>;
    };

    return {
        vkAsFields: artifact.vkAsFields,
        proofAsFields: artifact.proofAsFields,
        publicInputs: artifact.publicInputs,
        vkHash: artifact.vkHash,
        provingTimeMs: Number(artifact.metadata.provingTimeMs ?? 0),
        verifyTimeMs: Number(artifact.metadata.verifyTimeMs ?? 0),
        metadata: artifact.metadata,
    };
}

async function runFullDemo(nodeUrl: string, skipTwoTx: boolean): Promise<DemoSummary> {
    console.log('================================================================');
    console.log('  B11 Full-Lifecycle Demo (canonical open + terminal release)  ');
    console.log('================================================================');
    console.log(`  Node URL: ${nodeUrl}`);
    console.log(`  Two-tx flow: ${skipTwoTx ? 'SKIP' : 'enabled'}`);

    // --- Step 1: prereq IO ---------------------------------------------
    console.log('\n[1] Loading prerequisites');
    const bundleJson = loadSettlementBundle();
    const vkTree = loadVkWhitelistTree();
    assertSettlementVkSlot(vkTree);
    const bundle: TestDeviceBundle = bundleJsonToTestDeviceBundle(bundleJson);
    console.log(`   VK tree root: ${vkTree.root.toString().slice(0, 18)}...  (${vkTree.vkCount} leaves)`);

    // --- Step 2: off-chain receipt audit -------------------------------
    console.log('\n[2] Off-chain channel sanity');
    const real = loadRealReceiptsOrNull();
    let realSummary: DemoSummary['realReceipts'] = null;
    if (real !== null) {
        const inspect = inspectRealReceipts(real);
        realSummary = { found: true, count: inspect.count, chainOk: inspect.chainOk };
        console.log(`   Loaded ${inspect.count} real Jetson receipts (chain-ok: ${inspect.chainOk})`);
        console.log(`   Final off-chain receipt hash: 0x${inspect.finalReceiptHash.slice(0, 32)}...`);
    } else {
        console.log(`   ${REAL_RECEIPTS_PATH} not found -- skipping off-chain audit`);
        realSummary = null;
    }

    // --- Step 3: same-tx happy path ------------------------------------
    console.log('\n[3] HAPPY PATH (same-tx terminal-release flavour)');
    const main = await bootOpenedChannel({
        nodeUrl,
        label: 'same-tx',
        bundle, bundleJson, vkTree,
    });

    // ---- Step 4: receipt-only settlement + close + finalize -----------
    console.log('\n[4] Generating receipt-only settlement proof (3,938 ACIR)');
    const tCosig = phaseTimer();
    tCosig.start('cosig_proving');
    const settlementProof = await buildReceiptOnlySettlementProof({
        golden: main.golden,
        sequence: 1,
    });
    tCosig.end('cosig_proving');
    console.log(`   proving: ${(settlementProof.provingTimeMs / 1000).toFixed(1)}s`);
    console.log(`   settlement VK: ${settlementProof.vkHash}`);

    console.log('\n[5] close_channel(...)');
    tCosig.start('close_tx');
    const closeReceipt = await main.channel.methods
            .close_channel(
            settlementProof.vkAsFields as unknown as FieldLike[],
            settlementProof.proofAsFields as unknown as FieldLike[],
            settlementProof.publicInputs as unknown as FieldLike[],
            main.settlementMerkleProof.path as unknown as FieldLike[],
            main.settlementMerkleProof.leafIndex as unknown as FieldLike,
        )
        .send(main.sendOpts);
    const closeTxHash = closeReceipt.receipt.txHash?.toString?.() ?? String(closeReceipt.receipt.txHash);
    const closeTxMetric = receiptMetric('same-tx_close_channel', closeReceipt.receipt);
    tCosig.end('close_tx');
    main.txHashes.close = closeTxHash;
    console.log(`   close tx: ${closeTxHash}`);

    const settledAfterClose = await readSettledSequence(main.channel, main.owner);
    console.log(`   settled_sequence after close: ${settledAfterClose} / ${main.golden.maxTransitions.toBigInt()}`);

    console.log(`\n[6] Mining ${Number(CHALLENGE_WINDOW) + 1} blocks past challenge window`);
    tCosig.start('advance_blocks');
    const blocksMined = Number(CHALLENGE_WINDOW) + 1;
    await advanceBlocksByDeploy({
        n: blocksMined,
        DeviceRegistryContract,
        wallet: main.wallet,
        sendOpts: main.sendOpts,
        admissionAuthorityKeyHash: main.admissionAuthorityKeyHash,
        deviceRegVkHash: main.deviceRegVkHash,
        chainContext: main.golden.chainContext,
    });
    tCosig.end('advance_blocks');

    console.log('\n[7] finalize(settled_sequence)');
    tCosig.start('finalize_tx');
    const finSettledSeq = await readSettledSequence(main.channel, main.owner);
    const finalizeReceipt = await main.channel.methods
        .finalize(new Fr(finSettledSeq) as unknown as FieldLike)
        .send({ ...main.sendOpts, additionalScopes: [main.channel.address] });
    tCosig.end('finalize_tx');
    main.txHashes.finalize =
        finalizeReceipt.receipt.txHash?.toString?.() ?? String(finalizeReceipt.receipt.txHash);
    const finalizeTxMetric = receiptMetric('same-tx_finalize', finalizeReceipt.receipt);
    const statusAfterFinalize = await readChannelStatus(main.channel, main.owner);
    if (statusAfterFinalize !== STATUS_FINALIZED) {
        throw new Error(`finalize did not flip status to FINALIZED (got ${statusLabel(statusAfterFinalize)})`);
    }
    console.log(`   status: ${statusLabel(statusAfterFinalize)}`);
    console.log(`   finalize tx: ${main.txHashes.finalize}`);

    // ---- Step 8: terminal release (same-tx BatchCall) ----------------
    console.log('\n[8] Terminal-release (same-tx BatchCall: terminal_release + release_after_terminal_receipt)');
    console.log('   Building golden terminal-release package + proof');
    tCosig.start('terminal_release_proving');
    const releaseGolden = buildGoldenTerminalReleasePackage(main.golden, {
        // After finalize the channel's `latest_receipt_hash` still equals
        // receipt_0_hash (close/dispute write final_receipt_hash, NOT latest).
        // Default builder chains from sha256(receipt_0Bytes) which matches
        // R4's `linked_to_latest` branch -- no override needed.
    });
    const releaseProof = await buildTerminalReleaseProof({
        openGolden: main.golden,
        release: releaseGolden,
    });
    const releaseProvingMs = tCosig.end('terminal_release_proving');
    console.log(`     proving: ${(releaseProvingMs / 1000).toFixed(1)}s`);

    // Operator-supplied 32-byte randomness for the AvailabilityReleaseTicket
    // (R7 non-zero, must derive the same commitment off-chain so the
    // registry's nested call into spend_release_ticket re-binds correctly).
    const ticketRandomness = bytes32ToField(randomBytes(32));
    console.log(`   ticket_randomness: ${ticketRandomness.toString().slice(0, 18)}...`);

    // Re-derive the ticket commitment + terminal-mint nullifier off-chain
    // for the demo log -- both are auditable cross-checks the operator can
    // run before submitting the tx.
    const expectedTicketCommitment = await computeAvailabilityReleaseTicketCommitment({
        dealTermsCommitment: main.golden.dealTermsCommitment,
        cellCommitment: main.golden.cellCommitment,
        occupiedEpoch: main.occupiedEpoch,
        randomness: ticketRandomness,
        owner: main.owner,
    });
    const expectedMintNullifier = await computeTerminalMintNullifier(
        main.golden.dealTermsCommitment,
        main.golden.cellCommitment,
        main.occupiedEpoch,
    );
    console.log(`     expected ticket commitment: ${expectedTicketCommitment.toString().slice(0, 18)}...`);
    console.log(`     expected MFG_TM_V1 nullifier: ${expectedMintNullifier.toString().slice(0, 18)}...`);

    tCosig.start('terminal_release_tx');
    const releaseBatch = await runTerminalReleaseBatch({
        wallet: main.wallet,
        sendOpts: main.sendOpts,
        channel: main.channel,
        registry: main.registry,
        release: {
            proof: releaseProof,
            vkMerklePath: main.terminalReleaseMerklePath,
            operator: main.owner,
            ticketRandomness,
            dealTermsCommitment: main.golden.dealTermsCommitment,
            cellCommitment: main.golden.cellCommitment,
            occupiedEpoch: main.occupiedEpoch,
        },
    });
    tCosig.end('terminal_release_tx');
    console.log(`   terminal-release tx: ${releaseBatch.txHash}`);
    const sameTxMetrics = [
        ...main.txMetrics,
        closeTxMetric,
        finalizeTxMetric,
        { ...releaseBatch.txMetric, label: `same-tx_${releaseBatch.txMetric.label}` },
    ];

    // Verify cell flipped back to AVAILABLE at occupied_epoch + 1.
    const successorEpoch = new Fr(main.occupiedEpoch.toBigInt() + 1n);
    const probeDealTermsCommitment = Fr.random();
    await main.registry.methods
        .occupy_for_open(
            main.golden.cellCommitment as unknown as FieldLike,
            successorEpoch as unknown as FieldLike,
            probeDealTermsCommitment as unknown as FieldLike,
        )
        .simulate({ from: main.sendOpts.from });
    console.log(`   cell AVAILABLE at epoch ${successorEpoch.toBigInt()} (verified via probe simulate)`);

    // Merge the cosig/close/release timings into the same-tx leg's totals.
    const sameTxTimings = { ...main.timings, ...tCosig.summary() };
    sameTxTimings['cosig_proving'] = settlementProof.provingTimeMs;
    sameTxTimings['heavy_open_proving'] = main.heavyOpenProvingMs;

    // ---- Step 9: optional second leg -- two-tx terminal-release ------
    let twoTxOut: DemoSummary['twoTx'] = undefined;
    if (!skipTwoTx) {
        console.log('\n[9] SECOND LEG (two-tx terminal-release flavour)');
        const second = await bootOpenedChannel({
            nodeUrl,
            label: 'two-tx',
            bundle, bundleJson, vkTree,
        });

        console.log('\n[10] Terminal-release (two-tx: terminal_release then release_after_terminal_receipt)');
        const tRel2 = phaseTimer();
        tRel2.start('terminal_release_proving');
        const release2Golden = buildGoldenTerminalReleasePackage(second.golden, {});
        const release2Proof = await buildTerminalReleaseProof({
            openGolden: second.golden,
            release: release2Golden,
        });
        tRel2.end('terminal_release_proving');

        const ticketRandomness2 = bytes32ToField(randomBytes(32));
        tRel2.start('terminal_release_tx');
        const twoTxResult = await runTerminalReleaseTwoTx({
            sendOpts: second.sendOpts,
            channel: second.channel,
            registry: second.registry,
            release: {
                proof: release2Proof,
                vkMerklePath: second.terminalReleaseMerklePath,
                operator: second.owner,
                ticketRandomness: ticketRandomness2,
                dealTermsCommitment: second.golden.dealTermsCommitment,
                cellCommitment: second.golden.cellCommitment,
                occupiedEpoch: second.occupiedEpoch,
            },
        });
        tRel2.end('terminal_release_tx');

        // Successor-epoch probe.
        const succ2 = new Fr(second.occupiedEpoch.toBigInt() + 1n);
        await second.registry.methods
            .occupy_for_open(
                second.golden.cellCommitment as unknown as FieldLike,
                succ2 as unknown as FieldLike,
                Fr.random() as unknown as FieldLike,
            )
            .simulate({ from: second.sendOpts.from });
        console.log(`   terminal_release tx: ${twoTxResult.terminalTxHash}`);
        console.log(`   release_after_terminal_receipt tx: ${twoTxResult.releaseTxHash}`);
        console.log(`   cell AVAILABLE at epoch ${succ2.toBigInt()} (verified via probe simulate)`);

        twoTxOut = {
            openTxHash: second.txHashes.open,
            terminalTxHash: twoTxResult.terminalTxHash,
            releaseTxHash: twoTxResult.releaseTxHash,
            timings: { ...second.timings, ...tRel2.summary() },
            txMetrics: [
                ...second.txMetrics,
                ...twoTxResult.txMetrics.map((metric) => ({
                    ...metric,
                    label: `two-tx_${metric.label}`,
                })),
            ],
        };
        twoTxOut.timings['heavy_open_proving'] = second.heavyOpenProvingMs;

        await second.wallet.stop();
    }

    // ---- Wrap up ------------------------------------------------------
    await cleanupBB();
    await main.wallet.stop();

    const summary: DemoSummary = {
        nodeUrl,
        sameTx: {
            openTxHash: main.txHashes.open,
            closeTxHash: main.txHashes.close,
            finalizeBlocksMined: blocksMined,
            terminalReleaseTxHash: releaseBatch.txHash,
            finalStatus: statusLabel(statusAfterFinalize),
            settledSequence: settledAfterClose.toString(),
            timings: sameTxTimings,
            txMetrics: sameTxMetrics,
        },
        twoTx: twoTxOut,
        realReceipts: realSummary,
    };

    return summary;
}

// ============================================================================
// Print summary
// ============================================================================

function printSummary(s: DemoSummary): void {
    console.log('\n================================================================');
    console.log('                    Full Demo -- Summary                       ');
    console.log('================================================================');
    console.log(`Node:              ${s.nodeUrl}`);
    console.log(`Final status:      ${s.sameTx.finalStatus}`);
    console.log(`Settled sequence:  ${s.sameTx.settledSequence}`);
    console.log(`Blocks mined:      ${s.sameTx.finalizeBlocksMined}`);
    if (s.realReceipts !== null) {
        const tag = s.realReceipts.chainOk ? 'OK' : 'BROKEN';
        console.log(`Real receipts:     ${s.realReceipts.count} loaded, chain ${tag}`);
    } else {
        console.log(`Real receipts:     not present (skipped)`);
    }
    console.log('\nTransaction hashes (same-tx leg):');
    console.log(`  open                   ${s.sameTx.openTxHash}`);
    console.log(`  close_channel          ${s.sameTx.closeTxHash}`);
    console.log(`  terminal_release batch ${s.sameTx.terminalReleaseTxHash}`);

    console.log('\nPer-phase timings (same-tx leg):');
    const total = Object.values(s.sameTx.timings).reduce((a, b) => a + b, 0);
    const nameWidth = Math.max(20, ...Object.keys(s.sameTx.timings).map(n => n.length));
    for (const [k, v] of Object.entries(s.sameTx.timings)) {
        console.log(`  ${k.padEnd(nameWidth)} ${(v / 1000).toFixed(2).padStart(8)} s`);
    }
    console.log(`  ${'TOTAL'.padEnd(nameWidth)} ${(total / 1000).toFixed(2).padStart(8)} s`);

    console.log('\nAztec receipt fees (same-tx leg, SponsoredFPC fee-juice):');
    for (const metric of s.sameTx.txMetrics) {
        console.log(`  ${String(metric.label).padEnd(36)} fee=${metric.transaction_fee ?? 'n/a'} tx=${metric.tx_hash}`);
    }

    if (s.twoTx) {
        console.log('\nTransaction hashes (two-tx leg):');
        console.log(`  open                            ${s.twoTx.openTxHash}`);
        console.log(`  terminal_release                ${s.twoTx.terminalTxHash}`);
        console.log(`  release_after_terminal_receipt  ${s.twoTx.releaseTxHash}`);
        console.log('\nPer-phase timings (two-tx leg):');
        const total2 = Object.values(s.twoTx.timings).reduce((a, b) => a + b, 0);
        const w2 = Math.max(20, ...Object.keys(s.twoTx.timings).map(n => n.length));
        for (const [k, v] of Object.entries(s.twoTx.timings)) {
            console.log(`  ${k.padEnd(w2)} ${(v / 1000).toFixed(2).padStart(8)} s`);
        }
        console.log(`  ${'TOTAL'.padEnd(w2)} ${(total2 / 1000).toFixed(2).padStart(8)} s`);
        console.log('\nAztec receipt fees (two-tx leg, SponsoredFPC fee-juice):');
        for (const metric of s.twoTx.txMetrics) {
            console.log(`  ${String(metric.label).padEnd(36)} fee=${metric.transaction_fee ?? 'n/a'} tx=${metric.tx_hash}`);
        }
    }
    console.log('================================================================\n');
}

// ============================================================================
// Main
// ============================================================================

const { nodeUrl, skipTwoTx } = parseArgs();

// Export for tests; only invoke main() when the script is run directly.
export { runFullDemo, type DemoSummary };

const isMain = process.argv[1] && process.argv[1].endsWith('full_demo.ts');
if (isMain) {
    runFullDemo(nodeUrl, skipTwoTx)
        .then((summary) => {
            printSummary(summary);
            process.exit(0);
        })
        .catch((err) => {
            console.error('full_demo error:', err);
            process.exit(1);
        });
}

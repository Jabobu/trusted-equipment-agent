/**
 * Client role action: close and finalize a distributed live channel.
 *
 * Consumes a live receipt-only settlement proof generated from
 * live_receipts.json after q9 execution.
 */

import type { FieldLike } from '@aztec-labs/aztec.js/abi';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { TxHash } from '@aztec-labs/stdlib/tx';
import { TokenContract } from '@aztec-labs/noir-contracts.js/Token';
import { closeSync, existsSync, fchmodSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import { ManufacturingChannelContract } from '../../contract/artifacts/ManufacturingChannel.js';
import { DeviceRegistryContract } from '../../registry_contract/artifacts/DeviceRegistry.js';
import {
    STATUS_CLOSE_PENDING,
    STATUS_DISPUTED,
    STATUS_FINALIZED,
    VK_LEAF_SETTLEMENT,
    SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA,
    assertSettlementVkSlot,
    advanceBlocksByDeploy,
    createTestWallet,
    loadVkWhitelistTree,
    readChannelStatus,
    readSettledSequence,
    receiptMetric,
    statusLabel,
} from '../../scripts/lib/utils.js';
import { registryDeploymentFieldsFromManifest } from '../../scripts/lib/distributed_registry_manifest.js';
import {
    assertClosePreflight,
    assertClosePendingContinuationPreflight,
    assertDisputedContinuationPreflight,
    assertFinalizePostconditions,
    frHex,
    readOnchainChannelState,
    requireFrEqual,
} from '../../scripts/lib/onchain_preflight.js';
import { assertSettlementProofVkMatchesWhitelist } from '../../scripts/lib/settlement_vk_preflight.js';
import {
    registerAndVerifyPublishedContractInstance,
    serializeContractInstanceReport,
} from '../../scripts/lib/contract_instance_checks.js';
import { buildTree, generateProof } from '../../scripts/lib/vk_whitelist_tree.js';
import { stopWalletAfterReceiptSync, waitForReceiptSync } from '../../scripts/lib/receipt_sync.js';
import {
    txMeasurementFromEnv,
    sendWithTxMeasurement,
} from '../../scripts/lib/tx_measurement.js';
import {
    assertSettlementActorAddress,
    parseSettlementActorRole,
    resolveSettlementActor,
    settlementActorMetricFields,
    type SettlementActorRole,
} from '../../scripts/lib/settlement_actor.js';

/** Publish readback durably. The random suffix avoids PID reuse after a crash. */
/** Mode a direct write would have produced: keep an existing file's mode, else 0666 minus the umask. */
export function publicationMode(path: string): number {
    try {
        return statSync(path).mode & 0o7777;
    } catch (error: any) {
        if (error?.code !== 'ENOENT') throw error;
        // process.umask() without an argument is deprecated; read it by setting and restoring.
        const mask = process.umask(0o077);
        process.umask(mask);
        return 0o666 & ~mask;
    }
}

export function writeReadbackEffect(outPath: string, manifest: unknown, beforeRename?: () => void): void {
    mkdirSync(dirname(outPath), { recursive: true });
    const temporary = `${outPath}.${process.pid}.${randomBytes(16).toString('hex')}.tmp`;
    const mode = publicationMode(outPath);
    let created = false;
    try {
        const fd = openSync(temporary, 'wx', 0o600);
        created = true;
        try {
            writeFileSync(fd, JSON.stringify(manifest, null, 2) + '\n');
            fchmodSync(fd, mode);
            fsyncSync(fd);
        } finally {
            closeSync(fd);
        }
        beforeRename?.();
        renameSync(temporary, outPath);
        created = false;
        const directory = openSync(dirname(outPath), 'r');
        try { fsyncSync(directory); } finally { closeSync(directory); }
    } finally {
        if (created) {
            try { unlinkSync(temporary); } catch (error: any) {
                if (error?.code !== 'ENOENT') throw error;
            }
        }
    }
}

interface Args {
    nodeUrl: string;
    manifest?: string;
    proof?: string;
    out?: string;
    walletAlias?: string;
    actorRole: SettlementActorRole;
    challengeWindow?: bigint;
    continueClosePending: boolean;
    continueDisputed: boolean;
    closeOnly: boolean;
    readbackClose: boolean;
    readbackFinalize: boolean;
    finalizeOnly: boolean;
    expectedCloseTxHash?: string;
    expectedDisputeTxHash?: string;
    expectedFinalizeTxHash?: string;
    expectedFinalizeSequence?: bigint;
    expectedFinalizeHash?: string;
    expectedFinalizeAnchor?: string;
    expectedFinalizeWindow?: bigint;
    vkWhitelist: string;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/client/distributed_client_close_finalize.ts \\
    --manifest deployment_manifest.json \\
    --proof live_cosig_proof.json

Options:
  --node URL             Aztec node URL. Default: AZTEC_NODE_URL or localhost.
  --out PATH             Updated manifest path. Default: overwrite --manifest.
  --actor-role ROLE      client | cell. Default: client.
  --wallet-alias NAME    Selected party's wallet alias. Default: manifest value.
  --vk-whitelist PATH    Default: AZTEC_VK_WHITELIST_PATH or data/vk_whitelist.json.
  --challenge-window N   Expected window for a bound close readback.
  --continue-close-pending
                         Require CLOSE_PENDING state and do not submit close_channel.
  --expected-close-tx-hash HEX
                         Required with --continue-close-pending; must be mined successfully.
  --finalize-only        Read chain status and simulate finalize at its settled sequence.
                         Never advances blocks or deploys; no proof or predecessor hash required.
  --close-only           Submit close_channel, require CLOSE_PENDING, write the manifest,
                         and stop before block advancement or finalization.
  --continue-disputed
                         Require DISPUTED state and finalize from the supplied higher proof.
  --expected-dispute-tx-hash HEX
                         Required with --continue-disputed; must be mined successfully.
`;
}

export function parseArgs(argv: string[]): Args {
    const args: Args = {
        nodeUrl: process.env.AZTEC_NODE_URL ?? 'http://localhost:8080',
        continueClosePending: false,
        continueDisputed: false,
        closeOnly: false,
        readbackClose: false,
        readbackFinalize: false,
        finalizeOnly: false,
        actorRole: 'client',
        vkWhitelist: process.env.AZTEC_VK_WHITELIST_PATH ?? 'data/vk_whitelist.json',
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        } else if (arg === '--node' && argv[i + 1]) {
            args.nodeUrl = argv[++i];
        } else if (arg === '--manifest' && argv[i + 1]) {
            args.manifest = argv[++i];
        } else if (arg === '--proof' && argv[i + 1]) {
            args.proof = argv[++i];
        } else if (arg === '--out' && argv[i + 1]) {
            args.out = argv[++i];
        } else if (arg === '--wallet-alias' && argv[i + 1]) {
            args.walletAlias = argv[++i];
        } else if (arg === '--vk-whitelist' && argv[i + 1]) {
            args.vkWhitelist = argv[++i];
        } else if (arg === '--actor-role' && argv[i + 1]) {
            args.actorRole = parseSettlementActorRole(argv[++i]);
        } else if (arg === '--challenge-window' && argv[i + 1]) {
            args.challengeWindow = BigInt(argv[++i]);
        } else if (arg === '--continue-close-pending') {
            args.continueClosePending = true;
        } else if (arg === '--continue-disputed') {
            args.continueDisputed = true;
        } else if (arg === '--finalize-only') {
            args.finalizeOnly = true;
        } else if (arg === '--close-only') {
            args.closeOnly = true;
        } else if (arg === '--readback-close') {
            args.readbackClose = true;
        } else if (arg === '--readback-finalize') {
            args.readbackFinalize = true;
        } else if (arg === '--expected-finalize-tx-hash' && argv[i + 1]) {
            args.expectedFinalizeTxHash = argv[++i];
        } else if (arg === '--expected-finalize-sequence' && argv[i + 1]) {
            args.expectedFinalizeSequence = BigInt(argv[++i]);
        } else if (arg === '--expected-finalize-hash' && argv[i + 1]) {
            args.expectedFinalizeHash = argv[++i];
        } else if (arg === '--expected-finalize-anchor' && argv[i + 1]) {
            args.expectedFinalizeAnchor = argv[++i];
        } else if (arg === '--expected-finalize-window' && argv[i + 1]) {
            args.expectedFinalizeWindow = BigInt(argv[++i]);
        } else if (arg === '--expected-close-tx-hash' && argv[i + 1]) {
            args.expectedCloseTxHash = argv[++i];
        } else if (arg === '--expected-dispute-tx-hash' && argv[i + 1]) {
            args.expectedDisputeTxHash = argv[++i];
        } else if (arg === '--vk-leaf-index') {
            throw new Error('--vk-leaf-index is not supported for settlement; the settlement leaf is fixed');
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.manifest) throw new Error('missing --manifest');
    const finalReadbackInputs = [args.expectedFinalizeTxHash, args.expectedFinalizeSequence,
        args.expectedFinalizeHash, args.expectedFinalizeAnchor, args.expectedFinalizeWindow];
    if (args.readbackFinalize !== finalReadbackInputs.every(value => value !== undefined)
            || (!args.readbackFinalize && finalReadbackInputs.some(value => value !== undefined))
            || (args.readbackFinalize && (!args.finalizeOnly || args.readbackClose
                || args.expectedFinalizeSequence! < 0n || args.expectedFinalizeWindow! < 0n
                || ![args.expectedFinalizeTxHash, args.expectedFinalizeHash, args.expectedFinalizeAnchor]
                    .every(value => /^0x[0-9a-f]{64}$/.test(value!))))) {
        throw new Error('finalize readback requires finalize-only and canonical expected receipt, sequence, hashes and window');
    }
    if (args.readbackClose && (!args.closeOnly || !args.continueClosePending || args.continueDisputed || args.finalizeOnly || args.challengeWindow === undefined || args.challengeWindow < 0n)) {
        throw new Error('--readback-close requires --close-only, --continue-close-pending and a nonnegative --challenge-window');
    }
    if (!args.proof && !args.finalizeOnly) throw new Error('missing --proof');
    if (args.finalizeOnly && (args.proof || args.closeOnly || args.continueClosePending || args.continueDisputed || args.expectedCloseTxHash || args.expectedDisputeTxHash || args.challengeWindow !== undefined)) throw new Error('--finalize-only cannot be combined with close, continuation, proof, or challenge-window options');
    if (args.continueClosePending !== (args.expectedCloseTxHash !== undefined)) {
        throw new Error(
            '--continue-close-pending and --expected-close-tx-hash must be supplied together',
        );
    }
    if (args.continueDisputed !== (args.expectedDisputeTxHash !== undefined)) {
        throw new Error(
            '--continue-disputed and --expected-dispute-tx-hash must be supplied together',
        );
    }
    if (Number(args.continueClosePending) + Number(args.continueDisputed) + Number(args.closeOnly) > (args.readbackClose ? 2 : 1)) {
        throw new Error(
            '--continue-close-pending, --continue-disputed, and --close-only are mutually exclusive',
        );
    }
    if (
        args.expectedCloseTxHash !== undefined &&
        !/^0x[0-9a-f]{64}$/.test(args.expectedCloseTxHash)
    ) {
        throw new Error('--expected-close-tx-hash must be a canonical 32-byte field');
    }
    if (
        args.expectedDisputeTxHash !== undefined &&
        !/^0x[0-9a-f]{64}$/.test(args.expectedDisputeTxHash)
    ) {
        throw new Error('--expected-dispute-tx-hash must be a canonical 32-byte field');
    }
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const manifestPath = resolve(args.manifest!);
    const outPath = resolve(args.out ?? args.manifest!);
    const manifest = readJson(manifestPath);
    if (args.finalizeOnly) return finalizeOnly(args, manifest, outPath);
    const proofPath = resolve(args.proof!);
    const proof = readJson(proofPath);

    if (manifest.schema_version !== 'distributed_deployment_manifest_v1') {
        throw new Error(`unexpected manifest schema: ${manifest.schema_version}`);
    }
    if (manifest.status !== 'OPEN_ACCEPTED') {
        console.warn(`manifest status is ${manifest.status}; on-chain status is authoritative for close/finalize`);
    }
    if (proof.schema_version !== SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA) {
        throw new Error(`unexpected proof schema: ${proof.schema_version}`);
    }
    if (!Array.isArray(proof.publicInputs) || proof.publicInputs.length !== 6) {
        throw new Error(
            `settlement proof publicInputs must have 6 fields, got ` +
            `${Array.isArray(proof.publicInputs) ? proof.publicInputs.length : 'missing'}`,
        );
    }

    const dealId = frFromHex(manifest.run?.deal_id_hex, 'manifest.run.deal_id_hex');
    const proofDealId = frFromAny(proof.publicInputs?.[1], 'proof.publicInputs[1]');
    if (dealId.toBigInt() !== proofDealId.toBigInt()) {
        throw new Error('proof deal_id does not match manifest');
    }
    const settledSequence = frFromAny(proof.publicInputs?.[2], 'proof.publicInputs[2]');
    const maxTransitionsText = manifest.deal_terms?.max_transitions;
    let maxTransitions: Fr;
    if (args.actorRole === 'cell') {
        // Authenticated provider terms need not be padded to 32 bytes; the
        // OPEN builder accepts the same hexadecimal representation.
        if (typeof maxTransitionsText !== 'string' || !/^(?:0x)?[0-9a-fA-F]+$/.test(maxTransitionsText)) {
            throw new Error('max_transitions must be a hexadecimal field');
        }
        maxTransitions = new Fr(BigInt(`0x${maxTransitionsText.replace(/^0x/, '')}`));
    } else {
        maxTransitions = frFromHex(maxTransitionsText, 'max_transitions');
    }
    // Workflow policy only: the contract currently clamps over-cap sequences
    // at finalize. The protocol decision is tracked outside this runtime path.
    if (settledSequence.toBigInt() > maxTransitions.toBigInt()) {
        throw new Error('settled sequence exceeds max_transitions');
    }

    const actor = resolveSettlementActor({
        role: args.actorRole,
        manifest,
        walletAliasOverride: args.walletAlias,
    });
    const { wallet, address: actorAddress, sendOpts } = await createTestWallet(
        args.nodeUrl,
        { alias: actor.walletAlias, ephemeral: false, reuseExisting: true },
    );
    assertSettlementActorAddress(actor, actorAddress);
    try {
        const aztecNode = createAztecNodeClient(args.nodeUrl);
        const channelAddress = parseAddress(manifest.deployed?.channel_address, 'channel_address');
        const registryAddress = parseAddress(manifest.deployed?.registry_address, 'registry_address');
        const tokenAddress = parseAddress(manifest.deployed?.token_address, 'token_address');
        const registryVerification = await registerAndVerifyPublishedContractInstance({
            address: registryAddress,
            artifact: DeviceRegistryContract.artifact,
            wallet,
            aztecNode,
            assertions: {
                requireSuppliedInstance: false,
                requireComputedAddressMatch: false,
                requireInitialized: true,
            },
        });
        const channelVerification = await registerAndVerifyPublishedContractInstance({
            address: channelAddress,
            artifact: ManufacturingChannelContract.artifact,
            channelInstanceHex: requiredHex(
                manifest.deployed?.channel_instance_hex,
                'deployed.channel_instance_hex',
            ),
            wallet,
            aztecNode,
            assertions: { requireInitialized: true },
        });
        // Finalization transfers escrow through the token contract. A Cell-side
        // PXE did not deploy or fund that token, so it may not already know the
        // published instance even though it holds the required routing note.
        // Register the published instance before either the premature-finalize
        // guard or a real finalization is simulated.
        const tokenVerification = await registerAndVerifyPublishedContractInstance({
            address: tokenAddress,
            artifact: TokenContract.artifact,
            wallet,
            aztecNode,
            assertions: {
                requireSuppliedInstance: false,
                requireComputedAddressMatch: false,
                requireInitialized: true,
            },
        });
        const channel = await ManufacturingChannelContract.at(channelAddress, wallet);
        const registry = await DeviceRegistryContract.at(registryAddress, wallet);

        const vkTree = loadVkWhitelistTree(resolve(args.vkWhitelist));
        assertSettlementVkSlot(vkTree);
        assertSettlementProofVkMatchesWhitelist({ proof, vkTree, manifest });
        const vkHashes = vkTree.leaves.slice(0, vkTree.vkCount).map((x: string) => Fr.fromString(x));
        const { layers } = await buildTree(vkHashes);
        const merkle = generateProof(VK_LEAF_SETTLEMENT, layers);
        const vkMerklePath = merkle.path.map((x: string) => Fr.fromString(x));
        if (args.continueClosePending || args.continueDisputed) {
            const expectedHash = args.expectedCloseTxHash ?? args.expectedDisputeTxHash!;
            const receipt = await aztecNode.getTxReceipt(TxHash.fromString(expectedHash));
            if (!receipt.isMined() || !receipt.hasExecutionSucceeded()) {
                throw new Error('expected predecessor transaction is not mined successfully');
            }
            await waitForReceiptSync(wallet, receipt);
        }
        const beforeClose = await readOnchainChannelState({
            nodeUrl: args.nodeUrl,
            channel,
            registry,
            from: actorAddress,
        });
        const proofBaselineReceipt0Hash = proofReceipt0Hash(proof);
        let predecessorReceipt: any;
        let predecessorKind: 'close' | 'dispute' = 'close';
        if (args.continueDisputed) {
            predecessorKind = 'dispute';
            assertDisputedContinuationPreflight({
                state: beforeClose,
                proof,
            });
            predecessorReceipt = await aztecNode.getTxReceipt(
                TxHash.fromString(args.expectedDisputeTxHash!),
            );
            if (!predecessorReceipt.isMined() || !predecessorReceipt.hasExecutionSucceeded()) {
                throw new Error(
                    `expected dispute transaction is not mined successfully: ` +
                    `${args.expectedDisputeTxHash} status=${predecessorReceipt.status}`,
                );
            }
        } else if (args.continueClosePending) {
            assertClosePendingContinuationPreflight({
                state: beforeClose,
                proof,
                proofBaselineReceipt0Hash,
            });
            predecessorReceipt = await aztecNode.getTxReceipt(
                TxHash.fromString(args.expectedCloseTxHash!),
            );
            if (!predecessorReceipt.isMined() || !predecessorReceipt.hasExecutionSucceeded()) {
                throw new Error(
                    `expected close transaction is not mined successfully: ` +
                    `${args.expectedCloseTxHash} status=${predecessorReceipt.status}`,
                );
            }
        } else {
            assertClosePreflight({
                state: beforeClose,
                proof,
                proofBaselineReceipt0Hash,
            });
            const closeInteraction = channel.methods.close_channel(
                    proof.vkAsFields as unknown as FieldLike[],
                    proof.proofAsFields as unknown as FieldLike[],
                    proof.publicInputs as unknown as FieldLike[],
                    vkMerklePath as unknown as FieldLike[],
                    new Fr(BigInt(VK_LEAF_SETTLEMENT)) as unknown as FieldLike,
                );
            ({ receipt: predecessorReceipt } = await sendWithTxMeasurement({
                interaction: closeInteraction,
                wallet,
                nodeUrl: args.nodeUrl,
                sendOpts,
                measurement: txMeasurementFromEnv({
                    actorRole: actor.role,
                    action: 'accepted_work_close',
                    contractClass: 'ManufacturingChannel',
                    statusTransition: 'OPEN->CLOSE_PENDING',
                    proofProducingPlatform: actor.role,
                    privateAuthorityRecords: [
                        'SettlementRoutingNote',
                        'SettlementTicket',
                    ],
                    operationIdentity: {
                        channel_address: channelAddress.toString(),
                        settled_sequence: settledSequence.toBigInt().toString(),
                    },
                }, resolve(dirname(outPath), 'tx_measurements.json')),
            }));
            await waitForReceiptSync(wallet, predecessorReceipt);
            const statusAfterClose = await readChannelStatus(channel, actorAddress);
            if (statusAfterClose !== STATUS_CLOSE_PENDING) {
                throw new Error(
                    `close_channel did not move to CLOSE_PENDING; got ${statusLabel(statusAfterClose)}`,
                );
            }
            const onchainSettled = await readSettledSequence(channel, actorAddress);
            if (onchainSettled !== settledSequence.toBigInt()) {
                throw new Error(
                    `settled sequence mismatch: ${onchainSettled} vs ${settledSequence}`,
                );
            }
        }

        if (args.closeOnly) {
            if (args.readbackClose) {
                const agreedWindow = args.challengeWindow;
                if (agreedWindow === undefined || agreedWindow !== beforeClose.challengeWindow) {
                    throw new Error('readback challenge window does not match agreed terms');
                }
                manifest.generated_at = nowZ();
                manifest.status = 'CLOSE_PENDING';
                manifest.settlement = {
                    ...(manifest.settlement ?? {}),
                    close_tx_hash: txHash(predecessorReceipt),
                    close_continuation: false,
                    close_only: true,
                    close_actor: settlementActorMetricFields(actor, actorAddress),
                    settled_sequence: settledSequence.toBigInt().toString(),
                    live_cosig_proof_path: proofPath,
                    challenge_window_blocks: beforeClose.challengeWindow.toString(),
                    premature_finalize_rejection: {
                        expected_pattern: 'Challenge window not expired',
                        observed: null,
                        post_status: beforeClose.status.toString(),
                        post_settled_sequence: beforeClose.settledSequence.toString(),
                    },
                    onchain_preflight: {
                        status: beforeClose.status.toString(),
                        latest_receipt_hash: frHex(beforeClose.latestReceiptHash),
                        proof_receipt0_baseline: frHex(proofBaselineReceipt0Hash),
                        challenge_window: beforeClose.challengeWindow.toString(),
                        registry_root_snapshot: frHex(beforeClose.registryRoot),
                        class_instance_verification: {
                            channel: serializeContractInstanceReport(channelVerification.report),
                            registry: serializeContractInstanceReport(registryVerification.report),
                            token: serializeContractInstanceReport(tokenVerification.report),
                        },
                    },
                    readback: {
                        status: beforeClose.status.toString(),
                        settled_sequence: beforeClose.settledSequence.toString(),
                        final_receipt_hash: frHex(beforeClose.finalReceiptHash),
                        latest_receipt_hash: frHex(beforeClose.latestReceiptHash),
                        challenge_window: beforeClose.challengeWindow.toString(),
                        close_tx_hash: txHash(predecessorReceipt),
                    },
                };
                manifest.aztec_transactions = [
                    ...(Array.isArray(manifest.aztec_transactions) ? manifest.aztec_transactions : []),
                    receiptMetric('close_channel_live', predecessorReceipt, {
                        settled_sequence: settledSequence.toBigInt().toString(),
                        proof_path: proofPath,
                        close_only: true,
                        ...settlementActorMetricFields(actor, actorAddress),
                    }),
                ];
                writeReadbackEffect(outPath, manifest);
                return;
            }
            let prematureFinalizeRejection = '';
            try {
                await channel.methods
                    .finalize(settledSequence as unknown as FieldLike)
                    .simulate({ ...sendOpts, additionalScopes: [channel.address] });
            } catch (error) {
                prematureFinalizeRejection = String(error);
            }
            if (!prematureFinalizeRejection.includes('Challenge window not expired')) {
                throw new Error(
                    `premature finalize did not reject with challenge-window guard; ` +
                    `observed=${prematureFinalizeRejection.slice(0, 1000)}`,
                );
            }
            const afterPrematureFinalize = await readOnchainChannelState({
                nodeUrl: args.nodeUrl,
                channel,
                registry,
                from: actorAddress,
            });
            if (
                afterPrematureFinalize.status !== STATUS_CLOSE_PENDING ||
                afterPrematureFinalize.settledSequence !== settledSequence.toBigInt()
            ) {
                throw new Error('premature finalize rejection changed close-pending state');
            }
            manifest.generated_at = nowZ();
            manifest.status = 'CLOSE_PENDING';
            manifest.settlement = {
                ...(manifest.settlement ?? {}),
                close_tx_hash: txHash(predecessorReceipt),
                close_continuation: false,
                close_only: true,
                close_actor: settlementActorMetricFields(actor, actorAddress),
                settled_sequence: settledSequence.toBigInt().toString(),
                live_cosig_proof_path: proofPath,
                challenge_window_blocks: beforeClose.challengeWindow.toString(),
                premature_finalize_rejection: {
                    expected_pattern: 'Challenge window not expired',
                    observed: prematureFinalizeRejection.slice(0, 4000),
                    post_status: afterPrematureFinalize.status.toString(),
                    post_settled_sequence: afterPrematureFinalize.settledSequence.toString(),
                },
                onchain_preflight: {
                    status: beforeClose.status.toString(),
                    latest_receipt_hash: frHex(beforeClose.latestReceiptHash),
                    proof_receipt0_baseline: frHex(proofBaselineReceipt0Hash),
                    challenge_window: beforeClose.challengeWindow.toString(),
                    registry_root_snapshot: frHex(beforeClose.registryRoot),
                    class_instance_verification: {
                        channel: serializeContractInstanceReport(channelVerification.report),
                        registry: serializeContractInstanceReport(registryVerification.report),
                        token: serializeContractInstanceReport(tokenVerification.report),
                    },
                },
            };
            manifest.aztec_transactions = [
                ...(Array.isArray(manifest.aztec_transactions) ? manifest.aztec_transactions : []),
                receiptMetric('close_channel_live', predecessorReceipt, {
                    settled_sequence: settledSequence.toBigInt().toString(),
                    proof_path: proofPath,
                    close_only: true,
                    ...settlementActorMetricFields(actor, actorAddress),
                }),
            ];
            writeReadbackEffect(outPath, manifest);
            console.log('LIVE_SETTLEMENT_CLOSE_PENDING');
            console.log(`CHANNEL_ADDRESS=${channelAddress}`);
            console.log(`SETTLED_SEQUENCE=${settledSequence.toBigInt().toString()}`);
            console.log(`CLOSE_TX_HASH=${txHash(predecessorReceipt)}`);
            console.log(`MANIFEST=${outPath}`);
            return;
        }

        const challengeWindow = beforeClose.challengeWindow;
        const registryDeploymentFields = registryDeploymentFieldsFromManifest(manifest);
        await advanceBlocksByDeploy({
            n: Number(challengeWindow) + 1,
            DeviceRegistryContract,
            wallet,
            sendOpts,
            ...registryDeploymentFields,
        });

        const finalizeInteraction = channel.methods.finalize(
            settledSequence as unknown as FieldLike,
        );
        const { receipt: finalizeReceipt } = await sendWithTxMeasurement({
            interaction: finalizeInteraction,
            wallet,
            nodeUrl: args.nodeUrl,
            sendOpts: { ...sendOpts, additionalScopes: [channel.address] },
            measurement: txMeasurementFromEnv({
                actorRole: actor.role,
                action: 'post_window_finalization',
                contractClass: 'ManufacturingChannel',
                statusTransition: `${statusLabel(beforeClose.status)}->FINALIZED`,
                proofProducingPlatform: 'none',
                privateAuthorityRecords: ['SettlementRoutingNote'],
                operationIdentity: {
                    channel_address: channelAddress.toString(),
                    settled_sequence: settledSequence.toBigInt().toString(),
                },
            }, resolve(dirname(outPath), 'tx_measurements.json')),
        });
        await waitForReceiptSync(wallet, finalizeReceipt);
        const statusAfterFinalize = await readChannelStatus(channel, actorAddress);
        if (statusAfterFinalize !== STATUS_FINALIZED) {
            throw new Error(
                `finalize did not move to FINALIZED; got ${statusLabel(statusAfterFinalize)}`,
            );
        }
        const afterFinalize = await readOnchainChannelState({
            nodeUrl: args.nodeUrl,
            channel,
            registry,
            from: actorAddress,
        });
        assertFinalizePostconditions(afterFinalize);
        requireFrEqual(
            afterFinalize.finalReceiptHash,
            fieldFromAny(proof.publicInputs?.[0], 'proof.publicInputs[0]'),
            'final receipt hash',
        );

        manifest.generated_at = nowZ();
        manifest.status = 'FINALIZED';
        manifest.settlement = {
            ...(manifest.settlement ?? {}),
            close_tx_hash: args.continueDisputed
                ? manifest.settlement?.close_tx_hash
                : txHash(predecessorReceipt),
            close_continuation: args.continueClosePending,
            dispute_tx_hash: args.continueDisputed
                ? txHash(predecessorReceipt)
                : manifest.settlement?.dispute_tx_hash,
            dispute_continuation: args.continueDisputed,
            finalize_tx_hash: txHash(finalizeReceipt),
            settled_sequence: settledSequence.toBigInt().toString(),
            live_cosig_proof_path: proofPath,
            challenge_window_blocks: challengeWindow.toString(),
            blocks_advanced_for_finalize: (challengeWindow + 1n).toString(),
            finalize_actor: settlementActorMetricFields(actor, actorAddress),
            onchain_preflight: {
                status: beforeClose.status.toString(),
                latest_receipt_hash: frHex(beforeClose.latestReceiptHash),
                proof_receipt0_baseline: frHex(proofBaselineReceipt0Hash),
                challenge_window: beforeClose.challengeWindow.toString(),
                registry_root_snapshot: frHex(beforeClose.registryRoot),
                current_registry_root_diagnostic: beforeClose.currentRegistryRoot
                    ? frHex(beforeClose.currentRegistryRoot)
                    : undefined,
                current_registry_root_error: beforeClose.currentRegistryRootError,
                expected_close_tx_hash: args.expectedCloseTxHash,
                expected_dispute_tx_hash: args.expectedDisputeTxHash,
                class_instance_verification: {
                    channel: serializeContractInstanceReport(channelVerification.report),
                    registry: serializeContractInstanceReport(registryVerification.report),
                    token: serializeContractInstanceReport(tokenVerification.report),
                },
            },
            finalize_postconditions: {
                status: afterFinalize.status.toString(),
                final_receipt_hash: frHex(afterFinalize.finalReceiptHash),
                settled_sequence: afterFinalize.settledSequence.toString(),
            },
            reconciliation: {
                requested_challenge_window_arg: args.challengeWindow?.toString(),
                manifest_challenge_window: parseOptionalBigint(manifest.deal_terms?.challenge_window)?.toString(),
                env_challenge_window: parseOptionalBigint(process.env.CHALLENGE_WINDOW)?.toString(),
            },
        };
        const predecessorMetrics = args.continueDisputed ? [] : [
            receiptMetric('close_channel_live', predecessorReceipt, {
                settled_sequence: settledSequence.toBigInt().toString(),
                proof_path: proofPath,
                reused_existing_transaction: args.continueClosePending,
                ...(args.continueClosePending
                    ? {}
                    : settlementActorMetricFields(actor, actorAddress)),
            }),
        ];
        manifest.aztec_transactions = [
            ...(Array.isArray(manifest.aztec_transactions) ? manifest.aztec_transactions : []),
            ...predecessorMetrics,
            receiptMetric('finalize_live', finalizeReceipt, {
                settled_sequence: settledSequence.toBigInt().toString(),
                ...settlementActorMetricFields(actor, actorAddress),
            }),
        ];
        writeReadbackEffect(outPath, manifest);

        console.log('LIVE_SETTLEMENT_FINALIZED');
        console.log(`CHANNEL_ADDRESS=${channelAddress}`);
        console.log(`SETTLED_SEQUENCE=${settledSequence.toBigInt().toString()}`);
        console.log(`PREDECESSOR=${predecessorKind.toUpperCase()}`);
        console.log(`PREDECESSOR_TX_HASH=${txHash(predecessorReceipt)}`);
        if (predecessorKind === 'close') {
            console.log(`CLOSE_TX_HASH=${txHash(predecessorReceipt)}`);
        } else {
            console.log(`DISPUTE_TX_HASH=${txHash(predecessorReceipt)}`);
        }
        console.log(`CLOSE_REUSED=${args.continueClosePending}`);
        console.log(`FINALIZE_TX_HASH=${txHash(finalizeReceipt)}`);
        console.log(`MANIFEST=${outPath}`);
    } finally {
        await stopWalletAfterReceiptSync(wallet);
    }
}

// The observed sequence is used for both simulation and submission; no close
// transaction or proof is needed. Failed simulation must never reach send.
export async function runFinalizeOnly(state: { status: bigint; settledSequence: bigint },
    makeCall: (sequence: bigint) => { simulate: () => Promise<unknown>; send: () => Promise<unknown> }): Promise<'already_finalized' | 'sent'> {
    if (state.status === STATUS_FINALIZED) return 'already_finalized';
    if (state.status !== STATUS_CLOSE_PENDING && state.status !== STATUS_DISPUTED) {
        throw new Error(`cannot finalize status ${statusLabel(state.status)}`);
    }
    const call = makeCall(state.settledSequence);
    await call.simulate();
    await call.send();
    return 'sent';
}

/** Check finalization against the close effect that authorized this readback. */
export function assertFinalizeReadback(state: any, expected: {
    sequence: bigint; finalHash: string; anchor: string; window: bigint;
}): void {
    assertFinalizePostconditions(state);
    if (state.settledSequence !== expected.sequence || state.challengeWindow !== expected.window ||
            frHex(state.finalReceiptHash) !== expected.finalHash || frHex(state.latestReceiptHash) !== expected.anchor) {
        throw new Error('finalized state differs from the recorded close effect');
    }
}

async function finalizeOnly(args: Args, manifest: Record<string, any>, outPath: string): Promise<void> {
    if (manifest.schema_version !== 'distributed_deployment_manifest_v1') throw new Error(`unexpected manifest schema: ${manifest.schema_version}`);
    const actor = resolveSettlementActor({ role: args.actorRole, manifest, walletAliasOverride: args.walletAlias });
    const { wallet, address: actorAddress, sendOpts } = await createTestWallet(args.nodeUrl, { alias: actor.walletAlias, ephemeral: false, reuseExisting: true });
    assertSettlementActorAddress(actor, actorAddress);
    try {
        const aztecNode = createAztecNodeClient(args.nodeUrl);
        const channelAddress = parseAddress(manifest.deployed?.channel_address, 'channel_address');
        const registryAddress = parseAddress(manifest.deployed?.registry_address, 'registry_address');
        const tokenAddress = parseAddress(manifest.deployed?.token_address, 'token_address');
        await registerAndVerifyPublishedContractInstance({ address: channelAddress, artifact: ManufacturingChannelContract.artifact,
            channelInstanceHex: requiredHex(manifest.deployed?.channel_instance_hex, 'deployed.channel_instance_hex'), wallet, aztecNode, assertions: { requireInitialized: true } });
        for (const [address, artifact] of [[registryAddress, DeviceRegistryContract.artifact], [tokenAddress, TokenContract.artifact]] as const) {
            await registerAndVerifyPublishedContractInstance({ address, artifact, wallet, aztecNode,
                assertions: { requireSuppliedInstance: false, requireComputedAddressMatch: false, requireInitialized: true } });
        }
        const channel = await ManufacturingChannelContract.at(channelAddress, wallet);
        const registry = await DeviceRegistryContract.at(registryAddress, wallet);
        if (args.readbackFinalize) {
            const receipt = await aztecNode.getTxReceipt(TxHash.fromString(args.expectedFinalizeTxHash!));
            if (!receipt.isMined() || !receipt.hasExecutionSucceeded() || txHash(receipt) !== args.expectedFinalizeTxHash) {
                throw new Error('expected finalize transaction is not mined successfully');
            }
            await waitForReceiptSync(wallet, receipt);
            const after = await readOnchainChannelState({ nodeUrl: args.nodeUrl, channel, registry, from: actorAddress });
            assertFinalizeReadback(after, {sequence: args.expectedFinalizeSequence!, finalHash: args.expectedFinalizeHash!,
                anchor: args.expectedFinalizeAnchor!, window: args.expectedFinalizeWindow!});
            manifest.generated_at = nowZ();
            manifest.status = 'FINALIZED';
            manifest.settlement = { ...(manifest.settlement ?? {}), finalize_tx_hash: txHash(receipt),
                settled_sequence: after.settledSequence.toString(), finalize_actor: settlementActorMetricFields(actor, actorAddress),
                readback: { status: after.status.toString(), settled_sequence: after.settledSequence.toString(),
                    final_receipt_hash: frHex(after.finalReceiptHash), latest_receipt_hash: frHex(after.latestReceiptHash),
                    challenge_window: after.challengeWindow.toString(), finalize_tx_hash: txHash(receipt) } };
            manifest.aztec_transactions = [ ...(Array.isArray(manifest.aztec_transactions) ? manifest.aztec_transactions : []),
                receiptMetric('finalize_live', receipt, {settled_sequence: after.settledSequence.toString(),
                    ...settlementActorMetricFields(actor, actorAddress)}) ];
            writeReadbackEffect(outPath, manifest);
            return;
        }
        const before = await readOnchainChannelState({ nodeUrl: args.nodeUrl, channel, registry, from: actorAddress });
        let finalizeReceipt: any;
        const result = await runFinalizeOnly(before, sequence => {
            const interaction = channel.methods.finalize(new Fr(sequence) as unknown as FieldLike);
            const options = { ...sendOpts, additionalScopes: [channel.address] };
            return {
                simulate: () => interaction.simulate(options),
                send: async () => {
                    const sent = await sendWithTxMeasurement({ interaction, wallet, nodeUrl: args.nodeUrl, sendOpts: options,
                        measurement: txMeasurementFromEnv({ actorRole: actor.role, action: 'post_window_finalization', contractClass: 'ManufacturingChannel',
                            statusTransition: `${statusLabel(before.status)}->FINALIZED`, proofProducingPlatform: 'none',
                            privateAuthorityRecords: ['SettlementRoutingNote'], operationIdentity: { channel_address: channelAddress.toString(), settled_sequence: sequence.toString() } },
                        resolve(dirname(outPath), 'tx_measurements.json')) });
                    finalizeReceipt = sent.receipt;
                },
            };
        });
        if (result === 'already_finalized') { console.log('LIVE_SETTLEMENT_ALREADY_FINALIZED'); return; }
        await waitForReceiptSync(wallet, finalizeReceipt);
        const after = await readOnchainChannelState({ nodeUrl: args.nodeUrl, channel, registry, from: actorAddress });
        assertFinalizePostconditions(after);
        manifest.generated_at = nowZ();
        manifest.status = 'FINALIZED';
        manifest.settlement = { ...(manifest.settlement ?? {}), finalize_tx_hash: txHash(finalizeReceipt), settled_sequence: before.settledSequence.toString(), finalize_actor: settlementActorMetricFields(actor, actorAddress) };
        manifest.aztec_transactions = [ ...(Array.isArray(manifest.aztec_transactions) ? manifest.aztec_transactions : []), receiptMetric('finalize_live', finalizeReceipt, { settled_sequence: before.settledSequence.toString(), ...settlementActorMetricFields(actor, actorAddress) }) ];
        writeReadbackEffect(outPath, manifest);
        console.log('LIVE_SETTLEMENT_FINALIZED');
        console.log(`FINALIZE_TX_HASH=${txHash(finalizeReceipt)}`);
        console.log(`MANIFEST=${outPath}`);
    } finally { await stopWalletAfterReceiptSync(wallet); }
}

function readJson(path: string): Record<string, any> {
    if (!existsSync(path)) {
        throw new Error(`file not found: ${path}`);
    }
    return JSON.parse(readFileSync(path, 'utf-8'));
}

function parseAddress(value: string | undefined, name: string): AztecAddress {
    if (value === undefined || value.startsWith('PENDING_')) {
        throw new Error(`${name} is missing or pending`);
    }
    return AztecAddress.fromStringUnsafe(value);
}

function requiredHex(value: unknown, name: string): string {
    if (typeof value !== 'string' || value.startsWith('PENDING_') || !/^(0x)?[0-9a-fA-F]+$/.test(value)) {
        throw new Error(`${name} is missing, pending, or not hex`);
    }
    return value;
}

function frFromHex(value: string | undefined, name: string): Fr {
    if (value === undefined || value.startsWith('PENDING_')) {
        throw new Error(`${name} is missing or pending`);
    }
    const text = value.replace(/^0x/, '');
    if (!/^[0-9a-fA-F]{64}$/.test(text)) {
        throw new Error(`${name} must be 32 bytes of hex`);
    }
    return Fr.fromString(`0x${text}`);
}

function frFromAny(value: unknown, name: string): Fr {
    if (value === undefined || value === null) {
        throw new Error(`${name} is missing`);
    }
    const text = value.toString();
    if (text.startsWith('0x')) {
        return Fr.fromString(text);
    }
    if (/^[0-9a-fA-F]{64}$/.test(text)) {
        return Fr.fromString(`0x${text}`);
    }
    return new Fr(BigInt(text));
}

function fieldFromAny(value: unknown, name: string): Fr {
    if (value === undefined || value === null) {
        throw new Error(`${name} is missing`);
    }
    const text = value.toString();
    if (text.startsWith('0x')) {
        return Fr.fromString(text);
    }
    if (/^[0-9a-fA-F]{64}$/.test(text)) {
        return Fr.fromString(`0x${text}`);
    }
    return new Fr(BigInt(text));
}

function proofReceipt0Hash(proof: Record<string, any>): Fr {
    // The settlement circuit exposes the Receipt0-derived open-chain anchor
    // as public input 3. Using that verified value keeps a proof portable
    // between the Client and Cell; `source_capture` is provenance metadata and
    // may name a producer-local path that does not exist on the other actor.
    return fieldFromAny(proof.publicInputs?.[3], 'proof.publicInputs[3]');
}

function parseOptionalBigint(value: unknown): bigint | undefined {
    if (typeof value !== 'string' || value.length === 0 || value.startsWith('PENDING_')) {
        return undefined;
    }
    return value.startsWith('0x') ? BigInt(value) : BigInt(value);
}

function txHash(receipt: any): string {
    return receipt?.txHash?.toString?.() ?? String(receipt?.txHash ?? '');
}

function nowZ(): string {
    return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch((err) => {
        console.error('Error:', err);
        exit(1);
    });
}

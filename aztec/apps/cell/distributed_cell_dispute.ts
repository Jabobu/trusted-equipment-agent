import { stopWalletAfterReceiptSync, waitForReceiptSync } from '../../scripts/lib/receipt_sync.js';
/**
 * Cell role action for live settlement-dispute validation.
 *
 * The Cell retains its SettlementTicket while the Client provisionally
 * closes. This actor can simulate an expected rejection without consuming
 * that ticket, or submit the one supported strictly-higher dispute.
 */

import type { FieldLike } from '@aztec-labs/aztec.js/abi';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { TxHash } from '@aztec-labs/stdlib/tx';
import { randomBytes } from 'node:crypto';
import { closeSync, existsSync, fchmodSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { publicationMode } from '../client/distributed_client_close_finalize.js';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import { ManufacturingChannelContract } from '../../contract/artifacts/ManufacturingChannel.js';
import { DeviceRegistryContract } from '../../registry_contract/artifacts/DeviceRegistry.js';
import {
    SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA,
    STATUS_DISPUTED,
    VK_LEAF_SETTLEMENT,
    assertSettlementVkSlot,
    createTestWallet,
    loadVkWhitelistTree,
    receiptMetric,
    statusLabel,
} from '../../scripts/lib/utils.js';
import {
    assertDisputePreflight,
    assertDisputedContinuationPreflight,
    frHex,
    readOnchainChannelState,
} from '../../scripts/lib/onchain_preflight.js';
import { assertSettlementProofVkMatchesWhitelist } from '../../scripts/lib/settlement_vk_preflight.js';
import {
    registerAndVerifyPublishedContractInstance,
    serializeContractInstanceReport,
} from '../../scripts/lib/contract_instance_checks.js';
import { buildTree, generateProof } from '../../scripts/lib/vk_whitelist_tree.js';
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

interface Args {
    nodeUrl: string;
    manifest?: string;
    privateState?: string;
    proof?: string;
    vkWhitelist: string;
    reportOut?: string;
    manifestOut?: string;
    walletAlias?: string;
    actorRole: SettlementActorRole;
    expectedStatus?: bigint;
    expectRevertPattern?: string;
    readbackDisputeTx?: string;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/cell/distributed_cell_dispute.ts \\
    --manifest deployment_manifest.json \\
    --private-state cell_private_state.json \\
    --proof live_cosig_proof.json \\
    --report-out dispute_action_report.json \\
    --manifest-out deployment_manifest.disputed.json

Expected-rejection mode:
  --expected-status OPEN|CLOSE_PENDING|DISPUTED
  --expect-revert-pattern TEXT

Normal mode always simulates before sending. A challenge-window refusal writes
MISSED_DISPUTE to the report, sends nothing, and exits with status 2.

Options:
  --node URL           Default: AZTEC_NODE_URL or localhost.
  --actor-role ROLE    cell | client. Default: cell.
  --private-state PATH Required for the Cell actor; not used by the Client.
  --wallet-alias NAME  Selected party's alias. Cell defaults to private state,
                       then manifest; Client defaults to manifest.
  --vk-whitelist PATH  Default: AZTEC_VK_WHITELIST_PATH or data/vk_whitelist.json.
`;
}

export function parseArgs(argv: string[]): Args {
    const args: Args = {
        nodeUrl: process.env.AZTEC_NODE_URL ?? 'http://localhost:8080',
        vkWhitelist: process.env.AZTEC_VK_WHITELIST_PATH ?? 'data/vk_whitelist.json',
        actorRole: 'cell',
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
        } else if (arg === '--private-state' && argv[i + 1]) {
            args.privateState = argv[++i];
        } else if (arg === '--proof' && argv[i + 1]) {
            args.proof = argv[++i];
        } else if (arg === '--vk-whitelist' && argv[i + 1]) {
            args.vkWhitelist = argv[++i];
        } else if (arg === '--report-out' && argv[i + 1]) {
            args.reportOut = argv[++i];
        } else if (arg === '--manifest-out' && argv[i + 1]) {
            args.manifestOut = argv[++i];
        } else if (arg === '--wallet-alias' && argv[i + 1]) {
            args.walletAlias = argv[++i];
        } else if (arg === '--actor-role' && argv[i + 1]) {
            args.actorRole = parseSettlementActorRole(argv[++i]);
        } else if (arg === '--expected-status' && argv[i + 1]) {
            args.expectedStatus = parseStatus(argv[++i]);
        } else if (arg === '--expect-revert-pattern' && argv[i + 1]) {
            args.expectRevertPattern = argv[++i];
        } else if (arg === '--readback-dispute-tx' && argv[i + 1]) {
            args.readbackDisputeTx = argv[++i];
        } else if (arg === '--vk-leaf-index') {
            throw new Error('--vk-leaf-index is not supported; the settlement leaf is fixed');
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.manifest) throw new Error('missing --manifest');
    if (args.actorRole === 'cell' && !args.privateState) {
        throw new Error('Cell dispute requires --private-state');
    }
    if (!args.proof) throw new Error('missing --proof');
    if (!args.reportOut) throw new Error('missing --report-out');
    if ((args.expectedStatus === undefined) !== (args.expectRevertPattern === undefined)) {
        throw new Error('--expected-status and --expect-revert-pattern must be supplied together');
    }
    if (args.expectRevertPattern === undefined && !args.manifestOut) {
        throw new Error('successful dispute mode requires --manifest-out');
    }
    if (args.expectRevertPattern !== undefined && args.manifestOut !== undefined) {
        throw new Error('expected-rejection mode must not write --manifest-out');
    }
    if (args.readbackDisputeTx !== undefined && (!/^0x[0-9a-f]{64}$/.test(args.readbackDisputeTx) || args.expectRevertPattern !== undefined)) {
        throw new Error('readback requires one valid dispute transaction hash and no rejection mode');
    }
    return args;
}

/** Prove a previously captured dispute without sending or inventing pre-state. */
export async function readbackDispute(params: {
    node: any; wallet: any; channel: any; registry: any; from: any; nodeUrl: string;
    hash: string; proof: Record<string, any>; manifest: Record<string, any>;
    manifestPath: string; proofPath: string; reportPath: string; actor: any;
    actorAddress: any; channelReport: any; registryReport: any;
}): Promise<void> {
    const receipt = await params.node.getTxReceipt(TxHash.fromString(params.hash));
    if (!receipt.isMined() || !receipt.hasExecutionSucceeded() || txHash(receipt) !== params.hash ||
        !receipt.blockHash || !Number.isSafeInteger(receipt.blockNumber) || receipt.blockNumber < 0) {
        throw new Error('dispute readback transaction is not mined successfully');
    }
    await waitForReceiptSync(params.wallet, receipt);
    const after = await readOnchainChannelState({nodeUrl: params.nodeUrl, channel: params.channel,
        registry: params.registry, from: params.from});
    assertDisputedContinuationPreflight({state: after, proof: params.proof});
    if (!after.dealTermsCommitment.equals(frFromHex(params.manifest.deal_terms?.deal_terms_commitment, 'deal_terms_commitment'))) {
        throw new Error('dispute readback deal terms mismatch');
    }
    const report = {schema_version: 'distributed_dispute_action_report/v1', generated_at: nowZ(),
        outcome: 'DISPUTED', manifest_path: params.manifestPath, output_manifest_path: null,
        proof_path: params.proofPath, dispute_tx_hash: txHash(receipt),
        actor: settlementActorMetricFields(params.actor, params.actorAddress), before: null, after: stateJson(after),
        class_instance_verification: {
            channel: serializeContractInstanceReport(params.channelReport),
            registry: serializeContractInstanceReport(params.registryReport),
        },
        readback: {block_number: String(receipt.blockNumber), block_hash: String(receipt.blockHash),
            reason: 'post-send state readback; original pre-state not retained'}};
    writeReadbackReport(params.reportPath, report);
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const manifestPath = resolve(args.manifest!);
    const privateStatePath = args.privateState ? resolve(args.privateState) : undefined;
    const proofPath = resolve(args.proof!);
    const reportPath = resolve(args.reportOut!);
    const manifest = readJson(manifestPath);
    const privateState = privateStatePath ? readJson(privateStatePath) : undefined;
    const proof = readJson(proofPath);

    requireSchema(manifest, 'distributed_deployment_manifest_v1', 'manifest');
    if (privateState !== undefined) {
        requireSchema(privateState, 'jetson_cell_private_state_v1', 'private state');
    }
    if (proof.schema_version !== SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA) {
        throw new Error(`unexpected settlement proof schema: ${proof.schema_version}`);
    }
    if (!Array.isArray(proof.publicInputs) || proof.publicInputs.length !== 6) {
        throw new Error('settlement proof must expose exactly 6 public inputs');
    }
    const manifestDeal = frFromHex(manifest.run?.deal_id_hex, 'manifest.run.deal_id_hex');
    const proofDeal = frFromAny(proof.publicInputs[1], 'proof.publicInputs[1]');
    if (manifestDeal.toBigInt() !== proofDeal.toBigInt()) {
        throw new Error('proof deal_id does not match manifest');
    }

    const actor = resolveSettlementActor({
        role: args.actorRole,
        manifest,
        walletAliasOverride: args.walletAlias ?? (
            args.actorRole === 'cell' ? privateState?.wallet_alias : undefined
        ),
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
        const counterpartyRole = actor.role === 'cell' ? 'client' : 'cell';
        const counterpartyAddress = parseAddress(
            manifest.parties?.[`${counterpartyRole}_address`],
            `${counterpartyRole}_address`,
        );
        await wallet.registerSender(counterpartyAddress, `deal-${counterpartyRole}`);
        await wallet.registerSender(channelAddress, 'deal-channel');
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
        const registry = await DeviceRegistryContract.at(registryAddress, wallet);
        const channel = await ManufacturingChannelContract.at(channelAddress, wallet);

        const vkTree = loadVkWhitelistTree(resolve(args.vkWhitelist));
        assertSettlementVkSlot(vkTree);
        assertSettlementProofVkMatchesWhitelist({ proof, vkTree, manifest });
        const vkHashes = vkTree.leaves.slice(0, vkTree.vkCount)
            .map((value: string) => Fr.fromString(value));
        const { layers } = await buildTree(vkHashes);
        const merkle = generateProof(VK_LEAF_SETTLEMENT, layers);
        if (args.readbackDisputeTx !== undefined) {
            await readbackDispute({node: aztecNode, wallet, channel, registry, from: actorAddress,
                nodeUrl: args.nodeUrl, hash: args.readbackDisputeTx, proof, manifest, manifestPath,
                proofPath, reportPath, actor, actorAddress, channelReport: channelVerification.report,
                registryReport: registryVerification.report});
            return;
        }
        const call = channel.methods.dispute(
            proof.vkAsFields as unknown as FieldLike[],
            proof.proofAsFields as unknown as FieldLike[],
            proof.publicInputs as unknown as FieldLike[],
            merkle.path.map((value: string) => Fr.fromString(value)) as unknown as FieldLike[],
            new Fr(BigInt(VK_LEAF_SETTLEMENT)) as unknown as FieldLike,
        );
        const before = await readOnchainChannelState({
            nodeUrl: args.nodeUrl,
            channel,
            registry,
            from: actorAddress,
        });
        const classVerification = {
            channel: serializeContractInstanceReport(channelVerification.report),
            registry: serializeContractInstanceReport(registryVerification.report),
        };

        if (args.expectRevertPattern !== undefined) {
            if (before.status !== args.expectedStatus) {
                throw new Error(
                    `expected predecessor ${statusLabel(args.expectedStatus!)}, ` +
                    `got ${statusLabel(before.status)}`,
                );
            }
            let rejection = '';
            try {
                await call.simulate(sendOpts);
            } catch (error) {
                rejection = String(error);
            }
            if (!rejection.includes(args.expectRevertPattern)) {
                throw new Error(
                    `dispute did not reject with required pattern ` +
                    `${JSON.stringify(args.expectRevertPattern)}; ` +
                    `observed=${rejection.slice(0, 1000)}`,
                );
            }
            const after = await readOnchainChannelState({
                nodeUrl: args.nodeUrl,
                channel,
                registry,
                from: actorAddress,
            });
            assertUnchanged(before, after);
            writeJson(reportPath, {
                schema_version: 'distributed_dispute_action_report/v1',
                generated_at: nowZ(),
                outcome: 'EXPECTED_REJECTION',
                manifest_path: manifestPath,
                proof_path: proofPath,
                expected_revert_pattern: args.expectRevertPattern,
                rejection: rejection.slice(0, 4000),
                before: stateJson(before),
                after: stateJson(after),
                actor: settlementActorMetricFields(actor, actorAddress),
                class_instance_verification: classVerification,
            });
            console.log('LIVE_DISPUTE_EXPECTED_REJECTION');
            console.log(`STATUS=${statusLabel(after.status)}`);
            console.log(`REPORT=${reportPath}`);
            return;
        }

        assertDisputePreflight({ state: before, proof });
        const simulation = await simulateDispute(call, sendOpts);
        if (simulation === 'window_expired') {
            writeJson(reportPath, {
                schema_version: 'distributed_dispute_action_report/v1',
                generated_at: nowZ(), outcome: 'MISSED_DISPUTE',
                manifest_path: manifestPath, proof_path: proofPath,
                before: stateJson(before), actor: settlementActorMetricFields(actor, actorAddress),
                class_instance_verification: classVerification,
            });
            console.log('LIVE_DISPUTE_MISSED_WINDOW');
            console.log(`REPORT=${reportPath}`);
            process.exitCode = 2;
            return;
        }
        const { receipt } = await sendWithTxMeasurement({
            interaction: call,
            wallet,
            nodeUrl: args.nodeUrl,
            sendOpts,
            measurement: txMeasurementFromEnv({
                actorRole: actor.role,
                action: 'stale_close_dispute',
                contractClass: 'ManufacturingChannel',
                statusTransition: 'CLOSE_PENDING->DISPUTED',
                proofProducingPlatform: actor.role,
                privateAuthorityRecords: [
                    'SettlementRoutingNote',
                    'SettlementTicket',
                ],
                operationIdentity: {
                    channel_address: channelAddress.toString(),
                    proof_path: proofPath,
                },
            }, resolve(dirname(reportPath), 'tx_measurements.json')),
        });
        await waitForReceiptSync(wallet, receipt);
        const after = await readOnchainChannelState({
            nodeUrl: args.nodeUrl,
            channel,
            registry,
            from: actorAddress,
        });
        if (after.status !== STATUS_DISPUTED) {
            throw new Error(`dispute did not move to DISPUTED; got ${statusLabel(after.status)}`);
        }
        const proofSequence = frFromAny(proof.publicInputs[2], 'proof.publicInputs[2]').toBigInt();
        if (after.settledSequence !== proofSequence) {
            throw new Error(
                `disputed sequence mismatch: onchain=${after.settledSequence} proof=${proofSequence}`,
            );
        }
        const proofReceiptHash = frFromAny(proof.publicInputs[0], 'proof.publicInputs[0]');
        if (!after.finalReceiptHash.equals(proofReceiptHash)) {
            throw new Error('disputed final receipt hash does not match proof');
        }

        manifest.generated_at = nowZ();
        manifest.status = 'DISPUTED';
        manifest.settlement = {
            ...(manifest.settlement ?? {}),
            dispute_tx_hash: txHash(receipt),
            disputed_sequence: proofSequence.toString(),
            disputed_proof_path: proofPath,
            dispute_preflight: stateJson(before),
            dispute_postconditions: stateJson(after),
            dispute_class_instance_verification: classVerification,
            dispute_actor: settlementActorMetricFields(actor, actorAddress),
        };
        manifest.aztec_transactions = [
            ...(Array.isArray(manifest.aztec_transactions) ? manifest.aztec_transactions : []),
            receiptMetric('dispute_live', receipt, {
                settled_sequence: proofSequence.toString(),
                proof_path: proofPath,
                ...settlementActorMetricFields(actor, actorAddress),
            }),
        ];
        writeJson(resolve(args.manifestOut!), manifest);
        writeJson(reportPath, {
            schema_version: 'distributed_dispute_action_report/v1',
            generated_at: manifest.generated_at,
            outcome: 'DISPUTED',
            manifest_path: manifestPath,
            output_manifest_path: resolve(args.manifestOut!),
            proof_path: proofPath,
            dispute_tx_hash: txHash(receipt),
            actor: settlementActorMetricFields(actor, actorAddress),
            before: stateJson(before),
            after: stateJson(after),
            class_instance_verification: classVerification,
        });
        console.log('LIVE_SETTLEMENT_DISPUTED');
        console.log(`DISPUTE_TX_HASH=${txHash(receipt)}`);
        console.log(`SETTLED_SEQUENCE=${proofSequence}`);
        console.log(`MANIFEST=${resolve(args.manifestOut!)}`);
        console.log(`REPORT=${reportPath}`);
    } finally {
        await stopWalletAfterReceiptSync(wallet);
    }
}

// Only the contract's specific window assertion is a missed dispute; all other
// simulation errors remain failures and must not be mistaken for a deadline.
export async function simulateDispute(call: { simulate: (opts: any) => Promise<any> }, opts: any): Promise<'ok' | 'window_expired'> {
    try {
        await call.simulate(opts);
        return 'ok';
    } catch (error) {
        if (String(error).includes('Challenge window expired')) return 'window_expired';
        throw error;
    }
}

function parseStatus(value: string): bigint {
    const statuses: Record<string, bigint> = {
        OPEN: 1n,
        CLOSE_PENDING: 2n,
        DISPUTED: 3n,
    };
    const status = statuses[value];
    if (status === undefined) throw new Error(`unsupported expected status: ${value}`);
    return status;
}

function assertUnchanged(before: any, after: any): void {
    const fields = ['status', 'settledSequence', 'latestReceiptHash', 'finalReceiptHash'];
    for (const field of fields) {
        if (before[field].toString() !== after[field].toString()) {
            throw new Error(`expected rejection changed on-chain ${field}`);
        }
    }
}

function stateJson(state: any): Record<string, string> {
    return {
        status: state.status.toString(),
        status_label: statusLabel(state.status),
        settled_sequence: state.settledSequence.toString(),
        latest_receipt_hash: frHex(state.latestReceiptHash),
        final_receipt_hash: frHex(state.finalReceiptHash),
        challenge_window: state.challengeWindow.toString(),
        current_block: state.currentBlock.toString(),
    };
}

function requireSchema(value: any, schema: string, name: string): void {
    if (value.schema_version !== schema) {
        throw new Error(`unexpected ${name} schema: ${value.schema_version}`);
    }
}

function readJson(path: string): Record<string, any> {
    if (!existsSync(path)) throw new Error(`file not found: ${path}`);
    return JSON.parse(readFileSync(path, 'utf8'));
}

function writeJson(path: string, value: unknown): void {
    // Effects and reports are published atomically so an interruption never leaves a truncated file.
    writeReadbackReport(path, value);
}

function writeReadbackReport(path: string, value: unknown): void {
    mkdirSync(dirname(path), {recursive: true});
    const temp = `${path}.${process.pid}.${randomBytes(16).toString('hex')}.tmp`;
    const mode = publicationMode(path);
    let created = false;
    try {
        const fd = openSync(temp, 'wx', 0o600);
        created = true;
        try { writeFileSync(fd, JSON.stringify(value, null, 2) + '\n'); fchmodSync(fd, mode); fsyncSync(fd); }
        finally { closeSync(fd); }
        renameSync(temp, path); created = false;
        const dir = openSync(dirname(path), 'r');
        try { fsyncSync(dir); } finally { closeSync(dir); }
    } finally { if (created) try { unlinkSync(temp); } catch (e: any) { if (e?.code !== 'ENOENT') throw e; } }
}

function parseAddress(value: string | undefined, name: string): AztecAddress {
    if (!value || value.startsWith('PENDING_')) throw new Error(`${name} is missing or pending`);
    return AztecAddress.fromStringUnsafe(value);
}

function requiredHex(value: unknown, name: string): string {
    if (typeof value !== 'string' || value.startsWith('PENDING_') || !/^(0x)?[0-9a-fA-F]+$/.test(value)) {
        throw new Error(`${name} is missing, pending, or not hex`);
    }
    return value;
}

function frFromHex(value: string | undefined, name: string): Fr {
    if (!value || value.startsWith('PENDING_')) throw new Error(`${name} is missing or pending`);
    const text = value.replace(/^0x/, '');
    if (!/^[0-9a-fA-F]{64}$/.test(text)) throw new Error(`${name} must be 32 bytes of hex`);
    return Fr.fromString(`0x${text}`);
}

function frFromAny(value: unknown, name: string): Fr {
    if (value === undefined || value === null) throw new Error(`${name} is missing`);
    const text = value.toString();
    if (text.startsWith('0x')) return Fr.fromString(text);
    if (/^[0-9a-fA-F]{64}$/.test(text)) return Fr.fromString(`0x${text}`);
    return new Fr(BigInt(text));
}

function txHash(receipt: any): string {
    return receipt?.txHash?.toString?.() ?? String(receipt?.txHash ?? '');
}

function nowZ(): string {
    return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch(error => {
        console.error('Error:', error);
        exit(1);
    });
}

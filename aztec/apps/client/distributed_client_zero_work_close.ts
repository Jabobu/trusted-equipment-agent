import { stopWalletAfterReceiptSync, waitForReceiptSync } from '../../scripts/lib/receipt_sync.js';
/**
 * Client role action: zero-work close an already-open distributed channel.
 *
 * This is a proofless recovery/liveness path for an opened receipt0-only
 * channel. It is not earning settlement and it does not co-sign or prove a
 * task receipt. After the normal challenge window expires, finalize(0) can
 * refund the client with zero task earnings; terminal release / availability
 * sequencing remains a separate gate.
 */

import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { TxHash } from '@aztec-labs/stdlib/tx';
import { writeReadbackEffect } from './distributed_client_close_finalize.js';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import { ManufacturingChannelContract } from '../../contract/artifacts/ManufacturingChannel.js';
import { DeviceRegistryContract } from '../../registry_contract/artifacts/DeviceRegistry.js';
import {
    registerAndVerifyPublishedContractInstance,
    serializeContractInstanceReport,
} from '../../scripts/lib/contract_instance_checks.js';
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
import {
    STATUS_CLOSE_PENDING,
    STATUS_OPEN,
    fieldFromAny,
    frHex,
    readOnchainChannelState,
    requireFrEqual,
    requireStatus,
    statusLabel,
} from '../../scripts/lib/onchain_preflight.js';
import {
    createTestWallet,
    receiptMetric,
} from '../../scripts/lib/utils.js';

interface Args {
    nodeUrl: string;
    manifest?: string;
    out?: string;
    walletAlias?: string;
    actorRole: SettlementActorRole;
    readbackZeroClose: boolean;
    expectedZeroCloseTxHash?: string;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/client/distributed_client_zero_work_close.ts \\
    --manifest deployment_manifest.json

Options:
  --node URL           Aztec node URL. Default: AZTEC_NODE_URL or localhost.
  --out PATH           Updated manifest path. Default: overwrite --manifest.
  --actor-role ROLE    client | cell. Default: client.
  --wallet-alias NAME  Selected party's wallet alias. Default: manifest value.
`;
}

export function parseArgs(argv: string[]): Args {
    const args: Args = {
        nodeUrl: process.env.AZTEC_NODE_URL ?? 'http://localhost:8080',
        actorRole: 'client',
        readbackZeroClose: false,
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
        } else if (arg === '--out' && argv[i + 1]) {
            args.out = argv[++i];
        } else if (arg === '--wallet-alias' && argv[i + 1]) {
            args.walletAlias = argv[++i];
        } else if (arg === '--actor-role' && argv[i + 1]) {
            args.actorRole = parseSettlementActorRole(argv[++i]);
        } else if (arg === '--readback-zero-close') {
            args.readbackZeroClose = true;
        } else if (arg === '--expected-zero-close-tx-hash' && argv[i + 1]) {
            args.expectedZeroCloseTxHash = argv[++i];
        } else if (
            arg === '--proof' ||
            arg === '--vk-leaf-index'
        ) {
            throw new Error(`${arg} is not supported for zero-work close`);
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.manifest) throw new Error('missing --manifest');
    if (args.readbackZeroClose !== (args.expectedZeroCloseTxHash !== undefined)) {
        throw new Error('--readback-zero-close requires --expected-zero-close-tx-hash');
    }
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const manifestPath = resolve(args.manifest!);
    const outPath = resolve(args.out ?? args.manifest!);
    const manifest = readJson(manifestPath);

    if (manifest.schema_version !== 'distributed_deployment_manifest_v1') {
        throw new Error(`unexpected manifest schema: ${manifest.schema_version}`);
    }
    if (manifest.status !== 'OPEN_ACCEPTED') {
        console.warn(
            `manifest status is ${manifest.status}; on-chain status is authoritative for zero-work close`,
        );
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
        const registryAddress = parseAddress(manifest.deployed?.registry_address, 'registry_address');
        const channelAddress = parseAddress(manifest.deployed?.channel_address, 'channel_address');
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

        let readbackReceipt: any;
        if (args.readbackZeroClose) {
            readbackReceipt = await aztecNode.getTxReceipt(TxHash.fromString(args.expectedZeroCloseTxHash!));
            if (!readbackReceipt.isMined() || !readbackReceipt.hasExecutionSucceeded()) {
                throw new Error('expected zero-work close transaction is not mined successfully');
            }
            await waitForReceiptSync(wallet, readbackReceipt);
        }
        const before = await readOnchainChannelState({
            nodeUrl: args.nodeUrl,
            channel,
            registry,
            from: actorAddress,
        });
        assertManifestPins(manifest, before, registryAddress);
        if (args.readbackZeroClose) {
            requireStatus(before.status, STATUS_CLOSE_PENDING, 'zero-work close readback');
            if (before.latestReceiptHash.toBigInt() === 0n) throw new Error('zero-work close anchor is zero');
            requireFrEqual(before.finalReceiptHash, before.latestReceiptHash, 'zero-work final receipt hash');
            if (before.settledSequence !== 0n) throw new Error('zero-work close readback sequence is not zero');
            manifest.generated_at = nowZ();
            manifest.status = 'ZERO_WORK_CLOSE_PENDING';
            manifest.zero_work_close = {
                schema_version: 'distributed_zero_work_close_v0', generated_at: nowZ(), method: 'zero_work_close',
                tx_hash: txHash(readbackReceipt), channel_address: channelAddress.toString(),
                actor: settlementActorMetricFields(actor, actorAddress),
                // The earlier OPEN preflight was not retained. Do not invent it.
                preflight: null, postconditions: serializeChannelState(before),
                readback: { tx_hash: txHash(readbackReceipt), status: before.status.toString(),
                    latest_receipt_hash: frHex(before.latestReceiptHash), final_receipt_hash: frHex(before.finalReceiptHash),
                    settled_sequence: before.settledSequence.toString() },
                finalize_guidance: { eligible_after_challenge_window: true, finalize_claimed_settled_sequence: '0',
                    task_earnings: '0', client_refund: 'full escrow, subject to normal contract routing',
                    note: 'After the challenge window a proofless finalize(0) action is required before terminal release.' },
                class_instance_verification: { channel: serializeContractInstanceReport(channelVerification.report),
                    registry: serializeContractInstanceReport(registryVerification.report) },
            };
            manifest.aztec_transactions = [...(Array.isArray(manifest.aztec_transactions) ? manifest.aztec_transactions : []),
                receiptMetric('zero_work_close', readbackReceipt, { channel_address: channelAddress.toString(),
                    latest_receipt_hash: frHex(before.latestReceiptHash), final_receipt_hash: frHex(before.finalReceiptHash),
                    settled_sequence: '0', ...settlementActorMetricFields(actor, actorAddress) })];
            writeReadbackEffect(outPath, manifest);
            return;
        }
        requireStatus(before.status, STATUS_OPEN, 'zero-work close');
        if (before.latestReceiptHash.toBigInt() === 0n) {
            throw new Error('zero-work close requires latest_receipt_hash != 0');
        }

        const zeroWorkClose = channel.methods.zero_work_close();
        const { receipt } = await sendWithTxMeasurement({
            interaction: zeroWorkClose,
            wallet,
            nodeUrl: args.nodeUrl,
            sendOpts,
            measurement: txMeasurementFromEnv({
                actorRole: actor.role,
                action: 'zero_work_close',
                contractClass: 'ManufacturingChannel',
                statusTransition: 'OPEN->CLOSE_PENDING',
                proofProducingPlatform: 'none',
                privateAuthorityRecords: [
                    'SettlementRoutingNote',
                    'SettlementTicket',
                ],
                operationIdentity: { channel_address: channelAddress.toString() },
            }, resolve(dirname(outPath), 'tx_measurements.json')),
        });

        await waitForReceiptSync(wallet, receipt);
        const after = await readOnchainChannelState({
            nodeUrl: args.nodeUrl,
            channel,
            registry,
            from: actorAddress,
        });
        requireStatus(after.status, STATUS_CLOSE_PENDING, 'zero-work close');
        requireFrEqual(after.latestReceiptHash, before.latestReceiptHash, 'latest receipt hash');
        requireFrEqual(after.finalReceiptHash, before.latestReceiptHash, 'zero-work final receipt hash');
        if (after.settledSequence !== 0n) {
            throw new Error(`zero-work close settled_sequence must be 0, got ${after.settledSequence}`);
        }

        manifest.generated_at = nowZ();
        manifest.status = 'ZERO_WORK_CLOSE_PENDING';
        manifest.zero_work_close = {
            schema_version: 'distributed_zero_work_close_v0',
            generated_at: nowZ(),
            method: 'zero_work_close',
            tx_hash: txHash(receipt),
            channel_address: channelAddress.toString(),
            actor: settlementActorMetricFields(actor, actorAddress),
            preflight: serializeChannelState(before),
            postconditions: serializeChannelState(after),
            finalize_guidance: {
                eligible_after_challenge_window: true,
                finalize_claimed_settled_sequence: '0',
                task_earnings: '0',
                client_refund: 'full escrow, subject to normal contract routing',
                note: 'Do not treat zero_work_close as task settlement; after the challenge window a proofless finalize(0) action is required before cell terminal_release / availability reset.',
            },
            class_instance_verification: {
                channel: serializeContractInstanceReport(channelVerification.report),
                registry: serializeContractInstanceReport(registryVerification.report),
            },
        };
        manifest.aztec_transactions = [
            ...(Array.isArray(manifest.aztec_transactions) ? manifest.aztec_transactions : []),
            receiptMetric('zero_work_close', receipt, {
                channel_address: channelAddress.toString(),
                latest_receipt_hash: frHex(before.latestReceiptHash),
                final_receipt_hash: frHex(after.finalReceiptHash),
                settled_sequence: after.settledSequence.toString(),
                ...settlementActorMetricFields(actor, actorAddress),
            }),
        ];

        writeReadbackEffect(outPath, manifest);

        console.log('ZERO_WORK_CLOSE_PENDING');
        console.log(`CHANNEL_ADDRESS=${channelAddress}`);
        console.log(`TX_HASH=${txHash(receipt)}`);
        console.log(`SETTLED_SEQUENCE=${after.settledSequence}`);
        console.log(`FINAL_RECEIPT_HASH=${frHex(after.finalReceiptHash)}`);
        console.log(`CHALLENGE_WINDOW_BLOCKS=${after.challengeWindow}`);
        console.log(`MANIFEST=${outPath}`);
    } finally {
        await stopWalletAfterReceiptSync(wallet);
    }
}

function assertManifestPins(
    manifest: Record<string, any>,
    state: Awaited<ReturnType<typeof readOnchainChannelState>>,
    registryAddress: AztecAddress,
): void {
    if (state.registryAddress.toString() !== registryAddress.toString()) {
        throw new Error(
            `channel registry address mismatch: actual=${state.registryAddress} expected=${registryAddress}`,
        );
    }
    requireFrEqual(
        state.registryRoot,
        fieldFromAny(manifest.registry?.registry_root ?? manifest.open?.onchain_preflight?.registry_root_snapshot, 'registry.registry_root'),
        'registry root snapshot',
    );
    requireFrEqual(
        state.vkMerkleRoot,
        fieldFromAny(manifest.deal_terms?.vk_merkle_root ?? manifest.open?.onchain_preflight?.vk_merkle_root, 'deal_terms.vk_merkle_root'),
        'VK Merkle root',
    );
    requireFrEqual(
        state.dealTermsCommitment,
        fieldFromAny(manifest.deal_terms?.deal_terms_commitment, 'deal_terms.deal_terms_commitment'),
        'deal terms commitment',
    );
    const challengeWindow = optionalBigint(manifest.deal_terms?.challenge_window);
    if (challengeWindow !== undefined && state.challengeWindow !== challengeWindow) {
        throw new Error(
            `challenge window mismatch: actual=${state.challengeWindow} expected=${challengeWindow}`,
        );
    }
}

function serializeChannelState(state: Awaited<ReturnType<typeof readOnchainChannelState>>) {
    return {
        status: state.status.toString(),
        status_label: statusLabel(state.status),
        registry_address: state.registryAddress.toString(),
        registry_root_snapshot: frHex(state.registryRoot),
        current_registry_root_diagnostic: state.currentRegistryRoot
            ? frHex(state.currentRegistryRoot)
            : undefined,
        current_registry_root_error: state.currentRegistryRootError,
        vk_merkle_root: frHex(state.vkMerkleRoot),
        deal_terms_commitment: frHex(state.dealTermsCommitment),
        acceptance_deadline_block: state.acceptanceDeadlineBlock.toString(),
        challenge_window: state.challengeWindow.toString(),
        latest_receipt_hash: frHex(state.latestReceiptHash),
        final_receipt_hash: frHex(state.finalReceiptHash),
        settled_sequence: state.settledSequence.toString(),
        current_block: state.currentBlock.toString(),
        current_block_source: state.currentBlockSource,
    };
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

function optionalBigint(value: unknown): bigint | undefined {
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

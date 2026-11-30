import { stopWalletAfterReceiptSync, waitForReceiptSync } from '../../scripts/lib/receipt_sync.js';
/**
 * Client role action: finalize a zero-work close-pending distributed channel.
 *
 * This is the proofless follow-up to zero_work_close(). It does not generate
 * a settlement proof and it does not call close_channel. It advances the
 * challenge window with the existing sandbox block-advance helper, then calls
 * finalize(0) through the prepared client wallet.
 */

import type { FieldLike } from '@aztec-labs/aztec.js/abi';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { writeReadbackEffect } from './distributed_client_close_finalize.js';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';
import { TokenContract } from '@aztec-labs/noir-contracts.js/Token';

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
    STATUS_FINALIZED,
    fieldFromAny,
    frHex,
    readOnchainChannelState,
    requireFrEqual,
    requireStatus,
    statusLabel,
} from '../../scripts/lib/onchain_preflight.js';
import {
    advanceBlocksByDeploy,
    createTestWallet,
    receiptMetric,
} from '../../scripts/lib/utils.js';
import { registryDeploymentFieldsFromManifest } from '../../scripts/lib/distributed_registry_manifest.js';

interface Args {
    nodeUrl: string;
    manifest?: string;
    out?: string;
    walletAlias?: string;
    actorRole: SettlementActorRole;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/client/distributed_client_zero_work_finalize.ts \\
    --manifest deployment_manifest.json

Options:
  --node URL           Aztec node URL. Default: AZTEC_NODE_URL or localhost.
  --out PATH           Updated manifest path. Default: overwrite --manifest.
  --actor-role ROLE    client | cell. Default: client.
  --wallet-alias NAME  Selected party's wallet alias. Default: manifest value.
`;
}

function parseArgs(argv: string[]): Args {
    const args: Args = {
        nodeUrl: process.env.AZTEC_NODE_URL ?? 'http://localhost:8080',
        actorRole: 'client',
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
        } else if (
            arg === '--proof' ||
            arg === '--vk-leaf-index'
        ) {
            throw new Error(`${arg} is not supported for zero-work finalize`);
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.manifest) throw new Error('missing --manifest');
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
    if (manifest.status !== 'ZERO_WORK_CLOSE_PENDING') {
        console.warn(
            `manifest status is ${manifest.status}; on-chain status is authoritative for zero-work finalize`,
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
        // The Cell PXE can hold a routing note without having participated in
        // token deployment. Finalize nevertheless calls the escrow token, so
        // every actor placement registers and verifies the published instance.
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
        const registry = await DeviceRegistryContract.at(registryAddress, wallet);
        const channel = await ManufacturingChannelContract.at(channelAddress, wallet);

        const before = await readOnchainChannelState({
            nodeUrl: args.nodeUrl,
            channel,
            registry,
            from: actorAddress,
        });
        assertManifestPins(manifest, before, registryAddress);
        requireZeroWorkClosePendingPreflight(before);

        const blocksToAdvance = blockAdvanceCount(before.challengeWindow);
        const registryDeploymentFields = registryDeploymentFieldsFromManifest(manifest);
        await advanceBlocksByDeploy({
            n: blocksToAdvance,
            DeviceRegistryContract,
            wallet,
            sendOpts,
            ...registryDeploymentFields,
        });

        const finalizeInteraction = channel.methods.finalize(new Fr(0n) as unknown as FieldLike);
        const { receipt } = await sendWithTxMeasurement({
            interaction: finalizeInteraction,
            wallet,
            nodeUrl: args.nodeUrl,
            sendOpts: { ...sendOpts, additionalScopes: [channel.address] },
            measurement: txMeasurementFromEnv({
                actorRole: actor.role,
                action: 'post_window_finalization',
                contractClass: 'ManufacturingChannel',
                statusTransition: 'CLOSE_PENDING->FINALIZED',
                proofProducingPlatform: 'none',
                privateAuthorityRecords: ['SettlementRoutingNote'],
                operationIdentity: {
                    channel_address: channelAddress.toString(),
                    settled_sequence: '0',
                },
            }, resolve(dirname(outPath), 'tx_measurements.json')),
        });

        await waitForReceiptSync(wallet, receipt);
        const after = await readOnchainChannelState({
            nodeUrl: args.nodeUrl,
            channel,
            registry,
            from: actorAddress,
        });
        requireStatus(after.status, STATUS_FINALIZED, 'zero-work finalize');
        requireFrEqual(after.latestReceiptHash, before.latestReceiptHash, 'latest receipt hash');
        requireFrEqual(after.finalReceiptHash, before.finalReceiptHash, 'zero-work final receipt hash');
        if (after.settledSequence !== 0n) {
            throw new Error(`zero-work finalize settled_sequence must be 0, got ${after.settledSequence}`);
        }

        manifest.generated_at = nowZ();
        manifest.status = 'FINALIZED';
        manifest.zero_work_finalize = {
            schema_version: 'distributed_zero_work_finalize_v0',
            generated_at: nowZ(),
            method: 'finalize',
            claimed_settled_sequence: '0',
            tx_hash: txHash(receipt),
            channel_address: channelAddress.toString(),
            actor: settlementActorMetricFields(actor, actorAddress),
            blocks_advanced_for_finalize: blocksToAdvance.toString(),
            preflight: serializeChannelState(before),
            postconditions: serializeChannelState(after),
            terminal_release_guidance: {
                eligible: true,
                required_onchain_status: 'FINALIZED',
                required_terminal_prev_receipt_hash: frHex(after.finalReceiptHash),
                required_terminal_open_anchor: frHex(after.latestReceiptHash),
                note: 'Cell terminal_release / availability reset remains a separate cell-owned action requiring a valid TA terminal close receipt/proof.',
            },
            class_instance_verification: {
                channel: serializeContractInstanceReport(channelVerification.report),
                registry: serializeContractInstanceReport(registryVerification.report),
                token: serializeContractInstanceReport(tokenVerification.report),
            },
        };
        manifest.aztec_transactions = [
            ...(Array.isArray(manifest.aztec_transactions) ? manifest.aztec_transactions : []),
            receiptMetric('zero_work_finalize', receipt, {
                channel_address: channelAddress.toString(),
                claimed_settled_sequence: '0',
                final_receipt_hash: frHex(after.finalReceiptHash),
                settled_sequence: after.settledSequence.toString(),
                blocks_advanced_for_finalize: blocksToAdvance.toString(),
                ...settlementActorMetricFields(actor, actorAddress),
            }),
        ];

        writeReadbackEffect(outPath, manifest);

        console.log('ZERO_WORK_FINALIZED');
        console.log(`CHANNEL_ADDRESS=${channelAddress}`);
        console.log(`TX_HASH=${txHash(receipt)}`);
        console.log(`SETTLED_SEQUENCE=${after.settledSequence}`);
        console.log(`FINAL_RECEIPT_HASH=${frHex(after.finalReceiptHash)}`);
        console.log(`BLOCKS_ADVANCED_FOR_FINALIZE=${blocksToAdvance}`);
        console.log(`MANIFEST=${outPath}`);
    } finally {
        await stopWalletAfterReceiptSync(wallet);
    }
}

function requireZeroWorkClosePendingPreflight(
    state: Awaited<ReturnType<typeof readOnchainChannelState>>,
): void {
    requireStatus(state.status, STATUS_CLOSE_PENDING, 'zero-work finalize');
    if (state.latestReceiptHash.toBigInt() === 0n) {
        throw new Error('zero-work finalize requires latest_receipt_hash != 0');
    }
    requireFrEqual(state.finalReceiptHash, state.latestReceiptHash, 'zero-work final receipt hash');
    if (state.settledSequence !== 0n) {
        throw new Error(`zero-work finalize requires settled_sequence=0, got ${state.settledSequence}`);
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
        fieldFromAny(manifest.registry?.registry_root, 'registry.registry_root'),
        'registry root snapshot',
    );
    requireFrEqual(
        state.vkMerkleRoot,
        fieldFromAny(manifest.deal_terms?.vk_merkle_root, 'deal_terms.vk_merkle_root'),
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

function blockAdvanceCount(challengeWindow: bigint): number {
    const blocks = challengeWindow + 1n;
    if (blocks > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new Error(`challenge window too large to advance safely: ${challengeWindow}`);
    }
    return Number(blocks);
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

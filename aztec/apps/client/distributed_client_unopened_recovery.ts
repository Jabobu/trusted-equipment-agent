import { stopWalletAfterReceiptSync, waitForReceiptSync } from '../../scripts/lib/receipt_sync.js';
/**
 * Client role action: recover escrow for a deal that never opened.
 *
 * This script covers the two no-proof client escape hatches:
 *   - cancel_unopened_deal before or at the acceptance deadline,
 *   - refund_unopened_deal after the acceptance deadline.
 *
 * On-chain state is authoritative. The manifest is used for local pins,
 * wallet alias, contract instance serialization, and audit stamping.
 */

import { createNativeWallet } from '../../scripts/lib/native_wallet.js';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { ContractInitializationStatus } from '@aztec-labs/aztec.js/wallet';
import { SponsoredFPCContract } from '@aztec-labs/noir-contracts.js/SponsoredFPC';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';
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
    STATUS_FINALIZED,
    STATUS_UNINITIALIZED,
    fieldFromAny,
    frHex,
    readOnchainChannelState,
    requireFrEqual,
    requireStatus,
    statusLabel,
} from '../../scripts/lib/onchain_preflight.js';
import {
    txMeasurementFromEnv,
    sendWithTxMeasurement,
} from '../../scripts/lib/tx_measurement.js';
import {
    actorSendOpts,
    parseFeePaymentMode,
    receiptMetric,
} from '../../scripts/lib/utils.js';
import { getSponsoredFPCInstance } from '../../scripts/sponsored_fpc.js';

type RecoveryAction = 'cancel' | 'refund';

interface Args {
    nodeUrl: string;
    manifest?: string;
    out?: string;
    walletAlias?: string;
    action?: RecoveryAction;
}

const ACTION_LABELS: Record<RecoveryAction, {
    method: 'cancel_unopened_deal' | 'refund_unopened_deal';
    manifestStatus: string;
    successMarker: string;
    metricLabel: string;
}> = {
    cancel: {
        method: 'cancel_unopened_deal',
        manifestStatus: 'CANCELLED_UNOPENED',
        successMarker: 'UNOPENED_DEAL_CANCELLED',
        metricLabel: 'cancel_unopened_deal',
    },
    refund: {
        method: 'refund_unopened_deal',
        manifestStatus: 'REFUNDED_UNOPENED',
        successMarker: 'UNOPENED_DEAL_REFUNDED',
        metricLabel: 'refund_unopened_deal',
    },
};

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/client/distributed_client_unopened_recovery.ts \\
    --manifest deployment_manifest.json \\
    --action cancel

  scripts/run_tsx_aztec_runtime.sh apps/client/distributed_client_unopened_recovery.ts \\
    --manifest deployment_manifest.json \\
    --action refund

Options:
  --node URL           Aztec node URL. Default: AZTEC_NODE_URL or localhost.
  --out PATH           Updated manifest path. Default: overwrite --manifest.
  --wallet-alias NAME  Client wallet alias. Default: manifest value.
  --action NAME        cancel | refund.
`;
}

function parseArgs(argv: string[]): Args {
    const args: Args = {
        nodeUrl: process.env.AZTEC_NODE_URL ?? 'http://localhost:8080',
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
        } else if (arg === '--action' && argv[i + 1]) {
            args.action = parseAction(argv[++i]);
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.manifest) throw new Error('missing --manifest');
    if (!args.action) throw new Error('missing --action cancel|refund');
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const action = args.action!;
    const labels = ACTION_LABELS[action];
    const manifestPath = resolve(args.manifest!);
    const outPath = resolve(args.out ?? args.manifest!);
    const manifest = readJson(manifestPath);

    if (manifest.schema_version !== 'distributed_deployment_manifest_v1') {
        throw new Error(`unexpected manifest schema: ${manifest.schema_version}`);
    }
    if (manifest.status !== 'DEAL_INIT_DEPOSIT_READY') {
        console.warn(
            `manifest status is ${manifest.status}; on-chain status is authoritative for unopened recovery`,
        );
    }

    const walletAlias = args.walletAlias ?? manifest.parties?.client_wallet_alias;
    if (!walletAlias || walletAlias.startsWith('PENDING_')) {
        throw new Error('client wallet alias missing in manifest; run client prep first');
    }

    const { wallet, address: clientAddress, sendOpts } = await openExistingClientWallet({
        nodeUrl: args.nodeUrl,
        walletAlias,
    });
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
        const before = await readOnchainChannelState({
            nodeUrl: args.nodeUrl,
            channel,
            registry,
            from: clientAddress,
        });

        assertManifestPins(manifest, before, registryAddress);
        requireStatus(before.status, STATUS_UNINITIALIZED, 'unopened recovery');
        assertDeadlineWindow(action, before.currentBlock, before.acceptanceDeadlineBlock);
        if (before.latestReceiptHash.toBigInt() !== 0n) {
            throw new Error(
                `unopened recovery requires latest_receipt_hash=0, got ${frHex(before.latestReceiptHash)}`,
            );
        }

        const call = action === 'cancel'
            ? channel.methods.cancel_unopened_deal()
            : channel.methods.refund_unopened_deal();
        const { receipt } = await sendWithTxMeasurement({
            interaction: call,
            wallet,
            nodeUrl: args.nodeUrl,
            sendOpts: {
                ...sendOpts,
                additionalScopes: [channel.address],
            },
            measurement: txMeasurementFromEnv({
                actorRole: 'client',
                action: action === 'cancel' ? 'cancel_unopened' : 'timeout_refund',
                contractClass: 'ManufacturingChannel',
                statusTransition: 'UNINITIALIZED->FINALIZED',
                proofProducingPlatform: 'none',
                privateAuthorityRecords: ['CLIENT_ROLE SettlementRoutingNote'],
                operationIdentity: { channel_address: channelAddress.toString() },
            }, resolve(dirname(outPath), 'tx_measurements.json')),
        });

        await waitForReceiptSync(wallet, receipt);
        const after = await readOnchainChannelState({
            nodeUrl: args.nodeUrl,
            channel,
            registry,
            from: clientAddress,
        });
        requireStatus(after.status, STATUS_FINALIZED, labels.method);
        if (after.latestReceiptHash.toBigInt() !== 0n) {
            throw new Error(
                `${labels.method} should not create an open baseline; latest_receipt_hash=${frHex(after.latestReceiptHash)}`,
            );
        }

        manifest.generated_at = nowZ();
        manifest.status = labels.manifestStatus;
        manifest.unopened_recovery = {
            schema_version: 'distributed_unopened_recovery_v0',
            generated_at: nowZ(),
            action,
            method: labels.method,
            tx_hash: txHash(receipt),
            channel_address: channelAddress.toString(),
            client_address: clientAddress.toString(),
            deadline_window: {
                current_block_before: before.currentBlock.toString(),
                acceptance_deadline_block: before.acceptanceDeadlineBlock.toString(),
                current_block_after: after.currentBlock.toString(),
            },
            preflight: serializeChannelState(before),
            postconditions: serializeChannelState(after),
            class_instance_verification: {
                channel: serializeContractInstanceReport(channelVerification.report),
                registry: serializeContractInstanceReport(registryVerification.report),
            },
        };
        manifest.aztec_transactions = [
            ...(Array.isArray(manifest.aztec_transactions) ? manifest.aztec_transactions : []),
            receiptMetric(labels.metricLabel, receipt, {
                recovery_action: action,
                channel_address: channelAddress.toString(),
                current_block_before: before.currentBlock.toString(),
                acceptance_deadline_block: before.acceptanceDeadlineBlock.toString(),
            }),
        ];

        mkdirSync(dirname(outPath), { recursive: true });
        writeFileSync(outPath, JSON.stringify(manifest, null, 2) + '\n');

        console.log(labels.successMarker);
        console.log(`ACTION=${action}`);
        console.log(`CHANNEL_ADDRESS=${channelAddress}`);
        console.log(`TX_HASH=${txHash(receipt)}`);
        console.log(`CURRENT_BLOCK_BEFORE=${before.currentBlock}`);
        console.log(`ACCEPTANCE_DEADLINE_BLOCK=${before.acceptanceDeadlineBlock}`);
        console.log(`CHANNEL_STATUS=${statusLabel(after.status)}`);
        console.log(`MANIFEST=${outPath}`);
    } finally {
        await stopWalletAfterReceiptSync(wallet);
    }
}

function assertDeadlineWindow(
    action: RecoveryAction,
    currentBlock: bigint,
    deadlineBlock: bigint,
): void {
    if (action === 'cancel' && currentBlock > deadlineBlock) {
        throw new Error(
            `cancel_unopened_deal is no longer valid: current=${currentBlock} deadline=${deadlineBlock}; use refund`,
        );
    }
    if (action === 'refund' && currentBlock <= deadlineBlock) {
        throw new Error(
            `refund_unopened_deal is not valid yet: current=${currentBlock} deadline=${deadlineBlock}; use cancel or wait`,
        );
    }
}

async function openExistingClientWallet(params: {
    nodeUrl: string;
    walletAlias: string;
}): Promise<{
    wallet: EmbeddedWallet;
    address: AztecAddress;
    sendOpts: {
        from: AztecAddress;
        fee?: { paymentMethod: SponsoredFeePaymentMethod };
    };
}> {
    const feePaymentMode = parseFeePaymentMode();
    const aztecNode = createAztecNodeClient(params.nodeUrl);
    const sponsoredFPC = await getSponsoredFPCInstance();
    const sponsoredPaymentMethod = new SponsoredFeePaymentMethod(sponsoredFPC.address);
    const wallet = await createNativeWallet(aztecNode, { ephemeral: false });
    await wallet.registerContract(sponsoredFPC, SponsoredFPCContract.artifact);
    try {
        const account = (await wallet.getAccounts()).find(
            (item: { alias?: string }) => item.alias === params.walletAlias,
        );
        if (account === undefined) {
            throw new Error(`prepared client wallet alias not found: ${params.walletAlias}`);
        }
        const address = account.item as AztecAddress;
        const metadata = await wallet.getContractMetadata(address);
        if (metadata.initializationStatus !== ContractInitializationStatus.INITIALIZED) {
            throw new Error(`prepared client wallet is not initialized: ${params.walletAlias}`);
        }
        return {
            wallet,
            address,
            sendOpts: {
                ...actorSendOpts(address, feePaymentMode, sponsoredPaymentMethod),
            },
        };
    } catch (err) {
        await stopWalletAfterReceiptSync(wallet);
        throw err;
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

function parseAction(value: string): RecoveryAction {
    if (value === 'cancel' || value === 'refund') {
        return value;
    }
    throw new Error(`invalid --action ${value}; expected cancel or refund`);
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

/**
 * Disposable-lab helper: advance exactly far enough to cross an unopened
 * Channel's acceptance deadline.
 *
 * This is intentionally separate from the production unopened-recovery actor.
 * It reads the live Channel deadline, calculates the minimum successor-block
 * count, advances with the canonical throwaway-Registry deploy helper, and
 * proves the Channel remained unopened. It never calls cancel or refund.
 */

import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import { ManufacturingChannelContract } from '../contract/artifacts/ManufacturingChannel.js';
import { DeviceRegistryContract } from '../registry_contract/artifacts/DeviceRegistry.js';
import {
    registerAndVerifyPublishedContractInstance,
    serializeContractInstanceReport,
} from './lib/contract_instance_checks.js';
import { registryDeploymentFieldsFromManifest } from './lib/distributed_registry_manifest.js';
import {
    STATUS_UNINITIALIZED,
    fieldFromAny,
    frHex,
    readOnchainChannelState,
    requireFrEqual,
    requireStatus,
} from './lib/onchain_preflight.js';
import { advanceBlocksByDeploy, createTestWallet } from './lib/utils.js';

interface Args {
    nodeUrl: string;
    manifest?: string;
    out?: string;
    walletAlias?: string;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh scripts/lab_advance_acceptance_deadline.ts \\
    --manifest deployment_manifest.json \\
    --out /tmp/deadline_advance.json

Options:
  --node URL           Aztec node URL. Default: AZTEC_NODE_URL or localhost.
  --wallet-alias NAME  Prepared client wallet alias. Default: manifest value.
  --manifest PATH      Immutable DEAL_INIT_DEPOSIT_READY source manifest.
  --out PATH           Required report path. The source manifest is not edited.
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
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.manifest) throw new Error('missing --manifest');
    if (!args.out) throw new Error('missing --out');
    return args;
}

export function minimumBlocksPastDeadline(currentBlock: bigint, deadlineBlock: bigint): bigint {
    if (currentBlock < 0n || deadlineBlock < 0n) {
        throw new Error('current and deadline blocks must be non-negative');
    }
    return currentBlock > deadlineBlock ? 0n : deadlineBlock - currentBlock + 1n;
}

export function safeBlockCount(value: bigint): number {
    if (value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new Error(`block advance count is outside the safe integer range: ${value}`);
    }
    return Number(value);
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const manifestPath = resolve(args.manifest!);
    const outPath = resolve(args.out!);
    if (manifestPath === outPath) {
        throw new Error('--out must not overwrite the source manifest');
    }
    const manifest = readJson(manifestPath);
    if (manifest.schema_version !== 'distributed_deployment_manifest_v1') {
        throw new Error(`unexpected manifest schema: ${manifest.schema_version}`);
    }
    if (manifest.status !== 'DEAL_INIT_DEPOSIT_READY') {
        throw new Error(`manifest status must be DEAL_INIT_DEPOSIT_READY, got ${manifest.status}`);
    }

    const walletAlias = args.walletAlias ?? manifest.parties?.client_wallet_alias;
    if (!walletAlias || walletAlias.startsWith('PENDING_')) {
        throw new Error('client wallet alias missing in manifest');
    }

    const { wallet, address: clientAddress, sendOpts } = await createTestWallet(
        args.nodeUrl,
        { alias: walletAlias, ephemeral: false, reuseExisting: true },
    );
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
        requireUnopenedPins(manifest, before, registryAddress);

        const blocksToAdvance = minimumBlocksPastDeadline(
            before.currentBlock,
            before.acceptanceDeadlineBlock,
        );
        const registryDeploymentFields = registryDeploymentFieldsFromManifest(manifest);
        await advanceBlocksByDeploy({
            n: safeBlockCount(blocksToAdvance),
            DeviceRegistryContract,
            wallet,
            sendOpts,
            ...registryDeploymentFields,
        });

        const after = await readOnchainChannelState({
            nodeUrl: args.nodeUrl,
            channel,
            registry,
            from: clientAddress,
        });
        requireUnopenedPins(manifest, after, registryAddress);
        if (after.acceptanceDeadlineBlock !== before.acceptanceDeadlineBlock) {
            throw new Error(
                `acceptance deadline changed during advance: before=${before.acceptanceDeadlineBlock} ` +
                `after=${after.acceptanceDeadlineBlock}`,
            );
        }
        if (after.currentBlock <= after.acceptanceDeadlineBlock) {
            throw new Error(
                `acceptance deadline was not crossed: current=${after.currentBlock} ` +
                `deadline=${after.acceptanceDeadlineBlock}`,
            );
        }
        const observedAdvance = after.currentBlock - before.currentBlock;
        if (observedAdvance !== blocksToAdvance) {
            throw new Error(
                `disposable chain advanced by an unexpected count: actual=${observedAdvance} ` +
                `expected=${blocksToAdvance}`,
            );
        }

        const report = {
            schema_version: 'distributed_acceptance_deadline_advance/v1',
            generated_at: nowZ(),
            status: 'OK',
            method: 'advanceBlocksByDeploy',
            source_manifest: manifestPath,
            source_manifest_sha256: await sha256File(manifestPath),
            source_manifest_mutated: false,
            transaction_sent_to_channel: false,
            dummy_registry_deployments: blocksToAdvance.toString(),
            before: serializeState(before),
            after: serializeState(after),
            class_instance_verification: {
                channel: serializeContractInstanceReport(channelVerification.report),
                registry: serializeContractInstanceReport(registryVerification.report),
            },
        };
        mkdirSync(dirname(outPath), { recursive: true });
        writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n');

        console.log('ACCEPTANCE_DEADLINE_CROSSED');
        console.log(`CURRENT_BLOCK_BEFORE=${before.currentBlock}`);
        console.log(`ACCEPTANCE_DEADLINE_BLOCK=${before.acceptanceDeadlineBlock}`);
        console.log(`BLOCKS_ADVANCED=${blocksToAdvance}`);
        console.log(`CURRENT_BLOCK_AFTER=${after.currentBlock}`);
        console.log(`REPORT=${outPath}`);
    } finally {
        await wallet.stop();
    }
}

function requireUnopenedPins(
    manifest: Record<string, any>,
    state: Awaited<ReturnType<typeof readOnchainChannelState>>,
    registryAddress: AztecAddress,
): void {
    requireStatus(state.status, STATUS_UNINITIALIZED, 'acceptance deadline advance');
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
    if (state.latestReceiptHash.toBigInt() !== 0n) {
        throw new Error(
            `unopened deadline advance requires latest_receipt_hash=0, got ${frHex(state.latestReceiptHash)}`,
        );
    }
}

function serializeState(state: Awaited<ReturnType<typeof readOnchainChannelState>>) {
    return {
        status: state.status.toString(),
        registry_address: state.registryAddress.toString(),
        registry_root_snapshot: frHex(state.registryRoot),
        vk_merkle_root: frHex(state.vkMerkleRoot),
        deal_terms_commitment: frHex(state.dealTermsCommitment),
        latest_receipt_hash: frHex(state.latestReceiptHash),
        current_block: state.currentBlock.toString(),
        acceptance_deadline_block: state.acceptanceDeadlineBlock.toString(),
    };
}

function readJson(path: string): Record<string, any> {
    if (!existsSync(path)) throw new Error(`file not found: ${path}`);
    return JSON.parse(readFileSync(path, 'utf-8')) as Record<string, any>;
}

function parseAddress(value: unknown, name: string): AztecAddress {
    if (typeof value !== 'string' || value.startsWith('PENDING_')) {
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

async function sha256File(path: string): Promise<string> {
    const { createHash } = await import('node:crypto');
    return createHash('sha256').update(readFileSync(path)).digest('hex');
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

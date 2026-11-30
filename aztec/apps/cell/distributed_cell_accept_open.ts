/**
 * Cell role action: run canonical open with a live proof.
 *
 * Input proof should come from generate_live_accept_and_open_proof.ts after
 * Receipt0Ready verifies. This script BatchCalls registry.occupy_for_open and
 * channel.accept_and_open_channel, updates the manifest, and prints fields for
 * OpenAcceptedNotice.
 */

import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import { ManufacturingChannelContract } from '../../contract/artifacts/ManufacturingChannel.js';
import { DeviceRegistryContract } from '../../registry_contract/artifacts/DeviceRegistry.js';
import {
    VK_LEAF_ACCEPT_AND_OPEN,
    createTestWallet,
    runCanonicalOpen,
} from '../../scripts/lib/utils.js';
import {
    registerAndVerifyPublishedContractInstance,
    serializeContractInstanceReport,
} from '../../scripts/lib/contract_instance_checks.js';
import {
    assertPreOpenOnchainPins,
    computeAcceptanceBudget,
    frHex,
    readOnchainChannelState,
} from '../../scripts/lib/onchain_preflight.js';
import {
    buildTree,
    generateProof,
} from '../../scripts/lib/vk_whitelist_tree.js';
import {
    txMeasurementFromEnv,
    sendWithTxMeasurement,
} from '../../scripts/lib/tx_measurement.js';

interface Args {
    nodeUrl: string;
    manifest?: string;
    privateState?: string;
    proof?: string;
    out?: string;
    walletAlias?: string;
    vkWhitelistPath: string;
    proofBudgetMs: bigint;
    blockTimeMs: bigint;
    txBlocks: bigint;
    safetyBlocks: bigint;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/cell/distributed_cell_accept_open.ts \\
    --manifest deployment_manifest.json \\
    --private-state cell_private_state.json \\
    --proof live_accept_and_open_proof.json

Options:
  --node URL          Aztec node URL. Default: AZTEC_NODE_URL or localhost.
  --out PATH          Updated manifest path. Default: overwrite --manifest.
  --wallet-alias NAME Cell wallet alias. Default: manifest/private-state value.
  --vk-whitelist PATH VK whitelist tree path. Default: AZTEC_VK_WHITELIST_PATH.
  --proof-budget-ms N Expected proof time for deadline gate. Default: env/420000.
  --block-time-ms N   Conservative block-time estimate. Default: env/12000.
  --tx-blocks N       Blocks reserved for open tx. Default: env/2.
  --safety-blocks N   Extra block margin. Default: env/5.
`;
}

function parseArgs(argv: string[]): Args {
    const args: Args = {
        nodeUrl: process.env.AZTEC_NODE_URL ?? 'http://localhost:8080',
        vkWhitelistPath: envDefault('AZTEC_VK_WHITELIST_PATH', ''),
        proofBudgetMs: parseNonNegativeInt(envDefault('ACCEPT_OPEN_PROOF_BUDGET_MS', '420000'), 'ACCEPT_OPEN_PROOF_BUDGET_MS'),
        blockTimeMs: parsePositiveInt(envDefault('ACCEPT_OPEN_BLOCK_TIME_MS', '12000'), 'ACCEPT_OPEN_BLOCK_TIME_MS'),
        txBlocks: parseNonNegativeInt(envDefault('ACCEPT_OPEN_TX_BLOCKS', '2'), 'ACCEPT_OPEN_TX_BLOCKS'),
        safetyBlocks: parseNonNegativeInt(envDefault('ACCEPT_OPEN_SAFETY_BLOCKS', '5'), 'ACCEPT_OPEN_SAFETY_BLOCKS'),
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
        } else if (arg === '--out' && argv[i + 1]) {
            args.out = argv[++i];
        } else if (arg === '--wallet-alias' && argv[i + 1]) {
            args.walletAlias = argv[++i];
        } else if (arg === '--vk-whitelist' && argv[i + 1]) {
            args.vkWhitelistPath = argv[++i];
        } else if (arg === '--proof-budget-ms' && argv[i + 1]) {
            args.proofBudgetMs = parseNonNegativeInt(argv[++i], 'proof_budget_ms');
        } else if (arg === '--block-time-ms' && argv[i + 1]) {
            args.blockTimeMs = parsePositiveInt(argv[++i], 'block_time_ms');
        } else if (arg === '--tx-blocks' && argv[i + 1]) {
            args.txBlocks = parseNonNegativeInt(argv[++i], 'tx_blocks');
        } else if (arg === '--safety-blocks' && argv[i + 1]) {
            args.safetyBlocks = parseNonNegativeInt(argv[++i], 'safety_blocks');
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    for (const key of ['manifest', 'privateState', 'proof'] as const) {
        if (!args[key]) {
            throw new Error(`missing required --${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`);
        }
    }
    if (!args.vkWhitelistPath) {
        throw new Error('missing --vk-whitelist or AZTEC_VK_WHITELIST_PATH');
    }
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const manifestPath = resolve(args.manifest!);
    const outPath = resolve(args.out ?? args.manifest!);
    const manifest = readJson(manifestPath);
    const privateState = readJson(args.privateState!);
    const proof = readJson(args.proof!);

    if (proof.schema_version !== 'live_accept_and_open_proof_v0') {
        throw new Error(`unexpected proof schema: ${proof.schema_version}`);
    }
    if (!manifest.deployed?.channel_address || manifest.deployed.channel_address.startsWith('PENDING_')) {
        throw new Error('manifest.deployed.channel_address is missing or pending');
    }

    const walletAlias = args.walletAlias ??
        privateState.wallet_alias ??
        manifest.parties?.cell_wallet_alias;
    if (!walletAlias || walletAlias.startsWith('PENDING_')) {
        throw new Error('cell wallet alias missing');
    }
    const { wallet, sendOpts } = await createTestWallet(
        args.nodeUrl,
        { alias: walletAlias, ephemeral: false, reuseExisting: true },
    );

    const aztecNode = createAztecNodeClient(args.nodeUrl);
    const registryAddress = parseAddress(manifest.deployed.registry_address, 'registry_address');
    const channelAddress = parseAddress(manifest.deployed.channel_address, 'channel_address');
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
    const clientAddress = parseAddress(manifest.parties?.client_address, 'client_address');
    // The client-side init_and_deposit transaction mints the CELL_ROLE routing
    // note for the cell. In a separate Jetson PXE, that note is only
    // discoverable after the client is registered as a sender for note tags.
    // Registering the channel too is harmless and covers contract-tagged logs.
    await wallet.registerSender(clientAddress, 'deal-client');
    await wallet.registerSender(channelAddress, 'deal-channel');
    const channel = await ManufacturingChannelContract.at(channelAddress, wallet);
    const vkTree = readJson(args.vkWhitelistPath);
    const vkHashes = vkTree.leaves.slice(0, vkTree.vkCount).map((x: string) => Fr.fromString(x));
    const { layers } = await buildTree(vkHashes);
    const merkle = generateProof(VK_LEAF_ACCEPT_AND_OPEN, layers);
    const vkMerklePath = merkle.path.map((x: string) => Fr.fromString(x));
    const vkMerkleRoot = Fr.fromString(vkTree.root);

    const availabilityEpochSnapshot = frFromAny(
        proof.metadata.availabilityEpochSnapshot,
        'proof.metadata.availabilityEpochSnapshot',
    );
    const cellCommitment = frFromAny(
        proof.metadata.cellCommitment,
        'proof.metadata.cellCommitment',
    );
    const dealTermsCommitment = frFromAny(
        proof.metadata.dealTermsCommitment ?? manifest.deal_terms?.deal_terms_commitment,
        'deal_terms_commitment',
    );
    const occupiedEpoch = new Fr(availabilityEpochSnapshot.toBigInt() + 1n);
    const onchain = await readOnchainChannelState({
        nodeUrl: args.nodeUrl,
        channel,
        registry,
        from: sendOpts.from,
    });
    const budget = computeAcceptanceBudget({
        currentBlock: onchain.currentBlock,
        deadlineBlock: onchain.acceptanceDeadlineBlock,
        proofBudgetMs: args.proofBudgetMs,
        blockTimeMs: args.blockTimeMs,
        txBlocks: args.txBlocks,
        safetyBlocks: args.safetyBlocks,
    });
    assertPreOpenOnchainPins({
        state: onchain,
        proofMetadata: proof.metadata ?? {},
        expectedRegistryAddress: parseAddress(manifest.deployed.registry_address, 'registry_address'),
        expectedVkMerkleRoot: vkMerkleRoot,
        budget,
    });

    const opened = await runCanonicalOpen({
        wallet,
        sendOpts,
        registry,
        channel,
        sendInteraction: (interaction, options) => sendWithTxMeasurement({
            interaction,
            wallet,
            nodeUrl: args.nodeUrl,
            sendOpts: options,
            measurement: txMeasurementFromEnv({
                actorRole: 'cell',
                action: 'activation',
                contractClass: 'DeviceRegistry+ManufacturingChannel',
                statusTransition: 'AVAILABLE+UNINITIALIZED->OCCUPIED+OPEN',
                proofProducingPlatform: 'cell',
                privateAuthorityRecords: [
                    'CELL_ROLE SettlementRoutingNote',
                    'AVAILABLE Registry note',
                    'one-use activation authorization',
                ],
                operationIdentity: {
                    channel_address: channelAddress.toString(),
                    registry_address: registryAddress.toString(),
                },
            }, resolve(dirname(outPath), 'tx_measurements.json')),
        }),
        open: {
            cellCommitment,
            availabilityEpochSnapshot,
            dealTermsCommitment,
            partialOpenHandle: {
                dealTermsCommitment,
                cellCommitment,
                occupiedEpoch,
            },
            proof: {
                vkAsFields: proof.vkAsFields,
                proofAsFields: proof.proofAsFields,
                publicInputs: proof.publicInputs,
            },
            vkMerklePath,
        },
    });

    manifest.generated_at = nowZ();
    manifest.status = 'OPEN_ACCEPTED';
    manifest.open = {
        ...(manifest.open ?? {}),
        open_tx_hash: opened.txHash,
        public_inputs_hash: proof.publicInputsHash,
        live_open_proof_path: args.proof,
        onchain_preflight: {
            current_block: onchain.currentBlock.toString(),
            acceptance_deadline_block: onchain.acceptanceDeadlineBlock.toString(),
            remaining_blocks: budget.remainingBlocks.toString(),
            required_blocks: budget.requiredBlocks.toString(),
            registry_root_snapshot: frHex(onchain.registryRoot),
            current_registry_root_diagnostic: onchain.currentRegistryRoot
                ? frHex(onchain.currentRegistryRoot)
                : undefined,
            current_registry_root_error: onchain.currentRegistryRootError,
            vk_merkle_root: frHex(onchain.vkMerkleRoot),
            deal_terms_commitment: frHex(onchain.dealTermsCommitment),
        },
        class_instance_verification: {
            channel: serializeContractInstanceReport(channelVerification.report),
            registry: serializeContractInstanceReport(registryVerification.report),
        },
    };
    manifest.aztec_transactions = [
        ...(Array.isArray(manifest.aztec_transactions) ? manifest.aztec_transactions : []),
        opened.txMetric,
    ];
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, JSON.stringify(manifest, null, 2) + '\n');

    console.log('OPEN_ACCEPTED_READY');
    console.log(`CHANNEL_ADDRESS=${channel.address}`);
    console.log(`OPEN_TX_HASH=${opened.txHash}`);
    console.log(`PUBLIC_INPUTS_HASH=${proof.publicInputsHash}`);
    console.log(`MANIFEST=${outPath}`);
}

function readJson(path: string): Record<string, any> {
    if (!existsSync(path)) {
        throw new Error(`file not found: ${path}`);
    }
    return JSON.parse(readFileSync(path, 'utf-8'));
}

function nowZ(): string {
    return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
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

function frFromAny(value: string | undefined, name: string): Fr {
    if (value === undefined || value.startsWith('PENDING_')) {
        throw new Error(`${name} is missing or pending`);
    }
    return value.startsWith('0x')
        ? Fr.fromString(value)
        : /^[0-9a-fA-F]{64}$/.test(value)
            ? Fr.fromString(`0x${value}`)
            : Fr.fromString(value);
}

function parsePositiveInt(value: unknown, name: string): bigint {
    const parsed = parseNonNegativeInt(value, name);
    if (parsed <= 0n) {
        throw new Error(`${name} must be positive`);
    }
    return parsed;
}

function parseNonNegativeInt(value: unknown, name: string): bigint {
    if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'bigint') {
        throw new Error(`${name} must be an integer`);
    }
    const text = String(value).trim();
    if (!/^(0|[1-9][0-9]*|0x[0-9a-fA-F]+)$/.test(text)) {
        throw new Error(`${name} must be a non-negative integer, got: ${text}`);
    }
    return BigInt(text);
}

function envDefault(name: string, fallback: string): string {
    const value = process.env[name];
    return value === undefined || value.trim() === '' ? fallback : value;
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch((err) => {
        console.error('Error:', err);
        exit(1);
    });
}

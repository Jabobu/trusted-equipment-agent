/**
 * Cell role action: terminal release and availability reset.
 *
 * Runs the same-tx BatchCall:
 *   ManufacturingChannel.terminal_release + DeviceRegistry.release_after_terminal_receipt
 * using a live terminal_release proof from the TA close_job receipt.
 */

import type { FieldLike } from '@aztec-labs/aztec.js/abi';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import { ManufacturingChannelContract } from '../../contract/artifacts/ManufacturingChannel.js';
import { DeviceRegistryContract } from '../../registry_contract/artifacts/DeviceRegistry.js';
import {
    VK_LEAF_TERMINAL_RELEASE,
    createTestWallet,
    runTerminalReleaseBatch,
} from '../../scripts/lib/utils.js';
import {
    assertTerminalReleaseBeforeFinalizationPreflight,
    assertTerminalReleasePreflight,
    readOnchainChannelState,
} from '../../scripts/lib/onchain_preflight.js';
import {
    registerAndVerifyPublishedContractInstance,
    serializeContractInstanceReport,
} from '../../scripts/lib/contract_instance_checks.js';
import { buildTree, generateProof } from '../../scripts/lib/vk_whitelist_tree.js';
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
    ticketRandomness?: string;
    vkWhitelistPath: string;
    beforeFinalization?: boolean;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/cell/distributed_cell_terminal_release.ts \\
    --manifest deployment_manifest.json \\
    --private-state cell_private_state.json \\
    --proof live_terminal_release_proof.json

Options:
  --node URL              Aztec node URL. Default: AZTEC_NODE_URL or localhost.
  --out PATH              Updated manifest path. Default: overwrite --manifest.
  --wallet-alias NAME     Cell wallet alias. Default: manifest/private-state value.
  --ticket-randomness F   Optional field. Default: random non-zero.
  --vk-whitelist PATH     VK whitelist tree path. Default: AZTEC_VK_WHITELIST_PATH.
  --before-finalization   Release while the channel is OPEN, CLOSE_PENDING or DISPUTED
                          (contract R4). Default: the channel must be FINALIZED.
`;
}

export function parseArgs(argv: string[]): Args {
    const args: Args = {
        nodeUrl: process.env.AZTEC_NODE_URL ?? 'http://localhost:8080',
        vkWhitelistPath: envDefault('AZTEC_VK_WHITELIST_PATH', ''),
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
        } else if (arg === '--ticket-randomness' && argv[i + 1]) {
            args.ticketRandomness = argv[++i];
        } else if (arg === '--vk-whitelist' && argv[i + 1]) {
            args.vkWhitelistPath = argv[++i];
        } else if (arg === '--before-finalization') {
            args.beforeFinalization = true;
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.manifest) throw new Error('missing --manifest');
    if (!args.privateState) throw new Error('missing --private-state');
    if (!args.proof) throw new Error('missing --proof');
    if (!args.vkWhitelistPath) throw new Error('missing --vk-whitelist or AZTEC_VK_WHITELIST_PATH');
    return args;
}

export async function main(argv: string[] = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const manifestPath = resolve(args.manifest!);
    const privateState = readJson(args.privateState!);
    const proofPath = resolve(args.proof!);
    const proof = readJson(proofPath);
    const outPath = resolve(args.out ?? args.manifest!);
    const manifest = readJson(manifestPath);

    if (manifest.schema_version !== 'distributed_deployment_manifest_v1') {
        throw new Error(`unexpected manifest schema: ${manifest.schema_version}`);
    }
    if (manifest.status !== 'FINALIZED') {
        console.warn(`manifest status is ${manifest.status}; on-chain status is authoritative for release`);
    }
    if (proof.schema_version !== 'live_terminal_release_proof_v1') {
        throw new Error(`unexpected proof schema: ${proof.schema_version}`);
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
        const clientAddress = parseAddress(manifest.parties?.client_address, 'client_address');
        await wallet.registerSender(clientAddress, 'deal-client');
        await wallet.registerSender(channelAddress, 'deal-channel');
        const channel = await ManufacturingChannelContract.at(channelAddress, wallet);
        const onchain = await readOnchainChannelState({
            nodeUrl: args.nodeUrl,
            channel,
            registry,
            from: sendOpts.from,
        });
        if (args.beforeFinalization) {
            assertTerminalReleaseBeforeFinalizationPreflight({ state: onchain, proof });
        } else {
            assertTerminalReleasePreflight({ state: onchain, proof });
        }

        const vkTree = readJson(args.vkWhitelistPath);
        const vkHashes = vkTree.leaves.slice(0, vkTree.vkCount).map((x: string) => Fr.fromString(x));
        const { layers } = await buildTree(vkHashes);
        const merkle = generateProof(VK_LEAF_TERMINAL_RELEASE, layers);
        const availabilityEpochSnapshot = frFromHex(
            manifest.availability?.availability_epoch_snapshot,
            'availability_epoch_snapshot',
        );
        const occupiedEpoch = new Fr(availabilityEpochSnapshot.toBigInt() + 1n);
        const successorAvailableEpoch = new Fr(occupiedEpoch.toBigInt() + 1n);
        const ticketRandomness = args.ticketRandomness
            ? frFromAny(args.ticketRandomness, 'ticket_randomness')
            : randomNonZeroFr();

        const released = await runTerminalReleaseBatch({
            wallet,
            sendOpts,
            channel,
            registry,
            sendInteraction: (interaction, options) => sendWithTxMeasurement({
                interaction,
                wallet,
                nodeUrl: args.nodeUrl,
                sendOpts: options,
                measurement: txMeasurementFromEnv({
                    actorRole: 'cell',
                    action: 'terminal_release',
                    contractClass: 'ManufacturingChannel+DeviceRegistry',
                    statusTransition: 'OCCUPIED->AVAILABLE',
                    proofProducingPlatform: 'cell',
                    privateAuthorityRecords: [
                        'CELL_ROLE SettlementRoutingNote',
                        'AvailabilityReleaseTicket',
                        'OCCUPIED Registry note',
                    ],
                    operationIdentity: {
                        channel_address: channelAddress.toString(),
                        registry_address: registryAddress.toString(),
                    },
                }, resolve(dirname(outPath), 'tx_measurements.json')),
            }),
            release: {
                proof: {
                    vkAsFields: proof.vkAsFields,
                    proofAsFields: proof.proofAsFields,
                    publicInputs: proof.publicInputs,
                },
                vkMerklePath: merkle.path.map((x: string) => Fr.fromString(x)),
                operator: parseAddress(manifest.parties?.cell_address, 'cell_address'),
                ticketRandomness,
                dealTermsCommitment: frFromHex(
                    manifest.deal_terms?.deal_terms_commitment,
                    'deal_terms_commitment',
                ),
                cellCommitment: frFromHex(manifest.availability?.cell_commitment, 'cell_commitment'),
                occupiedEpoch,
            },
        });

        manifest.generated_at = nowZ();
        manifest.status = 'TERMINAL_RELEASED';
        manifest.release = {
            ...(manifest.release ?? {}),
            terminal_release_batch_tx_hash: released.txHash,
            live_terminal_release_proof_path: proofPath,
            ticket_randomness: frHex(ticketRandomness),
            occupied_epoch: frHex(occupiedEpoch),
            successor_available_epoch: frHex(successorAvailableEpoch),
            terminal_receipt_hash: proof.metadata?.terminalReceiptHash,
            terminal_sequence: proof.metadata?.sequence,
            onchain_preflight: {
                status: onchain.status.toString(),
                final_receipt_hash: frHex(onchain.finalReceiptHash),
                latest_receipt_hash: frHex(onchain.latestReceiptHash),
                proof_prev_receipt_hash: proof.metadata?.prevReceiptHash,
                proof_open_chain_anchor: proof.metadata?.openChainAnchor,
                proof_public_input_3: proof.publicInputs?.[3],
                proof_public_input_5: proof.publicInputs?.[5],
                registry_root_snapshot: frHex(onchain.registryRoot),
                current_registry_root_diagnostic: onchain.currentRegistryRoot
                    ? frHex(onchain.currentRegistryRoot)
                    : undefined,
                current_registry_root_error: onchain.currentRegistryRootError,
                class_instance_verification: {
                    channel: serializeContractInstanceReport(channelVerification.report),
                    registry: serializeContractInstanceReport(registryVerification.report),
                },
            },
        };
        manifest.availability = {
            ...(manifest.availability ?? {}),
            availability_epoch_snapshot: frHex(successorAvailableEpoch),
            final_mode: 'AVAILABLE',
        };
        manifest.aztec_transactions = [
            ...(Array.isArray(manifest.aztec_transactions) ? manifest.aztec_transactions : []),
            released.txMetric,
        ];
        mkdirSync(dirname(outPath), { recursive: true });
        writeFileSync(outPath, JSON.stringify(manifest, null, 2) + '\n');

        privateState.generated_at = manifest.generated_at;
        privateState.availability_epoch_snapshot = frHex(successorAvailableEpoch);
        privateState.last_occupied_epoch = frHex(occupiedEpoch);
        privateState.final_mode = 'AVAILABLE';
        privateState.last_terminal_release_batch_tx_hash = released.txHash;
        writeFileSync(resolve(args.privateState!), JSON.stringify(privateState, null, 2) + '\n');

        console.log('TERMINAL_RELEASED');
        console.log(`CHANNEL_ADDRESS=${channelAddress}`);
        console.log(`TERMINAL_RELEASE_TX_HASH=${released.txHash}`);
        console.log(`NEXT_AVAILABILITY_EPOCH=${frHex(successorAvailableEpoch)}`);
        console.log(`MANIFEST=${outPath}`);
    } finally {
        await wallet.stop();
    }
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

function randomNonZeroFr(): Fr {
    let value = Fr.ZERO;
    while (value.toBigInt() === 0n) {
        value = Fr.fromBufferReduce(randomBytes(32));
    }
    return value;
}

function frHex(value: Fr): string {
    return `0x${value.toBigInt().toString(16).padStart(64, '0')}`;
}

function nowZ(): string {
    return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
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

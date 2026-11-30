import { stopWalletAfterReceiptSync, waitForReceiptSync } from '../../scripts/lib/receipt_sync.js';
import { TxHash } from '@aztec-labs/stdlib/tx';
/**
 * Client role action: independently confirm the public channel open state.
 *
 * This is the motion-release gate for distributed runs. A signed
 * OpenAcceptedNotice is useful coordination, but before sequence-1 trajectory
 * commands move the robot the client should read the sandbox itself and confirm
 * that the channel is OPEN and anchored to the same receipt-0 hash.
 */

import { createNativeWallet } from '../../scripts/lib/native_wallet.js';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { ContractInitializationStatus } from '@aztec-labs/aztec.js/wallet';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';
import { createPublicKey, verify } from 'node:crypto';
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
    readChannelStatus,
    readLatestReceiptHash,
    STATUS_OPEN,
    statusLabel,
} from '../../scripts/lib/utils.js';

interface Args {
    nodeUrl: string;
    manifest?: string;
    receipt0Ready?: string;
    openAcceptedNotice?: string;
    out?: string;
    walletAlias?: string;
    expectedCellCommsPubkey?: string;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/client/distributed_client_confirm_open.ts \\
    --manifest deployment_manifest.json \\
    --receipt0-ready Receipt0Ready.json \\
    --open-accepted-notice OpenAcceptedNotice.json \\
    --out OpenConfirmed.json

Options:
  --node URL           Aztec node URL. Default: AZTEC_NODE_URL or localhost.
  --wallet-alias NAME Existing client wallet alias. Default: manifest value.
  --expected-cell-comms-pubkey HEX Require OpenAcceptedNotice sender key.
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
        } else if (arg === '--receipt0-ready' && argv[i + 1]) {
            args.receipt0Ready = argv[++i];
        } else if (arg === '--open-accepted-notice' && argv[i + 1]) {
            args.openAcceptedNotice = argv[++i];
        } else if (arg === '--out' && argv[i + 1]) {
            args.out = argv[++i];
        } else if (arg === '--wallet-alias' && argv[i + 1]) {
            args.walletAlias = argv[++i];
        } else if (arg === '--expected-cell-comms-pubkey' && argv[i + 1]) {
            args.expectedCellCommsPubkey = argv[++i];
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    for (const key of ['manifest', 'receipt0Ready', 'openAcceptedNotice', 'out'] as const) {
        if (!args[key]) {
            throw new Error(`missing required --${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`);
        }
    }
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const manifest = readJson(args.manifest!);
    const receipt0Ready = readJson(args.receipt0Ready!);
    const openAcceptedNotice = readJson(args.openAcceptedNotice!);
    const outPath = resolve(args.out!);

    if (manifest.schema_version !== 'distributed_deployment_manifest_v1') {
        throw new Error(`unexpected manifest schema: ${manifest.schema_version}`);
    }
    if (manifest.status !== 'DEAL_INIT_DEPOSIT_READY') {
        throw new Error(`Client manifest status must be DEAL_INIT_DEPOSIT_READY, got ${manifest.status}`);
    }

    const runId = requiredString(manifest.run?.run_id, 'manifest.run.run_id');
    const dealId = hex32(requiredString(manifest.run?.deal_id_hex, 'manifest.run.deal_id_hex'), 'deal_id');
    verifyCommsSignature(
        openAcceptedNotice,
        'OpenAcceptedNotice',
        'cell',
        args.expectedCellCommsPubkey,
    );
    const channelAddress = parseAddress(manifest.deployed?.channel_address, 'channel_address');
    const noticeChannelAddress = parseAddress(openAcceptedNotice.channel_address, 'OpenAcceptedNotice.channel_address');
    if (channelAddress.toString() !== noticeChannelAddress.toString()) {
        throw new Error('OpenAcceptedNotice channel_address does not match manifest channel_address');
    }
    if (receipt0Ready.run_id !== runId || openAcceptedNotice.run_id !== runId) {
        throw new Error('run_id mismatch across manifest/Receipt0Ready/OpenAcceptedNotice');
    }
    if (hex32(receipt0Ready.deal_id, 'Receipt0Ready.deal_id') !== dealId ||
        hex32(openAcceptedNotice.deal_id, 'OpenAcceptedNotice.deal_id') !== dealId) {
        throw new Error('deal_id mismatch across manifest/Receipt0Ready/OpenAcceptedNotice');
    }
    if (hex32(receipt0Ready.channel_address, 'Receipt0Ready.channel_address') !==
        hex32(channelAddress.toString(), 'manifest.deployed.channel_address')) {
        throw new Error('Receipt0Ready channel_address does not match manifest channel_address');
    }

    const expectedReceipt0Hash = frFromHex(
        requiredString(receipt0Ready.receipt_0_hash, 'Receipt0Ready.receipt_0_hash'),
        'receipt_0_hash',
    );
    const { wallet, address: clientAddress } = await openExistingClientWalletOnly({
        nodeUrl: args.nodeUrl,
        walletAlias: args.walletAlias ?? manifest.parties?.client_wallet_alias,
    });
    try {
        const aztecNode = createAztecNodeClient(args.nodeUrl);
        const registryVerification = await registerAndVerifyPublishedContractInstance({
            address: parseAddress(manifest.deployed?.registry_address, 'registry_address'),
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
            channelInstanceHex: requiredString(
                manifest.deployed?.channel_instance_hex,
                'deployed.channel_instance_hex',
            ),
            wallet,
            aztecNode,
            assertions: { requireInitialized: true },
        });
        const channel = await ManufacturingChannelContract.at(channelAddress, wallet);
        // The provider's notice writes the hash without 0x; TxHash.fromString requires it.
        const openHash = `0x${hex32(openAcceptedNotice.tx_hash, 'OpenAcceptedNotice.tx_hash')}`;
        const openReceipt = await aztecNode.getTxReceipt(TxHash.fromString(openHash));
        if (!openReceipt.isMined() || !openReceipt.hasExecutionSucceeded()) {
            throw new Error(`open transaction is not mined successfully: ${openHash}`);
        }
        await waitForReceiptSync(wallet, openReceipt);
        const status = await readChannelStatus(channel, clientAddress);
        if (status !== STATUS_OPEN) {
            throw new Error(`channel is not OPEN; status=${statusLabel(status)}`);
        }
        const latestReceiptHash = await readLatestReceiptHash(channel, clientAddress);
        if (latestReceiptHash.toBigInt() !== expectedReceipt0Hash.toBigInt()) {
            throw new Error(
                `latest_receipt_hash mismatch: onchain=${frHex(latestReceiptHash)} expected=${frHex(expectedReceipt0Hash)}`,
            );
        }

        const confirmation = {
            schema_version: 'distributed_open_confirmation_v0',
            status: 'OPEN_CONFIRMED',
            generated_at: nowZ(),
            run_id: runId,
            deal_id: dealId,
            channel_address: channelAddress.toString(),
            open_tx_hash: requiredString(openAcceptedNotice.tx_hash, 'OpenAcceptedNotice.tx_hash'),
            public_inputs_hash: requiredString(openAcceptedNotice.public_inputs_hash, 'OpenAcceptedNotice.public_inputs_hash'),
            latest_receipt_hash: frHex(latestReceiptHash),
            client_address: clientAddress.toString(),
            class_instance_verification: {
                channel: serializeContractInstanceReport(channelVerification.report),
                registry: serializeContractInstanceReport(registryVerification.report),
            },
        };
        mkdirSync(dirname(outPath), { recursive: true });
        writeFileSync(outPath, JSON.stringify(confirmation, null, 2) + '\n');

        console.log('OPEN_CONFIRMED');
        console.log(`RUN_ID=${runId}`);
        console.log(`DEAL_ID=${dealId}`);
        console.log(`CHANNEL_ADDRESS=${channelAddress}`);
        console.log(`LATEST_RECEIPT_HASH=${frHex(latestReceiptHash)}`);
        console.log(`OPEN_CONFIRMATION=${outPath}`);
    } finally {
        await stopWalletAfterReceiptSync(wallet);
    }
}

async function openExistingClientWalletOnly(params: {
    nodeUrl: string;
    walletAlias: string | undefined;
}): Promise<{
    wallet: EmbeddedWallet;
    address: AztecAddress;
}> {
    if (!params.walletAlias || params.walletAlias.startsWith('PENDING_')) {
        throw new Error('client wallet alias missing in manifest; run client prep first');
    }
    const aztecNode = createAztecNodeClient(params.nodeUrl);
    const wallet = await createNativeWallet(aztecNode, { ephemeral: false });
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
        return { wallet, address };
    } catch (err) {
        await stopWalletAfterReceiptSync(wallet);
        throw err;
    }
}

function readJson(path: string): Record<string, any> {
    if (!existsSync(path)) {
        throw new Error(`file not found: ${path}`);
    }
    return JSON.parse(readFileSync(path, 'utf-8'));
}

function requiredString(value: unknown, name: string): string {
    if (typeof value !== 'string' || value.length === 0 || value.startsWith('PENDING_')) {
        throw new Error(`${name} is missing or pending`);
    }
    return value;
}

function parseAddress(value: string | undefined, name: string): AztecAddress {
    return AztecAddress.fromStringUnsafe(requiredString(value, name));
}

function hex32(value: string | undefined, name: string): string {
    const text = requiredString(value, name).replace(/^0x/, '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(text)) {
        throw new Error(`${name} must be 32 bytes of hex`);
    }
    return text;
}

function frFromHex(value: string | undefined, name: string): Fr {
    return Fr.fromString(`0x${hex32(value, name)}`);
}

function frHex(value: Fr): string {
    return `0x${value.toBigInt().toString(16).padStart(64, '0')}`;
}

function verifyCommsSignature(
    message: Record<string, any>,
    expectedType: string,
    expectedRole: string,
    expectedPubkey?: string,
): void {
    if (message.schema_version !== 'distributed_comms_v2') {
        throw new Error(`unexpected message schema: ${message.schema_version}`);
    }
    if (message.message_type !== expectedType) {
        throw new Error(`expected ${expectedType}, got ${message.message_type}`);
    }
    if (message.from_role !== expectedRole) {
        throw new Error(`expected from_role=${expectedRole}, got ${message.from_role}`);
    }
    const senderPubkey = cleanHex(message.sender_pubkey, 64, 'sender_pubkey');
    if (expectedPubkey !== undefined && senderPubkey !== cleanHex(expectedPubkey, 64, 'expected_cell_comms_pubkey')) {
        throw new Error('OpenAcceptedNotice sender_pubkey does not match expected cell comms pubkey');
    }
    const signature = Buffer.from(cleanHex(message.signature, 64, 'signature'), 'hex');
    const pubkey = createP256PublicKey(senderPubkey);
    if (!verify(
        'sha256',
        Buffer.from(canonicalJsonWithoutSignature(message), 'utf-8'),
        { key: pubkey, dsaEncoding: 'ieee-p1363' },
        signature,
    )) {
        throw new Error('OpenAcceptedNotice comms signature verification failed');
    }
}

function createP256PublicKey(pubkeyHex: string) {
    const pubkey = Buffer.from(pubkeyHex, 'hex');
    return createPublicKey({
        key: {
            kty: 'EC',
            crv: 'P-256',
            x: pubkey.subarray(0, 32).toString('base64url'),
            y: pubkey.subarray(32, 64).toString('base64url'),
        },
        format: 'jwk',
    });
}

function canonicalJsonWithoutSignature(message: Record<string, any>): string {
    const sorted: Record<string, string> = {};
    for (const key of Object.keys(message).sort()) {
        if (key !== 'signature') {
            sorted[key] = requiredString(message[key], key);
        }
    }
    return JSON.stringify(sorted);
}

function cleanHex(value: unknown, byteLength: number, name: string): string {
    if (typeof value !== 'string') {
        throw new Error(`${name} must be a hex string`);
    }
    const text = value.replace(/^0x/, '').toLowerCase();
    if (text.length !== byteLength * 2 || !/^[0-9a-f]+$/.test(text)) {
        throw new Error(`${name} must be ${byteLength} bytes of hex`);
    }
    return text;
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

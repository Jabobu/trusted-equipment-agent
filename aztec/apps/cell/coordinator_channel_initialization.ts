/**
 * Import one funded Manufacturing Channel into the Cell PXE.
 *
 * The Client sends the Channel decryption key only inside the authenticated
 * TLS Initialization Request. The coordinator forwards that secret to this
 * process over stdin; it must never appear in argv, environment variables,
 * logs, or the JSON result.
 */

import { createNativeWallet } from '../../scripts/lib/native_wallet.js';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { deriveKeys } from '@aztec-labs/aztec.js/keys';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { ContractInitializationStatus } from '@aztec-labs/aztec.js/wallet';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { exit } from 'node:process';

import { ManufacturingChannelContract } from '../../contract/artifacts/ManufacturingChannel.js';
import {
    decodeInstanceHex,
    registerAndVerifyPublishedContractInstance,
} from '../../scripts/lib/contract_instance_checks.js';
import { fieldFromAny } from '../../scripts/lib/onchain_preflight.js';

const INITIALIZATION_REQUEST_SCHEMA = 'manufacturing_initialization_request/v1';
const INITIALIZATION_RESULT_SCHEMA = 'manufacturing_initialization_result/v1';
const BN254_FIELD_MODULUS =
    21888242871839275222246405745257275088548364400416034343698204186575808495617n;

interface Args {
    nodeUrl: string;
    walletAlias?: string;
    channelAddress?: string;
    channelInstanceHex?: string;
}

export interface InitializationSecretInput {
    schema_version: typeof INITIALIZATION_REQUEST_SCHEMA;
    channel_decryption_key: string;
    token_address?: string;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/cell/coordinator_channel_initialization.ts \\
    --wallet-alias CELL_ALIAS \\
    --channel-address 0x... \\
    --channel-instance-hex HEX

The Initialization Request JSON is required on stdin. The Channel key must not
be supplied on the command line or through an environment variable.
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
        } else if (arg === '--wallet-alias' && argv[i + 1]) {
            args.walletAlias = argv[++i];
        } else if (arg === '--channel-address' && argv[i + 1]) {
            args.channelAddress = argv[++i];
        } else if (arg === '--channel-instance-hex' && argv[i + 1]) {
            args.channelInstanceHex = cleanHex(argv[++i], 'channel_instance_hex');
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.walletAlias || args.walletAlias.startsWith('PENDING_')) {
        throw new Error('existing --wallet-alias is required');
    }
    if (!args.channelAddress) {
        throw new Error('missing required --channel-address');
    }
    if (!args.channelInstanceHex) {
        throw new Error('missing required --channel-instance-hex');
    }
    return args;
}

export function parseInitializationSecretInput(text: string): InitializationSecretInput {
    let parsed: unknown;
    try {
        parsed = JSON.parse(text);
    } catch {
        throw new Error('invalid Initialization Request JSON');
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        throw new Error('Initialization Request must be a JSON object');
    }
    const record = parsed as Record<string, unknown>;
    const keys = Object.keys(record).sort();
    if (
        (keys.length !== 2 && keys.length !== 3) ||
        keys[0] !== 'channel_decryption_key' ||
        keys[1] !== 'schema_version' ||
        (keys.length === 3 && keys[2] !== 'token_address')
    ) {
        throw new Error('Initialization Request contains unexpected fields');
    }
    if (record.schema_version !== INITIALIZATION_REQUEST_SCHEMA) {
        throw new Error('unexpected Initialization Request schema');
    }
    return {
        schema_version: INITIALIZATION_REQUEST_SCHEMA,
        channel_decryption_key: canonicalChannelKey(
            record.channel_decryption_key,
        ),
        ...(record.token_address === undefined ? {} : {
            token_address: canonicalTokenAddress(record.token_address),
        }),
    };
}

export function canonicalChannelKey(value: unknown): string {
    if (typeof value !== 'string') {
        throw new Error('channel_decryption_key must be a hex string');
    }
    const normalized = value.trim().replace(/^0x/i, '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(normalized)) {
        throw new Error('channel_decryption_key must be 32-byte hexadecimal');
    }
    const scalar = BigInt(`0x${normalized}`);
    if (scalar === 0n || scalar >= BN254_FIELD_MODULUS) {
        throw new Error('channel_decryption_key must be a nonzero BN254 field element');
    }
    return normalized;
}

function canonicalTokenAddress(value: unknown): string {
    const address = cleanHex(requiredString(value, 'token_address'), 'token_address');
    if (address.length > 64) {
        throw new Error('token_address must be at most 32 bytes');
    }
    return `0x${address.padStart(64, '0')}`;
}

export async function readTokenContractClassId(
    node: { getContract(address: AztecAddress): Promise<{ currentContractClassId: Fr } | undefined> },
    tokenAddress: string | undefined,
): Promise<string | null> {
    if (tokenAddress === undefined) return null;
    try {
        const instance = await node.getContract(AztecAddress.fromStringUnsafe(tokenAddress));
        return instance?.currentContractClassId.toString() ?? null;
    } catch {
        return null;
    }
}

export async function readPublicTermsCommitment(
    channel: ManufacturingChannelContract, from: AztecAddress,
): Promise<string | null> {
    try {
        // simulate() returns { result, ...offchain output }; result is the ABI-decoded
        // Field. The coordinator needs 32-byte hex, which Fr.toString() gives with padding.
        const { result } = await channel.methods.get_deal_terms_commitment().simulate({ from });
        return fieldFromAny(result, 'deal_terms_commitment').toString();
    } catch {
        return null;
    }
}

export async function main(argv = process.argv.slice(2)): Promise<void> {
    const args = parseArgs(argv);
    const secretInput = parseInitializationSecretInput(readFileSync(0, 'utf8'));
    const secretKey = Fr.fromString(`0x${secretInput.channel_decryption_key}`);
    const channelAddress = AztecAddress.fromStringUnsafe(
        requiredString(args.channelAddress, 'channel_address'),
    );
    const channelInstanceHex = requiredString(
        args.channelInstanceHex,
        'channel_instance_hex',
    );
    const suppliedInstance = decodeInstanceHex(channelInstanceHex);
    const derivedPublicKeys = (await deriveKeys(secretKey)).publicKeys;
    const expectedPublicKeys = Buffer.from(suppliedInstance.publicKeys.toBuffer());
    const actualPublicKeys = Buffer.from(derivedPublicKeys.toBuffer());
    if (!actualPublicKeys.equals(expectedPublicKeys)) {
        throw new Error('Channel key does not match the deployed Channel public keys');
    }

    const aztecNode = createAztecNodeClient(args.nodeUrl);
    const { wallet, address } = await openExistingWalletOnly({
        nodeUrl: args.nodeUrl,
        walletAlias: requiredString(args.walletAlias, 'wallet_alias'),
    });
    try {
        await registerAndVerifyPublishedContractInstance({
            address: channelAddress,
            artifact: ManufacturingChannelContract.artifact,
            suppliedInstance,
            secretKey,
            wallet,
            aztecNode,
            assertions: { requireInitialized: true },
        });

        let dealTermsCommitment: string | null = null;
        try {
            const channel = await ManufacturingChannelContract.at(channelAddress, wallet);
            dealTermsCommitment = await readPublicTermsCommitment(channel, address);
        } catch {
            // The coordinator decides whether an unreadable value refuses this activation.
        }
        console.log(JSON.stringify({
            schema_version: INITIALIZATION_RESULT_SCHEMA,
            status: 'CHANNEL_KEY_IMPORTED',
            channel_secret_imported: true,
            public_keys_match: true,
            deal_terms_commitment: dealTermsCommitment,
            token_contract_class_id: await readTokenContractClassId(aztecNode, secretInput.token_address),
            channel_address: channelAddress.toString(),
            channel_instance_sha256: createHash('sha256')
                .update(Buffer.from(channelInstanceHex, 'hex'))
                .digest('hex'),
            channel_public_keys_sha256: createHash('sha256')
                .update(expectedPublicKeys)
                .digest('hex'),
        }));
    } finally {
        await wallet.stop();
    }
}

async function openExistingWalletOnly(params: {
    nodeUrl: string;
    walletAlias: string;
}): Promise<{ wallet: EmbeddedWallet; address: AztecAddress }> {
    const aztecNode = createAztecNodeClient(params.nodeUrl);
    const wallet = await createNativeWallet(aztecNode, { ephemeral: false });
    try {
        const account = (await wallet.getAccounts()).find(
            (item: { alias?: string }) => item.alias === params.walletAlias,
        );
        if (account === undefined) {
            throw new Error(`wallet alias not found: ${params.walletAlias}`);
        }
        const address = account.item as AztecAddress;
        const metadata = await wallet.getContractMetadata(address);
        if (metadata.initializationStatus !== ContractInitializationStatus.INITIALIZED) {
            throw new Error(`wallet alias is not initialized: ${params.walletAlias}`);
        }
        return { wallet, address };
    } catch (err) {
        await wallet.stop();
        throw err;
    }
}

function cleanHex(value: string, name: string): string {
    const text = requiredString(value, name).trim().replace(/^0x/i, '').toLowerCase();
    if (text.length === 0 || text.length % 2 !== 0 || !/^[0-9a-f]+$/.test(text)) {
        throw new Error(`${name} must be even-length hexadecimal`);
    }
    return text;
}

function requiredString(value: unknown, name: string): string {
    if (typeof value !== 'string' || value.length === 0) {
        throw new Error(`${name} must be a string`);
    }
    return value;
}

function redactedError(err: unknown): string {
    const message = err instanceof Error ? err.message : String(err);
    return message.replace(/(?:0x)?[0-9a-fA-F]{64}/g, '[redacted-field]');
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch((err) => {
        console.error(`Channel initialization failed: ${redactedError(err)}`);
        exit(1);
    });
}

/**
 * Direct coordinator OPEN status provider.
 *
 * This is intentionally narrow: it reads ManufacturingChannel.get_status() and
 * get_latest_receipt_hash(), compares the opened anchor to the expected final
 * co-signed receipt-0 hash, and emits one JSON object for the Python
 * coordinator.
 */

import { createNativeWallet } from '../../scripts/lib/native_wallet.js';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { ContractInitializationStatus } from '@aztec-labs/aztec.js/wallet';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { exit } from 'node:process';

import { ManufacturingChannelContract } from '../../contract/artifacts/ManufacturingChannel.js';
import { registerAndVerifyPublishedContractInstance } from '../../scripts/lib/contract_instance_checks.js';
import {
    STATUS_OPEN,
    bytes32ToField,
    readChannelOpenSnapshot,
    statusLabel,
} from '../../scripts/lib/utils.js';
import { frHex } from '../../scripts/lib/onchain_preflight.js';

interface Args {
    nodeUrl: string;
    walletAlias?: string;
    channelAddress?: string;
    expectedReceipt0Hash?: string;
    channelInstanceHex?: string;
    jobId?: string;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/neutral/coordinator_open_status_provider.ts \\
    --wallet-alias CELL_ALIAS \\
    --channel-address 0x... \\
    --expected-receipt0-hash HEX

Options:
  --node URL                    Aztec node URL. Default: AZTEC_NODE_URL or localhost.
  --wallet-alias NAME           Existing wallet alias used for view calls.
  --channel-address ADDRESS     ManufacturingChannel address for this job.
  --expected-receipt0-hash HEX  Raw SHA-256 hash of final co-signed receipt 0.
  --channel-instance-hex HEX    Required SerializableContractInstance pin.
  --job-id HEX                  Optional session/job id echoed in the JSON output.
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
        } else if (arg === '--expected-receipt0-hash' && argv[i + 1]) {
            args.expectedReceipt0Hash = argv[++i];
        } else if (arg === '--channel-instance-hex' && argv[i + 1]) {
            args.channelInstanceHex = cleanHex(argv[++i], 'channel_instance_hex');
        } else if (arg === '--job-id' && argv[i + 1]) {
            args.jobId = cleanHex32(argv[++i], 'job_id');
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.walletAlias || args.walletAlias.startsWith('PENDING_')) {
        throw new Error('existing --wallet-alias is required for coordinator OPEN checks');
    }
    if (!args.channelAddress) {
        throw new Error('missing required --channel-address');
    }
    if (!args.expectedReceipt0Hash) {
        throw new Error('missing required --expected-receipt0-hash');
    }
    if (!args.channelInstanceHex) {
        throw new Error('missing required --channel-instance-hex');
    }
    args.expectedReceipt0Hash = cleanHex32(args.expectedReceipt0Hash, 'expected_receipt0_hash');
    return args;
}

export async function main(argv = process.argv.slice(2)): Promise<void> {
    const args = parseArgs(argv);
    const aztecNode = createAztecNodeClient(args.nodeUrl);
    const channelAddress = AztecAddress.fromStringUnsafe(requiredString(args.channelAddress, 'channel_address'));
    const expectedReceipt0Hash = cleanHex32(
        requiredString(args.expectedReceipt0Hash, 'expected_receipt0_hash'),
        'expected_receipt0_hash',
    );
    const expectedLatestReceiptHash = bytes32ToField(Buffer.from(expectedReceipt0Hash, 'hex'));

    const { wallet, address } = await openExistingWalletOnly({
        nodeUrl: args.nodeUrl,
        walletAlias: requiredString(args.walletAlias, 'wallet_alias'),
    });
    try {
        await registerAndVerifyPublishedContractInstance({
            address: channelAddress,
            artifact: ManufacturingChannelContract.artifact,
            channelInstanceHex: args.channelInstanceHex,
            wallet,
            aztecNode,
            assertions: { requireInitialized: true },
        });

        const channel = await ManufacturingChannelContract.at(channelAddress, wallet);
        const { status, latestReceiptHash } = await readChannelOpenSnapshot(
            channel,
            wallet,
            address,
        );
        const latestMatches = latestReceiptHash.toBigInt() === expectedLatestReceiptHash.toBigInt();
        const isOpen = status === STATUS_OPEN && latestMatches;

        console.log(JSON.stringify({
            schema_version: 'coordinator_open_status_provider_v0',
            is_open: isOpen,
            status: status.toString(),
            status_label: statusLabel(status),
            job_id: args.jobId,
            channel_address: channelAddress.toString(),
            latest_receipt_hash: frHex(latestReceiptHash),
            expected_latest_receipt_hash: frHex(expectedLatestReceiptHash),
            expected_receipt0_hash: `0x${expectedReceipt0Hash}`,
            from: address.toString(),
        }));
    } finally {
        await wallet.stop();
    }
}

async function openExistingWalletOnly(params: {
    nodeUrl: string;
    walletAlias: string;
}): Promise<{
    wallet: EmbeddedWallet;
    address: AztecAddress;
}> {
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

function cleanHex32(value: string, name: string): string {
    const hex = cleanHex(value, name);
    if (hex.length !== 64) {
        throw new Error(`${name} must be 32 bytes`);
    }
    return hex;
}

function cleanHex(value: string, name: string): string {
    const text = requiredString(value, name).trim().replace(/^0x/i, '').toLowerCase();
    if (text.length === 0) {
        throw new Error(`${name} is empty`);
    }
    if (text.length % 2 !== 0 || !/^[0-9a-f]+$/.test(text)) {
        throw new Error(`${name} must be even-length hex`);
    }
    return text;
}

function requiredString(value: unknown, name: string): string {
    if (typeof value !== 'string' || value.length === 0) {
        throw new Error(`${name} must be a string`);
    }
    return value;
}

main().catch((err) => {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`coordinator OPEN status check failed: ${message}`);
    exit(1);
});

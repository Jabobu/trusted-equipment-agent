/**
 * Distributed sign-off client preparation.
 *
 * This script is meant to run on the client side after the cell has
 * registered itself and produced deployment_manifest.json. It creates or
 * reuses a persistent client wallet, deploys a lab fixture escrow token,
 * mints private balance to the client, and updates the public manifest.
 *
 * It intentionally does NOT deploy ManufacturingChannel, init/deposit, sign the
 * opening authorization, or open the channel. Those are live deal-time actions.
 */

import { createNativeWallet } from '../../scripts/lib/native_wallet.js';
import { NO_FROM } from '@aztec-labs/aztec.js/account';
import { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { Fq, Fr } from '@aztec-labs/aztec.js/fields';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { ContractInitializationStatus } from '@aztec-labs/aztec.js/wallet';
import { SponsoredFPCContract } from '@aztec-labs/noir-contracts.js/SponsoredFPC';
import { TokenContract } from '@aztec-labs/noir-contracts.js/Token';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';
import { getSponsoredFPCInstance } from '../../scripts/sponsored_fpc.js';
import {
    actorSendOpts,
    feePaymentManifestFields,
    parseFeePaymentMode,
    receiptMetric,
} from '../../scripts/lib/utils.js';
import {
    buildOpeningRequestV1,
    openingRequestHash,
    sampleNonzeroDealId,
} from '../../scripts/lib/atomic_attestation_protocol.js';
import {
    sendWithTxMeasurement,
    txMeasurementFromEnv,
    type TransactionIdentity,
} from '../../scripts/lib/tx_measurement.js';

interface Args {
    nodeUrl: string;
    runId?: string;
    manifestPath?: string;
    out?: string;
    privateStateOut?: string;
    openingRequestOut?: string;
    walletAlias?: string;
    escrowAmount?: string;
    ephemeralWallet: boolean;
}

function usage(): string {
    return `Usage:
  yarn client:prepare:distributed --manifest ../results/distributed_signoff/RUN/deployment_manifest.json [options]

Options:
  --node URL              Aztec node/sandbox URL (default: http://localhost:8080)
  --run-id ID            Run id. Defaults to manifest.run.run_id.
  --manifest PATH        Existing manifest from Jetson cell registration. Required.
  --out PATH             Updated manifest path. Default: overwrite --manifest.
  --private-state-out P  Client-local private state path. Default: next to --out as client_private_state.json
  --opening-request-out P Persisted public request. Default: next to --out as OpeningRequest.json
  --wallet-alias NAME    Persistent client wallet alias. Default: client-<RUN_ID>
  --escrow-amount FIELD  Escrow amount as field/decimal. Default: 1000.
  --ephemeral-wallet     Lab-only: use an in-memory wallet. Not valid for later deposit.
  --help                 Show this help.

Notes:
  - Creates/reuses the client account in a persistent EmbeddedWallet.
  - Deploys a lab fixture token and mints private balance to that client.
  - Does NOT deploy ManufacturingChannel or call init_and_deposit.
`;
}

function parseArgs(argv: string[]): Args {
    const args: Args = {
        nodeUrl: process.env.AZTEC_NODE_URL ?? 'http://localhost:8080',
        ephemeralWallet: false,
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        } else if (arg === '--node' && argv[i + 1]) {
            args.nodeUrl = argv[++i];
        } else if (arg === '--run-id' && argv[i + 1]) {
            args.runId = argv[++i];
        } else if (arg === '--manifest' && argv[i + 1]) {
            args.manifestPath = argv[++i];
        } else if (arg === '--out' && argv[i + 1]) {
            args.out = argv[++i];
        } else if (arg === '--private-state-out' && argv[i + 1]) {
            args.privateStateOut = argv[++i];
        } else if (arg === '--opening-request-out' && argv[i + 1]) {
            args.openingRequestOut = argv[++i];
        } else if (arg === '--wallet-alias' && argv[i + 1]) {
            args.walletAlias = argv[++i];
        } else if (arg === '--escrow-amount' && argv[i + 1]) {
            args.escrowAmount = argv[++i];
        } else if (arg === '--ephemeral-wallet') {
            args.ephemeralWallet = true;
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    return args;
}

function frHex(value: Fr): string {
    return value.toBuffer().toString('hex');
}

function parseAmount(value: string | undefined): Fr {
    if (value === undefined) {
        return new Fr(1000n);
    }
    if (value.startsWith('0x')) {
        return Fr.fromString(value);
    }
    return new Fr(BigInt(value));
}

function defaultPrivateStatePath(outPath: string): string {
    return `${dirname(outPath)}/client_private_state.json`;
}

/** Measurement context for this actor's sends (B-M3): the deal it prepares and its output location. */
interface PrepareMeasurement {
    dealId: Fr;
    runId: string;
    defaultOutputPath: string;
}

function prepareMeasurement(
    context: PrepareMeasurement,
    identity: Pick<TransactionIdentity, 'action' | 'contractClass' | 'statusTransition'>,
) {
    return txMeasurementFromEnv({
        actorRole: 'client',
        proofProducingPlatform: 'none',
        leaseId: frHex(context.dealId),
        operationIdentity: { deal_id: context.dealId.toString(), run_id: context.runId },
        ...identity,
    }, context.defaultOutputPath);
}

async function createOrReuseClientWallet(params: {
    nodeUrl: string;
    alias: string;
    ephemeral: boolean;
    measurement: PrepareMeasurement;
}) {
    const feePaymentMode = parseFeePaymentMode();
    const aztecNode = createAztecNodeClient(params.nodeUrl);
    const sponsoredFPC = await getSponsoredFPCInstance();
    const sponsoredPaymentMethod = new SponsoredFeePaymentMethod(sponsoredFPC.address);
    const wallet = await createNativeWallet(aztecNode, { ephemeral: params.ephemeral });
    await wallet.registerContract(sponsoredFPC, SponsoredFPCContract.artifact);

    const existing = (await wallet.getAccounts()).find(
        (account: { alias?: string }) => account.alias === params.alias,
    );
    let address;
    let accountCreated = false;
    let accountDeployedNow = false;
    let accountDeployReceipt;
    if (existing !== undefined) {
        address = existing.item;
        const accountRecord = await (wallet as any).walletDB.retrieveAccount(address);
        const account = await (wallet as any).createAccountInternal(
            accountRecord.type,
            accountRecord.secretKey,
            accountRecord.salt,
            accountRecord.signingKey,
        );
        const metadata = await wallet.getContractMetadata(address);
        if (metadata.initializationStatus !== ContractInitializationStatus.INITIALIZED) {
            if (feePaymentMode === 'preexisting_fee_juice') {
                throw new Error(
                    `direct Fee Juice mode requires initialized pre-funded alias ${params.alias}`,
                );
            }
            const deployMethod = await account.getDeployMethod();
            const deployResult = await sendWithTxMeasurement({
                interaction: deployMethod,
                wallet,
                nodeUrl: params.nodeUrl,
                sendOpts: {
                    from: NO_FROM,
                    fee: { paymentMethod: sponsoredPaymentMethod },
                },
                measurement: prepareMeasurement(params.measurement, {
                    action: 'client_account_deploy',
                    contractClass: 'SchnorrAccount',
                    statusTransition: 'ABSENT->INITIALIZED',
                }),
            });
            accountDeployReceipt = deployResult.receipt;
            accountDeployedNow = true;
        }
    } else {
        if (feePaymentMode === 'preexisting_fee_juice') {
            throw new Error(
                `direct Fee Juice mode requires pre-funded alias ${params.alias}; run the bootstrap first`,
            );
        }
        const account = await wallet.createSchnorrAccount(
            Fr.random(),
            Fr.random(),
            Fq.random(),
            params.alias,
        );
        const deployMethod = await account.getDeployMethod();
        const deployResult = await sendWithTxMeasurement({
            interaction: deployMethod,
            wallet,
            nodeUrl: params.nodeUrl,
            sendOpts: {
                from: NO_FROM,
                fee: { paymentMethod: sponsoredPaymentMethod },
            },
            measurement: prepareMeasurement(params.measurement, {
                action: 'client_account_deploy',
                contractClass: 'SchnorrAccount',
                statusTransition: 'ABSENT->INITIALIZED',
            }),
        });
        accountDeployReceipt = deployResult.receipt;
        const created = (await wallet.getAccounts()).find(
            (item: { alias?: string }) => item.alias === params.alias,
        );
        if (created === undefined) {
            throw new Error(`failed to create client account alias ${params.alias}`);
        }
        address = created.item;
        accountCreated = true;
    }

    return {
        wallet,
        address,
        accountCreated,
        accountDeployedNow,
        accountDeployReceipt,
        sponsoredFpcAddress: sponsoredFPC.address,
        sponsoredPaymentMethod,
        feePaymentMode,
        sendOpts: actorSendOpts(address, feePaymentMode, sponsoredPaymentMethod),
    };
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    if (args.manifestPath === undefined) {
        throw new Error('--manifest is required');
    }
    if (!existsSync(args.manifestPath)) {
        throw new Error(`manifest not found: ${args.manifestPath}`);
    }

    const manifestPath = resolve(args.manifestPath);
    const outPath = resolve(args.out ?? args.manifestPath);
    const privateStatePath = resolve(args.privateStateOut ?? defaultPrivateStatePath(outPath));
    const openingRequestPath = resolve(
        args.openingRequestOut ?? `${dirname(outPath)}/OpeningRequest.json`,
    );
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
    if (manifest.schema_version !== 'distributed_deployment_manifest_v1') {
        throw new Error(`unexpected manifest schema: ${manifest.schema_version}`);
    }

    const runId = args.runId ?? manifest.run?.run_id;
    if (!runId || typeof runId !== 'string') {
        throw new Error('run id missing; pass --run-id or include manifest.run.run_id');
    }
    if (args.runId !== undefined && manifest.run?.run_id !== undefined && manifest.run.run_id !== args.runId) {
        throw new Error(`run id mismatch: manifest=${manifest.run.run_id} arg=${args.runId}`);
    }

    const walletAlias = args.walletAlias ?? `client-${runId}`;
    const escrowAmount = parseAmount(args.escrowAmount);
    const clientAuthorization = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const clientAuthorizationPrivateJwk = clientAuthorization.privateKey.export({ format: 'jwk' });
    const clientAuthorizationPublicJwk = clientAuthorization.publicKey.export({ format: 'jwk' });
    const clientAuthorizationPublicKey = Buffer.concat([
        Buffer.from(clientAuthorizationPublicJwk.x!, 'base64url'),
        Buffer.from(clientAuthorizationPublicJwk.y!, 'base64url'),
    ]);
    const dealId = sampleNonzeroDealId();
    const chainContext = manifestField(requiredString(
        manifest.registry?.chain_context,
        'manifest.registry.chain_context',
    ));
    const registryAddress = AztecAddress.fromStringUnsafe(requiredString(
        manifest.deployed?.registry_address,
        'manifest.deployed.registry_address',
    )).toField();
    const registryRoot = manifestField(requiredString(
        manifest.registry?.registry_root,
        'manifest.registry.registry_root',
    ));
    const registeredCellLeaf = manifestField(requiredString(
        manifest.registry?.registered_cell_leaf,
        'manifest.registry.registered_cell_leaf',
    ));
    const openingRequestBytes = buildOpeningRequestV1({
        dealId,
        chainContext,
        registryAddress,
        registryRoot,
        registeredCellLeaf,
        clientAuthorizationPublicKey,
    });
    const openingRequestHashBytes = openingRequestHash(openingRequestBytes);

    const measurement: PrepareMeasurement = {
        dealId,
        runId,
        defaultOutputPath: resolve(dirname(outPath), 'tx_measurements.json'),
    };

    console.log('=== Distributed Client Prepare ===');
    console.log(`Node URL:      ${args.nodeUrl}`);
    console.log(`Run ID:        ${runId}`);
    console.log(`Client alias:  ${walletAlias}`);
    console.log(`Wallet mode:   ${args.ephemeralWallet ? 'ephemeral LAB ONLY' : 'persistent'}`);
    console.log(`Manifest in:   ${manifestPath}`);
    console.log(`Manifest out:  ${outPath}`);
    console.log(`Private state: ${privateStatePath}`);

    const {
        wallet,
        address: clientAddress,
        sendOpts,
        accountCreated,
        accountDeployedNow,
        accountDeployReceipt,
        sponsoredFpcAddress,
        feePaymentMode,
    } =
        await createOrReuseClientWallet({
            nodeUrl: args.nodeUrl,
            alias: walletAlias,
            ephemeral: args.ephemeralWallet,
            measurement,
        });
    console.log(`Client wallet: ${clientAddress}`);
    console.log(`Account:       ${accountCreated ? 'created' : accountDeployedNow ? 'reused alias, deployed now' : 'reused'}`);

    if (args.ephemeralWallet) {
        console.warn(
            'WARNING: --ephemeral-wallet was used. Private token notes will not be reusable after this process exits.',
        );
    }

    console.log('\n1. Deploying lab fixture token and minting private client balance');
    const { contract: token, receipt: tokenDeployReceipt } = await sendWithTxMeasurement({
        interaction: TokenContract.deploy(
            wallet,
            clientAddress,
            'EscrowToken',
            'ESC',
            18,
        ),
        wallet,
        nodeUrl: args.nodeUrl,
        sendOpts,
        measurement: prepareMeasurement(measurement, {
            action: 'escrow_token_deploy',
            contractClass: 'Token',
            statusTransition: 'ABSENT->DEPLOYED',
        }),
    });
    const { receipt: tokenMintReceipt } = await sendWithTxMeasurement({
        interaction: token.methods.mint_to_private(clientAddress, escrowAmount.toBigInt()),
        wallet,
        nodeUrl: args.nodeUrl,
        sendOpts,
        measurement: prepareMeasurement(measurement, {
            action: 'escrow_token_private_mint',
            contractClass: 'Token',
            statusTransition: 'UNFUNDED->CLIENT_PRIVATE_BALANCE',
        }),
    });
    console.log(`   Token: ${token.address}`);
    console.log(`   Private mint amount: ${escrowAmount}`);

    const existingTransactions = Array.isArray(manifest.aztec_transactions)
        ? manifest.aztec_transactions
        : [];
    const newTransactions = [
        accountDeployReceipt
            ? receiptMetric('client_account_deploy', accountDeployReceipt)
            : undefined,
        receiptMetric('escrow_token_deploy', tokenDeployReceipt),
        receiptMetric('escrow_token_private_mint', tokenMintReceipt),
    ].filter(item => item !== undefined);

    manifest.generated_at = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
    manifest.status = 'PRE_DEAL_CLIENT_READY';
    manifest.notes = [
        ...(Array.isArray(manifest.notes) ? manifest.notes : []),
        'Client persistent wallet and lab escrow token are prepared.',
    ];
    manifest.run = {
        ...(manifest.run ?? {}),
        run_id: runId,
        aztec_node_url: args.nodeUrl,
        deal_id_hex: frHex(dealId),
        deal_id_field: dealId.toString(),
        opening_request_status: 'OUTSTANDING',
    };
    manifest.parties = {
        ...(manifest.parties ?? {}),
        client_address: clientAddress.toString(),
        client_wallet_alias: walletAlias,
        client_wallet_persistence: args.ephemeralWallet ? 'ephemeral_lab_only' : 'persistent_embedded_wallet',
        lab_single_wallet_defaults: false,
    };
    manifest.deployed = {
        ...(manifest.deployed ?? {}),
        token_address: token.address.toString(),
    };
    manifest.fees = {
        ...(manifest.fees ?? {}),
        ...feePaymentManifestFields({
            mode: feePaymentMode,
            actorAddress: clientAddress,
            sponsoredFpcAddress,
        }),
        actor_fee_payers: {
            ...(manifest.fees?.actor_fee_payers ?? {}),
            client: feePaymentManifestFields({
                mode: feePaymentMode,
                actorAddress: clientAddress,
                sponsoredFpcAddress,
            }),
        },
        escrow_payment_asset: 'EscrowToken/ESC fixture token',
        escrow_token_address: token.address.toString(),
        note: feePaymentMode === 'preexisting_fee_juice'
            ? 'The Client pays Aztec transaction fees directly from its public Fee Juice balance. Deal escrow uses this separate fixture token.'
            : 'Aztec transaction fees are sponsored by the sandbox SponsoredFPC. Deal escrow uses this separate fixture token.',
    };
    manifest.aztec_transactions = [
        ...existingTransactions,
        ...newTransactions,
    ];
    manifest.deal_terms = {
        ...(manifest.deal_terms ?? {}),
        escrow_amount: escrowAmount.toString(),
    };
    manifest.artifact_paths = {
        ...(manifest.artifact_paths ?? {}),
        client_private_state: privateStatePath,
        opening_request: openingRequestPath,
    };
    manifest.pending_for_live_open = [
        'opening_package',
        'session_receipt_key_hash',
        'device_binding_commitment',
        'opening_authorization_hash',
        'deal_terms_commitment',
        'channel_address',
        'init_deposit_tx_hash',
        'open_tx_hash',
    ];

    const privateState = {
        schema_version: 'client_private_state_v1',
        generated_at: manifest.generated_at,
        run_id: runId,
        aztec_node_url: args.nodeUrl,
        wallet_alias: walletAlias,
        wallet_mode: args.ephemeralWallet ? 'ephemeral_lab_only' : 'persistent_embedded_wallet',
        client_address: clientAddress.toString(),
        token_address: token.address.toString(),
        escrow_amount: escrowAmount.toString(),
        deal_id: frHex(dealId),
        opening_request_hex: openingRequestBytes.toString('hex'),
        opening_request_hash: openingRequestHashBytes.toString('hex'),
        opening_request_status: 'OUTSTANDING',
        client_authorization_private_key: Buffer.from(requiredString(
            clientAuthorizationPrivateJwk.d,
            'generated client authorization private key',
        ), 'base64url').toString('hex'),
        client_authorization_public_key: clientAuthorizationPublicKey.toString('hex'),
        warning: 'Client-local private state. Keep this with the client wallet/PXE store.',
    };
    const openingRequest = {
        schema_version: 'mfg_opening_request_artifact/v1',
        generated_at: manifest.generated_at,
        run_id: runId,
        status: 'OUTSTANDING',
        opening_request_hex: openingRequestBytes.toString('hex'),
        opening_request_hash: openingRequestHashBytes.toString('hex'),
        deal_id: frHex(dealId),
        registry_root: frHex(registryRoot),
        registered_cell_leaf: frHex(registeredCellLeaf),
        client_authorization_public_key: clientAuthorizationPublicKey.toString('hex'),
    };

    mkdirSync(dirname(outPath), { recursive: true });
    mkdirSync(dirname(privateStatePath), { recursive: true });
    mkdirSync(dirname(openingRequestPath), { recursive: true });
    writeFileSync(outPath, JSON.stringify(manifest, null, 2) + '\n');
    writeFileSync(privateStatePath, JSON.stringify(privateState, null, 2) + '\n');
    chmodSync(privateStatePath, 0o600);
    writeFileSync(openingRequestPath, JSON.stringify(openingRequest, null, 2) + '\n');
    await wallet.stop();

    console.log('\nCLIENT_PREP_READY');
    console.log(`PATH=${outPath}`);
    console.log(`PRIVATE_STATE=${privateStatePath}`);
    console.log(`OPENING_REQUEST=${openingRequestPath}`);
    console.log(`DEAL_ID=${frHex(dealId)}`);
    console.log(`RUN_ID=${runId}`);
    console.log(`CLIENT_ADDRESS=${clientAddress}`);
    console.log(`TOKEN=${token.address}`);
    console.log(`ESCROW_AMOUNT=${escrowAmount}`);
    console.log('PENDING=device_binding_commitment,opening_authorization_hash,deal_terms_commitment,channel_address');
}

function requiredString(value: unknown, name: string): string {
    if (typeof value !== 'string' || value.length === 0) {
        throw new Error(`${name} is missing`);
    }
    return value;
}

export function manifestField(value: string): Fr {
    if (!/^[0-9a-f]{64}$/.test(value)) {
        throw new Error('manifest field must be exactly 64 lowercase unprefixed hexadecimal characters');
    }
    return Fr.fromString(`0x${value}`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch((err) => {
        console.error('Error:', err);
        exit(1);
    });
}

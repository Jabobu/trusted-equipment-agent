/**
 * Client role action: deploy per-deal channel and run init_and_deposit.
 *
 * This consumes the public manifest plus verified OpeningPackage and
 * OpeningAuthorization. It updates the manifest with channel address,
 * deal_terms_commitment, and tx metrics, then prints the fields needed for a
 * signed InitDepositNotice.
 */

import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { TokenContract } from '@aztec-labs/noir-contracts.js/Token';
import { SerializableContractInstance } from '@aztec-labs/stdlib/contract';
import { createHash } from 'node:crypto';
import {
    chmodSync,
    existsSync,
    mkdirSync,
    readFileSync,
    renameSync,
    writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { exit } from 'node:process';
import { fileURLToPath } from 'node:url';

import { ManufacturingChannelContract } from '../../contract/artifacts/ManufacturingChannel.js';
import { DeviceRegistryContract } from '../../registry_contract/artifacts/DeviceRegistry.js';
import {
    computeDealTermsCommitment,
    createTestWallet,
    deployManufacturingChannel,
    initAndDeposit,
    loadApprovedVkWhitelistTree,
} from '../../scripts/lib/utils.js';
import {
    registerAndVerifyPublishedContractInstance,
    serializeContractInstanceReport,
} from '../../scripts/lib/contract_instance_checks.js';
import {
    openingAuthorizationCommitment,
    parseOpeningAuthorizationV1,
    parseOpeningRequestV1,
    verifyOpeningAuthorizationV1,
} from '../../scripts/lib/atomic_attestation_protocol.js';
import { prcRulesCid, validateProfileSelection, validateSignedAgreement } from '../../scripts/lib/prc_lease.js';
import {
    txMeasurementFromEnv,
    sendWithTxMeasurement,
} from '../../scripts/lib/tx_measurement.js';

interface Args {
    nodeUrl: string;
    manifest?: string;
    openingPackage?: string;
    openingAuthorization?: string;
    privateState?: string;
    out?: string;
    walletAlias?: string;
    rulesCid?: string;
    maxTransitions?: string;
    acceptanceWindow?: bigint;
    challengeWindow: bigint;
    vkWhitelist: string;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/client/distributed_client_init_deposit.ts \\
    --manifest deployment_manifest.json \\
    --opening-package OpeningPackage.json \\
    --opening-authorization OpeningAuthorization.json \\
    --private-state client_private_state.json

Options:
  --node URL              Aztec node URL. Default: AZTEC_NODE_URL or localhost.
  --out PATH              Updated manifest path. Default: overwrite --manifest.
  --private-state PATH    Client-only state updated with the private Channel key.
  --wallet-alias NAME     Client wallet alias. Default: manifest value.
  --rules-cid FIELD       Required if manifest.deal_terms.rules_cid is pending.
  --max-transitions FIELD Required if manifest.deal_terms.max_transitions is pending.
  --acceptance-window N   Channel acceptance window in blocks. Default: 250.
  --challenge-window N    Challenge window. Default: 5.
  --vk-whitelist PATH     VK whitelist tree path. Default: AZTEC_VK_WHITELIST_PATH,
                          $LEASE_ACCEPTANCE_AZTEC_DIR/data/vk_whitelist.json, or the
                          whitelist bundled with this actor (aztec/data/vk_whitelist.json).
                          The tree must be the approved release tree; it is checked
                          before the wallet is opened.
`;
}

/** The whitelist shipped with this actor, independent of the working directory. */
export const BUNDLED_VK_WHITELIST_PATH = fileURLToPath(new URL('../../data/vk_whitelist.json', import.meta.url));

export function defaultVkWhitelistPath(env: NodeJS.ProcessEnv = process.env): string {
    if (env.AZTEC_VK_WHITELIST_PATH) {
        return env.AZTEC_VK_WHITELIST_PATH;
    }
    if (env.LEASE_ACCEPTANCE_AZTEC_DIR) {
        return join(env.LEASE_ACCEPTANCE_AZTEC_DIR, 'data/vk_whitelist.json');
    }
    return BUNDLED_VK_WHITELIST_PATH;
}

/** Effects of this actor; replaceable in tests to prove that a refused input sends nothing. */
export interface InitDepositDeps {
    loadApprovedVkWhitelistTree: typeof loadApprovedVkWhitelistTree;
    createTestWallet: typeof createTestWallet;
    deployManufacturingChannel: typeof deployManufacturingChannel;
    initAndDeposit: typeof initAndDeposit;
    sendWithTxMeasurement: typeof sendWithTxMeasurement;
}

const DEFAULT_DEPS: InitDepositDeps = {
    loadApprovedVkWhitelistTree,
    createTestWallet,
    deployManufacturingChannel,
    initAndDeposit,
    sendWithTxMeasurement,
};

export function parseArgs(argv: string[], env: NodeJS.ProcessEnv = process.env): Args {
    const args: Args = {
        nodeUrl: env.AZTEC_NODE_URL ?? 'http://localhost:8080',
        challengeWindow: 5n,
        vkWhitelist: defaultVkWhitelistPath(env),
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
        } else if (arg === '--opening-package' && argv[i + 1]) {
            args.openingPackage = argv[++i];
        } else if (arg === '--opening-authorization' && argv[i + 1]) {
            args.openingAuthorization = argv[++i];
        } else if (arg === '--private-state' && argv[i + 1]) {
            args.privateState = argv[++i];
        } else if (arg === '--out' && argv[i + 1]) {
            args.out = argv[++i];
        } else if (arg === '--wallet-alias' && argv[i + 1]) {
            args.walletAlias = argv[++i];
        } else if (arg === '--rules-cid' && argv[i + 1]) {
            args.rulesCid = argv[++i];
        } else if (arg === '--max-transitions' && argv[i + 1]) {
            args.maxTransitions = argv[++i];
        } else if (arg === '--acceptance-window' && argv[i + 1]) {
            args.acceptanceWindow = BigInt(argv[++i]);
        } else if (arg === '--challenge-window' && argv[i + 1]) {
            args.challengeWindow = BigInt(argv[++i]);
        } else if (arg === '--vk-whitelist' && argv[i + 1]) {
            args.vkWhitelist = argv[++i];
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    for (const key of [
        'manifest',
        'openingPackage',
        'openingAuthorization',
        'privateState',
    ] as const) {
        if (!args[key]) {
            throw new Error(`missing required --${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`);
        }
    }
    return args;
}

/**
 * Everything that can refuse without touching a wallet, the node or the chain:
 * first the VK whitelist (approved release tree, B1), then the manifest,
 * private state, OpeningPackage and OpeningAuthorization.
 */
export async function preflightInitDeposit(args: Args, deps: Pick<InitDepositDeps, 'loadApprovedVkWhitelistTree'> = DEFAULT_DEPS) {
    const vkTree = await deps.loadApprovedVkWhitelistTree(resolve(args.vkWhitelist));
    const manifestPath = resolve(args.manifest!);
    const outPath = resolve(args.out ?? args.manifest!);
    const privateStatePath = resolve(args.privateState!);
    const manifest = readJson(manifestPath);
    const privateState = readJson(privateStatePath);
    const openingPackage = readJson(args.openingPackage!);
    const authorization = readJson(args.openingAuthorization!);

    if (manifest.schema_version !== 'distributed_deployment_manifest_v1') {
        throw new Error(`unexpected manifest schema: ${manifest.schema_version}`);
    }
    if (manifest.status !== 'PRE_DEAL_CLIENT_READY') {
        throw new Error(`manifest status must be PRE_DEAL_CLIENT_READY, got ${manifest.status}`);
    }
    const runId = manifest.run?.run_id;
    if (privateState.schema_version !== 'client_private_state_v1') {
        throw new Error(`unexpected private-state schema: ${privateState.schema_version}`);
    }
    if (privateState.run_id !== runId) {
        throw new Error('private-state run_id does not match manifest');
    }
    const openingRequestBytes = bufFromHex(
        openingPackage.opening_request_hex,
        256,
        'opening_request_hex',
    );
    const request = parseOpeningRequestV1(openingRequestBytes);
    const authorizationBytes = bufFromHex(
        authorization.opening_authorization_hex,
        356,
        'opening_authorization_hex',
    );
    const authorizationSignature = bufFromHex(
        authorization.client_authorization_signature,
        64,
        'client_authorization_signature',
    );
    verifyOpeningAuthorizationV1(
        authorizationBytes,
        authorizationSignature,
        openingRequestBytes,
    );
    const parsedAuthorization = parseOpeningAuthorizationV1(authorizationBytes);
    const dealId = request.dealId;
    if (privateState.deal_id !== frHex(dealId)) {
        throw new Error('private-state deal_id does not match OpeningRequestV1');
    }
    if (privateState.channel_decryption_key !== undefined) {
        throw new Error('private-state already contains a Channel decryption key');
    }
    validateProfileSelection(manifest.execution_profile, authorization.execution_profile,
        privateState.prc_lease !== undefined,
        authorization.execution_profile_signature === undefined ? undefined : bufFromHex(authorization.execution_profile_signature,64,'PRC profile signature'),
        dealId.toBuffer(), frFromHex(authorization.deal_terms_commitment,'deal_terms_commitment').toBuffer(), request.clientAuthorizationPublicKey);
    assertFrEquals(
        dealId,
        frFromHex(openingPackage.deal_id, 'OpeningPackage.deal_id'),
        'OpeningPackage.deal_id',
    );
    const resolvedRulesCid = parseFieldOrArg(manifest.deal_terms?.rules_cid, args.rulesCid, 'rules_cid');
    const prcTerms = privateState.prc_lease;
    if (prcTerms !== undefined) {
        if (prcTerms.schema_version !== 'prc_lease_terms_v1') throw new Error('invalid PRC terms schema');
        const signed = bufFromHex(prcTerms.signed_agreement_hex, 216, 'signed PRC agreement');
        const policy = bufFromHex(prcTerms.policy_fingerprint_hex, 32, 'PRC policy');
        const body = validateSignedAgreement(signed, dealId.toBuffer(), request.clientAuthorizationPublicKey, policy, prcTerms.scope_mask);
        const original = frFromHex(prcTerms.original_rules_cid, 'original PRC rules CID');
        const derived = Fr.fromBuffer(prcRulesCid(original.toBuffer(), body));
        assertFrEquals(derived, frFromHex(prcTerms.rules_cid, 'private PRC rules CID'), 'private PRC rules CID');
        assertFrEquals(derived, resolvedRulesCid, 'PRC rules CID');
    }
    const walletAlias = args.walletAlias ?? manifest.parties?.client_wallet_alias;
    if (!walletAlias || walletAlias.startsWith('PENDING_')) {
        throw new Error('client wallet alias missing in manifest; run client prep first');
    }
    return {
        vkTree, manifestPath, outPath, privateStatePath, manifest, privateState, request,
        authorization, authorizationSignature, parsedAuthorization, dealId, resolvedRulesCid, runId, walletAlias,
    };
}

export async function main(argv = process.argv.slice(2), overrides: Partial<InitDepositDeps> = {}) {
    const deps: InitDepositDeps = { ...DEFAULT_DEPS, ...overrides };
    const args = parseArgs(argv);
    const {
        vkTree, outPath, privateStatePath, manifest, privateState, request,
        authorization, authorizationSignature, parsedAuthorization, dealId, resolvedRulesCid, runId, walletAlias,
    } = await preflightInitDeposit(args, deps);
    const { wallet, address: clientAddress, sendOpts } = await deps.createTestWallet(
        args.nodeUrl,
        { alias: walletAlias, ephemeral: false, reuseExisting: true },
    );

    const tokenAddress = parseAddress(manifest.deployed?.token_address, 'token_address');
    const registryAddress = parseAddress(manifest.deployed?.registry_address, 'registry_address');
    const cellAddress = parseAddress(manifest.parties?.cell_address, 'cell_address');
    assertFrEquals(
        request.registryAddress,
        registryAddress.toField(),
        'OpeningRequestV1 registry_address',
    );
    const token = await TokenContract.at(tokenAddress, wallet);

    const openingAuthorizationHash = openingAuthorizationCommitment(
        authorizationSignature,
    );
    assertFrEquals(
        openingAuthorizationHash,
        frFromHex(
            authorization.opening_authorization_commitment,
            'opening_authorization_commitment',
        ),
        'opening_authorization_commitment',
    );
    const deal = {
        dealId,
        rulesCid: resolvedRulesCid,
        escrowAmount: frFromHex(manifest.deal_terms?.escrow_amount, 'escrow_amount'),
        maxTransitions: parseFieldOrArg(
            manifest.deal_terms?.max_transitions,
            args.maxTransitions,
            'max_transitions',
        ),
        registryRoot: parsedAuthorization.registryRoot,
        admissionProfileCommitment: parsedAuthorization.admissionProfileCommitment,
        deviceBindingCommitment: parsedAuthorization.deviceBindingCommitment,
        cellCommitment: parsedAuthorization.cellCommitment,
        availabilityEpochSnapshot: parsedAuthorization.availabilityEpochSnapshot,
        openingAuthorizationHash,
        dealTermsCommitment: Fr.ZERO,
        chainContext: request.chainContext,
    };
    deal.dealTermsCommitment = await computeDealTermsCommitment({
        ...deal,
        cellAddress,
        clientAddress,
        tokenAddress,
    });
    assertFrEquals(
        deal.dealTermsCommitment,
        frFromHex(authorization.deal_terms_commitment, 'deal_terms_commitment'),
        'deal_terms_commitment',
    );


    const { channel, channelInstance, channelSecretKey, txMetric: deployMetric } =
        await deps.deployManufacturingChannel({
            ManufacturingChannelContract,
            wallet,
            sendOpts,
            vkMerkleRoot: vkTree.root,
            challengeWindow: args.challengeWindow,
            registry: { address: registryAddress },
            deal: {
                registryRoot: deal.registryRoot,
                dealTermsCommitment: deal.dealTermsCommitment,
                chainContext: deal.chainContext,
            },
            acceptanceWindow: args.acceptanceWindow,
            sendInteraction: (interaction, options) => deps.sendWithTxMeasurement({
                interaction,
                wallet,
                nodeUrl: args.nodeUrl,
                sendOpts: options,
                measurement: txMeasurementFromEnv({
                    actorRole: 'client',
                    action: 'channel_deployment',
                    contractClass: 'ManufacturingChannel',
                    statusTransition: 'ABSENT->UNINITIALIZED',
                    proofProducingPlatform: 'none',
                    operationIdentity: { deal_id: dealId.toString() },
                }, resolve(dirname(outPath), 'tx_measurements.json')),
            }),
        });
    const init = await deps.initAndDeposit({
        wallet,
        sendOpts,
        channel,
        token,
        cell: cellAddress,
        deal,
        sendInteraction: (interaction, options) => deps.sendWithTxMeasurement({
            interaction,
            wallet,
            nodeUrl: args.nodeUrl,
            sendOpts: options,
            measurement: txMeasurementFromEnv({
                actorRole: 'client',
                action: 'funding',
                contractClass: 'ManufacturingChannel+Token',
                statusTransition: 'UNFUNDED->FUNDED_UNOPENED',
                proofProducingPlatform: 'none',
                operationIdentity: {
                    channel_address: channel.address.toString(),
                    deal_id: dealId.toString(),
                },
            }, resolve(dirname(outPath), 'tx_measurements.json')),
        }),
    });
    const aztecNode = createAztecNodeClient(args.nodeUrl);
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
        address: channel.address,
        artifact: ManufacturingChannelContract.artifact,
        suppliedInstance: channelInstance,
        wallet,
        aztecNode,
        assertions: { requireInitialized: true },
    });
    const channelInstanceHex = Buffer.from(
        new SerializableContractInstance(channelInstance).toBuffer(),
    ).toString('hex');
    const channelInstanceSha256 = createHash('sha256')
        .update(Buffer.from(channelInstanceHex, 'hex'))
        .digest('hex');

    privateState.channel_address = channel.address.toString();
    privateState.channel_instance_sha256 = channelInstanceSha256;
    privateState.channel_decryption_key = channelSecretKey.toBuffer().toString('hex');
    privateState.channel_key_status = 'READY_FOR_INITIALIZATION_REQUEST';
    privateState.generated_at = nowZ();
    writePrivateState(privateStatePath, privateState);

    manifest.generated_at = nowZ();
    manifest.status = 'DEAL_INIT_DEPOSIT_READY';
    manifest.deployed = {
        ...(manifest.deployed ?? {}),
        channel_address: channel.address.toString(),
        channel_instance_hex: channelInstanceHex,
    };
    manifest.class_instance_verification = {
        schema_version: 'class_instance_verification_v0',
        generated_at: nowZ(),
        stage: 'client_init_deposit_post_deploy',
        status: 'OK',
        channel: serializeContractInstanceReport(channelVerification.report),
        registry: serializeContractInstanceReport(registryVerification.report),
    };
    manifest.deal_terms = {
        ...(manifest.deal_terms ?? {}),
        rules_cid: frHex(deal.rulesCid),
        max_transitions: frHex(deal.maxTransitions),
        acceptance_window: (args.acceptanceWindow ?? 250n).toString(),
        challenge_window: args.challengeWindow.toString(),
        vk_merkle_root: frHex(vkTree.root),
        device_binding_commitment: frHex(deal.deviceBindingCommitment),
        opening_authorization_hash: frHex(deal.openingAuthorizationHash),
        deal_terms_commitment: frHex(deal.dealTermsCommitment),
    };
    manifest.aztec_transactions = [
        ...(Array.isArray(manifest.aztec_transactions) ? manifest.aztec_transactions : []),
        deployMetric,
        init.txMetric,
    ];
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, JSON.stringify(manifest, null, 2) + '\n');

    console.log('INIT_DEPOSIT_READY');
    console.log(`RUN_ID=${runId}`);
    console.log(`DEAL_ID=${frHex(dealId)}`);
    console.log(`CHANNEL_ADDRESS=${channel.address}`);
    console.log(`INIT_DEPOSIT_TX_HASH=${init.txHash}`);
    console.log(`DEAL_TERMS_COMMITMENT=${frHex(deal.dealTermsCommitment)}`);
    console.log(`MANIFEST=${outPath}`);
}

function readJson(path: string): Record<string, any> {
    if (!existsSync(path)) {
        throw new Error(`file not found: ${path}`);
    }
    return JSON.parse(readFileSync(path, 'utf-8'));
}

function writePrivateState(path: string, value: Record<string, any>): void {
    mkdirSync(dirname(path), { recursive: true });
    const tempPath = `${path}.tmp.${process.pid}`;
    writeFileSync(tempPath, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 });
    chmodSync(tempPath, 0o600);
    renameSync(tempPath, path);
    chmodSync(path, 0o600);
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

function parseFieldOrArg(manifestValue: string | undefined, argValue: string | undefined, name: string): Fr {
    const value = manifestValue === undefined || manifestValue.startsWith('PENDING_')
        ? argValue
        : manifestValue;
    return frFromHex(value, name);
}

function frFromHex(value: string | undefined, name: string): Fr {
    if (value === undefined || value.startsWith('PENDING_')) {
        throw new Error(`${name} is missing or pending`);
    }
    if (/^[0-9]+$/.test(value) && value.length < 64) {
        return new Fr(BigInt(value));
    }
    return Fr.fromString(value.startsWith('0x') ? value : `0x${value}`);
}

function frHex(value: Fr): string {
    return value.toBuffer().toString('hex');
}

function bufFromHex(value: string | undefined, byteLength: number, name: string): Buffer {
    if (value === undefined || value.startsWith('PENDING_')) {
        throw new Error(`${name} is missing or pending`);
    }
    const clean = value.startsWith('0x') ? value.slice(2) : value;
    if (!/^[0-9a-fA-F]*$/.test(clean) || clean.length !== byteLength * 2) {
        throw new Error(`${name} must be ${byteLength} bytes`);
    }
    return Buffer.from(clean, 'hex');
}

function assertFrEquals(actual: Fr, expected: Fr, name: string): void {
    if (!actual.equals(expected)) {
        throw new Error(`${name} mismatch: actual=${actual.toString()} expected=${expected.toString()}`);
    }
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch((err) => {
        console.error('Error:', err);
        exit(1);
    });
}

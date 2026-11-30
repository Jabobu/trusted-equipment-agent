import { waitForReceiptSync } from '../../scripts/lib/receipt_sync.js';
/** Register an address-bound device_reg proof in its already-deployed registry. */

import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import {
    assertAtomicRegistrationProofBindings,
    parseAtomicRegistrationBundle,
    type RegistrationProofBindingContext,
} from '../../scripts/lib/atomic_registration_bundle.js';

import {
    createTestWallet,
    feePaymentManifestFields,
    loadVkWhitelistTree,
    receiptMetric,
} from '../../scripts/lib/utils.js';
import {
    txMeasurementFromEnv,
    sendWithTxMeasurement,
} from '../../scripts/lib/tx_measurement.js';

interface Args {
    context?: string;
    bundlePath: string;
    vkWhitelistPath: string;
    out?: string;
    privateStateOut?: string;
}

function parseArgs(argv: string[]): Args {
    const args: Args = {
        bundlePath: 'data/live_device_bundle.json',
        vkWhitelistPath: 'data/vk_whitelist.json',
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--context' && argv[i + 1]) args.context = argv[++i];
        else if (arg === '--bundle' && argv[i + 1]) args.bundlePath = argv[++i];
        else if (arg === '--vk-whitelist' && argv[i + 1]) args.vkWhitelistPath = argv[++i];
        else if (arg === '--out' && argv[i + 1]) args.out = argv[++i];
        else if (arg === '--private-state-out' && argv[i + 1]) args.privateStateOut = argv[++i];
        else if (arg === '--help' || arg === '-h') {
            console.log('Usage: scripts/run_tsx_aztec_runtime.sh apps/cell/distributed_complete_registration.ts --context PATH --out PATH [options]');
            exit(0);
        } else throw new Error(`unknown or incomplete argument: ${arg}`);
    }
    if (!args.context) throw new Error('--context is required');
    if (!args.out) throw new Error('--out is required');
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const contextPath = resolve(args.context!);
    const context = readJson(contextPath);
    if (context.schema_version !== 'cell_registration_context_v1') {
        throw new Error('registration context schema mismatch');
    }
    if (context.status !== 'REGISTRY_DEPLOYED_AWAITING_TA_COMMITMENT') {
        throw new Error(`registration context status is ${context.status}`);
    }
    const outPath = resolve(args.out!);
    const bundle = parseAtomicRegistrationBundle(readJson(resolve(args.bundlePath)));
    const proof = bundle.deviceRegProof;
    assertAtomicRegistrationProofBindings(
        bundle,
        context as unknown as RegistrationProofBindingContext,
    );
    if (Fr.fromString(proof.vkHash).toString() !== Fr.fromString(context.device_reg_vk_hash).toString()) {
        throw new Error('device_reg VK hash differs from deployed registry pin');
    }

    const [{ DeviceRegistryContract }] = await Promise.all([
        import('../../registry_contract/artifacts/DeviceRegistry.js'),
    ]);
    const rpcNodeUrl = process.env.AZTEC_NODE_URL || context.aztec_node_url;
    const recordedNodeUrl = process.env.NATIVE_ACTOR_ORIGINAL_NODE_URL || rpcNodeUrl;
    const {
        wallet,
        address: cellAddress,
        sendOpts,
        sponsoredFpcAddress,
        feePaymentMode,
    } = await createTestWallet(rpcNodeUrl, {
        ephemeral: context.wallet_mode === 'ephemeral_lab_only',
        alias: context.wallet_alias,
        reuseExisting: true,
    });
    if (cellAddress.toString() !== context.cell_address) {
        throw new Error('cell wallet address differs from deployment context');
    }
    const registryAddress = AztecAddress.fromStringUnsafe(context.registry_address);
    const registry = await DeviceRegistryContract.at(registryAddress, wallet);
    const registrationInteraction = registry.methods.register_device(
        proof.vkAsFields.map(value => Fr.fromString(value)),
        proof.proofAsFields.map(value => Fr.fromString(value)),
        proof.publicInputs.map(value => Fr.fromString(value)),
        cellAddress,
    );
    const { receipt: registerReceipt } = await sendWithTxMeasurement({
        interaction: registrationInteraction,
        wallet,
        nodeUrl: rpcNodeUrl,
        sendOpts,
        measurement: txMeasurementFromEnv({
            actorRole: 'cell',
            action: 'cell_registration',
            contractClass: 'DeviceRegistry',
            statusTransition: 'UNREGISTERED->AVAILABLE',
            proofProducingPlatform: 'cell',
            operationIdentity: {
                registry_address: registryAddress.toString(),
                cell_commitment: proof.publicInputs[4],
            },
        }, resolve(dirname(outPath), 'tx_measurements.json')),
    });
    await waitForReceiptSync(wallet, registerReceipt);
    const { result: rootRaw } = await registry.methods
        .get_registry_root()
        .simulate({ from: sendOpts.from });
    const registryRoot = new Fr(rootRaw as bigint);
    const cellCommitment = Fr.fromString(proof.publicInputs[4]);
    const chainContext = Fr.fromString(proof.publicInputs[5]);
    const commitmentEpoch = bundle.commitment_epoch;
    const statementHash = bundle.cell_commitment_statement_hash;
    const vkTree = loadVkWhitelistTree(resolve(args.vkWhitelistPath));
    const generatedAt = nowZ();
    const privateStatePath = resolve(
        args.privateStateOut ?? `${dirname(outPath)}/cell_private_state.json`,
    );

    const manifest = {
        schema_version: 'distributed_deployment_manifest_v1',
        generated_at: generatedAt,
        status: 'CELL_REGISTERED_PRE_DEAL',
        notes: [
            'The DeviceRegistry proof binds this exact registry instance and chain context.',
            'cell_commitment is TA-derived; no raw commitment secret exists in normal-world state.',
            'Client preparation and ManufacturingChannel deployment remain pending.',
        ],
        run: {
            run_id: context.run_id,
            opening_request_status: 'PENDING_CLIENT_SELECTION',
            aztec_node_url: recordedNodeUrl,
        },
        parties: {
            registry_deployer_address: cellAddress.toString(),
            cell_address: cellAddress.toString(),
            cell_wallet_alias: context.wallet_alias,
            cell_wallet_persistence: context.wallet_mode,
            client_address: 'PENDING_CLIENT_PREP',
            client_wallet_alias: 'PENDING_CLIENT_PREP',
            lab_single_wallet_defaults: false,
        },
        deployed: {
            registry_address: registryAddress.toString(),
            token_address: 'PENDING_CLIENT_PREP',
            channel_address: 'PENDING_AFTER_OPENING_AUTHORIZATION',
        },
        fees: {
            ...feePaymentManifestFields({
                mode: feePaymentMode,
                actorAddress: cellAddress,
                sponsoredFpcAddress,
            }),
            actor_fee_payers: {
                cell: feePaymentManifestFields({
                    mode: feePaymentMode,
                    actorAddress: cellAddress,
                    sponsoredFpcAddress,
                }),
            },
            escrow_payment_asset: 'PENDING_CLIENT_PREP',
        },
        aztec_transactions: [
            ...(Array.isArray(context.aztec_transactions) ? context.aztec_transactions : []),
            receiptMetric('register_live_cell', registerReceipt),
        ],
        registry: {
            registry_root: frHex(registryRoot),
            registry_address_field: frHex(registryAddress.toField()),
            chain_context: frHex(chainContext),
            registered_cell_leaf: frHex(Fr.fromString(proof.publicInputs[0])),
            registration_nullifier: frHex(Fr.fromString(proof.publicInputs[1])),
            admission_authority_key_hash: frHex(Fr.fromString(proof.publicInputs[2])),
            admission_profile_commitment: frHex(Fr.fromString(proof.publicInputs[3])),
            device_reg_vk_hash: frHex(Fr.fromString(proof.vkHash)),
            hardware_profile_id: frHex(Fr.fromString(context.hardware_profile_id)),
            firmware_profile_id: frHex(Fr.fromString(context.firmware_profile_id)),
            attestation_profile_id: frHex(Fr.fromString(context.attestation_profile_id)),
            verification_policy_id: frHex(Fr.fromString(context.verification_policy_id)),
            cell_operator_address: frHex(Fr.fromString(proof.publicInputs[7])),
        },
        availability: {
            cell_commitment: frHex(cellCommitment),
            commitment_epoch: commitmentEpoch,
            registration_commitment_statement_hash: statementHash,
            availability_epoch_snapshot: frHex(Fr.ZERO),
            initial_mode: 'AVAILABLE',
        },
        deal_terms: {
            escrow_amount: 'PENDING_CLIENT_PREP',
            max_transitions: 'PENDING_OPERATOR_OR_CLIENT_SELECTION',
            rules_cid: 'PENDING_OPERATOR_OR_CLIENT_SELECTION',
            vk_merkle_root: frHex(vkTree.root),
            vk_count: vkTree.vkCount,
            device_binding_commitment: 'PENDING_LIVE_DERIVATION_BY_JETSON',
            opening_authorization_hash: 'PENDING_CLIENT_SIGNATURE',
            deal_terms_commitment: 'PENDING_AFTER_OPENING_AUTHORIZATION',
        },
        artifact_paths: {
            registration_context: contextPath,
            registration_bundle: resolve(args.bundlePath),
            vk_whitelist: resolve(args.vkWhitelistPath),
            jetson_cell_private_state: privateStatePath,
        },
        pending_for_live_open: [
            'client_address',
            'token_address',
            'session_receipt_key_hash',
            'device_binding_commitment',
            'opening_authorization_hash',
            'deal_terms_commitment',
            'channel_address',
            'init_deposit_tx_hash',
            'open_tx_hash',
        ],
    };
    const privateState = {
        schema_version: 'jetson_cell_private_state_v1',
        generated_at: generatedAt,
        run_id: context.run_id,
        aztec_node_url: recordedNodeUrl,
        wallet_alias: context.wallet_alias,
        wallet_mode: context.wallet_mode,
        cell_address: cellAddress.toString(),
        registry_address: registryAddress.toString(),
        registry_root: frHex(registryRoot),
        chain_context: frHex(chainContext),
        registered_cell_leaf: frHex(Fr.fromString(proof.publicInputs[0])),
        admission_profile_commitment: frHex(Fr.fromString(proof.publicInputs[3])),
        cell_commitment: frHex(cellCommitment),
        commitment_epoch: commitmentEpoch,
        registration_commitment_statement_hash: statementHash,
        availability_epoch_snapshot: frHex(Fr.ZERO),
        note: 'Jetson-local PXE/wallet state locator. Contains no raw commitment secret.',
    };
    mkdirSync(dirname(outPath), { recursive: true });
    mkdirSync(dirname(privateStatePath), { recursive: true });
    writeFileSync(outPath, JSON.stringify(manifest, null, 2) + '\n');
    writeFileSync(privateStatePath, JSON.stringify(privateState, null, 2) + '\n');

    console.log('CELL_REGISTRATION_MANIFEST_READY');
    console.log(`PATH=${outPath}`);
    console.log(`PRIVATE_STATE=${privateStatePath}`);
    console.log(`RUN_ID=${context.run_id}`);
    console.log('OPENING_REQUEST_STATUS=PENDING_CLIENT_SELECTION');
    console.log(`CELL_ADDRESS=${cellAddress}`);
    console.log(`REGISTRY=${registryAddress}`);
    console.log(`REGISTRY_ROOT=${frHex(registryRoot)}`);
    console.log(`CELL_COMMITMENT=${frHex(cellCommitment)}`);
}

function readJson(path: string): Record<string, any> {
    return JSON.parse(readFileSync(path, 'utf-8'));
}

function frHex(value: Fr): string {
    return value.toBuffer().toString('hex');
}

function nowZ(): string {
    return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch(error => {
        console.error('Error:', error);
        exit(1);
    });
}

/** Deploy the exact DeviceRegistry instance that a live registration statement binds. */

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { Fr } from '@aztec-labs/aztec.js/fields';

import { computeAztecChainContext } from '../../scripts/lib/cell_commitment_statement.js';
import {
    deriveDeviceAdmissionRelations,
    loadAndValidateDeviceAdmissionArtifacts,
} from '../../scripts/lib/device_admission_artifacts.js';
import { loadAndValidateDeviceRegVkPublic } from '../../scripts/lib/device_reg_vk_public.js';
import {
    txMeasurementFromEnv,
    sendWithTxMeasurement,
} from '../../scripts/lib/tx_measurement.js';
import {
    createTestWallet,
    receiptMetric,
} from '../../scripts/lib/utils.js';

interface Args {
    nodeUrl: string;
    runId?: string;
    contextOut?: string;
    deviceCertPath?: string;
    registrationWitnessPath?: string;
    circuitPath: string;
    deviceRegVkPath: string;
    walletAlias?: string;
    ephemeralWallet: boolean;
    rootOwnedWitnessDirectory: boolean;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/cell/distributed_bootstrap_deploy.ts --run-id RUN_ID [options]

Options:
  --node URL           Aztec node URL. Default: http://localhost:8080
  --run-id ID          Required coordination run id.
  --context-out PATH   Default: ../results/distributed_signoff/<RUN_ID>/registration_context.json
  --device-cert PATH   Externally provisioned public OEM certificate. Required.
  --registration-witness PATH
                       Matching target-private mode-0600 blind witness. Required.
  --root-owned-witness-directory
                       Require a root:root mode-0711 witness parent. Omit for
                       an actor-owned mode-0700 witness parent.
  --circuit PATH       Compiled device_reg circuit. Default: circuit/target/device_reg.json
  --device-reg-vk PATH Public device_reg VK descriptor.
                       Default: data/device_reg_vk_public.json
  --wallet-alias NAME  Default: jetson-cell-<RUN_ID>
  --ephemeral-wallet   Lab-only; cannot be completed in another process.
  --help               Show this help.

This phase deploys DeviceRegistry but does not register the cell. The registry
address is required before the TA can issue its registration-purpose commitment
statement. Complete registration only after generating the address-bound proof.
`;
}

function parseArgs(argv: string[]): Args {
    const args: Args = {
        nodeUrl: process.env.AZTEC_NODE_URL ?? 'http://localhost:8080',
        circuitPath: 'circuit/target/device_reg.json',
        deviceRegVkPath: 'data/device_reg_vk_public.json',
        ephemeralWallet: false,
        rootOwnedWitnessDirectory: false,
    };
    const seen = new Set<string>();
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (seen.has(arg)) throw new Error(`duplicate argument: ${arg}`);
        seen.add(arg);
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        } else if (arg === '--node' && argv[i + 1]) {
            args.nodeUrl = argv[++i];
        } else if (arg === '--run-id' && argv[i + 1]) {
            args.runId = argv[++i];
        } else if (arg === '--context-out' && argv[i + 1]) {
            args.contextOut = argv[++i];
        } else if (arg === '--device-cert' && argv[i + 1]) {
            args.deviceCertPath = argv[++i];
        } else if (arg === '--registration-witness' && argv[i + 1]) {
            args.registrationWitnessPath = argv[++i];
        } else if (arg === '--root-owned-witness-directory') {
            args.rootOwnedWitnessDirectory = true;
        } else if (arg === '--circuit' && argv[i + 1]) {
            args.circuitPath = argv[++i];
        } else if (arg === '--device-reg-vk' && argv[i + 1]) {
            args.deviceRegVkPath = argv[++i];
        } else if (arg === '--wallet-alias' && argv[i + 1]) {
            args.walletAlias = argv[++i];
        } else if (arg === '--ephemeral-wallet') {
            args.ephemeralWallet = true;
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.runId) throw new Error('--run-id is required');
    if (!args.deviceCertPath) throw new Error('--device-cert is required');
    if (!args.registrationWitnessPath) throw new Error('--registration-witness is required');
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const runId = args.runId!;
    const contextPath = resolve(
        args.contextOut ?? `../results/distributed_signoff/${runId}/registration_context.json`,
    );
    const walletAlias = args.walletAlias ?? `jetson-cell-${runId}`;
    const admission = await loadAndValidateDeviceAdmissionArtifacts(
        resolve(args.deviceCertPath!),
        resolve(args.registrationWitnessPath!),
        {
            witnessDirectoryPolicy: args.rootOwnedWitnessDirectory
                ? 'root-traversable'
                : 'actor-private',
        },
    );
    const cert = admission.parsedCertificate;
    const registrationWitness = admission.witness;
    const relations = await deriveDeviceAdmissionRelations(
        cert,
        Buffer.from(registrationWitness.oem_registration_blind, 'hex'),
    );
    const deviceRegVk = await loadAndValidateDeviceRegVkPublic(resolve(args.deviceRegVkPath), {
        circuitPath: resolve(args.circuitPath),
    });

    const [{ DeviceRegistryContract }] = await Promise.all([
        import('../../registry_contract/artifacts/DeviceRegistry.js'),
    ]);
    const {
        wallet,
        address: cellAddress,
        sendOpts,
        accountCreated,
        accountDeployReceipt,
        sponsoredFpcAddress,
        feePaymentMode,
        feePayerAddress,
    } = await createTestWallet(args.nodeUrl, {
        ephemeral: args.ephemeralWallet,
        alias: walletAlias,
        reuseExisting: true,
    });
    if (sendOpts.from === undefined || sendOpts.from.toString() !== cellAddress.toString()) {
        throw new Error('cell wallet sender mismatch');
    }

    const nodeInfo = await createAztecNodeClient(args.nodeUrl).getNodeInfo();
    const chainContext = computeAztecChainContext({
        l1ChainId: nodeInfo.l1ChainId,
        rollupVersion: nodeInfo.rollupVersion,
        rollupAddress: nodeInfo.l1ContractAddresses.rollupAddress.toString(),
    });
    const authorityKeyHash = cert.authorityKeyHash;
    const hardwareProfileId = cert.hardwareProfileId;
    const firmwareProfileId = cert.firmwareProfileId;
    const attestationProfileId = cert.attestationProfileId;
    const verificationPolicyId = cert.verificationPolicyId;
    const admissionProfileCommitment = relations.admissionProfileCommitment;
    const registeredCellLeaf = relations.registeredCellLeaf;
    const registrationNullifier = relations.registrationNullifier;
    const deviceRegVkHash = Fr.fromString(deviceRegVk.vk_hash);

    const registryDeployment = DeviceRegistryContract.deploy(
        wallet,
        authorityKeyHash,
        deviceRegVkHash,
        hardwareProfileId,
        firmwareProfileId,
        attestationProfileId,
        verificationPolicyId,
        chainContext,
    );
    const { contract: registry, receipt: registryDeployReceipt } =
        await sendWithTxMeasurement({
            interaction: registryDeployment,
            wallet,
            nodeUrl: args.nodeUrl,
            sendOpts,
            measurement: txMeasurementFromEnv({
                actorRole: 'infrastructure',
                action: 'device_registry_deployment',
                contractClass: 'DeviceRegistry',
                statusTransition: 'ABSENT->EMPTY_REGISTRY',
                proofProducingPlatform: 'none',
                operationIdentity: {
                    run_id: runId,
                    admission_profile_commitment: admissionProfileCommitment.toString(),
                },
            }, resolve(dirname(contextPath), 'tx_measurements.json')),
        });

    const context = {
        schema_version: 'cell_registration_context_v1',
        generated_at: nowZ(),
        status: 'REGISTRY_DEPLOYED_AWAITING_TA_COMMITMENT',
        run_id: runId,
        aztec_node_url: args.nodeUrl,
        wallet_alias: walletAlias,
        wallet_mode: args.ephemeralWallet ? 'ephemeral_lab_only' : 'persistent_embedded_wallet',
        cell_address: cellAddress.toString(),
        cell_operator_address_field: cellAddress.toField().toString(),
        account_created: accountCreated,
        sponsored_fpc_address: sponsoredFpcAddress.toString(),
        fee_payment_mode: feePaymentMode,
        fee_payer_address: feePayerAddress.toString(),
        registry_address: registry.address.toString(),
        registry_address_field: registry.address.toField().toString(),
        chain_context: chainContext.toString(),
        registered_cell_leaf: registeredCellLeaf.toString(),
        registration_nullifier: registrationNullifier.toString(),
        admission_authority_key_hash: authorityKeyHash.toString(),
        admission_profile_commitment: admissionProfileCommitment.toString(),
        hardware_profile_id: hardwareProfileId.toString(),
        firmware_profile_id: firmwareProfileId.toString(),
        attestation_profile_id: attestationProfileId.toString(),
        verification_policy_id: verificationPolicyId.toString(),
        device_reg_vk_hash: deviceRegVkHash.toString(),
        device_reg_vk_fields: deviceRegVk.vk_as_fields,
        device_admission_certificate_id: admission.certificateId,
        aztec_transactions: [
            accountDeployReceipt
                ? receiptMetric('jetson_cell_account_deploy', accountDeployReceipt)
                : undefined,
            receiptMetric('device_registry_deploy', registryDeployReceipt),
        ].filter(Boolean),
    };
    mkdirSync(dirname(contextPath), { recursive: true });
    writeFileSync(contextPath, JSON.stringify(context, null, 2) + '\n');

    console.log('REGISTRY_DEPLOYED_FOR_SECURE_REGISTRATION');
    console.log(`PATH=${contextPath}`);
    console.log(`REGISTRY=${registry.address}`);
    console.log(`REGISTRY_FIELD=${registry.address.toField()}`);
    console.log(`CHAIN_CONTEXT=${chainContext}`);
    console.log(`REGISTERED_CELL_LEAF=${registeredCellLeaf}`);
    console.log(`REGISTRATION_NULLIFIER=${registrationNullifier}`);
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

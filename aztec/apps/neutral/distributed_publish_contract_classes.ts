/**
 * Distributed preparation action: publish reusable contract classes and write
 * an audit manifest. This does not deploy or initialize per-deal instances.
 */

import { publishContractClass } from '@aztec-labs/aztec.js/deployment';
import { getContractClassFromArtifact } from '@aztec-labs/aztec.js/contracts';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import { ManufacturingChannelContract } from '../../contract/artifacts/ManufacturingChannel.js';
import { DeviceRegistryContract } from '../../registry_contract/artifacts/DeviceRegistry.js';
import { createTestWallet, receiptMetric } from '../../scripts/lib/utils.js';
import {
    simulateWithGasMetadata,
    type ControlledGasMeasurement,
} from '../../scripts/lib/gas_measurement.js';

interface Args {
    nodeUrl: string;
    out?: string;
    walletAlias?: string;
    runId?: string;
    measurementOut?: string;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/neutral/distributed_publish_contract_classes.ts --out class_publication_manifest.json

Options:
  --node URL           Aztec node URL. Default: AZTEC_NODE_URL or localhost.
  --out PATH           Output manifest path. Default: ../results/distributed_signoff/<RUN_ID>/class_publication_manifest.json
  --wallet-alias NAME  Publisher wallet alias. Default: class-publisher-<RUN_ID>.
  --run-id ID          Run id for default paths/alias. Default: RUN_ID env or class-publication.
  --measurement-out PATH
                       Opt in to the bounded five-operation setup-mana campaign.
                       Writes typed simulation metadata and fresh receipts.
`;
}

function parseArgs(argv: string[]): Args {
    const args: Args = {
        nodeUrl: process.env.AZTEC_NODE_URL ?? 'http://localhost:8080',
        runId: process.env.RUN_ID ?? 'class-publication',
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        } else if (arg === '--node' && argv[i + 1]) {
            args.nodeUrl = argv[++i];
        } else if (arg === '--out' && argv[i + 1]) {
            args.out = argv[++i];
        } else if (arg === '--wallet-alias' && argv[i + 1]) {
            args.walletAlias = argv[++i];
        } else if (arg === '--run-id' && argv[i + 1]) {
            args.runId = argv[++i];
        } else if (arg === '--measurement-out' && argv[i + 1]) {
            args.measurementOut = argv[++i];
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const runId = args.runId ?? 'class-publication';
    const outPath = resolve(
        args.out ?? `../results/distributed_signoff/${runId}/class_publication_manifest.json`,
    );
    const walletAlias = args.walletAlias ?? `class-publisher-${runId}`;
    const measurementOutPath = args.measurementOut
        ? resolve(args.measurementOut)
        : undefined;
    const measurementMode = measurementOutPath !== undefined;
    if (measurementMode && (existsSync(outPath) || existsSync(measurementOutPath))) {
        throw new Error(
            'measurement mode requires absent manifest and measurement output paths',
        );
    }
    const {
        wallet,
        address,
        sendOpts,
        accountCreated,
        accountDeployReceipt,
        accountDeployGasMeasurement,
        feePaymentMode,
        feePayerAddress,
    } = await createTestWallet(args.nodeUrl, {
        alias: walletAlias,
        ephemeral: false,
        reuseExisting: true,
        gasMeasurement: measurementMode
            ? { operationLabel: 'class_publisher_account_deploy' }
            : undefined,
    });
    try {
        const nodeInfo = measurementMode
            ? await createAztecNodeClient(args.nodeUrl).getNodeInfo()
            : undefined;
        const measurementRecords: Array<{
            simulation: ControlledGasMeasurement;
            fresh_receipt: ReturnType<typeof receiptMetric>;
        }> = [];
        if (measurementMode) {
            if (
                !accountCreated
                || accountDeployReceipt === undefined
                || accountDeployGasMeasurement === undefined
            ) {
                throw new Error(
                    'measurement mode requires a fresh measured class-publisher account',
                );
            }
            measurementRecords.push({
                simulation: accountDeployGasMeasurement,
                fresh_receipt: receiptMetric(
                    'class_publisher_account_deploy',
                    accountDeployReceipt,
                ),
            });
        }
        const entries = [];
        for (const item of [
            {
                name: 'DeviceRegistry',
                artifactPath: 'aztec/registry_contract/artifacts/DeviceRegistry.js',
                artifact: DeviceRegistryContract.artifact,
            },
            {
                name: 'ManufacturingChannel',
                artifactPath: 'aztec/contract/artifacts/ManufacturingChannel.js',
                artifact: ManufacturingChannelContract.artifact,
            },
        ]) {
            const contractClass = await getContractClassFromArtifact(item.artifact);
            const before = await wallet.getContractClassMetadata(contractClass.id);
            if (measurementMode && before.isContractClassPubliclyRegistered) {
                throw new Error(
                    `measurement mode requires unpublished class ${item.name}: ${frString(contractClass.id)}`,
                );
            }
            let txMetric: Record<string, unknown> | undefined;
            if (!before.isContractClassPubliclyRegistered) {
                const interaction = await publishContractClass(wallet, item.artifact);
                const gasMeasurement = measurementMode
                    ? await simulateWithGasMetadata(
                        simulationOptions => interaction.simulate(simulationOptions),
                        sendOpts,
                        {
                            operationLabel: `publish_class_${item.name}`,
                            chainId: nodeInfo!.l1ChainId,
                            rollupVersion: nodeInfo!.rollupVersion,
                            operationIdentity: {
                                artifact_path: item.artifactPath,
                                contract_class_id: frString(contractClass.id),
                                artifact_hash: frString(contractClass.artifactHash),
                                private_functions_root: frString(
                                    contractClass.privateFunctionsRoot,
                                ),
                                public_bytecode_commitment: frString(
                                    contractClass.publicBytecodeCommitment,
                                ),
                            },
                        },
                    )
                    : undefined;
                const { receipt } = await interaction.send(sendOpts);
                txMetric = receiptMetric(`publish_class_${item.name}`, receipt, {
                    contract_class_id: frString(contractClass.id),
                });
                if (gasMeasurement !== undefined) {
                    measurementRecords.push({
                        simulation: gasMeasurement,
                        fresh_receipt: txMetric as ReturnType<typeof receiptMetric>,
                    });
                }
            }
            const after = await wallet.getContractClassMetadata(contractClass.id);
            if (!after.isContractClassPubliclyRegistered) {
                throw new Error(`class publication failed for ${item.name}: ${frString(contractClass.id)}`);
            }
            entries.push({
                name: item.name,
                artifact_path: item.artifactPath,
                contract_class_id: frString(contractClass.id),
                artifact_hash: frString(contractClass.artifactHash),
                private_functions_root: frString(contractClass.privateFunctionsRoot),
                public_bytecode_commitment: frString(contractClass.publicBytecodeCommitment),
                was_publicly_registered_before: before.isContractClassPubliclyRegistered,
                publicly_registered_after: after.isContractClassPubliclyRegistered,
                artifact_registered_locally: after.isArtifactRegistered,
                publication_tx: txMetric,
            });
        }

        if (measurementMode) {
            for (const account of [
                {
                    label: 'jetson_cell_account_deploy',
                    alias: `${walletAlias}-cell`,
                    actorRole: 'cell',
                },
                {
                    label: 'client_account_deploy',
                    alias: `${walletAlias}-client`,
                    actorRole: 'client',
                },
            ]) {
                const accountResult = await createTestWallet(args.nodeUrl, {
                    alias: account.alias,
                    ephemeral: true,
                    reuseExisting: false,
                    gasMeasurement: { operationLabel: account.label },
                });
                try {
                    if (
                        !accountResult.accountCreated
                        || accountResult.accountDeployReceipt === undefined
                        || accountResult.accountDeployGasMeasurement === undefined
                    ) {
                        throw new Error(
                            `measurement mode failed to create measured ${account.actorRole} account`,
                        );
                    }
                    measurementRecords.push({
                        simulation: accountResult.accountDeployGasMeasurement,
                        fresh_receipt: receiptMetric(
                            account.label,
                            accountResult.accountDeployReceipt,
                        ),
                    });
                } finally {
                    await accountResult.wallet.stop();
                }
            }
        }

        const manifest = {
            schema_version: 'class_publication_manifest_v0',
            generated_at: nowZ(),
            run_id: runId,
            aztec_node_url: args.nodeUrl,
            publisher_wallet_alias: walletAlias,
            publisher_address: address.toString(),
            publisher_account_created: accountCreated,
            publisher_account_deploy_tx: accountDeployReceipt
                ? receiptMetric('class_publisher_account_deploy', accountDeployReceipt)
                : undefined,
            fee_payment_model: feePaymentMode === 'preexisting_fee_juice'
                ? 'PREEXISTING_FEE_JUICE'
                : 'SponsoredFPC',
            fee_payer_address: feePayerAddress.toString(),
            actor_fee_payer: {
                actor: 'class_publisher',
                payment_method: feePaymentMode === 'preexisting_fee_juice'
                    ? 'PREEXISTING_FEE_JUICE'
                    : 'SponsoredFPC',
                address: feePayerAddress.toString(),
            },
            status: 'OK',
            classes: entries,
            note: 'Class publication is reusable infrastructure. ManufacturingChannel instances remain per-deal.',
        };
        if (existsSync(outPath)) {
            const previous = JSON.parse(readFileSync(outPath, 'utf-8'));
            if (previous.schema_version !== 'class_publication_manifest_v0') {
                throw new Error(`refusing to overwrite unexpected manifest schema at ${outPath}`);
            }
        }
        mkdirSync(dirname(outPath), { recursive: true });
        writeFileSync(outPath, JSON.stringify(manifest, null, 2) + '\n');

        if (measurementOutPath !== undefined) {
            const requiredLabels = [
                'class_publisher_account_deploy',
                'publish_class_DeviceRegistry',
                'publish_class_ManufacturingChannel',
                'jetson_cell_account_deploy',
                'client_account_deploy',
            ];
            const labels = measurementRecords.map(
                record => record.simulation.operation_label,
            );
            if (
                labels.length !== requiredLabels.length
                || labels.some((label, index) => label !== requiredLabels[index])
            ) {
                throw new Error(
                    `bounded measurement operation mismatch: ${labels.join(',')}`,
                );
            }
            const measurement = {
                schema_version: 'task_028g1_missing_mana_campaign_v0',
                generated_at: nowZ(),
                status: 'OK',
                run_id: runId,
                aztec_node_url: args.nodeUrl,
                aztec_version: nodeInfo!.nodeVersion,
                chain_id: String(nodeInfo!.l1ChainId),
                rollup_version: String(nodeInfo!.rollupVersion),
                payment_method: feePaymentMode === 'preexisting_fee_juice'
                    ? 'PREEXISTING_FEE_JUICE'
                    : 'SponsoredFPC',
                required_operations: requiredLabels,
                transaction_count: measurementRecords.length,
                records: measurementRecords,
                forbidden_operation_counts: {
                    contract_instance_deployments: 0,
                    registrations: 0,
                    opens: 0,
                    q9_commands: 0,
                    proofs: 0,
                    settlements: 0,
                    finalizations: 0,
                    releases: 0,
                },
            };
            mkdirSync(dirname(measurementOutPath), { recursive: true });
            writeFileSync(
                measurementOutPath,
                JSON.stringify(measurement, null, 2) + '\n',
            );
        }

        console.log('CLASS_PUBLICATION_MANIFEST_READY');
        console.log(`RUN_ID=${runId}`);
        console.log(`PUBLISHER=${address}`);
        console.log(`MANIFEST=${outPath}`);
        if (measurementOutPath !== undefined) {
            console.log('SETUP_MANA_MEASUREMENT_READY');
            console.log(`MEASUREMENT=${measurementOutPath}`);
            console.log('TRANSACTION_COUNT=5');
        }
    } finally {
        await wallet.stop();
    }
}

function frString(value: { toString(): string }): string {
    return value.toString();
}

function nowZ(): string {
    return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch((err) => {
        console.error(`ERROR: ${err instanceof Error ? err.message : String(err)}`);
        exit(1);
    });
}

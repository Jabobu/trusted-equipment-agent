import { NativeUltraHonkBackend as UltraHonkBackend } from '../../scripts/lib/native_ultrahonk.js';
import { createNativeBarretenberg } from '../../scripts/lib/proving_backend.js';
/** Generate the frozen eight-output atomic device-registration proof. */

import { deflattenFields } from '@aztec-foundation/bb.js';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { NativeNoir as Noir } from '../../scripts/lib/native_witness.js';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { exit } from 'node:process';

import {
    registrationAttestationContextHash,
} from '../../scripts/lib/atomic_attestation_protocol.js';
import {
    computeRegistrationCommitmentChallenge,
    parseCellCommitmentStatement,
    verifyCellCommitmentStatementSignature,
} from '../../scripts/lib/cell_commitment_statement.js';
import { circuitTargetPath } from '../../scripts/lib/circuit_paths.js';
import {
    deriveDeviceAdmissionRelations,
    loadAndValidateDeviceAdmissionArtifacts,
} from '../../scripts/lib/device_admission_artifacts.js';
import {
    computeRegistrationPlatformChallenge,
    parseAndVerifyPlatformAttestationEvidence,
    sha256Bytes,
} from '../../scripts/lib/platform_attestation.js';
import {
    LEGACY_NATIVE_BACKEND,
    benchmarkRuntimeMetadata,
    parseProvingBackendLabel,
    parseProvingThreads,
    provingBackendConfig,
    provingBackendSummary,
    type ProvingBackendLabel,
} from '../../scripts/lib/proving_backend.js';

interface Args {
    backendLabel: ProvingBackendLabel;
    threads: number;
    commitmentArtifactPath: string;
    deviceCertPath?: string;
    registrationWitnessPath?: string;
    cellOperator?: string;
    rootOwnedWitnessDirectory: boolean;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/cell/generate_reg_proof.ts --device-cert PATH \\
    --registration-witness PATH --cell-operator FIELD [options]

Options:
  --backend NAME              Proving backend. Default: native-unix-socket.
  --threads N                 Proving threads. Default: 1.
  --commitment-artifact PATH  Default: data/registration_commitment_statement.json
  --root-owned-witness-directory
                              Require a root:root mode-0711 witness parent.
                              Omit for an actor-owned mode-0700 parent.
  --native                    Alias for native-unix-socket.
`;
}

function parseArgs(argv: string[]): Args {
    const args: Args = {
        backendLabel: 'native-unix-socket',
        threads: 1,
        commitmentArtifactPath: 'data/registration_commitment_statement.json',
        rootOwnedWitnessDirectory: false,
    };
    const seen = new Set<string>();
    for (let index = 0; index < argv.length; index++) {
        const arg = argv[index];
        if (seen.has(arg)) throw new Error(`duplicate argument: ${arg}`);
        seen.add(arg);
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        } else if (arg === '--backend' && argv[index + 1]) {
            args.backendLabel = parseProvingBackendLabel(argv[++index]);
        } else if (arg === '--threads' && argv[index + 1]) {
            args.threads = parseProvingThreads(argv[++index]);
        } else if (arg === '--commitment-artifact' && argv[index + 1]) {
            args.commitmentArtifactPath = argv[++index];
        } else if (arg === '--device-cert' && argv[index + 1]) {
            args.deviceCertPath = argv[++index];
        } else if (arg === '--registration-witness' && argv[index + 1]) {
            args.registrationWitnessPath = argv[++index];
        } else if (arg === '--root-owned-witness-directory') {
            args.rootOwnedWitnessDirectory = true;
        } else if (arg === '--cell-operator' && argv[index + 1]) {
            args.cellOperator = argv[++index];
        } else if (arg === '--native') {
            args.backendLabel = LEGACY_NATIVE_BACKEND;
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.deviceCertPath) throw new Error('--device-cert is required');
    if (!args.registrationWitnessPath) throw new Error('--registration-witness is required');
    if (!args.cellOperator) throw new Error('--cell-operator is required');
    return args;
}

function exactHex(value: unknown, bytes: number, label: string): Buffer {
    if (typeof value !== 'string' ||
        !new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(value)) {
        throw new Error(`${label} must be ${bytes} bytes of lowercase hex`);
    }
    return Buffer.from(value, 'hex');
}

function byteStrings(value: Buffer): string[] {
    return Array.from(value, byte => byte.toString());
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<void> {
    const cli = parseArgs(argv);
    const proofBackend = provingBackendConfig(cli.backendLabel, cli.threads);
    const cellOperator = Fr.fromString(cli.cellOperator!);
    if (cellOperator.isZero()) throw new Error('--cell-operator must be nonzero');
    console.log(`Generating atomic registration proof (${provingBackendSummary(proofBackend)})`);

    const admission = await loadAndValidateDeviceAdmissionArtifacts(
        cli.deviceCertPath!,
        cli.registrationWitnessPath!,
        {
            witnessDirectoryPolicy: cli.rootOwnedWitnessDirectory
                ? 'root-traversable'
                : 'actor-private',
        },
    );
    const certificate = admission.parsedCertificate;
    const blind = Buffer.from(admission.witness.oem_registration_blind, 'hex');
    const relations = await deriveDeviceAdmissionRelations(certificate, blind);

    const artifact = JSON.parse(readFileSync(cli.commitmentArtifactPath, 'utf8'));
    const statement = exactHex(artifact.statement_hex, 266, 'statement_hex');
    const statementSignature = exactHex(artifact.signature_hex, 64, 'signature_hex');
    const platformEvidence = exactHex(
        artifact.platform_attestation_evidence_hex,
        442,
        'platform_attestation_evidence_hex',
    );
    const parsedStatement = parseCellCommitmentStatement(statement);
    if (parsedStatement.purpose !== 'registration') {
        throw new Error('registration proof requires a registration statement');
    }
    if (!parsedStatement.registeredCellLeaf.equals(relations.registeredCellLeaf) ||
        !parsedStatement.policyContext.equals(relations.admissionProfileCommitment)) {
        throw new Error('registration statement admission relation mismatch');
    }
    const contextHash = registrationAttestationContextHash({
        chainContext: parsedStatement.chainContext,
        registryAddress: parsedStatement.registryAddress,
        registeredCellLeaf: relations.registeredCellLeaf,
        registrationNullifier: relations.registrationNullifier,
        cellOperatorAddress: cellOperator,
        authorityKeyHash: certificate.authorityKeyHash,
        hardwareProfileId: certificate.hardwareProfileId,
        firmwareProfileId: certificate.firmwareProfileId,
        attestationProfileId: certificate.attestationProfileId,
        verificationPolicyId: certificate.verificationPolicyId,
    });
    if (!parsedStatement.challenge.equals(
        computeRegistrationCommitmentChallenge(contextHash),
    )) {
        throw new Error('registration statement challenge mismatch');
    }
    const evidence = parseAndVerifyPlatformAttestationEvidence(platformEvidence, {
        purpose: 'registration',
        challenge: computeRegistrationPlatformChallenge(
            contextHash,
            parsedStatement.statementHash,
        ),
        deviceId: certificate.deviceId,
        attestationKeyId: certificate.attestationKeyId,
        taSignedHeaderMeasurement: certificate.taSignedHeaderMeasurement,
        taRuntimeMeasurement: certificate.taRuntimeMeasurement,
        teeRuntimeMeasurement: certificate.teeRuntimeMeasurement,
    });
    if (!parsedStatement.receiptPublicKeyHash.equals(
        sha256Bytes(evidence.receiptPublicKey),
    )) {
        throw new Error('registration statement receipt-key hash mismatch');
    }
    verifyCellCommitmentStatementSignature(
        statement,
        statementSignature,
        evidence.receiptPublicKey,
    );

    const circuitPath = circuitTargetPath('device_reg.json');
    if (!existsSync(circuitPath)) {
        throw new Error(`missing ${circuitPath}; compile device_reg first`);
    }
    const circuitJson = JSON.parse(readFileSync(circuitPath, 'utf8'));
    const noir = new Noir(circuitJson);
    const witnessStart = performance.now();
    const { witness } = await noir.execute({
        certificate_payload: byteStrings(certificate.payload),
        oem_registration_blind: byteStrings(blind),
        authority_signature: byteStrings(certificate.authoritySignature),
        authority_pubkey_x: byteStrings(certificate.authorityPublicKey.subarray(0, 32)),
        authority_pubkey_y: byteStrings(certificate.authorityPublicKey.subarray(32)),
        commitment_statement: byteStrings(statement),
        commitment_statement_signature: byteStrings(statementSignature),
        platform_attestation_evidence: byteStrings(platformEvidence),
        cell_operator_address: cellOperator.toString(),
    });
    const witnessTimeMs = performance.now() - witnessStart;

    const api = await createNativeBarretenberg({
        threads: proofBackend.threads,
        backend: proofBackend.backend,
    });
    const backend = new UltraHonkBackend(circuitJson.bytecode, api);
    const memoryBefore = process.memoryUsage();
    const provingStart = performance.now();
    const proofData = await backend.generateProof(witness, {
        verifierTarget: 'noir-recursive',
    });
    const provingTimeMs = performance.now() - provingStart;
    const memoryAfter = process.memoryUsage();
    const verifyStart = performance.now();
    const valid = await backend.verifyProof(proofData, {
        verifierTarget: 'noir-recursive',
    });
    const verifyTimeMs = performance.now() - verifyStart;
    if (!valid) throw new Error('generated registration proof did not verify');
    if (proofData.publicInputs.length !== 8) {
        throw new Error(`device_reg emitted ${proofData.publicInputs.length} fields, expected 8`);
    }
    const recursive = await backend.generateRecursiveProofArtifacts(
        proofData.proof,
        proofData.publicInputs.length,
        { verifierTarget: 'noir-recursive' },
    );
    const proofAsFields = recursive.proofAsFields.length > 0
        ? recursive.proofAsFields
        : deflattenFields(proofData.proof).map(field => field.toString());
    const output = {
        vkAsFields: recursive.vkAsFields,
        vkHash: recursive.vkHash,
        proofAsFields,
        publicInputs: proofData.publicInputs.map(value => value.toString()),
        metadata: {
            circuit: 'device_reg',
            stage: 'atomic-platform-attestation-v1',
            certificate_id: admission.certificateId,
            device_id: certificate.deviceId.toString('hex'),
            attestation_key_id: certificate.attestationKeyId.toString('hex'),
            cell_commitment_statement_hash: parsedStatement.statementHash.toString('hex'),
            commitment_epoch: parsedStatement.commitmentEpoch.toString(),
            cell_operator_address: cellOperator.toString(),
            witnessTimeMs,
            provingTimeMs,
            verifyTimeMs,
            backend: proofBackend.backendLabel,
            threads: proofBackend.threads,
            memoryBeforeProveMb: Math.round(memoryBefore.rss / 1024 / 1024),
            memoryAfterProveMb: Math.round(memoryAfter.rss / 1024 / 1024),
            runtime: benchmarkRuntimeMetadata({ circuitPath }),
        },
    };
    if (!existsSync('data')) mkdirSync('data', { recursive: true });
    writeFileSync('data/reg_proof.json', `${JSON.stringify(output, null, 2)}\n`);
    await api.destroy();
    console.log('ATOMIC_REGISTRATION_PROOF_READY');
    output.publicInputs.forEach((value, index) => console.log(`[${index}]=${value}`));
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch(error => {
        console.error('Error:', error);
        exit(1);
    });
}

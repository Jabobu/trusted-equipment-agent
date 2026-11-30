/** Assemble the strict eight-output atomic registration bundle. */

import { readFileSync, writeFileSync } from 'node:fs';
import { exit } from 'node:process';

import { loadAndValidateDeviceAdmissionCertificate } from '../../scripts/lib/device_admission_artifacts.js';
import {
    parseAtomicRegistrationBundle,
    type AtomicRegistrationBundleV1,
} from '../../scripts/lib/atomic_registration_bundle.js';

interface Args {
    deviceCertPath?: string;
    proofPath: string;
    outPath: string;
}

export interface RegistrationBundleIdentity {
    deviceAdmissionCertificateId: string;
    deviceId: string;
    attestationKeyId: string;
    admissionAuthorityKeyHash: string;
    hardwareProfileId: string;
    firmwareProfileId: string;
    attestationProfileId: string;
    verificationPolicyId: string;
    taShdrMeasurement: string;
    taRuntimeMeasurement: string;
    teeRuntimeMeasurement: string;
}

export interface RegistrationProofDocument {
    vkAsFields: string[];
    vkHash: string;
    proofAsFields: string[];
    publicInputs: string[];
    metadata?: Record<string, unknown>;
}

export function buildAtomicRegistrationBundle(
    identity: RegistrationBundleIdentity,
    proof: RegistrationProofDocument,
    generatedAt = new Date().toISOString(),
): AtomicRegistrationBundleV1 {
    if (!Array.isArray(proof.publicInputs) || proof.publicInputs.length !== 8) {
        throw new Error('atomic reg_proof publicInputs must have 8 fields');
    }
    const metadata = proof.metadata ?? {};
    return parseAtomicRegistrationBundle({
        schema_version: 'atomic_device_registration_bundle/v1',
        generated_at: generatedAt,
        device_admission_certificate_id: identity.deviceAdmissionCertificateId,
        device_id: identity.deviceId,
        attestation_key_id: identity.attestationKeyId,
        admission_authority_key_hash: identity.admissionAuthorityKeyHash,
        hardware_profile_id: identity.hardwareProfileId,
        firmware_profile_id: identity.firmwareProfileId,
        attestation_profile_id: identity.attestationProfileId,
        verification_policy_id: identity.verificationPolicyId,
        ta_shdr_measurement: identity.taShdrMeasurement,
        ta_runtime_measurement: identity.taRuntimeMeasurement,
        tee_runtime_measurement: identity.teeRuntimeMeasurement,
        registered_cell_leaf: proof.publicInputs[0],
        registration_nullifier: proof.publicInputs[1],
        admission_profile_commitment: proof.publicInputs[3],
        cell_commitment: proof.publicInputs[4],
        chain_context: proof.publicInputs[5],
        registry_address: proof.publicInputs[6],
        cell_operator_address: proof.publicInputs[7],
        commitment_epoch: metadata.commitment_epoch,
        cell_commitment_statement_hash: metadata.cell_commitment_statement_hash,
        deviceRegProof: {
            vkAsFields: proof.vkAsFields,
            vkHash: proof.vkHash,
            proofAsFields: proof.proofAsFields,
            publicInputs: proof.publicInputs,
        },
    });
}

function parseArgs(argv: string[]): Args {
    const args: Args = {
        proofPath: 'data/reg_proof.json',
        outPath: 'data/live_device_bundle.json',
    };
    for (let index = 0; index < argv.length; index++) {
        const arg = argv[index];
        if (arg === '--help' || arg === '-h') {
            console.log('Usage: scripts/run_tsx_aztec_runtime.sh apps/cell/assemble_registration_bundle.ts --device-cert PATH [--proof PATH] [--out PATH]');
            exit(0);
        } else if (arg === '--device-cert' && argv[index + 1]) {
            args.deviceCertPath = argv[++index];
        } else if (arg === '--proof' && argv[index + 1]) {
            args.proofPath = argv[++index];
        } else if (arg === '--out' && argv[index + 1]) {
            args.outPath = argv[++index];
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.deviceCertPath) throw new Error('--device-cert is required');
    return args;
}

export async function main(argv: string[] = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const admission = await loadAndValidateDeviceAdmissionCertificate(args.deviceCertPath!);
    const certificate = admission.parsedCertificate;
    const proof = JSON.parse(readFileSync(args.proofPath, 'utf8')) as RegistrationProofDocument;
    const bundle = buildAtomicRegistrationBundle({
        deviceAdmissionCertificateId: admission.certificateId,
        deviceId: certificate.deviceId.toString('hex'),
        attestationKeyId: certificate.attestationKeyId.toString('hex'),
        admissionAuthorityKeyHash: certificate.authorityKeyHash.toString(),
        hardwareProfileId: certificate.hardwareProfileId.toString(),
        firmwareProfileId: certificate.firmwareProfileId.toString(),
        attestationProfileId: certificate.attestationProfileId.toString(),
        verificationPolicyId: certificate.verificationPolicyId.toString(),
        taShdrMeasurement: certificate.taSignedHeaderMeasurement.toString('hex'),
        taRuntimeMeasurement: certificate.taRuntimeMeasurement.toString('hex'),
        teeRuntimeMeasurement: certificate.teeRuntimeMeasurement.toString('hex'),
    }, proof);
    writeFileSync(args.outPath, `${JSON.stringify(bundle, null, 2)}\n`);
    console.log('ATOMIC_REGISTRATION_BUNDLE_READY');
    console.log(`PATH=${args.outPath}`);
    console.log(`REGISTERED_CELL_LEAF=${proof.publicInputs[0]}`);
    console.log(`CELL_OPERATOR_ADDRESS=${proof.publicInputs[7]}`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch(error => {
        console.error('Error:', error);
        exit(1);
    });
}

import { NativeUltraHonkBackend as UltraHonkBackend } from './native_ultrahonk.js';
import { benchmarkRuntimeMetadata, provingBackendLabelFromType, createNativeBarretenberg } from './proving_backend.js';
/** Test-only atomic registration fixture and address-rebinding prover. */

import { BackendType, deflattenFields } from '@aztec-foundation/bb.js';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { NativeNoir as Noir } from './native_witness.js';
import {
    createPrivateKey,
    createPublicKey,
    generateKeyPairSync,
    sign,
    type KeyObject,
} from 'node:crypto';
import { readFileSync } from 'node:fs';

import {
    buildRegistrationAttestationContextV1,
    registrationAttestationContextHash,
} from './atomic_attestation_protocol.js';
import {
    buildCellCommitmentStatement,
    computeRegistrationCommitmentChallenge,
    signCellCommitmentStatement,
} from './cell_commitment_statement.js';
import {
    ATTESTATION_PROFILE_ID,
    HARDWARE_PROFILE_ID,
    POLICY_EPOCH,
    VERIFICATION_POLICY_ID,
    buildAdmissionCertificatePayloadV1,
    deriveDeviceAdmissionRelations,
    parseAndValidateAdmissionCertificate,
    type DeviceAdmissionCertificate,
} from './device_admission_artifacts.js';
import {
    buildPlatformAttestationEvidence,
    buildPlatformAttestationTranscript,
    computeAttestationKeyId,
    computeRegistrationPlatformChallenge,
    normalizeP256LowS,
    sha256Bytes,
    signPlatformAttestationTranscript,
} from './platform_attestation.js';
import { poseidon2Hash } from './vk_whitelist_tree.js';

export interface AtomicRegistrationFixtureMaterial {
    deviceIdHex: string;
    taShdrMeasurementHex: string;
    taRuntimeMeasurementHex: string;
    teeRuntimeMeasurementHex: string;
    registrationBlindHex: string;
    cellSecretSalt: string;
    authorityPrivateKeyPem: string;
    attestationPrivateKeyPem: string;
    receiptPrivateKeyPem: string;
}

export interface AtomicRegistrationProof {
    vkAsFields: string[];
    vkHash: string;
    proofAsFields: string[];
    publicInputs: string[];
}

export interface AtomicRegistrationFixtureResult {
    certificate: DeviceAdmissionCertificate;
    material: AtomicRegistrationFixtureMaterial;
    proof: AtomicRegistrationProof;
    admissionAuthorityKeyHash: string;
    hardwareProfileId: string;
    firmwareProfileId: string;
    attestationProfileId: string;
    verificationPolicyId: string;
    admissionProfileCommitment: string;
    registeredCellLeaf: string;
    registrationNullifier: string;
    cellCommitment: string;
    commitmentEpoch: string;
    chainContext: string;
    registryAddress: string;
    cellOperatorAddress: string;
    statementHash: string;
    nativeProving: Record<string, unknown>;
}

export function createAtomicRegistrationFixtureMaterial(): AtomicRegistrationFixtureMaterial {
    const authority = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const attestation = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const receipt = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    return {
        deviceIdHex: sha256Bytes(Buffer.from('MFG_ATOMIC_TEST_DEVICE_V1', 'ascii')).toString('hex'),
        taShdrMeasurementHex: sha256Bytes(Buffer.from('MFG_ATOMIC_TEST_TA_SHDR_V1', 'ascii')).toString('hex'),
        taRuntimeMeasurementHex: sha256Bytes(Buffer.from('MFG_ATOMIC_TEST_TA_RUNTIME_V1', 'ascii')).toString('hex'),
        teeRuntimeMeasurementHex: sha256Bytes(Buffer.from('MFG_ATOMIC_TEST_TEE_RUNTIME_V1', 'ascii')).toString('hex'),
        registrationBlindHex: sha256Bytes(Buffer.from('MFG_ATOMIC_TEST_REG_BLIND_V1', 'ascii')).toString('hex'),
        cellSecretSalt: Fr.fromBufferReduce(
            sha256Bytes(Buffer.from('MFG_ATOMIC_TEST_CELL_SALT_V1', 'ascii')),
        ).toString(),
        authorityPrivateKeyPem: authority.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
        attestationPrivateKeyPem: attestation.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
        receiptPrivateKeyPem: receipt.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    };
}

export async function proveAtomicRegistrationFixture(params: {
    material: AtomicRegistrationFixtureMaterial;
    chainContext: Fr;
    registryAddress: Fr;
    cellOperatorAddress: Fr;
    circuitPath?: string;
    threads?: number;
    backend?: BackendType;
}): Promise<AtomicRegistrationFixtureResult> {
    if (params.cellOperatorAddress.isZero()) throw new Error('fixture operator must be nonzero');
    const material = params.material;
    const authorityPrivateKey = createPrivateKey(material.authorityPrivateKeyPem);
    const attestationPrivateKey = createPrivateKey(material.attestationPrivateKeyPem);
    const receiptPrivateKey = createPrivateKey(material.receiptPrivateKeyPem);
    const authorityPublicKey = rawPublicKey(authorityPrivateKey);
    const attestationPublicKey = rawPublicKey(attestationPrivateKey);
    const receiptPublicKey = rawPublicKey(receiptPrivateKey);
    const deviceId = exactHex(material.deviceIdHex, 32, 'device ID');
    const taShdr = exactHex(material.taShdrMeasurementHex, 32, 'TA signed-header measurement');
    const taRuntime = exactHex(material.taRuntimeMeasurementHex, 32, 'TA runtime measurement');
    const teeRuntime = exactHex(material.teeRuntimeMeasurementHex, 32, 'TEE runtime measurement');
    const blind = exactHex(material.registrationBlindHex, 32, 'registration blind');
    const firmwareProfileId = await poseidon2Hash([
        Fr.fromBufferReduce(taShdr),
        Fr.fromBufferReduce(taRuntime),
        Fr.fromBufferReduce(teeRuntime),
        POLICY_EPOCH,
    ]);
    const payload = buildAdmissionCertificatePayloadV1({
        deviceId,
        attestationKeyId: computeAttestationKeyId(attestationPublicKey),
        hardwareProfileId: HARDWARE_PROFILE_ID,
        firmwareProfileId,
        attestationProfileId: ATTESTATION_PROFILE_ID,
        verificationPolicyId: VERIFICATION_POLICY_ID,
        taSignedHeaderMeasurement: taShdr,
        taRuntimeMeasurement: taRuntime,
        teeRuntimeMeasurement: teeRuntime,
        oemRegistrationBlindCommitment: sha256Bytes(blind),
    });
    const authoritySignature = normalizeP256LowS(Buffer.from(sign('sha256', payload, {
        key: authorityPrivateKey,
        dsaEncoding: 'ieee-p1363',
    })));
    const certificate: DeviceAdmissionCertificate = {
        schema_version: 'mfg_admission_certificate/v1',
        payload_hex: payload.toString('hex'),
        authority_public_key_hex: authorityPublicKey.toString('hex'),
        authority_signature_hex: authoritySignature.toString('hex'),
    };
    const parsedCertificate = await parseAndValidateAdmissionCertificate(certificate);
    const relations = await deriveDeviceAdmissionRelations(parsedCertificate, blind);
    const cellCommitment = await poseidon2Hash([
        relations.registeredCellLeaf,
        Fr.fromString(material.cellSecretSalt),
    ]);
    const registrationContext = buildRegistrationAttestationContextV1({
        chainContext: params.chainContext,
        registryAddress: params.registryAddress,
        registeredCellLeaf: relations.registeredCellLeaf,
        registrationNullifier: relations.registrationNullifier,
        cellOperatorAddress: params.cellOperatorAddress,
        authorityKeyHash: parsedCertificate.authorityKeyHash,
        hardwareProfileId: HARDWARE_PROFILE_ID,
        firmwareProfileId,
        attestationProfileId: ATTESTATION_PROFILE_ID,
        verificationPolicyId: VERIFICATION_POLICY_ID,
    });
    const contextHash = registrationAttestationContextHash(registrationContext);
    const statement = buildCellCommitmentStatement({
        purpose: 'registration',
        chainContext: params.chainContext,
        registryAddress: params.registryAddress,
        registeredCellLeaf: relations.registeredCellLeaf,
        cellCommitment,
        commitmentEpoch: 1n,
        challenge: computeRegistrationCommitmentChallenge(contextHash),
        receiptPublicKeyHash: sha256Bytes(receiptPublicKey),
        policyContext: relations.admissionProfileCommitment,
    });
    const statementSignature = signCellCommitmentStatement(statement, receiptPrivateKey);
    const transcript = buildPlatformAttestationTranscript({
        purpose: 'registration',
        challenge: computeRegistrationPlatformChallenge(contextHash, sha256Bytes(statement)),
        deviceId,
        attestationKeyId: parsedCertificate.attestationKeyId,
        receiptPublicKey,
        taSignedHeaderMeasurement: taShdr,
        taRuntimeMeasurement: taRuntime,
        teeRuntimeMeasurement: teeRuntime,
    });
    const evidence = buildPlatformAttestationEvidence({
        transcript,
        attestationPublicKey,
        signature: signPlatformAttestationTranscript(transcript, attestationPrivateKey),
    });

    const circuitPath = params.circuitPath ?? 'circuit/target/device_reg.json';
    const circuit = JSON.parse(readFileSync(circuitPath, 'utf8'));
    const noir = new Noir(circuit);
    const witnessStart = performance.now();
    const { witness } = await noir.execute({
        certificate_payload: byteStrings(payload),
        oem_registration_blind: byteStrings(blind),
        authority_signature: byteStrings(authoritySignature),
        authority_pubkey_x: byteStrings(authorityPublicKey.subarray(0, 32)),
        authority_pubkey_y: byteStrings(authorityPublicKey.subarray(32)),
        commitment_statement: byteStrings(statement),
        commitment_statement_signature: byteStrings(statementSignature),
        platform_attestation_evidence: byteStrings(evidence),
        cell_operator_address: params.cellOperatorAddress.toString(),
    });
    const witnessTimeMs = performance.now() - witnessStart;
    const api = await createNativeBarretenberg({
        threads: params.threads ?? 1,
        backend: params.backend ?? BackendType.NativeUnixSocket,
    });
    try {
        const backend = new UltraHonkBackend(circuit.bytecode, api);
        const provingStart = performance.now();
        const proofData = await backend.generateProof(witness, { verifierTarget: 'noir-recursive' });
        const provingTimeMs = performance.now() - provingStart;
        const verifyStart = performance.now();
        if (!await backend.verifyProof(proofData, { verifierTarget: 'noir-recursive' })) {
            throw new Error('atomic registration fixture proof did not verify');
        }
        const verifyTimeMs = performance.now() - verifyStart;
        if (proofData.publicInputs.length !== 8) {
            throw new Error(`atomic registration fixture emitted ${proofData.publicInputs.length} fields`);
        }
        const recursive = await backend.generateRecursiveProofArtifacts(
            proofData.proof,
            proofData.publicInputs.length,
            { verifierTarget: 'noir-recursive' },
        );
        const proofAsFields = recursive.proofAsFields.length > 0
            ? recursive.proofAsFields
            : deflattenFields(proofData.proof).map(field => field.toString());
        return {
            certificate,
            material,
            nativeProving: {
                witnessTimeMs, provingTimeMs, verifyTimeMs,
                backend: provingBackendLabelFromType(params.backend ?? BackendType.NativeUnixSocket),
                threads: params.threads ?? 1,
                runtime: benchmarkRuntimeMetadata({ circuitPath }),
            },
            proof: {
                vkAsFields: recursive.vkAsFields,
                vkHash: recursive.vkHash,
                proofAsFields,
                publicInputs: proofData.publicInputs.map(value => value.toString()),
            },
            admissionAuthorityKeyHash: parsedCertificate.authorityKeyHash.toString(),
            hardwareProfileId: HARDWARE_PROFILE_ID.toString(),
            firmwareProfileId: firmwareProfileId.toString(),
            attestationProfileId: ATTESTATION_PROFILE_ID.toString(),
            verificationPolicyId: VERIFICATION_POLICY_ID.toString(),
            admissionProfileCommitment: relations.admissionProfileCommitment.toString(),
            registeredCellLeaf: relations.registeredCellLeaf.toString(),
            registrationNullifier: relations.registrationNullifier.toString(),
            cellCommitment: cellCommitment.toString(),
            commitmentEpoch: '1',
            chainContext: params.chainContext.toString(),
            registryAddress: params.registryAddress.toString(),
            cellOperatorAddress: params.cellOperatorAddress.toString(),
            statementHash: sha256Bytes(statement).toString('hex'),
        };
    } finally {
        await api.destroy();
    }
}

function rawPublicKey(privateKey: KeyObject): Buffer {
    const jwk = createPublicKey(privateKey).export({ format: 'jwk' });
    if (jwk.crv !== 'P-256' || jwk.x === undefined || jwk.y === undefined) {
        throw new Error('fixture key must be P-256');
    }
    return Buffer.concat([
        Buffer.from(jwk.x, 'base64url'),
        Buffer.from(jwk.y, 'base64url'),
    ]);
}

function exactHex(value: string, size: number, label: string): Buffer {
    if (!new RegExp(`^[0-9a-f]{${size * 2}}$`).test(value)) {
        throw new Error(`${label} must be ${size} bytes of lowercase hex`);
    }
    return Buffer.from(value, 'hex');
}

function byteStrings(value: Buffer): string[] {
    return Array.from(value, byte => byte.toString());
}

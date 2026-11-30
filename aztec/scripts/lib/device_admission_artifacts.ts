import { createHash, verify } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';

import { Fr } from '@aztec-labs/aztec.js/fields';

import {
    assertCanonicalLowSSignature,
    assertCanonicalP256PublicKey,
    parseAndVerifyPlatformAttestationEvidence,
    sha256Bytes,
} from './platform_attestation.js';

export const DEVICE_ADMISSION_CERTIFICATE_SCHEMA = 'mfg_admission_certificate/v1';
export const DEVICE_ADMISSION_WITNESS_SCHEMA = 'mfg_admission_private_witness/v1';
export const ADMISSION_CERTIFICATE_PAYLOAD_SIZE = 364;

export const HARDWARE_PROFILE_ID = Fr.fromString(
    '0x125be43d2d011be427a3f940bd2ea39c732c05fd6243e339d60ce885ee348883',
);
export const ATTESTATION_PROFILE_ID = Fr.fromString(
    '0x155dca40d52ef3500d7d4473932c65426fe1ae95e21364ead77cc2c5eee09e93',
);
export const VERIFICATION_POLICY_ID = Fr.fromString(
    '0x036e516605a674f940136c8c823b97e16ce6f666e8c68d56cb6181b9b40a3831',
);
export const POLICY_EPOCH = new Fr(1n);

const PAYLOAD_DOMAIN = Buffer.from('MFG_ADMISSION_CERTIFICATE_V1', 'ascii');
const CERTIFICATE_KEYS = [
    'schema_version',
    'payload_hex',
    'authority_public_key_hex',
    'authority_signature_hex',
] as const;
const WITNESS_KEYS = [
    'schema_version',
    'certificate_id',
    'device_id',
    'attestation_key_id',
    'oem_registration_blind',
    'oem_registration_blind_commitment',
    'enrollment_challenge',
    'enrollment_evidence_hash',
] as const;

export interface DeviceAdmissionCertificate {
    schema_version: typeof DEVICE_ADMISSION_CERTIFICATE_SCHEMA;
    payload_hex: string;
    authority_public_key_hex: string;
    authority_signature_hex: string;
}

export interface DeviceAdmissionWitness {
    schema_version: typeof DEVICE_ADMISSION_WITNESS_SCHEMA;
    certificate_id: string;
    device_id: string;
    attestation_key_id: string;
    oem_registration_blind: string;
    oem_registration_blind_commitment: string;
    enrollment_challenge: string;
    enrollment_evidence_hash: string;
}

export interface AdmissionCertificatePayloadFields {
    deviceId: Buffer;
    attestationKeyId: Buffer;
    hardwareProfileId: Fr;
    firmwareProfileId: Fr;
    attestationProfileId: Fr;
    verificationPolicyId: Fr;
    taSignedHeaderMeasurement: Buffer;
    taRuntimeMeasurement: Buffer;
    teeRuntimeMeasurement: Buffer;
    oemRegistrationBlindCommitment: Buffer;
}

export interface ParsedAdmissionCertificate extends AdmissionCertificatePayloadFields {
    payload: Buffer;
    authorityPublicKey: Buffer;
    authoritySignature: Buffer;
    certificateId: Buffer;
    authorityKeyHash: Fr;
}

export interface DeviceAdmissionValidationOptions {
    enrollmentEvidenceHex?: string;
    expectedAuthorityPublicKeyHex?: string;
    requireWitnessOwner?: boolean;
    witnessDirectoryPolicy?: 'actor-private' | 'root-traversable';
}

export interface ValidatedDeviceAdmissionArtifacts {
    certificate: DeviceAdmissionCertificate;
    witness: DeviceAdmissionWitness;
    parsedCertificate: ParsedAdmissionCertificate;
    certificateId: string;
}

export interface DerivedDeviceAdmissionRelations {
    registrationAuthorityId: Fr;
    admissionProfileCommitment: Fr;
    hardwareLeaf: Fr;
    registeredCellLeaf: Fr;
    registrationNullifier: Fr;
}

type FirmwareProfileHasher = (inputs: Fr[]) => Fr | Promise<Fr>;

async function poseidon2HashAsync(inputs: Fr[]): Promise<Fr> {
    const { poseidon2Hash } = await import('./vk_whitelist_tree.js');
    return poseidon2Hash(inputs);
}

export function buildAdmissionCertificatePayloadV1(
    fields: AdmissionCertificatePayloadFields,
): Buffer {
    const payload = Buffer.alloc(ADMISSION_CERTIFICATE_PAYLOAD_SIZE, 0);
    PAYLOAD_DOMAIN.copy(payload, 0);
    payload.writeUInt16BE(1, 28);
    payload.writeUInt16BE(1, 30);
    payload.writeUInt32BE(ADMISSION_CERTIFICATE_PAYLOAD_SIZE, 32);
    payload.writeUInt16BE(2, 36);
    payload.writeUInt16BE(2, 38);
    bytes(fields.deviceId, 32, 'device ID').copy(payload, 44);
    bytes(fields.attestationKeyId, 32, 'attestation key ID').copy(payload, 76);
    field32(fields.hardwareProfileId).copy(payload, 108);
    field32(fields.firmwareProfileId).copy(payload, 140);
    field32(fields.attestationProfileId).copy(payload, 172);
    field32(fields.verificationPolicyId).copy(payload, 204);
    bytes(fields.taSignedHeaderMeasurement, 32, 'TA signed-header measurement')
        .copy(payload, 236);
    bytes(fields.taRuntimeMeasurement, 32, 'TA runtime measurement').copy(payload, 268);
    bytes(fields.teeRuntimeMeasurement, 32, 'TEE runtime measurement').copy(payload, 300);
    bytes(fields.oemRegistrationBlindCommitment, 32, 'registration blind commitment')
        .copy(payload, 332);
    return payload;
}

export function parseAdmissionCertificatePayloadV1(payloadInput: Buffer):
AdmissionCertificatePayloadFields & { payload: Buffer } {
    const payload = Buffer.from(payloadInput);
    if (payload.length !== ADMISSION_CERTIFICATE_PAYLOAD_SIZE) {
        throw new Error(`admission certificate payload must be ${ADMISSION_CERTIFICATE_PAYLOAD_SIZE} bytes`);
    }
    if (!payload.subarray(0, 28).equals(PAYLOAD_DOMAIN)) {
        throw new Error('admission certificate domain mismatch');
    }
    if (payload.readUInt16BE(28) !== 1 || payload.readUInt16BE(30) !== 1) {
        throw new Error('admission certificate schema/version mismatch');
    }
    if (payload.readUInt32BE(32) !== ADMISSION_CERTIFICATE_PAYLOAD_SIZE) {
        throw new Error('admission certificate payload length mismatch');
    }
    if (payload.readUInt16BE(36) !== 2 || payload.readUInt16BE(38) !== 2) {
        throw new Error('admission certificate algorithm mismatch');
    }
    if (!payload.subarray(40, 44).equals(Buffer.alloc(4))) {
        throw new Error('admission certificate reserved bytes must be zero');
    }
    return {
        deviceId: Buffer.from(payload.subarray(44, 76)),
        attestationKeyId: Buffer.from(payload.subarray(76, 108)),
        hardwareProfileId: parseCanonicalField(payload.subarray(108, 140), 'hardware profile ID'),
        firmwareProfileId: parseCanonicalField(payload.subarray(140, 172), 'firmware profile ID'),
        attestationProfileId: parseCanonicalField(payload.subarray(172, 204), 'attestation profile ID'),
        verificationPolicyId: parseCanonicalField(payload.subarray(204, 236), 'verification policy ID'),
        taSignedHeaderMeasurement: Buffer.from(payload.subarray(236, 268)),
        taRuntimeMeasurement: Buffer.from(payload.subarray(268, 300)),
        teeRuntimeMeasurement: Buffer.from(payload.subarray(300, 332)),
        oemRegistrationBlindCommitment: Buffer.from(payload.subarray(332, 364)),
        payload,
    };
}

/* Retained function name, now bound only to the incompatible 364-byte payload. */
export function buildDeviceAdmissionCertificatePayload(
    certificate: DeviceAdmissionCertificate,
): Buffer {
    const shaped = validateDeviceAdmissionCertificateShape(certificate);
    const payload = Buffer.from(shaped.payload_hex, 'hex');
    parseAdmissionCertificatePayloadV1(payload);
    return payload;
}

export function computeAdmissionCertificateId(
    payload: Buffer,
    authorityPublicKey: Buffer,
    authoritySignature: Buffer,
): Buffer {
    parseAdmissionCertificatePayloadV1(payload);
    assertCanonicalP256PublicKey(authorityPublicKey, 'admission authority public key');
    assertCanonicalLowSSignature(authoritySignature, 'admission authority signature');
    return sha256Bytes(Buffer.concat([payload, authorityPublicKey, authoritySignature]));
}

export function validateDeviceAdmissionCertificateShape(
    value: unknown,
): DeviceAdmissionCertificate {
    const object = exactFlatJsonObject(value, CERTIFICATE_KEYS, 'public admission certificate');
    if (object.schema_version !== DEVICE_ADMISSION_CERTIFICATE_SCHEMA) {
        throw new Error(`public admission certificate schema must be ${DEVICE_ADMISSION_CERTIFICATE_SCHEMA}`);
    }
    return {
        schema_version: DEVICE_ADMISSION_CERTIFICATE_SCHEMA,
        payload_hex: lowerHex(object.payload_hex, ADMISSION_CERTIFICATE_PAYLOAD_SIZE, 'payload_hex'),
        authority_public_key_hex: lowerHex(object.authority_public_key_hex, 64, 'authority_public_key_hex'),
        authority_signature_hex: lowerHex(object.authority_signature_hex, 64, 'authority_signature_hex'),
    };
}

export function validateDeviceAdmissionWitnessShape(value: unknown): DeviceAdmissionWitness {
    const object = exactFlatJsonObject(value, WITNESS_KEYS, 'private admission witness');
    if (object.schema_version !== DEVICE_ADMISSION_WITNESS_SCHEMA) {
        throw new Error(`private admission witness schema must be ${DEVICE_ADMISSION_WITNESS_SCHEMA}`);
    }
    return {
        schema_version: DEVICE_ADMISSION_WITNESS_SCHEMA,
        certificate_id: lowerHex(object.certificate_id, 32, 'certificate_id'),
        device_id: lowerHex(object.device_id, 32, 'device_id'),
        attestation_key_id: lowerHex(object.attestation_key_id, 32, 'attestation_key_id'),
        oem_registration_blind: lowerHex(object.oem_registration_blind, 32, 'oem_registration_blind'),
        oem_registration_blind_commitment: lowerHex(
            object.oem_registration_blind_commitment,
            32,
            'oem_registration_blind_commitment',
        ),
        enrollment_challenge: lowerHex(object.enrollment_challenge, 32, 'enrollment_challenge'),
        enrollment_evidence_hash: lowerHex(
            object.enrollment_evidence_hash,
            32,
            'enrollment_evidence_hash',
        ),
    };
}

export async function parseAndValidateAdmissionCertificate(
    certificate: DeviceAdmissionCertificate,
    expectedAuthorityPublicKeyHex?: string,
): Promise<ParsedAdmissionCertificate> {
    return parseAndValidateAdmissionCertificateWithHasher(
        certificate,
        expectedAuthorityPublicKeyHex,
        poseidon2HashAsync,
    );
}

async function parseAndValidateAdmissionCertificateWithHasher(
    certificate: DeviceAdmissionCertificate,
    expectedAuthorityPublicKeyHex: string | undefined,
    firmwareProfileHasher: FirmwareProfileHasher,
): Promise<ParsedAdmissionCertificate> {
    const payload = buildDeviceAdmissionCertificatePayload(certificate);
    const fields = parseAdmissionCertificatePayloadV1(payload);
    const authorityPublicKey = Buffer.from(certificate.authority_public_key_hex, 'hex');
    const authoritySignature = Buffer.from(certificate.authority_signature_hex, 'hex');
    const authorityKey = assertCanonicalP256PublicKey(
        authorityPublicKey,
        'admission authority public key',
    );
    assertCanonicalLowSSignature(authoritySignature, 'admission authority signature');
    if (expectedAuthorityPublicKeyHex !== undefined &&
        certificate.authority_public_key_hex !== lowerHex(
            expectedAuthorityPublicKeyHex,
            64,
            'expected authority public key',
        )) {
        throw new Error('admission authority public key does not match the Registry pin');
    }
    if (!verify('sha256', payload, {
        key: authorityKey,
        dsaEncoding: 'ieee-p1363',
    }, authoritySignature)) {
        throw new Error('admission authority signature verification failed');
    }
    if (!fields.hardwareProfileId.equals(HARDWARE_PROFILE_ID) ||
        !fields.attestationProfileId.equals(ATTESTATION_PROFILE_ID) ||
        !fields.verificationPolicyId.equals(VERIFICATION_POLICY_ID)) {
        throw new Error('admission certificate profile pin mismatch');
    }
    const firmwareProfileId = await firmwareProfileHasher([
        Fr.fromBufferReduce(fields.taSignedHeaderMeasurement),
        Fr.fromBufferReduce(fields.taRuntimeMeasurement),
        Fr.fromBufferReduce(fields.teeRuntimeMeasurement),
        POLICY_EPOCH,
    ]);
    if (!fields.firmwareProfileId.equals(firmwareProfileId)) {
        throw new Error('admission certificate firmware profile mismatch');
    }
    return {
        ...fields,
        authorityPublicKey,
        authoritySignature,
        certificateId: computeAdmissionCertificateId(
            payload,
            authorityPublicKey,
            authoritySignature,
        ),
        authorityKeyHash: Fr.fromBufferReduce(sha256Bytes(authorityPublicKey)),
    };
}

export async function loadAndValidateDeviceAdmissionCertificate(
    certificatePath: string,
    expectedAuthorityPublicKeyHex?: string,
): Promise<{
    certificate: DeviceAdmissionCertificate;
    parsedCertificate: ParsedAdmissionCertificate;
    certificateId: string;
}> {
    return loadAndValidateDeviceAdmissionCertificateWithHasher(
        certificatePath,
        expectedAuthorityPublicKeyHex,
        poseidon2HashAsync,
    );
}

async function loadAndValidateDeviceAdmissionCertificateWithHasher(
    certificatePath: string,
    expectedAuthorityPublicKeyHex: string | undefined,
    firmwareProfileHasher: FirmwareProfileHasher,
): Promise<{
    certificate: DeviceAdmissionCertificate;
    parsedCertificate: ParsedAdmissionCertificate;
    certificateId: string;
}> {
    assertRegularFile(certificatePath, 'public admission certificate');
    const encoded = readFileSync(certificatePath);
    const certificate = validateDeviceAdmissionCertificateShape(
        parseJsonObjectRejectDuplicates(encoded, certificatePath),
    );
    const parsedCertificate = await parseAndValidateAdmissionCertificateWithHasher(
        certificate,
        expectedAuthorityPublicKeyHex,
        firmwareProfileHasher,
    );
    return {
        certificate,
        parsedCertificate,
        certificateId: parsedCertificate.certificateId.toString('hex'),
    };
}

export async function loadAndValidateDeviceAdmissionArtifacts(
    certificatePath: string,
    witnessPath: string,
    options: DeviceAdmissionValidationOptions = {},
): Promise<ValidatedDeviceAdmissionArtifacts> {
    return loadAndValidateDeviceAdmissionArtifactsWithHasher(
        certificatePath,
        witnessPath,
        options,
        poseidon2HashAsync,
    );
}

/**
 * Validate admission artifacts with the checked native Poseidon backend.
 * Native hashing needs no CRS and remains available in the network-disabled D3 ceremony.
 */
export async function loadAndValidateDeviceAdmissionArtifactsOffline(
    certificatePath: string,
    witnessPath: string,
    options: DeviceAdmissionValidationOptions = {},
): Promise<ValidatedDeviceAdmissionArtifacts> {
    return loadAndValidateDeviceAdmissionArtifactsWithHasher(
        certificatePath,
        witnessPath,
        options,
        poseidon2HashAsync,
    );
}

async function loadAndValidateDeviceAdmissionArtifactsWithHasher(
    certificatePath: string,
    witnessPath: string,
    options: DeviceAdmissionValidationOptions,
    firmwareProfileHasher: FirmwareProfileHasher,
): Promise<ValidatedDeviceAdmissionArtifacts> {
    const loaded = await loadAndValidateDeviceAdmissionCertificateWithHasher(
        certificatePath,
        options.expectedAuthorityPublicKeyHex,
        firmwareProfileHasher,
    );
    assertPrivateWitnessFile(
        witnessPath,
        options.requireWitnessOwner ?? true,
        options.witnessDirectoryPolicy ?? 'actor-private',
    );
    const witness = validateDeviceAdmissionWitnessShape(
        parseJsonObjectRejectDuplicates(readFileSync(witnessPath), witnessPath),
    );
    const parsed = loaded.parsedCertificate;
    const blind = Buffer.from(witness.oem_registration_blind, 'hex');
    const blindCommitment = sha256Bytes(blind);
    for (const [label, actual, expected] of [
        ['certificate ID', witness.certificate_id, loaded.certificateId],
        ['device ID', witness.device_id, parsed.deviceId.toString('hex')],
        ['attestation key ID', witness.attestation_key_id, parsed.attestationKeyId.toString('hex')],
        ['blind commitment', witness.oem_registration_blind_commitment, blindCommitment.toString('hex')],
        ['certificate blind commitment', witness.oem_registration_blind_commitment,
            parsed.oemRegistrationBlindCommitment.toString('hex')],
    ] as const) {
        if (actual !== expected) throw new Error(`private admission witness ${label} mismatch`);
    }
    if (options.enrollmentEvidenceHex !== undefined) {
        const evidence = Buffer.from(
            lowerHex(options.enrollmentEvidenceHex, 442, 'enrollment evidence'),
            'hex',
        );
        if (sha256Bytes(evidence).toString('hex') !== witness.enrollment_evidence_hash) {
            throw new Error('private admission witness enrollment evidence hash mismatch');
        }
        parseAndVerifyPlatformAttestationEvidence(evidence, {
            purpose: 'enrollment',
            challenge: Buffer.from(witness.enrollment_challenge, 'hex'),
            deviceId: parsed.deviceId,
            attestationKeyId: parsed.attestationKeyId,
            taSignedHeaderMeasurement: parsed.taSignedHeaderMeasurement,
            taRuntimeMeasurement: parsed.taRuntimeMeasurement,
            teeRuntimeMeasurement: parsed.teeRuntimeMeasurement,
        });
    }
    return {
        certificate: loaded.certificate,
        witness,
        parsedCertificate: parsed,
        certificateId: loaded.certificateId,
    };
}

export async function deriveDeviceAdmissionRelations(
    certificate: ParsedAdmissionCertificate,
    oemRegistrationBlind: Buffer,
): Promise<DerivedDeviceAdmissionRelations> {
    bytes(oemRegistrationBlind, 32, 'OEM registration blind');
    if (!sha256Bytes(oemRegistrationBlind)
        .equals(certificate.oemRegistrationBlindCommitment)) {
        throw new Error('OEM registration blind does not match the certificate');
    }
    const registrationAuthorityId = Fr.fromBufferReduce(sha256Bytes(Buffer.concat([
        Buffer.from('MFG_REGISTRATION_AUTHORITY_V1', 'ascii'),
        field32(certificate.authorityKeyHash),
    ])));
    const admissionProfileCommitment = await poseidon2HashAsync([
        certificate.hardwareProfileId,
        certificate.firmwareProfileId,
        certificate.attestationProfileId,
        certificate.verificationPolicyId,
    ]);
    const hardwareLeaf = await poseidon2HashAsync([
        Fr.fromBufferReduce(certificate.deviceId),
        Fr.fromBufferReduce(certificate.attestationKeyId),
        certificate.authorityKeyHash,
        registrationAuthorityId,
        certificate.hardwareProfileId,
    ]);
    const registeredCellLeaf = await poseidon2HashAsync([
        hardwareLeaf,
        certificate.firmwareProfileId,
        certificate.attestationProfileId,
        certificate.verificationPolicyId,
    ]);
    const registrationNullifier = await poseidon2HashAsync([
        registeredCellLeaf,
        Fr.fromBufferReduce(oemRegistrationBlind),
    ]);
    if (registrationNullifier.isZero()) {
        throw new Error('registration nullifier must be nonzero');
    }
    return {
        registrationAuthorityId,
        admissionProfileCommitment,
        hardwareLeaf,
        registeredCellLeaf,
        registrationNullifier,
    };
}

function parseCanonicalField(value: Buffer, label: string): Fr {
    const field = Fr.fromBufferReduce(value);
    if (!field.toBuffer().equals(value)) {
        throw new Error(`${label} is not a canonical BN254 field`);
    }
    return field;
}

function field32(value: Fr): Buffer {
    const encoded = value.toBuffer();
    if (encoded.length !== 32) throw new Error('field encoding must be 32 bytes');
    return encoded;
}

function bytes(value: Buffer, size: number, label: string): Buffer {
    if (value.length !== size) throw new Error(`${label} must be ${size} bytes`);
    return value;
}

function lowerHex(value: unknown, size: number, label: string): string {
    if (typeof value !== 'string' ||
        !new RegExp(`^[0-9a-f]{${size * 2}}$`).test(value)) {
        throw new Error(`${label} must be ${size} bytes of lowercase hex`);
    }
    return value;
}

function exactFlatJsonObject<const Keys extends readonly string[]>(
    value: unknown,
    allowedKeys: Keys,
    label: string,
): Record<Keys[number], unknown> {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
        throw new Error(`${label} must be a JSON object`);
    }
    const object = value as Record<string, unknown>;
    const actual = Object.keys(object).sort();
    const expected = [...allowedKeys].sort();
    if (actual.length !== expected.length ||
        actual.some((key, index) => key !== expected[index])) {
        throw new Error(`${label} must contain only the schema allowlist`);
    }
    if (Object.values(object).some(entry => typeof entry !== 'string')) {
        throw new Error(`${label} values must all be strings`);
    }
    return object as Record<Keys[number], unknown>;
}

function parseJsonObjectRejectDuplicates(encoded: Buffer, path: string): unknown {
    const text = encoded.toString('utf8');
    const keys = topLevelJsonKeys(text);
    if (new Set(keys).size !== keys.length) {
        throw new Error(`${path} contains a duplicate JSON key`);
    }
    try {
        return JSON.parse(text);
    } catch (error) {
        throw new Error(`${path} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
    }
}

function topLevelJsonKeys(text: string): string[] {
    const keys: string[] = [];
    let depth = 0;
    let inString = false;
    let escaped = false;
    let token = '';
    let tokenAtDepth = 0;
    for (let i = 0; i < text.length; i++) {
        const char = text[i];
        if (inString) {
            if (escaped) {
                token += char;
                escaped = false;
            } else if (char === '\\') {
                token += char;
                escaped = true;
            } else if (char === '"') {
                inString = false;
                let cursor = i + 1;
                while (/\s/.test(text[cursor] ?? '')) cursor++;
                if (tokenAtDepth === 1 && text[cursor] === ':') {
                    keys.push(JSON.parse(`"${token}"`));
                }
            } else {
                token += char;
            }
            continue;
        }
        if (char === '"') {
            inString = true;
            token = '';
            tokenAtDepth = depth;
        } else if (char === '{' || char === '[') {
            depth++;
        } else if (char === '}' || char === ']') {
            depth--;
        }
    }
    return keys;
}

function assertRegularFile(path: string, label: string): void {
    const stat = lstatSync(path);
    if (!stat.isFile() || stat.isSymbolicLink()) {
        throw new Error(`${label} must be a regular non-symlink file`);
    }
}

function assertPrivateWitnessFile(
    path: string,
    requireOwner: boolean,
    directoryPolicy: 'actor-private' | 'root-traversable',
): void {
    assertRegularFile(path, 'private admission witness');
    const stat = lstatSync(path);
    const directory = lstatSync(dirname(path));
    if ((stat.mode & 0o777) !== 0o600) {
        throw new Error('private admission witness mode must be 0600');
    }
    const expectedDirectoryMode = directoryPolicy === 'root-traversable' ? 0o711 : 0o700;
    if (!directory.isDirectory() || directory.isSymbolicLink() ||
        (directory.mode & 0o777) !== expectedDirectoryMode) {
        throw new Error(
            `private admission witness directory must be a non-symlink ${
                expectedDirectoryMode.toString(8)
            } directory`,
        );
    }
    if (requireOwner && typeof process.geteuid === 'function') {
        if (stat.uid !== process.geteuid()) {
            throw new Error('private admission witness must be owned by the enrollment actor');
        }
        if (directoryPolicy === 'root-traversable') {
            if (directory.uid !== 0 || directory.gid !== 0) {
                throw new Error('private admission witness directory must be owned by root:root');
            }
        } else if (directory.uid !== process.geteuid()) {
            throw new Error('private admission witness directory must be owned by the enrollment actor');
        }
    }
}

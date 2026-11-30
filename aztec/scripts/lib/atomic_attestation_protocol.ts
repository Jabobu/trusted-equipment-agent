import { Fr } from '@aztec-labs/aztec.js/fields';
import { randomBytes, sign, verify, type KeyObject } from 'node:crypto';

import {
    assertCanonicalLowSSignature,
    assertCanonicalP256PublicKey,
    sha256Bytes,
} from './platform_attestation.js';
import { canonicalFieldFromBuffer, field32 } from './cell_commitment_statement.js';

export const REGISTRATION_CONTEXT_DOMAIN = Buffer.from(
    'MFG_REGISTRATION_CONTEXT_V1',
    'ascii',
);
export const REGISTRATION_CONTEXT_VERSION = 1;
export const REGISTRATION_CONTEXT_SIZE = 356;

export const OPENING_REQUEST_DOMAIN = Buffer.from('MFG_OPENING_REQUEST_V1', 'ascii');
export const OPENING_REQUEST_VERSION = 1;
export const OPENING_REQUEST_SIZE = 256;

export const OPENING_AUTHORIZATION_DOMAIN = Buffer.from(
    'MFG_OPENING_AUTHORIZATION_V1',
    'ascii',
);
export const OPENING_AUTHORIZATION_VERSION = 1;
export const OPENING_AUTHORIZATION_SIZE = 356;
export const OPENING_AUTHORIZATION_SIGNATURE_SIZE = 64;

const BN254_MODULUS = BigInt(
    '0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001',
);

export interface RegistrationAttestationContextV1 {
    chainContext: Fr;
    registryAddress: Fr;
    registeredCellLeaf: Fr;
    registrationNullifier: Fr;
    cellOperatorAddress: Fr;
    authorityKeyHash: Fr;
    hardwareProfileId: Fr;
    firmwareProfileId: Fr;
    attestationProfileId: Fr;
    verificationPolicyId: Fr;
}

export interface OpeningRequestV1 {
    dealId: Fr;
    chainContext: Fr;
    registryAddress: Fr;
    registryRoot: Fr;
    registeredCellLeaf: Fr;
    clientAuthorizationPublicKey: Buffer;
}

export interface OpeningAuthorizationV1 {
    dealId: Fr;
    registryRoot: Fr;
    admissionProfileCommitment: Fr;
    deviceBindingCommitment: Fr;
    cellCommitment: Fr;
    availabilityEpochSnapshot: Fr;
    sessionReceiptKeyHash: Buffer;
    openingRequestHash: Buffer;
    openingStatementHash: Buffer;
    platformEvidenceHash: Buffer;
}

export function buildRegistrationAttestationContextV1(
    fields: RegistrationAttestationContextV1,
): Buffer {
    const out = Buffer.alloc(REGISTRATION_CONTEXT_SIZE, 0);
    REGISTRATION_CONTEXT_DOMAIN.copy(out, 0);
    out.writeUInt16BE(REGISTRATION_CONTEXT_VERSION, 27);
    out.writeUInt32BE(REGISTRATION_CONTEXT_SIZE, 29);
    const values = [
        fields.chainContext,
        fields.registryAddress,
        fields.registeredCellLeaf,
        fields.registrationNullifier,
        fields.cellOperatorAddress,
        fields.authorityKeyHash,
        fields.hardwareProfileId,
        fields.firmwareProfileId,
        fields.attestationProfileId,
        fields.verificationPolicyId,
    ];
    for (let index = 0; index < values.length; index++) {
        field32(values[index]).copy(out, 36 + index * 32);
    }
    return out;
}

export function parseRegistrationAttestationContextV1(
    input: Buffer,
): RegistrationAttestationContextV1 {
    const bytes = exactObject(
        input,
        REGISTRATION_CONTEXT_SIZE,
        REGISTRATION_CONTEXT_DOMAIN,
        27,
        REGISTRATION_CONTEXT_VERSION,
        29,
        33,
        3,
        'registration context',
    );
    const names = [
        'chain_context',
        'registry_address',
        'registered_cell_leaf',
        'registration_nullifier',
        'cell_operator_address',
        'authority_key_hash',
        'hardware_profile_id',
        'firmware_profile_id',
        'attestation_profile_id',
        'verification_policy_id',
    ];
    const fields = names.map((name, index) => canonicalFieldFromBuffer(
        bytes.subarray(36 + index * 32, 68 + index * 32),
        name,
    ));
    return {
        chainContext: fields[0],
        registryAddress: fields[1],
        registeredCellLeaf: fields[2],
        registrationNullifier: fields[3],
        cellOperatorAddress: fields[4],
        authorityKeyHash: fields[5],
        hardwareProfileId: fields[6],
        firmwareProfileId: fields[7],
        attestationProfileId: fields[8],
        verificationPolicyId: fields[9],
    };
}

export function registrationAttestationContextHash(
    fieldsOrBytes: RegistrationAttestationContextV1 | Buffer,
): Buffer {
    const bytes = Buffer.isBuffer(fieldsOrBytes)
        ? Buffer.from(fieldsOrBytes)
        : buildRegistrationAttestationContextV1(fieldsOrBytes);
    parseRegistrationAttestationContextV1(bytes);
    return sha256Bytes(bytes);
}

export function buildOpeningRequestV1(fields: OpeningRequestV1): Buffer {
    if (fields.dealId.isZero()) throw new Error('OpeningRequestV1 deal ID must be nonzero');
    assertCanonicalP256PublicKey(
        fields.clientAuthorizationPublicKey,
        'OpeningRequestV1 client authorization public key',
    );
    const out = Buffer.alloc(OPENING_REQUEST_SIZE, 0);
    OPENING_REQUEST_DOMAIN.copy(out, 0);
    out.writeUInt16BE(OPENING_REQUEST_VERSION, 22);
    out.writeUInt32BE(OPENING_REQUEST_SIZE, 24);
    const values = [
        fields.dealId,
        fields.chainContext,
        fields.registryAddress,
        fields.registryRoot,
        fields.registeredCellLeaf,
    ];
    for (let index = 0; index < values.length; index++) {
        field32(values[index]).copy(out, 32 + index * 32);
    }
    fields.clientAuthorizationPublicKey.copy(out, 192);
    return out;
}

export function parseOpeningRequestV1(input: Buffer): OpeningRequestV1 {
    const bytes = exactObject(
        input,
        OPENING_REQUEST_SIZE,
        OPENING_REQUEST_DOMAIN,
        22,
        OPENING_REQUEST_VERSION,
        24,
        28,
        4,
        'OpeningRequestV1',
    );
    const names = [
        'deal_id',
        'chain_context',
        'registry_address',
        'registry_root',
        'registered_cell_leaf',
    ];
    const fields = names.map((name, index) => canonicalFieldFromBuffer(
        bytes.subarray(32 + index * 32, 64 + index * 32),
        name,
    ));
    if (fields[0].isZero()) throw new Error('OpeningRequestV1 deal ID must be nonzero');
    const clientAuthorizationPublicKey = Buffer.from(bytes.subarray(192, 256));
    assertCanonicalP256PublicKey(
        clientAuthorizationPublicKey,
        'OpeningRequestV1 client authorization public key',
    );
    return {
        dealId: fields[0],
        chainContext: fields[1],
        registryAddress: fields[2],
        registryRoot: fields[3],
        registeredCellLeaf: fields[4],
        clientAuthorizationPublicKey,
    };
}

export function openingRequestHash(fieldsOrBytes: OpeningRequestV1 | Buffer): Buffer {
    const bytes = Buffer.isBuffer(fieldsOrBytes)
        ? Buffer.from(fieldsOrBytes)
        : buildOpeningRequestV1(fieldsOrBytes);
    parseOpeningRequestV1(bytes);
    return sha256Bytes(bytes);
}

export function sampleNonzeroDealId(): Fr {
    while (true) {
        const bytes = randomBytes(32);
        const value = BigInt(`0x${bytes.toString('hex')}`);
        if (value > 0n && value < BN254_MODULUS) return new Fr(value);
    }
}

export function buildOpeningAuthorizationV1(fields: OpeningAuthorizationV1): Buffer {
    if (fields.dealId.isZero()) {
        throw new Error('OpeningAuthorizationV1 deal ID must be nonzero');
    }
    const out = Buffer.alloc(OPENING_AUTHORIZATION_SIZE, 0);
    OPENING_AUTHORIZATION_DOMAIN.copy(out, 0);
    out.writeUInt16BE(OPENING_AUTHORIZATION_VERSION, 28);
    out.writeUInt32BE(OPENING_AUTHORIZATION_SIZE, 30);
    const fieldValues = [
        fields.dealId,
        fields.registryRoot,
        fields.admissionProfileCommitment,
        fields.deviceBindingCommitment,
        fields.cellCommitment,
        fields.availabilityEpochSnapshot,
    ];
    for (let index = 0; index < fieldValues.length; index++) {
        field32(fieldValues[index]).copy(out, 36 + index * 32);
    }
    const hashes = [
        fields.sessionReceiptKeyHash,
        fields.openingRequestHash,
        fields.openingStatementHash,
        fields.platformEvidenceHash,
    ];
    const hashNames = [
        'session receipt-key hash',
        'opening request hash',
        'opening statement hash',
        'platform evidence hash',
    ];
    for (let index = 0; index < hashes.length; index++) {
        requireBytes(hashes[index], 32, hashNames[index]).copy(out, 228 + index * 32);
    }
    return out;
}

export function parseOpeningAuthorizationV1(input: Buffer): OpeningAuthorizationV1 {
    const bytes = exactObject(
        input,
        OPENING_AUTHORIZATION_SIZE,
        OPENING_AUTHORIZATION_DOMAIN,
        28,
        OPENING_AUTHORIZATION_VERSION,
        30,
        34,
        2,
        'OpeningAuthorizationV1',
    );
    const names = [
        'deal_id',
        'registry_root',
        'admission_profile_commitment',
        'device_binding_commitment',
        'cell_commitment',
        'availability_epoch_snapshot',
    ];
    const fields = names.map((name, index) => canonicalFieldFromBuffer(
        bytes.subarray(36 + index * 32, 68 + index * 32),
        name,
    ));
    if (fields[0].isZero()) {
        throw new Error('OpeningAuthorizationV1 deal ID must be nonzero');
    }
    return {
        dealId: fields[0],
        registryRoot: fields[1],
        admissionProfileCommitment: fields[2],
        deviceBindingCommitment: fields[3],
        cellCommitment: fields[4],
        availabilityEpochSnapshot: fields[5],
        sessionReceiptKeyHash: Buffer.from(bytes.subarray(228, 260)),
        openingRequestHash: Buffer.from(bytes.subarray(260, 292)),
        openingStatementHash: Buffer.from(bytes.subarray(292, 324)),
        platformEvidenceHash: Buffer.from(bytes.subarray(324, 356)),
    };
}

export function signOpeningAuthorizationV1(
    authorization: Buffer,
    privateKey: KeyObject,
): Buffer {
    parseOpeningAuthorizationV1(authorization);
    const signature = Buffer.from(sign('sha256', authorization, {
        key: privateKey,
        dsaEncoding: 'ieee-p1363',
    }));
    return normalizeLowS(signature);
}

export function verifyOpeningAuthorizationV1(
    authorization: Buffer,
    signature: Buffer,
    request: Buffer,
): void {
    const fields = parseOpeningAuthorizationV1(authorization);
    const parsedRequest = parseOpeningRequestV1(request);
    if (!fields.dealId.equals(parsedRequest.dealId)) {
        throw new Error('OpeningAuthorizationV1 deal ID does not match request');
    }
    if (!fields.registryRoot.equals(parsedRequest.registryRoot)) {
        throw new Error('OpeningAuthorizationV1 Registry root does not match request');
    }
    if (!fields.openingRequestHash.equals(openingRequestHash(request))) {
        throw new Error('OpeningAuthorizationV1 request hash mismatch');
    }
    assertCanonicalLowSSignature(signature, 'OpeningAuthorizationV1 signature');
    const key = assertCanonicalP256PublicKey(
        parsedRequest.clientAuthorizationPublicKey,
        'OpeningRequestV1 client authorization public key',
    );
    if (!verify('sha256', authorization, { key, dsaEncoding: 'ieee-p1363' }, signature)) {
        throw new Error('OpeningAuthorizationV1 signature verification failed');
    }
}

export function openingAuthorizationDigest(authorization: Buffer): Buffer {
    parseOpeningAuthorizationV1(authorization);
    return sha256Bytes(authorization);
}

export function openingAuthorizationCommitment(signature: Buffer): Fr {
    assertCanonicalLowSSignature(signature, 'OpeningAuthorizationV1 signature');
    return Fr.fromBufferReduce(sha256Bytes(signature));
}

function exactObject(
    input: Buffer,
    size: number,
    domain: Buffer,
    versionOffset: number,
    version: number,
    lengthOffset: number,
    reservedOffset: number,
    reservedLength: number,
    name: string,
): Buffer {
    const bytes = Buffer.from(input);
    if (bytes.length !== size) throw new Error(`${name} must be ${size} bytes`);
    if (!bytes.subarray(0, domain.length).equals(domain)) {
        throw new Error(`${name} domain mismatch`);
    }
    if (bytes.readUInt16BE(versionOffset) !== version) {
        throw new Error(`${name} version mismatch`);
    }
    if (bytes.readUInt32BE(lengthOffset) !== size) {
        throw new Error(`${name} total length mismatch`);
    }
    for (let index = 0; index < reservedLength; index++) {
        if (bytes[reservedOffset + index] !== 0) {
            throw new Error(`${name} reserved bytes must be zero`);
        }
    }
    return bytes;
}

function normalizeLowS(signature: Buffer): Buffer {
    requireBytes(signature, 64, 'P-256 signature');
    const order = BigInt(
        '0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
    );
    const halfOrder = order >> 1n;
    const out = Buffer.from(signature);
    const s = BigInt(`0x${out.subarray(32).toString('hex')}`);
    const lowS = s > halfOrder ? order - s : s;
    Buffer.from(lowS.toString(16).padStart(64, '0'), 'hex').copy(out, 32);
    assertCanonicalLowSSignature(out, 'P-256 signature');
    return out;
}

function requireBytes(value: Buffer, length: number, name: string): Buffer {
    if (value.length !== length) throw new Error(`${name} must be ${length} bytes`);
    return value;
}

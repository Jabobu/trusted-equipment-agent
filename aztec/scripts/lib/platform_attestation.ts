import {
    createHash,
    createPublicKey,
    sign,
    verify,
    type KeyObject,
} from 'node:crypto';

export const PLATFORM_ATTESTATION_DOMAIN = Buffer.from(
    'MFG_PLATFORM_ATTESTATION_V1',
    'ascii',
);
export const PLATFORM_ATTESTATION_VERSION = 1;
export const PLATFORM_ATTESTATION_TRANSCRIPT_SIZE = 308;
export const PLATFORM_ATTESTATION_EVIDENCE_SIZE = 442;
export const PLATFORM_ATTESTATION_ALGORITHM_P256_SHA256 = 0x0002;
export const PLATFORM_ATTESTATION_PUBLIC_KEY_SIZE = 64;
export const PLATFORM_ATTESTATION_SIGNATURE_SIZE = 64;

export const PLATFORM_PURPOSE_ENROLLMENT = 0x01;
export const PLATFORM_PURPOSE_REGISTRATION = 0x02;
export const PLATFORM_PURPOSE_OPENING = 0x03;

export const LEASE_EXECUTION_TA_UUID_BYTES = Buffer.from(
    '877663a7e7d84e3d82f90c1b078f3075',
    'hex',
);

const ATTESTATION_KEY_DOMAIN = Buffer.from('MFG_ATTESTATION_KEY_V1', 'ascii');
const REGISTRATION_ATTESTATION_DOMAIN = Buffer.from(
    'MFG_REGISTRATION_ATTESTATION_V1',
    'ascii',
);
const OPENING_ATTESTATION_DOMAIN = Buffer.from(
    'MFG_OPENING_ATTESTATION_V1',
    'ascii',
);

const P256_PRIME = BigInt(
    '0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
);
const P256_ORDER = BigInt(
    '0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
);
const P256_HALF_ORDER = P256_ORDER >> 1n;

const OFF_VERSION = 27;
const OFF_TOTAL_LENGTH = 29;
const OFF_PURPOSE = 33;
const OFF_RESERVED = 34;
const OFF_CHALLENGE = 36;
const OFF_DEVICE_ID = 68;
const OFF_ATTESTATION_KEY_ID = 100;
const OFF_RECEIPT_PUBLIC_KEY = 132;
const OFF_TA_UUID = 196;
const OFF_TA_SHDR_MEASUREMENT = 212;
const OFF_TA_RUNTIME_MEASUREMENT = 244;
const OFF_TEE_RUNTIME_MEASUREMENT = 276;

const OFF_EVIDENCE_ALGORITHM = 308;
const OFF_EVIDENCE_KEY_LENGTH = 310;
const OFF_EVIDENCE_PUBLIC_KEY = 312;
const OFF_EVIDENCE_SIGNATURE_LENGTH = 376;
const OFF_EVIDENCE_SIGNATURE = 378;

export type PlatformAttestationPurpose = 'enrollment' | 'registration' | 'opening';

export interface PlatformAttestationTranscriptFields {
    purpose: PlatformAttestationPurpose;
    challenge: Buffer;
    deviceId: Buffer;
    attestationKeyId: Buffer;
    receiptPublicKey: Buffer;
    taSignedHeaderMeasurement: Buffer;
    taRuntimeMeasurement: Buffer;
    teeRuntimeMeasurement: Buffer;
}

export interface ParsedPlatformAttestationEvidence
    extends PlatformAttestationTranscriptFields {
    transcript: Buffer;
    transcriptHash: Buffer;
    attestationPublicKey: Buffer;
    signature: Buffer;
    evidence: Buffer;
    evidenceHash: Buffer;
}

export interface ExpectedPlatformAttestation {
    purpose?: PlatformAttestationPurpose;
    challenge?: Buffer;
    deviceId?: Buffer;
    attestationKeyId?: Buffer;
    receiptPublicKey?: Buffer;
    taSignedHeaderMeasurement?: Buffer;
    taRuntimeMeasurement?: Buffer;
    teeRuntimeMeasurement?: Buffer;
}

export function sha256Bytes(value: Buffer | Uint8Array): Buffer {
    return createHash('sha256').update(value).digest();
}

export function platformPurposeCode(purpose: PlatformAttestationPurpose): number {
    if (purpose === 'enrollment') return PLATFORM_PURPOSE_ENROLLMENT;
    if (purpose === 'registration') return PLATFORM_PURPOSE_REGISTRATION;
    return PLATFORM_PURPOSE_OPENING;
}

export function platformPurposeName(code: number): PlatformAttestationPurpose {
    if (code === PLATFORM_PURPOSE_ENROLLMENT) return 'enrollment';
    if (code === PLATFORM_PURPOSE_REGISTRATION) return 'registration';
    if (code === PLATFORM_PURPOSE_OPENING) return 'opening';
    throw new Error(`unsupported platform-attestation purpose: ${code}`);
}

export function computeAttestationKeyId(attestationPublicKey: Buffer): Buffer {
    assertCanonicalP256PublicKey(attestationPublicKey, 'attestation public key');
    const header = Buffer.alloc(4);
    header.writeUInt16BE(PLATFORM_ATTESTATION_ALGORITHM_P256_SHA256, 0);
    header.writeUInt16BE(PLATFORM_ATTESTATION_PUBLIC_KEY_SIZE, 2);
    return sha256Bytes(Buffer.concat([
        ATTESTATION_KEY_DOMAIN,
        header,
        attestationPublicKey,
    ]));
}

export function buildPlatformAttestationTranscript(
    fields: PlatformAttestationTranscriptFields,
): Buffer {
    const out = Buffer.alloc(PLATFORM_ATTESTATION_TRANSCRIPT_SIZE, 0);
    PLATFORM_ATTESTATION_DOMAIN.copy(out, 0);
    out.writeUInt16BE(PLATFORM_ATTESTATION_VERSION, OFF_VERSION);
    out.writeUInt32BE(PLATFORM_ATTESTATION_TRANSCRIPT_SIZE, OFF_TOTAL_LENGTH);
    out[OFF_PURPOSE] = platformPurposeCode(fields.purpose);
    requireBytes(fields.challenge, 32, 'platform challenge').copy(out, OFF_CHALLENGE);
    requireBytes(fields.deviceId, 32, 'device ID').copy(out, OFF_DEVICE_ID);
    requireBytes(fields.attestationKeyId, 32, 'attestation key ID')
        .copy(out, OFF_ATTESTATION_KEY_ID);
    assertCanonicalP256PublicKey(fields.receiptPublicKey, 'receipt public key');
    fields.receiptPublicKey.copy(out, OFF_RECEIPT_PUBLIC_KEY);
    LEASE_EXECUTION_TA_UUID_BYTES.copy(out, OFF_TA_UUID);
    requireBytes(fields.taSignedHeaderMeasurement, 32, 'TA signed-header measurement')
        .copy(out, OFF_TA_SHDR_MEASUREMENT);
    requireBytes(fields.taRuntimeMeasurement, 32, 'TA runtime measurement')
        .copy(out, OFF_TA_RUNTIME_MEASUREMENT);
    requireBytes(fields.teeRuntimeMeasurement, 32, 'TEE runtime measurement')
        .copy(out, OFF_TEE_RUNTIME_MEASUREMENT);
    return out;
}

export function buildPlatformAttestationEvidence(params: {
    transcript: Buffer;
    attestationPublicKey: Buffer;
    signature: Buffer;
}): Buffer {
    parsePlatformAttestationTranscript(params.transcript);
    assertCanonicalP256PublicKey(params.attestationPublicKey, 'attestation public key');
    assertCanonicalLowSSignature(params.signature, 'platform-attestation signature');
    const out = Buffer.alloc(PLATFORM_ATTESTATION_EVIDENCE_SIZE);
    params.transcript.copy(out, 0);
    out.writeUInt16BE(
        PLATFORM_ATTESTATION_ALGORITHM_P256_SHA256,
        OFF_EVIDENCE_ALGORITHM,
    );
    out.writeUInt16BE(PLATFORM_ATTESTATION_PUBLIC_KEY_SIZE, OFF_EVIDENCE_KEY_LENGTH);
    params.attestationPublicKey.copy(out, OFF_EVIDENCE_PUBLIC_KEY);
    out.writeUInt16BE(
        PLATFORM_ATTESTATION_SIGNATURE_SIZE,
        OFF_EVIDENCE_SIGNATURE_LENGTH,
    );
    params.signature.copy(out, OFF_EVIDENCE_SIGNATURE);
    return out;
}

export function signPlatformAttestationTranscript(
    transcript: Buffer,
    privateKey: KeyObject,
): Buffer {
    parsePlatformAttestationTranscript(transcript);
    const signature = Buffer.from(sign('sha256', transcript, {
        key: privateKey,
        dsaEncoding: 'ieee-p1363',
    }));
    return normalizeP256LowS(signature);
}

export function parsePlatformAttestationTranscript(
    transcriptInput: Buffer,
): PlatformAttestationTranscriptFields & { transcript: Buffer; transcriptHash: Buffer } {
    const transcript = Buffer.from(transcriptInput);
    if (transcript.length !== PLATFORM_ATTESTATION_TRANSCRIPT_SIZE) {
        throw new Error(
            `platform-attestation transcript must be ${PLATFORM_ATTESTATION_TRANSCRIPT_SIZE} bytes`,
        );
    }
    if (!transcript.subarray(0, PLATFORM_ATTESTATION_DOMAIN.length)
        .equals(PLATFORM_ATTESTATION_DOMAIN)) {
        throw new Error('platform-attestation domain mismatch');
    }
    if (transcript.readUInt16BE(OFF_VERSION) !== PLATFORM_ATTESTATION_VERSION) {
        throw new Error('platform-attestation version mismatch');
    }
    if (transcript.readUInt32BE(OFF_TOTAL_LENGTH) !== PLATFORM_ATTESTATION_TRANSCRIPT_SIZE) {
        throw new Error('platform-attestation total length mismatch');
    }
    if (transcript[OFF_RESERVED] !== 0 || transcript[OFF_RESERVED + 1] !== 0) {
        throw new Error('platform-attestation reserved bytes must be zero');
    }
    if (!transcript.subarray(OFF_TA_UUID, OFF_TA_UUID + 16)
        .equals(LEASE_EXECUTION_TA_UUID_BYTES)) {
        throw new Error('platform-attestation Lease Execution TA UUID mismatch');
    }

    const receiptPublicKey = Buffer.from(
        transcript.subarray(OFF_RECEIPT_PUBLIC_KEY, OFF_RECEIPT_PUBLIC_KEY + 64),
    );
    assertCanonicalP256PublicKey(receiptPublicKey, 'receipt public key');
    return {
        purpose: platformPurposeName(transcript[OFF_PURPOSE]),
        challenge: Buffer.from(transcript.subarray(OFF_CHALLENGE, OFF_CHALLENGE + 32)),
        deviceId: Buffer.from(transcript.subarray(OFF_DEVICE_ID, OFF_DEVICE_ID + 32)),
        attestationKeyId: Buffer.from(
            transcript.subarray(OFF_ATTESTATION_KEY_ID, OFF_ATTESTATION_KEY_ID + 32),
        ),
        receiptPublicKey,
        taSignedHeaderMeasurement: Buffer.from(
            transcript.subarray(OFF_TA_SHDR_MEASUREMENT, OFF_TA_SHDR_MEASUREMENT + 32),
        ),
        taRuntimeMeasurement: Buffer.from(
            transcript.subarray(OFF_TA_RUNTIME_MEASUREMENT, OFF_TA_RUNTIME_MEASUREMENT + 32),
        ),
        teeRuntimeMeasurement: Buffer.from(
            transcript.subarray(OFF_TEE_RUNTIME_MEASUREMENT, OFF_TEE_RUNTIME_MEASUREMENT + 32),
        ),
        transcript,
        transcriptHash: sha256Bytes(transcript),
    };
}

export function parseAndVerifyPlatformAttestationEvidence(
    evidenceInput: Buffer,
    expected: ExpectedPlatformAttestation = {},
): ParsedPlatformAttestationEvidence {
    const evidence = Buffer.from(evidenceInput);
    if (evidence.length !== PLATFORM_ATTESTATION_EVIDENCE_SIZE) {
        throw new Error(
            `platform-attestation evidence must be ${PLATFORM_ATTESTATION_EVIDENCE_SIZE} bytes`,
        );
    }
    if (evidence.readUInt16BE(OFF_EVIDENCE_ALGORITHM)
        !== PLATFORM_ATTESTATION_ALGORITHM_P256_SHA256) {
        throw new Error('platform-attestation algorithm must be 0x0002');
    }
    if (evidence.readUInt16BE(OFF_EVIDENCE_KEY_LENGTH)
        !== PLATFORM_ATTESTATION_PUBLIC_KEY_SIZE) {
        throw new Error('platform-attestation public-key length mismatch');
    }
    if (evidence.readUInt16BE(OFF_EVIDENCE_SIGNATURE_LENGTH)
        !== PLATFORM_ATTESTATION_SIGNATURE_SIZE) {
        throw new Error('platform-attestation signature length mismatch');
    }

    const parsed = parsePlatformAttestationTranscript(
        evidence.subarray(0, PLATFORM_ATTESTATION_TRANSCRIPT_SIZE),
    );
    const attestationPublicKey = Buffer.from(
        evidence.subarray(
            OFF_EVIDENCE_PUBLIC_KEY,
            OFF_EVIDENCE_PUBLIC_KEY + PLATFORM_ATTESTATION_PUBLIC_KEY_SIZE,
        ),
    );
    const signature = Buffer.from(
        evidence.subarray(
            OFF_EVIDENCE_SIGNATURE,
            OFF_EVIDENCE_SIGNATURE + PLATFORM_ATTESTATION_SIGNATURE_SIZE,
        ),
    );
    const key = assertCanonicalP256PublicKey(attestationPublicKey, 'attestation public key');
    assertCanonicalLowSSignature(signature, 'platform-attestation signature');
    const computedKeyId = computeAttestationKeyId(attestationPublicKey);
    if (!parsed.attestationKeyId.equals(computedKeyId)) {
        throw new Error('platform-attestation key ID mismatch');
    }
    if (!verify('sha256', parsed.transcript, {
        key,
        dsaEncoding: 'ieee-p1363',
    }, signature)) {
        throw new Error('platform-attestation P-256 signature verification failed');
    }

    assertExpected(parsed, expected);
    return {
        ...parsed,
        attestationPublicKey,
        signature,
        evidence,
        evidenceHash: sha256Bytes(evidence),
    };
}

export function computeRegistrationPlatformChallenge(
    registrationContextHash: Buffer,
    statementHash: Buffer,
): Buffer {
    return sha256Bytes(Buffer.concat([
        REGISTRATION_ATTESTATION_DOMAIN,
        requireBytes(registrationContextHash, 32, 'registration context hash'),
        requireBytes(statementHash, 32, 'registration statement hash'),
    ]));
}

export function computeOpeningPlatformChallenge(
    openingRequestHash: Buffer,
    statementHash: Buffer,
): Buffer {
    return sha256Bytes(Buffer.concat([
        OPENING_ATTESTATION_DOMAIN,
        requireBytes(openingRequestHash, 32, 'opening request hash'),
        requireBytes(statementHash, 32, 'opening statement hash'),
    ]));
}

export function assertCanonicalP256PublicKey(value: Buffer, name: string): KeyObject {
    requireBytes(value, 64, name);
    const x = bufferToBigInt(value.subarray(0, 32));
    const y = bufferToBigInt(value.subarray(32));
    if (x >= P256_PRIME || y >= P256_PRIME) {
        throw new Error(`${name} coordinates are not canonical P-256 integers`);
    }
    try {
        return createPublicKey({
            key: {
                kty: 'EC',
                crv: 'P-256',
                x: value.subarray(0, 32).toString('base64url'),
                y: value.subarray(32).toString('base64url'),
            },
            format: 'jwk',
        });
    } catch (error) {
        throw new Error(`${name} is not a valid P-256 point`, { cause: error });
    }
}

export function assertCanonicalLowSSignature(value: Buffer, name: string): void {
    requireBytes(value, 64, name);
    const r = bufferToBigInt(value.subarray(0, 32));
    const s = bufferToBigInt(value.subarray(32));
    if (r === 0n || r >= P256_ORDER || s === 0n || s > P256_HALF_ORDER) {
        throw new Error(`${name} must contain in-range r and canonical low-s`);
    }
}

function assertExpected(
    actual: PlatformAttestationTranscriptFields,
    expected: ExpectedPlatformAttestation,
): void {
    const checks: Array<[keyof ExpectedPlatformAttestation, boolean]> = [];
    if (expected.purpose !== undefined) {
        checks.push(['purpose', actual.purpose === expected.purpose]);
    }
    for (const field of [
        'challenge',
        'deviceId',
        'attestationKeyId',
        'receiptPublicKey',
        'taSignedHeaderMeasurement',
        'taRuntimeMeasurement',
        'teeRuntimeMeasurement',
    ] as const) {
        if (expected[field] !== undefined) {
            checks.push([field, actual[field].equals(expected[field])]);
        }
    }
    for (const [field, matches] of checks) {
        if (!matches) throw new Error(`platform-attestation ${field} mismatch`);
    }
}

export function normalizeP256LowS(signature: Buffer): Buffer {
    requireBytes(signature, 64, 'P-256 signature');
    const out = Buffer.from(signature);
    const s = bufferToBigInt(out.subarray(32));
    if (s === 0n || s >= P256_ORDER) {
        throw new Error('generated P-256 signature contains invalid s');
    }
    const lowS = s > P256_HALF_ORDER ? P256_ORDER - s : s;
    Buffer.from(lowS.toString(16).padStart(64, '0'), 'hex').copy(out, 32);
    assertCanonicalLowSSignature(out, 'P-256 signature');
    return out;
}

function requireBytes(value: Buffer, length: number, name: string): Buffer {
    if (value.length !== length) {
        throw new Error(`${name} must be ${length} bytes`);
    }
    return value;
}

function bufferToBigInt(value: Buffer): bigint {
    return BigInt(`0x${value.toString('hex') || '0'}`);
}

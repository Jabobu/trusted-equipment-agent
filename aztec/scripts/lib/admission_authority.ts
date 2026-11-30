import {
    createHmac,
    createPrivateKey,
    createPublicKey,
    generateKeyPairSync,
    randomBytes,
    sign,
    type KeyObject,
} from 'node:crypto';
import {
    chmodSync,
    closeSync,
    existsSync,
    fsyncSync,
    lstatSync,
    mkdirSync,
    openSync,
    readFileSync,
    readdirSync,
    realpathSync,
    renameSync,
    writeFileSync,
} from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { poseidon2Hash } from './vk_whitelist_tree.js';

import {
    ATTESTATION_PROFILE_ID,
    DEVICE_ADMISSION_CERTIFICATE_SCHEMA,
    DEVICE_ADMISSION_WITNESS_SCHEMA,
    HARDWARE_PROFILE_ID,
    POLICY_EPOCH,
    VERIFICATION_POLICY_ID,
    buildAdmissionCertificatePayloadV1,
    computeAdmissionCertificateId,
    loadAndValidateDeviceAdmissionArtifactsOffline,
    type DeviceAdmissionCertificate,
    type DeviceAdmissionWitness,
} from './device_admission_artifacts.js';
import {
    normalizeP256LowS,
    parseAndVerifyPlatformAttestationEvidence,
    sha256Bytes,
} from './platform_attestation.js';

export const LAB_OEM_CAPTURE_SOURCE = 'jetson-local-atomic-enrollment-v1';
export const LAB_OEM_CAPTURE_SCHEMA = 'lab_oem_atomic_enrollment_capture/v1';
export const LAB_OEM_CHALLENGE_SCHEMA = 'lab_oem_enrollment_challenge/v1';
export const LAB_OEM_ENROLLMENT_POLICY_SCHEMA = 'lab_oem_enrollment_policy/v1';
export const LAB_OEM_CEREMONY_MANIFEST_SCHEMA = 'lab_oem_d3_ceremony_manifest/v1';
export const LAB_OEM_CEREMONY_COMPLETION_STATE = 'validated-for-publication';

const CEREMONY_ID_DOMAIN = Buffer.from('LAB_OEM_D3_CEREMONY_ID_V1\0', 'ascii');
const FINAL_PREFIX = 'lab-oem-d3-';
const AZTEC_SOURCE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const REPOSITORY_ROOT = discoverRepositoryRoot(AZTEC_SOURCE_ROOT);
const JETSON_PUBLIC_PACKAGE_ROOT = '/opt/manufacturing-cell/aztec';
const CAPTURE_KEYS = [
    'schema_version',
    'source',
    'session_id',
    'challenge_hex',
    'evidence_hex',
] as const;
const CHALLENGE_KEYS = [
    'schema_version',
    'session_id',
    'challenge_hex',
] as const;
const POLICY_KEYS = [
    'schema_version',
    'receipt_public_key_sha256',
    'ta_shdr_measurement',
    'ta_runtime_measurement',
    'tee_runtime_measurement',
] as const;
const MANIFEST_KEYS = [
    'schema_version',
    'ceremony_id',
    'completion_state',
    'session_id_sha256',
    'challenge_request_sha256',
    'capture_sha256',
    'evidence_sha256',
    'measurement_policy_sha256',
    'policy_provenance_sha256',
    'receipt_public_key_sha256',
    'certificate_sha256',
    'witness_transport_sha256',
    'authority_public_key_sha256',
] as const;

export interface LabOemEnrollmentPolicy {
    schema_version: typeof LAB_OEM_ENROLLMENT_POLICY_SCHEMA;
    receipt_public_key_sha256: string;
    ta_shdr_measurement: string;
    ta_runtime_measurement: string;
    tee_runtime_measurement: string;
}

export interface ValidatedLabOemEnrollment {
    sessionId: Buffer;
    challenge: Buffer;
    deviceId: Buffer;
    attestationKeyId: Buffer;
    receiptPublicKeySha256: Buffer;
    taShdrMeasurement: Buffer;
    taRuntimeMeasurement: Buffer;
    teeRuntimeMeasurement: Buffer;
    evidence: Buffer;
    evidenceHash: Buffer;
    captureHash: Buffer;
}

export interface LabOemProvisioningPaths {
    challengeRequest: string;
    attestationCapture: string;
    measurementPolicy: string;
    policyProvenance: string;
    outputRoot: string;
}

export interface LabOemExpectedInputHashes {
    challengeRequestSha256: string;
    attestationCaptureSha256: string;
    measurementPolicySha256: string;
    policyProvenanceSha256: string;
    evidenceSha256: string;
    receiptPublicKeySha256: string;
}

export interface LabOemTestMaterial {
    oemPrivateKeyPem: string;
    oemRegistrationMaster: Buffer;
}

export const LAB_OEM_TEST_FAULT_BOUNDARIES = [
    'transaction-directory',
    'authority-directory',
    'private-key',
    'registration-master',
    'public-directory',
    'certificate',
    'private-directory',
    'witness',
    'manifest',
    'validation',
] as const;
export type LabOemTestFaultBoundary = typeof LAB_OEM_TEST_FAULT_BOUNDARIES[number];

export type LabOemProvisioningOptions =
    | {
        mode: 'production';
        paths: LabOemProvisioningPaths;
        expectedInputHashes: LabOemExpectedInputHashes;
        testMaterial?: never;
        testRoot?: never;
        testFaultAfter?: never;
    }
    | {
        mode: 'test-fixture';
        paths: LabOemProvisioningPaths;
        expectedInputHashes: LabOemExpectedInputHashes;
        testMaterial: LabOemTestMaterial;
        testRoot: string;
        testFaultAfter?: LabOemTestFaultBoundary;
    };

export type LabOemInspectionState =
    | 'ready'
    | 'incomplete-review'
    | 'complete-unpublished'
    | 'invalid-review'
    | 'completed';

export interface LabOemInspectionResult {
    state: LabOemInspectionState;
    ceremonyId: string;
    finalDirectory: string;
    transactionDirectory?: string;
    reason?: string;
    certificateSha256?: string;
    witnessTransportSha256?: string;
    authorityPublicKeySha256?: string;
    manifestSha256?: string;
}

export interface LabOemProvisioningResult {
    ceremonyId: string;
    finalDirectory: string;
    certificatePath: string;
    witnessPath: string;
    certificateSha256: string;
    witnessSha256: string;
    oemPublicKeyHash: string;
    manifestSha256: string;
    existing: boolean;
}

interface CeremonyContext {
    paths: LabOemProvisioningPaths;
    expectedInputHashes: LabOemExpectedInputHashes;
    enrollment: ValidatedLabOemEnrollment;
    ceremonyId: string;
    finalName: string;
    finalDirectory: string;
    challengeRequestSha256: string;
    measurementPolicySha256: string;
    policyProvenanceSha256: string;
}

interface CeremonyLayout {
    root: string;
    authorityDirectory: string;
    privateKeyPath: string;
    registrationMasterPath: string;
    publicDirectory: string;
    certificatePath: string;
    privateDirectory: string;
    witnessPath: string;
    manifestPath: string;
}

interface ValidatedCeremonyDirectory {
    certificateSha256: string;
    witnessTransportSha256: string;
    authorityPublicKeySha256: string;
    manifestSha256: string;
}

export async function loadAndValidateLabOemEnrollment(
    challengeRequest: string,
    attestationCapture: string,
    measurementPolicy: string,
): Promise<ValidatedLabOemEnrollment> {
    assertInputFile(challengeRequest, 0o600, 'enrollment challenge request');
    assertInputFile(attestationCapture, 0o600, 'atomic enrollment capture');
    assertInputFile(measurementPolicy, 0o644, 'lab OEM enrollment policy');
    const capture = exactFlatObject(
        parseJsonRejectDuplicates(readFileSync(attestationCapture), attestationCapture),
        CAPTURE_KEYS,
        'atomic enrollment capture',
    );
    if (capture.schema_version !== LAB_OEM_CAPTURE_SCHEMA) {
        throw new Error(`atomic enrollment capture schema must be ${LAB_OEM_CAPTURE_SCHEMA}`);
    }
    if (capture.source !== LAB_OEM_CAPTURE_SOURCE) {
        throw new Error(`atomic enrollment capture source must be ${LAB_OEM_CAPTURE_SOURCE}`);
    }
    const request = exactFlatObject(
        parseJsonRejectDuplicates(readFileSync(challengeRequest), challengeRequest),
        CHALLENGE_KEYS,
        'enrollment challenge request',
    );
    if (request.schema_version !== LAB_OEM_CHALLENGE_SCHEMA) {
        throw new Error(`enrollment challenge schema must be ${LAB_OEM_CHALLENGE_SCHEMA}`);
    }
    const sessionId = exactHex(request.session_id, 16, 'enrollment session ID');
    if (capture.session_id !== request.session_id) {
        throw new Error('atomic enrollment capture session ID mismatch');
    }
    const challenge = exactHex(capture.challenge_hex, 32, 'enrollment challenge');
    const requestedChallenge = exactHex(request.challenge_hex, 32, 'requested enrollment challenge');
    if (challenge.equals(Buffer.alloc(32))) {
        throw new Error('enrollment challenge must be nonzero');
    }
    if (!challenge.equals(requestedChallenge)) {
        throw new Error('atomic enrollment capture does not match the authority challenge');
    }
    const evidence = exactHex(capture.evidence_hex, 442, 'atomic enrollment evidence');
    const parsed = parseAndVerifyPlatformAttestationEvidence(evidence, {
        purpose: 'enrollment',
        challenge,
    });
    const policy = parseEnrollmentPolicy(
        parseJsonRejectDuplicates(readFileSync(measurementPolicy), measurementPolicy),
    );
    const receiptPublicKeySha256 = sha256Bytes(parsed.receiptPublicKey);
    if (policy.receipt_public_key_sha256 !== receiptPublicKeySha256.toString('hex')) {
        throw new Error('enrollment receipt public key does not match the accepted receipt identity');
    }
    const measurements: Array<[keyof LabOemEnrollmentPolicy, Buffer]> = [
        ['ta_shdr_measurement', parsed.taSignedHeaderMeasurement],
        ['ta_runtime_measurement', parsed.taRuntimeMeasurement],
        ['tee_runtime_measurement', parsed.teeRuntimeMeasurement],
    ];
    for (const [name, actual] of measurements) {
        if (policy[name] !== actual.toString('hex')) {
            throw new Error(`enrollment ${name} does not match lab OEM enrollment policy`);
        }
    }
    return {
        sessionId,
        challenge,
        deviceId: parsed.deviceId,
        attestationKeyId: parsed.attestationKeyId,
        receiptPublicKeySha256,
        taShdrMeasurement: parsed.taSignedHeaderMeasurement,
        taRuntimeMeasurement: parsed.taRuntimeMeasurement,
        teeRuntimeMeasurement: parsed.teeRuntimeMeasurement,
        evidence,
        evidenceHash: parsed.evidenceHash,
        captureHash: sha256Bytes(readFileSync(attestationCapture)),
    };
}

export async function provisionLabOem(
    options: LabOemProvisioningOptions,
): Promise<LabOemProvisioningResult> {
    validateMode(options);
    const context = await prepareCeremonyContext(options);
    const prior = await inspectCeremonyContext(context);
    if (prior.state === 'completed') return inspectionToProvisioningResult(prior, true);
    if (prior.state !== 'ready') {
        throw new Error(
            `ceremony state is ${prior.state}; preserve it and obtain explicit human direction`,
        );
    }
    const firmwareProfileId = await computeOfflineFirmwareProfileId(context.enrollment);

    const transactionName = `.${context.finalName}.transaction-${randomBytes(12).toString('hex')}`;
    const transactionDirectory = join(context.paths.outputRoot, transactionName);
    mkdirSync(transactionDirectory, { mode: 0o700 });
    chmodSync(transactionDirectory, 0o700);
    faultAfter(options, 'transaction-directory');
    const layout = ceremonyLayout(transactionDirectory);

    mkdirPrivate(layout.authorityDirectory);
    faultAfter(options, 'authority-directory');
    const { privateKey, registrationMaster } = createAuthorityMaterial(options);
    const authorityPublicKey = exportP256PublicKey(privateKey);
    writeExclusive(
        layout.privateKeyPath,
        Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })),
        0o600,
    );
    faultAfter(options, 'private-key');
    writeExclusive(layout.registrationMasterPath, registrationMaster, 0o600);
    faultAfter(options, 'registration-master');

    const { certificateEncoded, witnessEncoded } = await buildCeremonyArtifacts(
        enrollmentForBuild(context.enrollment),
        privateKey,
        registrationMaster,
        authorityPublicKey,
        firmwareProfileId,
    );
    mkdirPrivate(layout.publicDirectory);
    faultAfter(options, 'public-directory');
    writeExclusive(layout.certificatePath, certificateEncoded, 0o644);
    faultAfter(options, 'certificate');
    mkdirPrivate(layout.privateDirectory);
    faultAfter(options, 'private-directory');
    writeExclusive(layout.witnessPath, witnessEncoded, 0o600);
    faultAfter(options, 'witness');

    const manifest = buildManifest(context, certificateEncoded, witnessEncoded, authorityPublicKey);
    writeExclusive(
        layout.manifestPath,
        Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`),
        0o600,
    );
    faultAfter(options, 'manifest');
    const validated = await validateCeremonyDirectory(context, transactionDirectory);
    faultAfter(options, 'validation');

    durablyPublishCeremony(context, transactionDirectory);
    return validatedToProvisioningResult(context, validated, false);
}

export async function inspectLabOemCeremony(
    options: Pick<LabOemProvisioningOptions, 'paths' | 'expectedInputHashes'> & {
        mode: 'production' | 'test-fixture';
        testRoot?: string;
    },
): Promise<LabOemInspectionResult> {
    const context = await prepareCeremonyContext(options);
    return inspectCeremonyContext(context);
}

export async function publishValidatedLabOemCeremony(
    options: Pick<LabOemProvisioningOptions, 'paths' | 'expectedInputHashes'> & {
        mode: 'production' | 'test-fixture';
        testRoot?: string;
    },
    transactionName: string,
): Promise<LabOemProvisioningResult> {
    if (!/^\.lab-oem-d3-[0-9a-f]{64}\.transaction-[0-9a-f]{24}$/.test(transactionName) ||
        basename(transactionName) !== transactionName) {
        throw new Error('transaction name is not a canonical D3 transaction directory name');
    }
    const context = await prepareCeremonyContext(options);
    if (!transactionName.startsWith(`.${context.finalName}.transaction-`)) {
        throw new Error('transaction name does not match the accepted ceremony inputs');
    }
    const inspected = await inspectCeremonyContext(context);
    if (inspected.state !== 'complete-unpublished' ||
        inspected.transactionDirectory === undefined ||
        basename(inspected.transactionDirectory) !== transactionName) {
        throw new Error(
            'recovery publication requires the named transaction to be the sole complete-unpublished state',
        );
    }
    const transactionDirectory = join(context.paths.outputRoot, transactionName);
    const validated = await validateCeremonyDirectory(context, transactionDirectory);
    durablyPublishCeremony(context, transactionDirectory);
    return validatedToProvisioningResult(context, validated, false);
}

async function inspectCeremonyContext(context: CeremonyContext): Promise<LabOemInspectionResult> {
    const transactionPrefix = `.${context.finalName}.transaction-`;
    const transactionPattern = new RegExp(
        `^\\.${context.finalName}\\.transaction-[0-9a-f]{24}$`,
    );
    const entries = readdirSync(context.paths.outputRoot).sort();
    const unexpected = entries.filter(name =>
        name !== context.finalName && !transactionPattern.test(name));
    if (unexpected.length !== 0) {
        return inspection(context, 'invalid-review', {
            reason: 'ceremony output root contains unexpected entries; preserve all for human review',
        });
    }
    const transactions = entries.filter(name => name.startsWith(transactionPrefix)).sort();
    const finalExists = existsSync(context.finalDirectory);
    if (finalExists && transactions.length !== 0) {
        return inspection(context, 'invalid-review', {
            reason: 'completed directory and interrupted transaction coexist; preserve both',
            transactionDirectory: join(context.paths.outputRoot, transactions[0]),
        });
    }
    if (finalExists) {
        try {
            const validated = await validateCeremonyDirectory(context, context.finalDirectory);
            return inspection(context, 'completed', validated);
        } catch (error) {
            return inspection(context, 'invalid-review', {
                reason: safeError(error),
            });
        }
    }
    if (transactions.length > 1) {
        return inspection(context, 'invalid-review', {
            reason: 'multiple interrupted transactions exist; preserve all for human review',
            transactionDirectory: join(context.paths.outputRoot, transactions[0]),
        });
    }
    if (transactions.length === 0) return inspection(context, 'ready');
    const transactionDirectory = join(context.paths.outputRoot, transactions[0]);
    if (!hasCompleteLayout(transactionDirectory)) {
        return inspection(context, 'incomplete-review', {
            transactionDirectory,
            reason: 'transaction is missing one or more required outputs',
        });
    }
    try {
        const validated = await validateCeremonyDirectory(context, transactionDirectory);
        return inspection(context, 'complete-unpublished', {
            ...validated,
            transactionDirectory,
        });
    } catch (error) {
        return inspection(context, 'invalid-review', {
            transactionDirectory,
            reason: safeError(error),
        });
    }
}

function durablyPublishCeremony(context: CeremonyContext, transactionDirectory: string): void {
    const layout = ceremonyLayout(transactionDirectory);
    syncDirectory(layout.authorityDirectory);
    syncDirectory(layout.publicDirectory);
    syncDirectory(layout.privateDirectory);
    syncDirectory(transactionDirectory);
    const transactionName = basename(transactionDirectory);
    const outputEntries = readdirSync(context.paths.outputRoot);
    if (outputEntries.length !== 1 || outputEntries[0] !== transactionName) {
        throw new Error(
            'ceremony output root changed before publication; refusing replacement or merge',
        );
    }
    if (existsSync(context.finalDirectory)) {
        throw new Error('final ceremony directory already exists; refusing replacement or merge');
    }
    renameSync(transactionDirectory, context.finalDirectory);
    syncDirectory(context.paths.outputRoot);
}

async function prepareCeremonyContext(
    options: Pick<LabOemProvisioningOptions, 'paths' | 'expectedInputHashes'> & {
        mode: 'production' | 'test-fixture';
        testRoot?: string;
    },
): Promise<CeremonyContext> {
    const paths = validateProvisioningPaths(options);
    const expectedInputHashes = normalizeExpectedHashes(options.expectedInputHashes);
    const challengeRequestSha256 = hashFile(paths.challengeRequest);
    const measurementPolicySha256 = hashFile(paths.measurementPolicy);
    const policyProvenanceSha256 = hashFile(paths.policyProvenance);
    assertExpectedHash(
        challengeRequestSha256,
        expectedInputHashes.challengeRequestSha256,
        'challenge request',
    );
    assertExpectedHash(
        hashFile(paths.attestationCapture),
        expectedInputHashes.attestationCaptureSha256,
        'attestation capture',
    );
    assertExpectedHash(
        measurementPolicySha256,
        expectedInputHashes.measurementPolicySha256,
        'measurement policy',
    );
    assertExpectedHash(
        policyProvenanceSha256,
        expectedInputHashes.policyProvenanceSha256,
        'policy provenance',
    );
    const enrollment = await loadAndValidateLabOemEnrollment(
        paths.challengeRequest,
        paths.attestationCapture,
        paths.measurementPolicy,
    );
    assertExpectedHash(
        enrollment.evidenceHash.toString('hex'),
        expectedInputHashes.evidenceSha256,
        'enrollment evidence',
    );
    assertExpectedHash(
        enrollment.receiptPublicKeySha256.toString('hex'),
        expectedInputHashes.receiptPublicKeySha256,
        'receipt public key',
    );
    const ceremonyId = sha256Bytes(Buffer.concat([
        CEREMONY_ID_DOMAIN,
        sha256Bytes(enrollment.sessionId),
        enrollment.captureHash,
        Buffer.from(measurementPolicySha256, 'hex'),
    ])).toString('hex');
    const finalName = `${FINAL_PREFIX}${ceremonyId}`;
    return {
        paths,
        expectedInputHashes,
        enrollment,
        ceremonyId,
        finalName,
        finalDirectory: join(paths.outputRoot, finalName),
        challengeRequestSha256,
        measurementPolicySha256,
        policyProvenanceSha256,
    };
}

function validateMode(options: LabOemProvisioningOptions): void {
    if (options.mode === 'production' &&
        ('testMaterial' in options || 'testRoot' in options || 'testFaultAfter' in options)) {
        throw new Error('production lab OEM provisioning rejects injected test material or faults');
    }
    if (options.mode !== 'production' && options.mode !== 'test-fixture') {
        throw new Error('unknown lab OEM provisioning mode');
    }
}

function validateProvisioningPaths(
    options: Pick<LabOemProvisioningOptions, 'paths'> & {
        mode: 'production' | 'test-fixture';
        testRoot?: string;
    },
): LabOemProvisioningPaths {
    const paths = Object.fromEntries(Object.entries(options.paths).map(([name, path]) => {
        if (!isAbsolute(path)) throw new Error(`${name} must be an absolute path`);
        return [name, resolve(path)];
    })) as unknown as LabOemProvisioningPaths;
    const inputs = [
        paths.challengeRequest,
        paths.attestationCapture,
        paths.measurementPolicy,
        paths.policyProvenance,
    ];
    for (const path of inputs) rejectRestrictedPath(realpathSync(path), 'input', options.mode);
    assertInputFile(paths.policyProvenance, 0o600, 'lab OEM policy provenance');
    assertPrivateDirectory(paths.outputRoot, 'ceremony output root');
    rejectRestrictedPath(realpathSync(paths.outputRoot), 'output', options.mode);
    const all = [...inputs.map(path => realpathSync(path)), realpathSync(paths.outputRoot)];
    if (new Set(all).size !== all.length) {
        throw new Error('lab OEM inputs and ceremony output root must be distinct');
    }
    if (options.mode === 'production' && isWithin('/tmp', paths.outputRoot)) {
        throw new Error('production ceremony output root must use durable storage outside /tmp');
    }
    if (options.mode === 'test-fixture') {
        if (!options.testRoot || !isAbsolute(options.testRoot)) {
            throw new Error('test fixture root must be absolute');
        }
        const testRoot = realpathSync(options.testRoot);
        for (const path of all) {
            if (!isWithin(testRoot, path)) {
                throw new Error('test fixture paths must stay inside the explicit test fixture root');
            }
        }
    }
    return paths;
}

function rejectRestrictedPath(
    path: string,
    label: string,
    mode: 'production' | 'test-fixture',
): void {
    if (mode === 'test-fixture') return;
    if (isWithin(REPOSITORY_ROOT, path)) {
        throw new Error(`lab OEM ${label} path must be outside the repository`);
    }
    if (isWithin(JETSON_PUBLIC_PACKAGE_ROOT, path)) {
        throw new Error(`lab OEM ${label} path must be outside the public Jetson package tree`);
    }
}

function normalizeExpectedHashes(value: LabOemExpectedInputHashes): LabOemExpectedInputHashes {
    return {
        challengeRequestSha256: lowerHex(value.challengeRequestSha256, 32, 'challenge request SHA-256'),
        attestationCaptureSha256: lowerHex(value.attestationCaptureSha256, 32, 'capture SHA-256'),
        measurementPolicySha256: lowerHex(value.measurementPolicySha256, 32, 'policy SHA-256'),
        policyProvenanceSha256: lowerHex(value.policyProvenanceSha256, 32, 'provenance SHA-256'),
        evidenceSha256: lowerHex(value.evidenceSha256, 32, 'evidence SHA-256'),
        receiptPublicKeySha256: lowerHex(
            value.receiptPublicKeySha256,
            32,
            'receipt public-key SHA-256',
        ),
    };
}

function assertExpectedHash(actual: string, expected: string, label: string): void {
    if (actual !== expected) throw new Error(`${label} SHA-256 mismatch`);
}

function createAuthorityMaterial(options: LabOemProvisioningOptions): {
    privateKey: KeyObject;
    registrationMaster: Buffer;
} {
    if (options.mode === 'production') {
        return {
            privateKey: generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey,
            registrationMaster: randomBytes(32),
        };
    }
    if (options.testMaterial.oemRegistrationMaster.length !== 32) {
        throw new Error('test fixture registration master must be 32 bytes');
    }
    return {
        privateKey: createPrivateKey(options.testMaterial.oemPrivateKeyPem),
        registrationMaster: Buffer.from(options.testMaterial.oemRegistrationMaster),
    };
}

async function buildCeremonyArtifacts(
    enrollment: ValidatedLabOemEnrollment,
    privateKey: KeyObject,
    registrationMaster: Buffer,
    authorityPublicKey: Buffer,
    firmwareProfileId: Fr,
): Promise<{ certificateEncoded: Buffer; witnessEncoded: Buffer }> {
    const blind = createHmac('sha256', registrationMaster)
        .update(enrollment.deviceId)
        .update(enrollment.attestationKeyId)
        .digest();
    const payload = buildAdmissionCertificatePayloadV1({
        deviceId: enrollment.deviceId,
        attestationKeyId: enrollment.attestationKeyId,
        hardwareProfileId: HARDWARE_PROFILE_ID,
        firmwareProfileId,
        attestationProfileId: ATTESTATION_PROFILE_ID,
        verificationPolicyId: VERIFICATION_POLICY_ID,
        taSignedHeaderMeasurement: enrollment.taShdrMeasurement,
        taRuntimeMeasurement: enrollment.taRuntimeMeasurement,
        teeRuntimeMeasurement: enrollment.teeRuntimeMeasurement,
        oemRegistrationBlindCommitment: sha256Bytes(blind),
    });
    const authoritySignature = normalizeP256LowS(Buffer.from(sign(
        'sha256',
        payload,
        { key: privateKey, dsaEncoding: 'ieee-p1363' },
    )));
    const certificate: DeviceAdmissionCertificate = {
        schema_version: DEVICE_ADMISSION_CERTIFICATE_SCHEMA,
        payload_hex: payload.toString('hex'),
        authority_public_key_hex: authorityPublicKey.toString('hex'),
        authority_signature_hex: authoritySignature.toString('hex'),
    };
    const certificateId = computeAdmissionCertificateId(
        payload,
        authorityPublicKey,
        authoritySignature,
    );
    const witness: DeviceAdmissionWitness = {
        schema_version: DEVICE_ADMISSION_WITNESS_SCHEMA,
        certificate_id: certificateId.toString('hex'),
        device_id: enrollment.deviceId.toString('hex'),
        attestation_key_id: enrollment.attestationKeyId.toString('hex'),
        oem_registration_blind: blind.toString('hex'),
        oem_registration_blind_commitment: sha256Bytes(blind).toString('hex'),
        enrollment_challenge: enrollment.challenge.toString('hex'),
        enrollment_evidence_hash: enrollment.evidenceHash.toString('hex'),
    };
    return {
        certificateEncoded: Buffer.from(`${JSON.stringify(certificate, null, 2)}\n`),
        witnessEncoded: Buffer.from(`${JSON.stringify(witness, null, 2)}\n`),
    };
}

async function computeOfflineFirmwareProfileId(enrollment: ValidatedLabOemEnrollment): Promise<Fr> {
    return poseidon2Hash([
        Fr.fromBufferReduce(enrollment.taShdrMeasurement),
        Fr.fromBufferReduce(enrollment.taRuntimeMeasurement),
        Fr.fromBufferReduce(enrollment.teeRuntimeMeasurement),
        POLICY_EPOCH,
    ]);
}

function buildManifest(
    context: CeremonyContext,
    certificateEncoded: Buffer,
    witnessEncoded: Buffer,
    authorityPublicKey: Buffer,
): Record<typeof MANIFEST_KEYS[number], string> {
    return {
        schema_version: LAB_OEM_CEREMONY_MANIFEST_SCHEMA,
        ceremony_id: context.ceremonyId,
        completion_state: LAB_OEM_CEREMONY_COMPLETION_STATE,
        session_id_sha256: sha256Bytes(context.enrollment.sessionId).toString('hex'),
        challenge_request_sha256: context.challengeRequestSha256,
        capture_sha256: context.enrollment.captureHash.toString('hex'),
        evidence_sha256: context.enrollment.evidenceHash.toString('hex'),
        measurement_policy_sha256: context.measurementPolicySha256,
        policy_provenance_sha256: context.policyProvenanceSha256,
        receipt_public_key_sha256: context.enrollment.receiptPublicKeySha256.toString('hex'),
        certificate_sha256: sha256Bytes(certificateEncoded).toString('hex'),
        witness_transport_sha256: sha256Bytes(witnessEncoded).toString('hex'),
        authority_public_key_sha256: sha256Bytes(authorityPublicKey).toString('hex'),
    };
}

async function validateCeremonyDirectory(
    context: CeremonyContext,
    root: string,
): Promise<ValidatedCeremonyDirectory> {
    assertPrivateDirectory(root, 'ceremony directory');
    const layout = ceremonyLayout(root);
    assertExactDirectoryEntries(root, ['authority', 'ceremony_manifest.json', 'private', 'public']);
    assertPrivateDirectory(layout.authorityDirectory, 'ceremony authority directory');
    assertExactDirectoryEntries(
        layout.authorityDirectory,
        ['admission_authority_private_key.pem', 'registration_blind_master.bin'],
    );
    assertPrivateDirectory(layout.publicDirectory, 'ceremony public directory');
    assertExactDirectoryEntries(layout.publicDirectory, ['device_admission_certificate.json']);
    assertPrivateDirectory(layout.privateDirectory, 'ceremony private directory');
    assertExactDirectoryEntries(layout.privateDirectory, ['device_admission_witness.json']);
    assertInputFile(layout.privateKeyPath, 0o600, 'authority private key');
    assertInputFile(layout.registrationMasterPath, 0o600, 'registration master');
    assertInputFile(layout.certificatePath, 0o644, 'public device-admission certificate');
    assertInputFile(layout.witnessPath, 0o600, 'private device-admission witness');
    assertInputFile(layout.manifestPath, 0o600, 'ceremony manifest');

    const privateKey = createPrivateKey(readFileSync(layout.privateKeyPath));
    const authorityPublicKey = exportP256PublicKey(privateKey);
    const registrationMaster = readFileSync(layout.registrationMasterPath);
    if (registrationMaster.length !== 32) {
        throw new Error('registration master must be exactly 32 bytes');
    }
    const artifacts = await loadAndValidateDeviceAdmissionArtifactsOffline(
        layout.certificatePath,
        layout.witnessPath,
        {
            enrollmentEvidenceHex: context.enrollment.evidence.toString('hex'),
            expectedAuthorityPublicKeyHex: authorityPublicKey.toString('hex'),
        },
    );
    const expectedBlind = createHmac('sha256', registrationMaster)
        .update(artifacts.parsedCertificate.deviceId)
        .update(artifacts.parsedCertificate.attestationKeyId)
        .digest('hex');
    if (artifacts.witness.oem_registration_blind !== expectedBlind) {
        throw new Error('registration master does not derive the private admission witness');
    }

    const certificateSha256 = hashFile(layout.certificatePath);
    const witnessTransportSha256 = hashFile(layout.witnessPath);
    const authorityPublicKeySha256 = sha256Bytes(authorityPublicKey).toString('hex');
    const manifest = exactFlatObject(
        parseJsonRejectDuplicates(readFileSync(layout.manifestPath), layout.manifestPath),
        MANIFEST_KEYS,
        'ceremony manifest',
    );
    const expectedManifest = buildManifest(
        context,
        readFileSync(layout.certificatePath),
        readFileSync(layout.witnessPath),
        authorityPublicKey,
    );
    for (const key of MANIFEST_KEYS) {
        if (manifest[key] !== expectedManifest[key]) {
            throw new Error(`ceremony manifest ${key} mismatch`);
        }
    }
    return {
        certificateSha256,
        witnessTransportSha256,
        authorityPublicKeySha256,
        manifestSha256: hashFile(layout.manifestPath),
    };
}

function exportP256PublicKey(privateKey: KeyObject): Buffer {
    const publicJwk = createPublicKey(privateKey).export({ format: 'jwk' });
    if (publicJwk.kty !== 'EC' || publicJwk.crv !== 'P-256' ||
        publicJwk.x === undefined || publicJwk.y === undefined) {
        throw new Error('lab admission authority key must be ECDSA P-256');
    }
    return Buffer.concat([
        Buffer.from(publicJwk.x, 'base64url'),
        Buffer.from(publicJwk.y, 'base64url'),
    ]);
}

function ceremonyLayout(root: string): CeremonyLayout {
    const authorityDirectory = join(root, 'authority');
    const publicDirectory = join(root, 'public');
    const privateDirectory = join(root, 'private');
    return {
        root,
        authorityDirectory,
        privateKeyPath: join(authorityDirectory, 'admission_authority_private_key.pem'),
        registrationMasterPath: join(authorityDirectory, 'registration_blind_master.bin'),
        publicDirectory,
        certificatePath: join(publicDirectory, 'device_admission_certificate.json'),
        privateDirectory,
        witnessPath: join(privateDirectory, 'device_admission_witness.json'),
        manifestPath: join(root, 'ceremony_manifest.json'),
    };
}

function hasCompleteLayout(root: string): boolean {
    const layout = ceremonyLayout(root);
    return [
        layout.authorityDirectory,
        layout.privateKeyPath,
        layout.registrationMasterPath,
        layout.publicDirectory,
        layout.certificatePath,
        layout.privateDirectory,
        layout.witnessPath,
        layout.manifestPath,
    ].every(path => existsSync(path));
}

function inspection(
    context: CeremonyContext,
    state: LabOemInspectionState,
    extra: Partial<LabOemInspectionResult> = {},
): LabOemInspectionResult {
    return {
        state,
        ceremonyId: context.ceremonyId,
        finalDirectory: context.finalDirectory,
        ...extra,
    };
}

function inspectionToProvisioningResult(
    result: LabOemInspectionResult,
    existing: boolean,
): LabOemProvisioningResult {
    if (!result.certificateSha256 || !result.witnessTransportSha256 ||
        !result.authorityPublicKeySha256 || !result.manifestSha256) {
        throw new Error('completed ceremony inspection omitted public output hashes');
    }
    return {
        ceremonyId: result.ceremonyId,
        finalDirectory: result.finalDirectory,
        certificatePath: ceremonyLayout(result.finalDirectory).certificatePath,
        witnessPath: ceremonyLayout(result.finalDirectory).witnessPath,
        certificateSha256: result.certificateSha256,
        witnessSha256: result.witnessTransportSha256,
        oemPublicKeyHash: result.authorityPublicKeySha256,
        manifestSha256: result.manifestSha256,
        existing,
    };
}

function validatedToProvisioningResult(
    context: CeremonyContext,
    validated: ValidatedCeremonyDirectory,
    existing: boolean,
): LabOemProvisioningResult {
    return inspectionToProvisioningResult(inspection(context, 'completed', validated), existing);
}

function faultAfter(options: LabOemProvisioningOptions, boundary: LabOemTestFaultBoundary): void {
    if (options.mode === 'test-fixture' && options.testFaultAfter === boundary) {
        throw new Error(`injected test interruption after ${boundary}`);
    }
}

function enrollmentForBuild(enrollment: ValidatedLabOemEnrollment): ValidatedLabOemEnrollment {
    return enrollment;
}

function parseEnrollmentPolicy(value: unknown): LabOemEnrollmentPolicy {
    const object = exactFlatObject(value, POLICY_KEYS, 'lab OEM enrollment policy');
    if (object.schema_version !== LAB_OEM_ENROLLMENT_POLICY_SCHEMA) {
        throw new Error(`lab OEM enrollment policy schema must be ${LAB_OEM_ENROLLMENT_POLICY_SCHEMA}`);
    }
    return {
        schema_version: LAB_OEM_ENROLLMENT_POLICY_SCHEMA,
        receipt_public_key_sha256: lowerHex(
            object.receipt_public_key_sha256,
            32,
            'policy receipt public-key SHA-256',
        ),
        ta_shdr_measurement: lowerHex(object.ta_shdr_measurement, 32, 'policy TA signed-header measurement'),
        ta_runtime_measurement: lowerHex(object.ta_runtime_measurement, 32, 'policy TA runtime measurement'),
        tee_runtime_measurement: lowerHex(object.tee_runtime_measurement, 32, 'policy TEE runtime measurement'),
    };
}

function discoverRepositoryRoot(start: string): string {
    let current = realpathSync(start);
    while (true) {
        if (existsSync(join(current, '.git'))) return current;
        const parent = dirname(current);
        if (parent === current) return realpathSync(start);
        current = parent;
    }
}

function assertInputFile(path: string, expectedMode: number, label: string): void {
    const stat = lstatSync(path);
    if (!stat.isFile() || stat.isSymbolicLink()) {
        throw new Error(`${label} must be a regular non-symlink file`);
    }
    if ((stat.mode & 0o777) !== expectedMode) {
        throw new Error(`${label} mode must be ${expectedMode.toString(8).padStart(4, '0')}`);
    }
    if (typeof process.geteuid === 'function' && stat.uid !== process.geteuid()) {
        throw new Error(`${label} must be owned by the provisioning actor`);
    }
}

function assertPrivateDirectory(path: string, label: string): void {
    const stat = lstatSync(path);
    if (!stat.isDirectory() || stat.isSymbolicLink()) {
        throw new Error(`${label} must be a regular non-symlink directory`);
    }
    if ((stat.mode & 0o777) !== 0o700) {
        throw new Error(`${label} mode must be 0700`);
    }
    if (typeof process.geteuid === 'function' && stat.uid !== process.geteuid()) {
        throw new Error(`${label} must be owned by the provisioning actor`);
    }
}

function assertExactDirectoryEntries(path: string, expected: string[]): void {
    const actual = readdirSync(path).sort();
    const sortedExpected = [...expected].sort();
    if (actual.length !== sortedExpected.length ||
        actual.some((entry, index) => entry !== sortedExpected[index])) {
        throw new Error(`${basename(path)} has an unexpected ceremony layout`);
    }
}

function mkdirPrivate(path: string): void {
    mkdirSync(path, { mode: 0o700 });
    chmodSync(path, 0o700);
}

function writeExclusive(path: string, data: Buffer, mode: number): void {
    const fd = openSync(path, 'wx', mode);
    try {
        writeFileSync(fd, data);
        fsyncSync(fd);
    } finally {
        closeSync(fd);
    }
    chmodSync(path, mode);
}

function syncDirectory(path: string): void {
    const fd = openSync(path, 'r');
    try {
        fsyncSync(fd);
    } finally {
        closeSync(fd);
    }
}

function hashFile(path: string): string {
    return sha256Bytes(readFileSync(path)).toString('hex');
}

function isWithin(root: string, candidate: string): boolean {
    const rel = relative(root, candidate);
    return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

function exactHex(value: unknown, size: number, label: string): Buffer {
    if (typeof value !== 'string' || !new RegExp(`^[0-9a-f]{${size * 2}}$`).test(value)) {
        throw new Error(`${label} must be ${size} bytes of lowercase hex`);
    }
    return Buffer.from(value, 'hex');
}

function lowerHex(value: unknown, size: number, label: string): string {
    return exactHex(value, size, label).toString('hex');
}

function exactFlatObject<const Keys extends readonly string[]>(
    value: unknown,
    keys: Keys,
    label: string,
): Record<Keys[number], string> {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
        throw new Error(`${label} must be a JSON object`);
    }
    const object = value as Record<string, unknown>;
    const actual = Object.keys(object).sort();
    const expected = [...keys].sort();
    if (actual.length !== expected.length ||
        actual.some((key, index) => key !== expected[index]) ||
        Object.values(object).some(entry => typeof entry !== 'string')) {
        throw new Error(`${label} must contain only the string schema allowlist`);
    }
    return object as Record<Keys[number], string>;
}

function parseJsonRejectDuplicates(encoded: Buffer, path: string): unknown {
    const text = encoded.toString('utf8');
    const keyTokens = [...text.matchAll(/"((?:\\.|[^"\\])*)"\s*:/g)]
        .map(match => JSON.parse(`"${match[1]}"`) as string);
    if (new Set(keyTokens).size !== keyTokens.length) {
        throw new Error(`${path} contains a duplicate JSON key`);
    }
    try {
        return JSON.parse(text);
    } catch (error) {
        throw new Error(`${path} is not valid JSON: ${safeError(error)}`);
    }
}

function safeError(error: unknown): string {
    return error instanceof Error ? error.message : String(error);
}

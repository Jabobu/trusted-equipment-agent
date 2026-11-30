// Shared atomic-attestation heavy-open package builder.
//
// This builder intentionally exposes only the Task 23B.2 protocol: a persisted
// 256-byte OpeningRequestV1, a 266-byte CellCommitmentStatementV2, one atomic
// 442-byte PlatformAttestationV1 evidence object, and one 356-byte
// OpeningAuthorizationV1 signed by the request key.

import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { createPrivateKey, createPublicKey } from 'node:crypto';

import {
    buildOpeningAuthorizationV1,
    buildOpeningRequestV1,
    openingAuthorizationCommitment,
    openingRequestHash,
    signOpeningAuthorizationV1,
} from './atomic_attestation_protocol.js';
import {
    buildCellCommitmentStatement,
    computeOpeningCommitmentChallenge,
    field32,
    signCellCommitmentStatement,
} from './cell_commitment_statement.js';
import {
    ATTESTATION_PROFILE_ID,
    HARDWARE_PROFILE_ID,
    POLICY_EPOCH,
    VERIFICATION_POLICY_ID,
} from './device_admission_artifacts.js';
import {
    buildPlatformAttestationEvidence,
    buildPlatformAttestationTranscript,
    computeAttestationKeyId,
    computeOpeningPlatformChallenge,
    parseAndVerifyPlatformAttestationEvidence,
    sha256Bytes,
    signPlatformAttestationTranscript,
} from './platform_attestation.js';
import {
    MAX_CMD_SIZE,
    MAX_SENSOR_SIZE,
    RECEIPT_SIZE,
    OFF_CLIENT_COSIG,
    OFF_JETSON_SIG,
    buildMockReceipt,
    buildSingleLeafRegistryPath,
    bytes32ToField,
    computeClientAuthorizationKeyCommitment,
    computeDealTermsCommitment,
    computePartialOpenNullifier,
    computeSessionReceiptKeyCommitment,
    cosignReceipt,
    fieldToJobIdBytes,
    generateTestKeypair,
    signReceipt,
    type HeavyOpenPublicInputs,
    type PartialOpenHandle,
} from './utils.js';
import { poseidon2Hash } from './vk_whitelist_tree.js';

export interface TestKeypair {
    publicKey: any;
    privateKey: any;
    pubkeyX: Buffer;
    pubkeyY: Buffer;
}

export interface AtomicTestDevice {
    deviceId: Buffer;
    attestationKeyId: Buffer;
    admissionAuthorityKeyHash: Fr;
    taShdrMeasurement: Buffer;
    taRuntimeMeasurement: Buffer;
    teeRuntimeMeasurement: Buffer;
}

export interface GoldenHeavyOpenPackage {
    dealId: Fr;
    operator: AztecAddress;
    cellAddress: AztecAddress;
    clientAddress: AztecAddress;
    clientEcdsaKey: TestKeypair;
    jetsonEcdsaKey: TestKeypair;
    attestationEcdsaKey: TestKeypair;
    testDevice: AtomicTestDevice;

    openingRequest: Buffer;
    openingRequestHash: Buffer;
    commitmentStatement: Buffer;
    commitmentStatementSignature: Buffer;
    commitmentEpoch: bigint;
    attestationEvidence: Buffer;
    openingAuthorization: Buffer;
    openingAuthSignature: Buffer;

    rulesCid: Fr;
    escrowAmount: Fr;
    maxTransitions: Fr;
    tokenAddress: AztecAddress;

    sessionReceiptKeyHash: Fr;
    registeredCellLeaf: Fr;
    admissionProfileCommitment: Fr;
    registryRoot: Fr;
    cellCommitment: Fr;
    availabilityEpochSnapshot: Fr;
    deviceBindingCommitment: Fr;
    openingAuthorizationHash: Fr;
    dealTermsCommitment: Fr;
    clientAuthorizationKeyCommitment: Fr;
    sessionReceiptKeyCommitment: Fr;
    chainContext: Fr;
    registryAddress: Fr;

    receipt0Bytes: Buffer;
    receipt0Hash: Fr;
    heavyOpenPublicInputs: HeavyOpenPublicInputs;
    partialOpenHandle: PartialOpenHandle;
    partialOpenNullifier: Fr;
    occupyForOpenArgs: {
        cellCommitment: Fr;
        availabilityEpochSnapshot: Fr;
        dealTermsCommitment: Fr;
    };

    registryMerklePath: Fr[];
    registryMerkleIndexBits: boolean[];
    command0Data: Buffer;
    command0Len: number;
    sensor0Data: Buffer;
    sensor0Len: number;
}

// Test-only private-key material is permitted here because this fixture is not
// an enrollment artifact and is never accepted by production parsers.
export interface TestDeviceBundle {
    profile: 'platform-attestation-v1-test-fixture';
    deviceIdHex: string;
    attestationKeyIdHex: string;
    attestationPrivateKeyPem: string;
    admissionAuthorityKeyHash: string;
    taShdrMeasurementHex: string;
    taRuntimeMeasurementHex: string;
    teeRuntimeMeasurementHex: string;
    admissionProfileCommitment?: string;
    cellCommitment?: string;
    chainContext?: string;
    registryAddress?: string;
    commitmentEpoch?: string;
    cellCommitmentStatementHash?: string;
}

export interface GoldenOverrides {
    dealId?: Fr;
    operator?: AztecAddress;
    cellAddress?: AztecAddress;
    clientAddress?: AztecAddress;
    cellCommitment?: Fr;
    commitmentEpoch?: bigint;
    chainContext?: Fr;
    registryAddress?: Fr;
    availabilityEpochSnapshot?: Fr;
    rulesCid?: Fr;
    escrowAmount?: Fr;
    maxTransitions?: Fr;
    tokenAddress?: AztecAddress;
    testDeviceBundle?: TestDeviceBundle;
    clientEcdsaKey?: TestKeypair;
    jetsonEcdsaKey?: TestKeypair;
    attestationEcdsaKey?: TestKeypair;
    receipt0Bytes?: Buffer;
}

export const DEFAULT_ESCROW_AMOUNT = new Fr(1000n);
export const DEFAULT_MAX_TRANSITIONS = new Fr(100n);

const ZERO_32 = Buffer.alloc(32, 0);
const FIXED_TIMESTAMP_MS = 1_700_000_000_000n;
const DEFAULT_DEVICE_ID = sha256Bytes(Buffer.from('MFG_TEST_DEVICE_ID_V1', 'ascii'));
const DEFAULT_AUTHORITY_KEY_HASH = bytes32ToField(
    sha256Bytes(Buffer.from('MFG_TEST_ADMISSION_AUTHORITY_KEY_V1', 'ascii')),
);
const DEFAULT_TA_SHDR = sha256Bytes(Buffer.from('MFG_TEST_TA_SHDR_V1', 'ascii'));
const DEFAULT_TA_RUNTIME = sha256Bytes(Buffer.from('MFG_TEST_TA_RUNTIME_V1', 'ascii'));
const DEFAULT_TEE_RUNTIME = sha256Bytes(Buffer.from('MFG_TEST_TEE_RUNTIME_V1', 'ascii'));

function keypairFromPrivatePem(pem: string): TestKeypair {
    const privateKey = createPrivateKey(pem);
    const publicKey = createPublicKey(privateKey);
    const jwk = publicKey.export({ format: 'jwk' });
    if (jwk.crv !== 'P-256' || jwk.x === undefined || jwk.y === undefined) {
        throw new Error('test attestation private key must be P-256');
    }
    return {
        privateKey,
        publicKey,
        pubkeyX: Buffer.from(jwk.x, 'base64url'),
        pubkeyY: Buffer.from(jwk.y, 'base64url'),
    };
}

function exactHex(value: string, size: number, label: string): Buffer {
    if (!new RegExp(`^[0-9a-f]{${size * 2}}$`).test(value)) {
        throw new Error(`${label} must be ${size} bytes of lowercase hex`);
    }
    return Buffer.from(value, 'hex');
}

async function deriveAdmission(device: AtomicTestDevice): Promise<{
    firmwareProfileId: Fr;
    admissionProfileCommitment: Fr;
    registeredCellLeaf: Fr;
}> {
    const firmwareProfileId = await poseidon2Hash([
        Fr.fromBufferReduce(device.taShdrMeasurement),
        Fr.fromBufferReduce(device.taRuntimeMeasurement),
        Fr.fromBufferReduce(device.teeRuntimeMeasurement),
        POLICY_EPOCH,
    ]);
    const admissionProfileCommitment = await poseidon2Hash([
        HARDWARE_PROFILE_ID,
        firmwareProfileId,
        ATTESTATION_PROFILE_ID,
        VERIFICATION_POLICY_ID,
    ]);
    const registrationAuthorityId = Fr.fromBufferReduce(sha256Bytes(Buffer.concat([
        Buffer.from('MFG_REGISTRATION_AUTHORITY_V1', 'ascii'),
        field32(device.admissionAuthorityKeyHash),
    ])));
    const hardwareLeaf = await poseidon2Hash([
        Fr.fromBufferReduce(device.deviceId),
        Fr.fromBufferReduce(device.attestationKeyId),
        device.admissionAuthorityKeyHash,
        registrationAuthorityId,
        HARDWARE_PROFILE_ID,
    ]);
    return {
        firmwareProfileId,
        admissionProfileCommitment,
        registeredCellLeaf: await poseidon2Hash([
            hardwareLeaf,
            firmwareProfileId,
            ATTESTATION_PROFILE_ID,
            VERIFICATION_POLICY_ID,
        ]),
    };
}

function makeOpeningEvidence(params: {
    device: AtomicTestDevice;
    receiptKey: TestKeypair;
    attestationKey: TestKeypair;
    challenge: Buffer;
}): Buffer {
    const transcript = buildPlatformAttestationTranscript({
        purpose: 'opening',
        challenge: params.challenge,
        deviceId: params.device.deviceId,
        attestationKeyId: params.device.attestationKeyId,
        receiptPublicKey: Buffer.concat([
            params.receiptKey.pubkeyX,
            params.receiptKey.pubkeyY,
        ]),
        taSignedHeaderMeasurement: params.device.taShdrMeasurement,
        taRuntimeMeasurement: params.device.taRuntimeMeasurement,
        teeRuntimeMeasurement: params.device.teeRuntimeMeasurement,
    });
    const evidence = buildPlatformAttestationEvidence({
        transcript,
        attestationPublicKey: Buffer.concat([
            params.attestationKey.pubkeyX,
            params.attestationKey.pubkeyY,
        ]),
        signature: signPlatformAttestationTranscript(
            transcript,
            params.attestationKey.privateKey,
        ),
    });
    parseAndVerifyPlatformAttestationEvidence(evidence, {
        purpose: 'opening',
        challenge: params.challenge,
        deviceId: params.device.deviceId,
        attestationKeyId: params.device.attestationKeyId,
    });
    return evidence;
}

export async function buildGoldenHeavyOpenPackage(
    overrides: GoldenOverrides = {},
): Promise<GoldenHeavyOpenPackage> {
    const clientEcdsaKey = overrides.clientEcdsaKey ?? generateTestKeypair();
    const jetsonEcdsaKey = overrides.jetsonEcdsaKey ?? generateTestKeypair();
    const bundle = overrides.testDeviceBundle;
    if (bundle !== undefined && bundle.profile !== 'platform-attestation-v1-test-fixture') {
        throw new Error('legacy test-device bundle rejected; regenerate the atomic fixture');
    }
    const attestationEcdsaKey = overrides.attestationEcdsaKey ?? (
        bundle === undefined
            ? generateTestKeypair()
            : keypairFromPrivatePem(bundle.attestationPrivateKeyPem)
    );
    const attestationPublicKey = Buffer.concat([
        attestationEcdsaKey.pubkeyX,
        attestationEcdsaKey.pubkeyY,
    ]);
    const computedAttestationKeyId = computeAttestationKeyId(attestationPublicKey);
    const testDevice: AtomicTestDevice = bundle === undefined ? {
        deviceId: DEFAULT_DEVICE_ID,
        attestationKeyId: computedAttestationKeyId,
        admissionAuthorityKeyHash: DEFAULT_AUTHORITY_KEY_HASH,
        taShdrMeasurement: DEFAULT_TA_SHDR,
        taRuntimeMeasurement: DEFAULT_TA_RUNTIME,
        teeRuntimeMeasurement: DEFAULT_TEE_RUNTIME,
    } : {
        deviceId: exactHex(bundle.deviceIdHex, 32, 'device ID'),
        attestationKeyId: exactHex(bundle.attestationKeyIdHex, 32, 'attestation key ID'),
        admissionAuthorityKeyHash: Fr.fromString(bundle.admissionAuthorityKeyHash),
        taShdrMeasurement: exactHex(bundle.taShdrMeasurementHex, 32, 'TA signed-header measurement'),
        taRuntimeMeasurement: exactHex(bundle.taRuntimeMeasurementHex, 32, 'TA runtime measurement'),
        teeRuntimeMeasurement: exactHex(bundle.teeRuntimeMeasurementHex, 32, 'TEE runtime measurement'),
    };
    if (!testDevice.attestationKeyId.equals(computedAttestationKeyId)) {
        throw new Error('test-device attestation key ID does not match its P-256 key');
    }

    const dealId = bytes32ToField(fieldToJobIdBytes(overrides.dealId ?? Fr.random()));
    if (dealId.isZero()) throw new Error('deal ID must be nonzero');
    const operator = overrides.operator ?? await AztecAddress.random();
    const cellAddress = overrides.cellAddress ?? operator;
    const clientAddress = overrides.clientAddress ?? operator;
    const cellCommitment = overrides.cellCommitment ?? Fr.random();
    const commitmentEpoch = overrides.commitmentEpoch ?? 1n;
    const chainContext = overrides.chainContext ?? new Fr(31337n);
    const registryAddress = overrides.registryAddress ?? new Fr(0x5245474953545259n);
    const availabilityEpochSnapshot = overrides.availabilityEpochSnapshot ?? Fr.ZERO;
    const rulesCid = overrides.rulesCid ?? Fr.ZERO;
    const escrowAmount = overrides.escrowAmount ?? DEFAULT_ESCROW_AMOUNT;
    const maxTransitions = overrides.maxTransitions ?? DEFAULT_MAX_TRANSITIONS;
    const tokenAddress = overrides.tokenAddress ?? AztecAddress.fromBigIntUnsafe(
        0x07071707170717071707170717071707170717071707170717071707170707n,
    );

    const admission = await deriveAdmission(testDevice);
    if (bundle?.admissionProfileCommitment !== undefined &&
        !admission.admissionProfileCommitment.equals(
            Fr.fromString(bundle.admissionProfileCommitment),
        )) {
        throw new Error('test-device admission profile commitment mismatch');
    }
    const registeredCellLeaf = admission.registeredCellLeaf;
    const registryMerkle = await buildSingleLeafRegistryPath(registeredCellLeaf);
    const registryRoot = registryMerkle.root;
    const receiptPublicKey = Buffer.concat([
        jetsonEcdsaKey.pubkeyX,
        jetsonEcdsaKey.pubkeyY,
    ]);
    const clientPublicKey = Buffer.concat([
        clientEcdsaKey.pubkeyX,
        clientEcdsaKey.pubkeyY,
    ]);
    const openingRequest = buildOpeningRequestV1({
        dealId,
        chainContext,
        registryAddress,
        registryRoot,
        registeredCellLeaf,
        clientAuthorizationPublicKey: clientPublicKey,
    });
    const requestHash = openingRequestHash(openingRequest);
    const commitmentStatement = buildCellCommitmentStatement({
        purpose: 'opening',
        chainContext,
        registryAddress,
        registeredCellLeaf,
        cellCommitment,
        commitmentEpoch,
        challenge: computeOpeningCommitmentChallenge(
            requestHash,
            availabilityEpochSnapshot,
        ),
        receiptPublicKeyHash: sha256Bytes(receiptPublicKey),
        policyContext: admission.admissionProfileCommitment,
    });
    const commitmentStatementSignature = signCellCommitmentStatement(
        commitmentStatement,
        jetsonEcdsaKey.privateKey,
    );
    const attestationEvidence = makeOpeningEvidence({
        device: testDevice,
        receiptKey: jetsonEcdsaKey,
        attestationKey: attestationEcdsaKey,
        challenge: computeOpeningPlatformChallenge(
            requestHash,
            sha256Bytes(commitmentStatement),
        ),
    });
    const sessionReceiptKeyHashBytes = sha256Bytes(receiptPublicKey);
    const sessionReceiptKeyHash = Fr.fromBufferReduce(sessionReceiptKeyHashBytes);
    const deviceBindingCommitment = await poseidon2Hash([
        registeredCellLeaf,
        sessionReceiptKeyHash,
    ]);
    const openingAuthorization = buildOpeningAuthorizationV1({
        dealId,
        registryRoot,
        admissionProfileCommitment: admission.admissionProfileCommitment,
        deviceBindingCommitment,
        cellCommitment,
        availabilityEpochSnapshot,
        sessionReceiptKeyHash: sessionReceiptKeyHashBytes,
        openingRequestHash: requestHash,
        openingStatementHash: sha256Bytes(commitmentStatement),
        platformEvidenceHash: sha256Bytes(attestationEvidence),
    });
    const openingAuthSignature = signOpeningAuthorizationV1(
        openingAuthorization,
        clientEcdsaKey.privateKey,
    );
    const openingAuthorizationHash = openingAuthorizationCommitment(openingAuthSignature);
    const dealTermsCommitment = await computeDealTermsCommitment({
        dealId,
        rulesCid,
        escrowAmount,
        maxTransitions,
        registryRoot,
        admissionProfileCommitment: admission.admissionProfileCommitment,
        deviceBindingCommitment,
        cellCommitment,
        availabilityEpochSnapshot,
        openingAuthorizationHash,
        cellAddress,
        clientAddress,
        tokenAddress,
    });

    const command0Data = Buffer.alloc(MAX_CMD_SIZE, 0);
    const sensor0Data = Buffer.alloc(MAX_SENSOR_SIZE, 0);
    const jobId = fieldToJobIdBytes(dealId);
    const receipt0Bytes = overrides.receipt0Bytes === undefined
        ? buildMockReceipt({
            jobId,
            sequence: 0,
            prevHash: ZERO_32,
            commandDigest: sha256Bytes(Buffer.concat([jobId, clientPublicKey])),
            verdict: 0,
            sensorDigest: sha256Bytes(Buffer.from(
                'MFG_SYNTHETIC_INITIAL_SENSOR_ANCHOR_V1',
                'ascii',
            )),
            postFkOk: 0,
            timestampMs: FIXED_TIMESTAMP_MS,
        })
        : Buffer.from(overrides.receipt0Bytes);
    if (receipt0Bytes.length !== RECEIPT_SIZE) {
        throw new Error(`preserved receipt_0 must be exactly ${RECEIPT_SIZE} bytes`);
    }
    if (!receipt0Bytes.subarray(0, 32).equals(jobId) ||
        receipt0Bytes.readUInt32LE(32) !== 0) {
        throw new Error('preserved receipt_0 must bind the same deal ID at sequence 0');
    }
    if (overrides.receipt0Bytes === undefined) {
        signReceipt(receipt0Bytes, jetsonEcdsaKey.privateKey)
            .copy(receipt0Bytes, OFF_JETSON_SIG);
        cosignReceipt(receipt0Bytes, clientEcdsaKey.privateKey)
            .copy(receipt0Bytes, OFF_CLIENT_COSIG);
    }
    const receipt0Hash = bytes32ToField(sha256Bytes(receipt0Bytes));
    const clientAuthorizationKeyCommitment = computeClientAuthorizationKeyCommitment(
        dealId,
        clientEcdsaKey.pubkeyX,
        clientEcdsaKey.pubkeyY,
    );
    const sessionReceiptKeyCommitment = computeSessionReceiptKeyCommitment(
        dealId,
        jetsonEcdsaKey.pubkeyX,
        jetsonEcdsaKey.pubkeyY,
    );
    const occupiedEpoch = new Fr(availabilityEpochSnapshot.toBigInt() + 1n);
    const partialOpenHandle = { dealTermsCommitment, cellCommitment, occupiedEpoch };
    const partialOpenNullifier = await computePartialOpenNullifier(
        dealTermsCommitment,
        cellCommitment,
        occupiedEpoch,
    );
    const heavyOpenPublicInputs: HeavyOpenPublicInputs = {
        receipt0Hash,
        dealId,
        sequence: Fr.ZERO,
        registryRoot,
        deviceBindingCommitment,
        cellCommitment,
        openingAuthorizationHash,
        availabilityEpochSnapshot,
        sessionReceiptKeyHash,
        admissionProfileCommitment: admission.admissionProfileCommitment,
        clientAuthorizationKeyCommitment,
        sessionReceiptKeyCommitment,
        chainContext,
        registryAddress,
    };

    return {
        dealId,
        operator,
        cellAddress,
        clientAddress,
        clientEcdsaKey,
        jetsonEcdsaKey,
        attestationEcdsaKey,
        testDevice,
        openingRequest,
        openingRequestHash: requestHash,
        commitmentStatement,
        commitmentStatementSignature,
        commitmentEpoch,
        attestationEvidence,
        openingAuthorization,
        openingAuthSignature,
        rulesCid,
        escrowAmount,
        maxTransitions,
        tokenAddress,
        sessionReceiptKeyHash,
        registeredCellLeaf,
        admissionProfileCommitment: admission.admissionProfileCommitment,
        registryRoot,
        cellCommitment,
        availabilityEpochSnapshot,
        deviceBindingCommitment,
        openingAuthorizationHash,
        dealTermsCommitment,
        clientAuthorizationKeyCommitment,
        sessionReceiptKeyCommitment,
        chainContext,
        registryAddress,
        receipt0Bytes,
        receipt0Hash,
        heavyOpenPublicInputs,
        partialOpenHandle,
        partialOpenNullifier,
        occupyForOpenArgs: {
            cellCommitment,
            availabilityEpochSnapshot,
            dealTermsCommitment,
        },
        registryMerklePath: registryMerkle.path,
        registryMerkleIndexBits: registryMerkle.indexBits,
        command0Data,
        command0Len: 0,
        sensor0Data,
        sensor0Len: 0,
    };
}

// A Registry-address change changes the persisted request and therefore every
// downstream hash/signature. Rebuild the package instead of patching fields.
export async function rebindGoldenHeavyOpenPackageToRegistry(params: {
    golden: GoldenHeavyOpenPackage;
    testDeviceBundle?: TestDeviceBundle;
    registryAddress: Fr;
    chainContext?: Fr;
}): Promise<GoldenHeavyOpenPackage> {
    return buildGoldenHeavyOpenPackage({
        dealId: params.golden.dealId,
        operator: params.golden.operator,
        cellAddress: params.golden.cellAddress,
        clientAddress: params.golden.clientAddress,
        cellCommitment: params.golden.cellCommitment,
        commitmentEpoch: params.golden.commitmentEpoch,
        chainContext: params.chainContext ?? params.golden.chainContext,
        registryAddress: params.registryAddress,
        availabilityEpochSnapshot: params.golden.availabilityEpochSnapshot,
        rulesCid: params.golden.rulesCid,
        escrowAmount: params.golden.escrowAmount,
        maxTransitions: params.golden.maxTransitions,
        tokenAddress: params.golden.tokenAddress,
        testDeviceBundle: params.testDeviceBundle,
        clientEcdsaKey: params.golden.clientEcdsaKey,
        jetsonEcdsaKey: params.golden.jetsonEcdsaKey,
        attestationEcdsaKey: params.golden.attestationEcdsaKey,
        receipt0Bytes: params.golden.receipt0Bytes,
    });
}

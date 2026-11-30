/** Build the atomic accept_and_open witness from role-owned live artifacts. */

import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { verify } from 'node:crypto';
import { readFileSync } from 'node:fs';

import {
    openingAuthorizationCommitment,
    openingAuthorizationDigest,
    openingRequestHash,
    parseOpeningAuthorizationV1,
    parseOpeningRequestV1,
    verifyOpeningAuthorizationV1,
} from '../../scripts/lib/atomic_attestation_protocol.js';
import {
    assertCellCommitmentFields,
    computeOpeningCommitmentChallenge,
    parseCellCommitmentStatement,
    verifyCellCommitmentStatementSignature,
} from '../../scripts/lib/cell_commitment_statement.js';
import {
    ATTESTATION_PROFILE_ID,
    HARDWARE_PROFILE_ID,
    POLICY_EPOCH,
    VERIFICATION_POLICY_ID,
} from '../../scripts/lib/device_admission_artifacts.js';
import {
    assertCanonicalLowSSignature,
    assertCanonicalP256PublicKey,
    computeOpeningPlatformChallenge,
    parseAndVerifyPlatformAttestationEvidence,
    sha256Bytes,
} from '../../scripts/lib/platform_attestation.js';
import {
    MAX_CMD_SIZE,
    MAX_SENSOR_SIZE,
    OFF_CLIENT_COSIG,
    OFF_JETSON_SIG,
    OFF_ORIGIN_HASH,
    OFF_RECEIPT_DOMAIN,
    RECEIPT_SIZE,
    RECEIPT_V2_DOMAIN,
    SIGNABLE_SIZE,
    bytes32ToField,
    computeClientAuthorizationKeyCommitment,
    computePartialOpenNullifier,
    computeSessionReceiptKeyCommitment,
    field32,
    type HeavyOpenPublicInputs,
    type PartialOpenHandle,
} from '../../scripts/lib/utils.js';
import { validateProfileSelection } from '../../scripts/lib/prc_lease.js';
import { checkLeaseTerms } from '../../scripts/lib/lease_terms.js';
import { poseidon2Hash } from '../../scripts/lib/vk_whitelist_tree.js';
import type {
    GoldenHeavyOpenPackage,
    TestKeypair,
} from '../../scripts/lib/accept_and_open_builder.js';

export interface LiveAcceptAndOpenFiles {
    manifestPath: string;
    privateStatePath: string;
    registrationBundlePath: string;
    openingPackagePath: string;
    openingAuthorizationPath: string;
    receipt0ReadyPath: string;
    prcTermsPath?: string;
}

export interface LiveAcceptAndOpenOptions extends LiveAcceptAndOpenFiles {
    registryMerklePath?: string[];
    registryMerkleIndexBits?: boolean[];
}

type Json = Record<string, any>;
const REGISTRY_TREE_DEPTH = 8;
const BN254_MODULUS = BigInt(
    '0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001',
);
const ZERO_ADDRESS = AztecAddress.fromBigIntUnsafe(0n);

export async function buildLiveAcceptAndOpenPackage(
    options: LiveAcceptAndOpenOptions,
): Promise<GoldenHeavyOpenPackage> {
    const manifest = readJson(options.manifestPath);
    const privateState = readJson(options.privateStatePath);
    const registrationBundle = readJson(options.registrationBundlePath);
    const openingPackage = readJson(options.openingPackagePath);
    const authorizationMessage = readJson(options.openingAuthorizationPath);
    const receipt0Ready = readJson(options.receipt0ReadyPath);

    requireSchema(registrationBundle, 'atomic_device_registration_bundle/v1', 'registration bundle');
    requireSchema(openingPackage, 'distributed_comms_v2', 'OpeningPackage');
    requireSchema(authorizationMessage, 'distributed_comms_v2', 'OpeningAuthorization');
    if (openingPackage.message_type !== 'OpeningPackage' ||
        authorizationMessage.message_type !== 'OpeningAuthorization') {
        throw new Error('live opening artifacts have wrong message type');
    }
    if (openingPackage.run_id !== authorizationMessage.run_id ||
        openingPackage.deal_id !== authorizationMessage.deal_id) {
        throw new Error('OpeningPackage and OpeningAuthorization identity mismatch');
    }

    const openingRequest = exactHex(openingPackage.opening_request_hex, 256, 'opening_request_hex');
    const request = parseOpeningRequestV1(openingRequest);
    const requestHash = openingRequestHash(openingRequest);
    assertHexEquals(openingPackage.opening_request_hash, requestHash, 'opening_request_hash');
    assertFrEquals(request.dealId, frFromHex(openingPackage.deal_id, 'deal_id'), 'deal_id');

    const commitmentStatement = exactHex(
        openingPackage.cell_commitment_statement_hex,
        266,
        'cell_commitment_statement_hex',
    );
    const commitmentStatementSignature = exactHex(
        openingPackage.cell_commitment_statement_signature_hex,
        64,
        'cell_commitment_statement_signature_hex',
    );
    const statement = parseCellCommitmentStatement(commitmentStatement);
    const availabilityEpochSnapshot = frFromHex(
        openingPackage.availability_epoch_snapshot,
        'availability_epoch_snapshot',
    );
    if (availabilityEpochSnapshot.toBigInt() === BN254_MODULUS - 1n) {
        throw new Error('availability epoch overflow at OPEN transition');
    }
    const attestationEvidence = exactHex(
        openingPackage.platform_attestation_evidence_hex,
        442,
        'platform_attestation_evidence_hex',
    );
    const evidence = parseAndVerifyPlatformAttestationEvidence(attestationEvidence, {
        purpose: 'opening',
        challenge: computeOpeningPlatformChallenge(requestHash, statement.statementHash),
    });
    verifyCellCommitmentStatementSignature(
        commitmentStatement,
        commitmentStatementSignature,
        evidence.receiptPublicKey,
    );

    const admissionAuthorityKeyHash = frFromHex(
        registrationBundle.admission_authority_key_hash ??
            manifest.registry?.admission_authority_key_hash,
        'admission_authority_key_hash',
    );
    assertBundleEvidence(registrationBundle, evidence);
    const firmwareProfileId = await poseidon2Hash([
        Fr.fromBufferReduce(evidence.taSignedHeaderMeasurement),
        Fr.fromBufferReduce(evidence.taRuntimeMeasurement),
        Fr.fromBufferReduce(evidence.teeRuntimeMeasurement),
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
        field32(admissionAuthorityKeyHash),
    ])));
    const hardwareLeaf = await poseidon2Hash([
        Fr.fromBufferReduce(evidence.deviceId),
        Fr.fromBufferReduce(evidence.attestationKeyId),
        admissionAuthorityKeyHash,
        registrationAuthorityId,
        HARDWARE_PROFILE_ID,
    ]);
    const registeredCellLeaf = await poseidon2Hash([
        hardwareLeaf,
        firmwareProfileId,
        ATTESTATION_PROFILE_ID,
        VERIFICATION_POLICY_ID,
    ]);

    const registryPath = parseRegistryPath(options, authorizationMessage);
    const registryRoot = await foldRegistryPath(
        registeredCellLeaf,
        registryPath.path,
        registryPath.indexBits,
    );
    assertFrEquals(registryRoot, request.registryRoot, 'registry_root');
    assertFrEquals(registeredCellLeaf, request.registeredCellLeaf, 'registered_cell_leaf');
    assertArtifactField(openingPackage, 'registry_root', registryRoot);
    assertArtifactField(openingPackage, 'registered_cell_leaf', registeredCellLeaf);
    assertArtifactField(openingPackage, 'admission_profile_commitment', admissionProfileCommitment);

    const receiptPublicKeyHash = sha256Bytes(evidence.receiptPublicKey);
    const sessionReceiptKeyHash = Fr.fromBufferReduce(receiptPublicKeyHash);
    const deviceBindingCommitment = await poseidon2Hash([
        registeredCellLeaf,
        sessionReceiptKeyHash,
    ]);
    assertCellCommitmentFields(statement, {
        purpose: 'opening',
        chainContext: request.chainContext,
        registryAddress: request.registryAddress,
        registeredCellLeaf,
        cellCommitment: frFromHex(openingPackage.cell_commitment, 'cell_commitment'),
        commitmentEpoch: BigInt(requiredString(openingPackage.commitment_epoch, 'commitment_epoch')),
        challenge: computeOpeningCommitmentChallenge(requestHash, availabilityEpochSnapshot),
        receiptPublicKeyHash,
        policyContext: admissionProfileCommitment,
    });
    assertArtifactField(openingPackage, 'session_receipt_key_hash', sessionReceiptKeyHash);
    assertArtifactField(openingPackage, 'device_binding_commitment', deviceBindingCommitment);
    assertHexEquals(openingPackage.platform_evidence_hash, evidence.evidenceHash, 'platform_evidence_hash');
    assertHexEquals(
        openingPackage.cell_commitment_statement_hash,
        statement.statementHash,
        'cell_commitment_statement_hash',
    );

    const openingAuthorization = exactHex(
        authorizationMessage.opening_authorization_hex,
        356,
        'opening_authorization_hex',
    );
    const openingAuthSignature = exactHex(
        authorizationMessage.client_authorization_signature,
        64,
        'client_authorization_signature',
    );
    verifyOpeningAuthorizationV1(openingAuthorization, openingAuthSignature, openingRequest);
    const parsedAuthorization = parseOpeningAuthorizationV1(openingAuthorization);
    assertAuthorizationFields(parsedAuthorization, {
        requestHash,
        statementHash: statement.statementHash,
        evidenceHash: evidence.evidenceHash,
        registryRoot,
        admissionProfileCommitment,
        deviceBindingCommitment,
        cellCommitment: statement.cellCommitment,
        availabilityEpochSnapshot,
        sessionReceiptKeyHash: receiptPublicKeyHash,
    });
    assertHexEquals(
        authorizationMessage.opening_authorization_digest,
        openingAuthorizationDigest(openingAuthorization),
        'opening_authorization_digest',
    );
    const openingAuthorizationHash = openingAuthorizationCommitment(openingAuthSignature);
    assertArtifactField(
        authorizationMessage,
        'opening_authorization_commitment',
        openingAuthorizationHash,
    );

    assertPrivateState(privateState, statement);
    const dealId = request.dealId;
    const clientPublicKey = request.clientAuthorizationPublicKey;
    validateProfileSelection(manifest.execution_profile, authorizationMessage.execution_profile,
        options.prcTermsPath !== undefined,
        authorizationMessage.execution_profile_signature === undefined ? undefined : exactHex(authorizationMessage.execution_profile_signature,64,'PRC profile signature'),
        dealId.toBuffer(), frFromHex(authorizationMessage.deal_terms_commitment,'deal_terms_commitment').toBuffer(), clientPublicKey);
    const receipt0Bytes = exactHex(receipt0Ready.receipt_0_hex, RECEIPT_SIZE, 'receipt_0_hex');
    validateReceipt0(receipt0Bytes, dealId, clientPublicKey, evidence.receiptPublicKey, receipt0Ready);
    const receipt0Hash = bytes32ToField(sha256Bytes(receipt0Bytes));
    const clientEcdsaKey = keypairFromPubkey(clientPublicKey);
    const jetsonEcdsaKey = keypairFromPubkey(evidence.receiptPublicKey);
    const attestationEcdsaKey = keypairFromPubkey(evidence.attestationPublicKey);

    const cellAddress = parseAddress(manifest.parties?.cell_address);
    const clientAddress = parseAddress(manifest.parties?.client_address);
    const tokenAddress = parseAddress(manifest.deployed?.token_address);
    const rulesCid = requiredFr(manifest.deal_terms?.rules_cid, 'rules_cid');
    let escrowAmount!: Fr;
    let maxTransitions!: Fr;
    const checkedTerms = await checkLeaseTerms({
        jobId: dealId,
        rulesCid: () => rulesCid,
        commitmentInputs: () => {
            escrowAmount = requiredFr(manifest.deal_terms?.escrow_amount, 'escrow_amount');
            maxTransitions = requiredFr(manifest.deal_terms?.max_transitions, 'max_transitions');
            return {
                dealId, rulesCid, escrowAmount, maxTransitions, registryRoot, admissionProfileCommitment,
                deviceBindingCommitment, cellCommitment: statement.cellCommitment, availabilityEpochSnapshot,
                openingAuthorizationHash, cellAddress, clientAddress, tokenAddress,
            };
        },
        expectedCommitment: () => frFromHex(authorizationMessage.deal_terms_commitment, 'deal_terms_commitment'),
        clientPublicKey,
        prc: options.prcTermsPath ? readJson(options.prcTermsPath) as any : undefined,
        onAgreementBody: body => {
            if (!receipt0Bytes.subarray(101, 133).equals(sha256Bytes(body)))
                throw new Error('Receipt0 does not bind PRC agreement');
        },
    });
    const dealTermsCommitment = checkedTerms.commitment;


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
    const partialOpenHandle: PartialOpenHandle = {
        dealTermsCommitment,
        cellCommitment: statement.cellCommitment,
        occupiedEpoch,
    };
    const partialOpenNullifier = await computePartialOpenNullifier(
        dealTermsCommitment,
        statement.cellCommitment,
        occupiedEpoch,
    );
    const heavyOpenPublicInputs: HeavyOpenPublicInputs = {
        receipt0Hash,
        dealId,
        sequence: Fr.ZERO,
        registryRoot,
        deviceBindingCommitment,
        cellCommitment: statement.cellCommitment,
        openingAuthorizationHash,
        availabilityEpochSnapshot,
        sessionReceiptKeyHash,
        admissionProfileCommitment,
        clientAuthorizationKeyCommitment,
        sessionReceiptKeyCommitment,
        chainContext: request.chainContext,
        registryAddress: request.registryAddress,
    };

    return {
        dealId,
        operator: cellAddress,
        cellAddress,
        clientAddress,
        clientEcdsaKey,
        jetsonEcdsaKey,
        attestationEcdsaKey,
        testDevice: {
            deviceId: evidence.deviceId,
            attestationKeyId: evidence.attestationKeyId,
            admissionAuthorityKeyHash,
            taShdrMeasurement: evidence.taSignedHeaderMeasurement,
            taRuntimeMeasurement: evidence.taRuntimeMeasurement,
            teeRuntimeMeasurement: evidence.teeRuntimeMeasurement,
        },
        openingRequest,
        openingRequestHash: requestHash,
        commitmentStatement,
        commitmentStatementSignature,
        commitmentEpoch: statement.commitmentEpoch,
        attestationEvidence,
        openingAuthorization,
        openingAuthSignature,
        rulesCid,
        escrowAmount,
        maxTransitions,
        tokenAddress,
        sessionReceiptKeyHash,
        registeredCellLeaf,
        admissionProfileCommitment,
        registryRoot,
        cellCommitment: statement.cellCommitment,
        availabilityEpochSnapshot,
        deviceBindingCommitment,
        openingAuthorizationHash,
        dealTermsCommitment,
        clientAuthorizationKeyCommitment,
        sessionReceiptKeyCommitment,
        chainContext: request.chainContext,
        registryAddress: request.registryAddress,
        receipt0Bytes,
        receipt0Hash,
        heavyOpenPublicInputs,
        partialOpenHandle,
        partialOpenNullifier,
        occupyForOpenArgs: {
            cellCommitment: statement.cellCommitment,
            availabilityEpochSnapshot,
            dealTermsCommitment,
        },
        registryMerklePath: registryPath.path,
        registryMerkleIndexBits: registryPath.indexBits,
        command0Data: Buffer.alloc(MAX_CMD_SIZE),
        command0Len: 0,
        sensor0Data: Buffer.alloc(MAX_SENSOR_SIZE),
        sensor0Len: 0,
    };
}

export function parseRegistryPath(
    options: Pick<LiveAcceptAndOpenOptions, 'registryMerklePath' | 'registryMerkleIndexBits'>,
    authorization: Json,
) {
    const pathStrings = options.registryMerklePath ?? parseJsonArray(
        authorization.registry_merkle_path_json,
        'registry_merkle_path_json',
    );
    const indexBits = options.registryMerkleIndexBits ?? parseJsonArray(
        authorization.registry_merkle_index_bits_json,
        'registry_merkle_index_bits_json',
    );
    if (pathStrings.length !== REGISTRY_TREE_DEPTH || indexBits.length !== REGISTRY_TREE_DEPTH) {
        throw new Error(`Registry membership path must have depth ${REGISTRY_TREE_DEPTH}`);
    }
    if (!indexBits.every(value => typeof value === 'boolean')) {
        throw new Error('registry Merkle index bits must be booleans');
    }
    return {
        path: pathStrings.map((value, index) => {
            if (typeof value !== 'string') throw new Error(`registry path[${index}] must be a field string`);
            return frFromHex(value, `registry path[${index}]`);
        }),
        indexBits: indexBits as boolean[],
    };
}

async function foldRegistryPath(leaf: Fr, path: Fr[], bits: boolean[]): Promise<Fr> {
    let node = leaf;
    for (let index = 0; index < path.length; index++) {
        node = bits[index]
            ? await poseidon2Hash([path[index], node])
            : await poseidon2Hash([node, path[index]]);
    }
    return node;
}

function validateReceipt0(
    receipt: Buffer,
    dealId: Fr,
    clientPublicKey: Buffer,
    receiptPublicKey: Buffer,
    artifact: Json,
): void {
    if (!receipt.subarray(0, 32).equals(field32(dealId))) throw new Error('receipt_0 job ID mismatch');
    if (receipt.readUInt32LE(32) !== 0) throw new Error('receipt_0 sequence must be zero');
    if (!receipt.subarray(36, 68).equals(Buffer.alloc(32))) throw new Error('receipt_0 prev hash must be zero');
    if (!receipt.subarray(OFF_RECEIPT_DOMAIN, OFF_RECEIPT_DOMAIN + 32).equals(RECEIPT_V2_DOMAIN)) {
        throw new Error('receipt_0 domain mismatch');
    }
    if (!receipt.subarray(OFF_ORIGIN_HASH, OFF_ORIGIN_HASH + 32).equals(Buffer.alloc(32))) {
        throw new Error('receipt_0 origin hash must be zero');
    }
    if (!receipt.subarray(68, 100).equals(sha256Bytes(Buffer.concat([field32(dealId), clientPublicKey])))) {
        throw new Error('receipt_0 command digest mismatch');
    }
    if (receipt[100] !== 0 || receipt[133] !== 0) throw new Error('receipt_0 begin-job verdict mismatch');
    if (receipt.subarray(101, 133).equals(Buffer.alloc(32))) throw new Error('receipt_0 sensor digest must be nonzero');
    const receiptSignature = Buffer.from(receipt.subarray(OFF_JETSON_SIG, OFF_JETSON_SIG + 64));
    const clientSignature = Buffer.from(receipt.subarray(OFF_CLIENT_COSIG, OFF_CLIENT_COSIG + 64));
    assertCanonicalLowSSignature(receiptSignature, 'receipt_0 Cell signature');
    assertCanonicalLowSSignature(clientSignature, 'receipt_0 client signature');
    if (!verify('sha256', receipt.subarray(0, SIGNABLE_SIZE), {
        key: assertCanonicalP256PublicKey(receiptPublicKey, 'receipt public key'),
        dsaEncoding: 'ieee-p1363',
    }, receiptSignature)) throw new Error('receipt_0 Cell signature invalid');
    const cosignable = Buffer.from(receipt);
    cosignable.fill(0, OFF_CLIENT_COSIG, OFF_CLIENT_COSIG + 64);
    if (!verify('sha256', cosignable, {
        key: assertCanonicalP256PublicKey(clientPublicKey, 'client authorization public key'),
        dsaEncoding: 'ieee-p1363',
    }, clientSignature)) throw new Error('receipt_0 client signature invalid');
    assertHexEquals(artifact.receipt_0_hash, receipt0HashFieldBytes(receipt), 'receipt_0_hash');
    assertHexEquals(artifact.client_cosig, clientSignature, 'client_cosig');
    if (artifact.client_authorization_pubkey !== undefined) {
        assertHexEquals(artifact.client_authorization_pubkey, clientPublicKey, 'client_authorization_pubkey');
    }
}

/** Canonical circuit/public-artifact encoding of SHA-256(receipt_0). */
export function receipt0HashFieldBytes(receipt: Buffer): Buffer {
    return field32(bytes32ToField(sha256Bytes(receipt)));
}

function assertAuthorizationFields(actual: ReturnType<typeof parseOpeningAuthorizationV1>, expected: {
    requestHash: Buffer;
    statementHash: Buffer;
    evidenceHash: Buffer;
    registryRoot: Fr;
    admissionProfileCommitment: Fr;
    deviceBindingCommitment: Fr;
    cellCommitment: Fr;
    availabilityEpochSnapshot: Fr;
    sessionReceiptKeyHash: Buffer;
}) {
    assertFrEquals(actual.registryRoot, expected.registryRoot, 'authorization registry root');
    assertFrEquals(actual.admissionProfileCommitment, expected.admissionProfileCommitment, 'authorization admission profile');
    assertFrEquals(actual.deviceBindingCommitment, expected.deviceBindingCommitment, 'authorization device binding');
    assertFrEquals(actual.cellCommitment, expected.cellCommitment, 'authorization cell commitment');
    assertFrEquals(actual.availabilityEpochSnapshot, expected.availabilityEpochSnapshot, 'authorization epoch');
    for (const [name, left, right] of [
        ['session receipt-key hash', actual.sessionReceiptKeyHash, expected.sessionReceiptKeyHash],
        ['request hash', actual.openingRequestHash, expected.requestHash],
        ['statement hash', actual.openingStatementHash, expected.statementHash],
        ['evidence hash', actual.platformEvidenceHash, expected.evidenceHash],
    ] as const) if (!left.equals(right)) throw new Error(`authorization ${name} mismatch`);
}

function assertBundleEvidence(bundle: Json, evidence: ReturnType<typeof parseAndVerifyPlatformAttestationEvidence>) {
    for (const [field, actual] of [
        ['device_id', evidence.deviceId],
        ['attestation_key_id', evidence.attestationKeyId],
        ['ta_shdr_measurement', evidence.taSignedHeaderMeasurement],
        ['ta_runtime_measurement', evidence.taRuntimeMeasurement],
        ['tee_runtime_measurement', evidence.teeRuntimeMeasurement],
    ] as const) assertHexEquals(bundle[field], actual, `registration bundle ${field}`);
}

function assertPrivateState(state: Json, statement: ReturnType<typeof parseCellCommitmentStatement>) {
    assertFrEquals(requiredFr(state.cell_commitment, 'private cell_commitment'), statement.cellCommitment, 'private cell_commitment');
    if (BigInt(requiredString(state.commitment_epoch, 'private commitment_epoch')) !== statement.commitmentEpoch) {
        throw new Error('private commitment epoch mismatch');
    }
}

function keypairFromPubkey(publicKey: Buffer): TestKeypair {
    return {
        publicKey: assertCanonicalP256PublicKey(publicKey, 'P-256 public key'),
        privateKey: undefined,
        pubkeyX: Buffer.from(publicKey.subarray(0, 32)),
        pubkeyY: Buffer.from(publicKey.subarray(32)),
    };
}

function exactHex(value: unknown, length: number, name: string): Buffer {
    if (typeof value !== 'string' || !new RegExp(`^[0-9a-f]{${length * 2}}$`).test(value)) {
        throw new Error(`${name} must be ${length} bytes of lowercase hex`);
    }
    return Buffer.from(value, 'hex');
}

function assertHexEquals(value: unknown, expected: Buffer, name: string) {
    const actual = exactHex(value, expected.length, name);
    if (!actual.equals(expected)) throw new Error(`${name} mismatch`);
}

function assertArtifactField(object: Json, field: string, expected: Fr) {
    assertFrEquals(frFromHex(object[field], field), expected, field);
}

function requiredFr(value: unknown, name: string): Fr {
    return frFromHex(requiredString(value, name), name);
}

function frFromHex(value: unknown, name: string): Fr {
    const text = requiredString(value, name);
    if (text.startsWith('PENDING_')) throw new Error(`${name} is pending`);
    return Fr.fromString(text.startsWith('0x') ? text : `0x${text}`);
}

function parseAddress(value: unknown): AztecAddress {
    if (typeof value !== 'string' || value.startsWith('PENDING_')) return ZERO_ADDRESS;
    return AztecAddress.fromStringUnsafe(value);
}

function requiredString(value: unknown, name: string): string {
    if (typeof value !== 'string' || value.length === 0) throw new Error(`${name} is missing`);
    return value;
}

function parseJsonArray(value: unknown, name: string): unknown[] {
    const parsed = JSON.parse(requiredString(value, name));
    if (!Array.isArray(parsed)) throw new Error(`${name} must encode a JSON array`);
    return parsed;
}

function requireSchema(object: Json, schema: string, name: string) {
    if (object.schema_version !== schema) throw new Error(`${name} schema mismatch`);
}

function assertFrEquals(actual: Fr, expected: Fr, name: string) {
    if (!actual.equals(expected)) throw new Error(`${name} mismatch`);
}

function readJson(path: string): Json {
    return JSON.parse(readFileSync(path, 'utf8')) as Json;
}

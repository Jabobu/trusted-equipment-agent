/** Strict, commissioned-profile-driven and network-independent registration post-validation. */

import { createHash, verify } from 'node:crypto';
import { lstatSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { exit } from 'node:process';

import { Fr } from '@aztec-labs/aztec.js/fields';
import { poseidon2Hash } from './lib/vk_whitelist_tree.js';

import {
    buildRegistrationAttestationContextV1,
    registrationAttestationContextHash,
} from './lib/atomic_attestation_protocol.js';
import { parseAtomicRegistrationBundle } from './lib/atomic_registration_bundle.js';
import {
    computeRegistrationCommitmentChallenge,
    parseCellCommitmentStatement,
    verifyCellCommitmentStatementSignature,
} from './lib/cell_commitment_statement.js';
import {
    ATTESTATION_PROFILE_ID,
    HARDWARE_PROFILE_ID,
    POLICY_EPOCH,
    VERIFICATION_POLICY_ID,
    computeAdmissionCertificateId,
    parseAdmissionCertificatePayloadV1,
    validateDeviceAdmissionCertificateShape,
} from './lib/device_admission_artifacts.js';
import { validateDeviceRegVkPublicShape } from './lib/device_reg_vk_public.js';
import {
    assertCanonicalLowSSignature,
    assertCanonicalP256PublicKey,
    computeRegistrationPlatformChallenge,
    parseAndVerifyPlatformAttestationEvidence,
    sha256Bytes,
} from './lib/platform_attestation.js';

export interface RegistrationEvidenceProfile {
    schema_version: 'registration_evidence_profile/v1';
    certificate_sha256: string;
    device_reg_vk_sha256: string;
    device_reg_circuit_sha256: string;
    receipt_public_key_sha256: string;
    registered_cell_leaf: string;
    policy_context: string;
    commitment_epoch: number;
    public_input_count: 8;
}

export interface RegistrationEvidenceArgs {
    runDir: string;
    certificate: string;
    vkArtifact: string;
    circuit: string;
    out: string;
    expectedRunId: string;
    proofBackend: string;
    proofThreads: number;
}

interface CliArgs {
    profile: string;
    expectedRunId: string;
    proofBackend: string;
    proofThreads: number;
    checkProfileOnly: boolean;
    evidence?: RegistrationEvidenceArgs;
}

function parseArgs(argv: string[]): CliArgs {
    const values = new Map<string, string>();
    let checkProfileOnly = false;
    for (let index = 0; index < argv.length; index++) {
        const name = argv[index];
        if (name === '--check-profile-only') {
            if (checkProfileOnly) throw new Error('duplicate argument: --check-profile-only');
            checkProfileOnly = true;
            continue;
        }
        if (![
            '--profile', '--expected-run-id', '--proof-backend', '--proof-threads',
            '--run-dir', '--certificate', '--vk-artifact', '--circuit', '--out',
        ].includes(name ?? '') || !argv[index + 1]) {
            throw new Error('invalid or incomplete registration evidence validator argument');
        }
        if (values.has(name)) throw new Error(`duplicate argument: ${name}`);
        values.set(name, argv[++index]);
    }
    const profile = values.get('--profile');
    const expectedRunId = values.get('--expected-run-id');
    const proofBackend = values.get('--proof-backend');
    const proofThreadsText = values.get('--proof-threads');
    if (!profile || !expectedRunId || !proofBackend || !proofThreadsText) {
        throw new Error('--profile, --expected-run-id, --proof-backend, and --proof-threads are required');
    }
    assertExpectedRunId(expectedRunId);
    const proofThreads = parseProofThreads(proofThreadsText);
    assertProofBackend(proofBackend);
    const evidenceNames = ['--run-dir', '--certificate', '--vk-artifact', '--circuit', '--out'];
    if (checkProfileOnly) {
        if (evidenceNames.some(name => values.has(name)) || values.size !== 4) {
            throw new Error('profile-only validation does not accept evidence arguments');
        }
        return { profile, expectedRunId, proofBackend, proofThreads, checkProfileOnly };
    }
    if (values.size !== 9 || evidenceNames.some(name => !values.has(name))) {
        throw new Error('complete evidence paths are required outside profile-only mode');
    }
    return {
        profile,
        expectedRunId,
        proofBackend,
        proofThreads,
        checkProfileOnly,
        evidence: {
            runDir: values.get('--run-dir')!,
            certificate: values.get('--certificate')!,
            vkArtifact: values.get('--vk-artifact')!,
            circuit: values.get('--circuit')!,
            out: values.get('--out')!,
            expectedRunId,
            proofBackend,
            proofThreads,
        },
    };
}

function file(path: string, label: string): Buffer {
    const stat = lstatSync(path);
    if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`${label} must be a regular non-symlink file`);
    return readFileSync(path);
}

function sha256(value: Buffer): string {
    return createHash('sha256').update(value).digest('hex');
}

function jsonFile(path: string, label: string): { encoded: Buffer; value: Record<string, unknown> } {
    const encoded = file(path, label);
    const value: unknown = JSON.parse(encoded.toString('utf8'));
    if (!plain(value)) throw new Error(`${label} must be a JSON object`);
    return { encoded, value };
}

function plain(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[], label: string): void {
    const actual = Object.keys(value).sort();
    const expected = [...keys].sort();
    if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
        throw new Error(`${label} schema allowlist mismatch`);
    }
}

const PROFILE_KEYS = [
    'schema_version',
    'certificate_sha256',
    'device_reg_vk_sha256',
    'device_reg_circuit_sha256',
    'receipt_public_key_sha256',
    'registered_cell_leaf',
    'policy_context',
    'commitment_epoch',
    'public_input_count',
] as const;
const RUN_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const FIELD_PATTERN = /^[0-9a-f]{64}$/;
const PROOF_BACKENDS = new Set([
    'native-unix-socket', 'native-shared-memory',
]);

export interface LoadedRegistrationEvidenceProfile {
    profile: RegistrationEvidenceProfile;
    sha256: string;
}

export function loadAndValidateRegistrationEvidenceProfile(path: string): LoadedRegistrationEvidenceProfile {
    const encoded = file(path, 'registration evidence profile');
    const text = encoded.toString('utf8');
    const keys = topLevelJsonKeys(text);
    if (new Set(keys).size !== keys.length) {
        throw new Error('registration evidence profile contains a duplicate JSON key');
    }
    let parsed: unknown;
    try {
        parsed = JSON.parse(text);
    } catch (error) {
        throw new Error(`registration evidence profile is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (!plain(parsed)) throw new Error('registration evidence profile must be a JSON object');
    exactKeys(parsed, PROFILE_KEYS, 'registration evidence profile');
    if (parsed.schema_version !== 'registration_evidence_profile/v1') {
        throw new Error('registration evidence profile schema mismatch');
    }
    for (const name of [
        'certificate_sha256', 'device_reg_vk_sha256', 'device_reg_circuit_sha256',
    ] as const) {
        if (typeof parsed[name] !== 'string' || !SHA256_PATTERN.test(parsed[name])) {
            throw new Error(`registration evidence profile ${name} is invalid`);
        }
    }
    if (typeof parsed.receipt_public_key_sha256 !== 'string' ||
        !SHA256_PATTERN.test(parsed.receipt_public_key_sha256)) {
        throw new Error('registration evidence profile receipt_public_key_sha256 is invalid');
    }
    for (const name of ['registered_cell_leaf', 'policy_context'] as const) {
        if (typeof parsed[name] !== 'string' || !FIELD_PATTERN.test(parsed[name])) {
            throw new Error(`registration evidence profile ${name} is invalid`);
        }
        asField(parsed[name], `registration evidence profile ${name}`);
    }
    if (!Number.isSafeInteger(parsed.commitment_epoch) || Number(parsed.commitment_epoch) <= 0) {
        throw new Error('registration evidence profile commitment_epoch is invalid');
    }
    if (parsed.public_input_count !== 8) {
        throw new Error('registration evidence profile public_input_count must be 8');
    }
    return {
        profile: Object.freeze({
            schema_version: 'registration_evidence_profile/v1',
            certificate_sha256: parsed.certificate_sha256 as string,
            device_reg_vk_sha256: parsed.device_reg_vk_sha256 as string,
            device_reg_circuit_sha256: parsed.device_reg_circuit_sha256 as string,
            receipt_public_key_sha256: parsed.receipt_public_key_sha256 as string,
            registered_cell_leaf: parsed.registered_cell_leaf as string,
            policy_context: parsed.policy_context as string,
            commitment_epoch: parsed.commitment_epoch as number,
            public_input_count: 8,
        }),
        sha256: sha256(encoded),
    };
}

function assertExpectedRunId(expectedRunId: string): void {
    if (!RUN_ID_PATTERN.test(expectedRunId) || expectedRunId.includes('..')) {
        throw new Error('--expected-run-id is invalid');
    }
}

function assertProofBackend(proofBackend: string): void {
    if (proofBackend === 'wasm' || proofBackend === 'wasm-worker') {
        throw new Error('current v6 registration evidence requires a native proof backend; WASM is prohibited');
    }
    if (!PROOF_BACKENDS.has(proofBackend)) {
        throw new Error('--proof-backend is invalid');
    }
}

function parseProofThreads(value: string): number {
    if (!/^[1-9][0-9]*$/.test(value)) {
        throw new Error('--proof-threads is invalid');
    }
    const parsed = Number(value);
    if (!Number.isSafeInteger(parsed) || parsed > 256) {
        throw new Error('--proof-threads is invalid');
    }
    return parsed;
}

function topLevelJsonKeys(text: string): string[] {
    const keys: string[] = [];
    let depth = 0;
    let inString = false;
    let escaped = false;
    let token = '';
    let tokenAtDepth = 0;
    for (let index = 0; index < text.length; index++) {
        const char = text[index];
        if (inString) {
            if (escaped) {
                token += char;
                escaped = false;
            } else if (char === '\\') {
                token += char;
                escaped = true;
            } else if (char === '"') {
                inString = false;
                let cursor = index + 1;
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

function stringValue(value: unknown, label: string): string {
    if (typeof value !== 'string' || value.length === 0) throw new Error(`${label} must be a nonempty string`);
    return value;
}

function exactHex(value: unknown, bytes: number, label: string): Buffer {
    if (typeof value !== 'string' || !new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(value)) {
        throw new Error(`${label} must be ${bytes} bytes of lowercase hex`);
    }
    return Buffer.from(value, 'hex');
}

function asField(value: unknown, label: string): Fr {
    const text = stringValue(value, label);
    if (!/^(?:0x)?[0-9a-f]{64}$/.test(text)) throw new Error(`${label} must be a canonical lowercase field`);
    const field = Fr.fromString(text.startsWith('0x') ? text : `0x${text}`);
    const encoded = text.replace(/^0x/, '');
    if (field.toBuffer().toString('hex') !== encoded) throw new Error(`${label} is not canonical`);
    return field;
}

function fieldHex(value: Fr): string {
    return value.toBuffer().toString('hex');
}

function sameField(left: unknown, right: unknown, label: string): void {
    if (!asField(left, `${label} left`).equals(asField(right, `${label} right`))) {
        throw new Error(`${label} mismatch`);
    }
}

function fieldArray(value: unknown, count: number | undefined, label: string): string[] {
    if (!Array.isArray(value) || (count !== undefined && value.length !== count) || value.length === 0) {
        throw new Error(`${label} field-count mismatch`);
    }
    return value.map((entry, index) => {
        asField(entry, `${label}[${index}]`);
        return String(entry);
    });
}

function sameArray(left: string[], right: string[], label: string): void {
    if (left.length !== right.length || left.some((value, index) => !asField(value, label).equals(asField(right[index], label)))) {
        throw new Error(`${label} mismatch`);
    }
}

const REGISTRATION_ACCEPTED_TRANSACTION_STATUSES = new Set([
    'proposed',
    'checkpointed',
    'proven',
    'finalized',
]);

function requireSuccessfulTransaction(value: unknown, label: string): string {
    if (!Array.isArray(value)) throw new Error(`${label} transaction list missing`);
    const transaction = value.find(entry => plain(entry) && entry.label === label);
    if (!plain(transaction) || transaction.execution_result !== 'success' ||
        typeof transaction.status !== 'string' ||
        !REGISTRATION_ACCEPTED_TRANSACTION_STATUSES.has(transaction.status) ||
        typeof transaction.tx_hash !== 'string' || !/^0x[0-9a-f]{64}$/.test(transaction.tx_hash)) {
        throw new Error(`${label} transaction did not reach successful proposed-or-later status`);
    }
    return transaction.status;
}

async function validateCertificate(encoded: Buffer, profile: RegistrationEvidenceProfile): Promise<{
    certificateId: string;
    authorityKeyHash: Fr;
    hardwareProfileId: Fr;
    firmwareProfileId: Fr;
    attestationProfileId: Fr;
    verificationPolicyId: Fr;
    deviceId: Buffer;
    attestationKeyId: Buffer;
    taSignedHeaderMeasurement: Buffer;
    taRuntimeMeasurement: Buffer;
    teeRuntimeMeasurement: Buffer;
    registeredCellLeaf: Fr;
    admissionProfileCommitment: Fr;
}> {
    if (sha256(encoded) !== profile.certificate_sha256) throw new Error('admission certificate SHA-256 mismatch');
    const certificate = validateDeviceAdmissionCertificateShape(JSON.parse(encoded.toString('utf8')));
    const payload = Buffer.from(certificate.payload_hex, 'hex');
    const fields = parseAdmissionCertificatePayloadV1(payload);
    const authorityPublicKey = Buffer.from(certificate.authority_public_key_hex, 'hex');
    const authoritySignature = Buffer.from(certificate.authority_signature_hex, 'hex');
    const authorityKey = assertCanonicalP256PublicKey(authorityPublicKey, 'admission authority public key');
    assertCanonicalLowSSignature(authoritySignature, 'admission authority signature');
    if (!verify('sha256', payload, { key: authorityKey, dsaEncoding: 'ieee-p1363' }, authoritySignature)) {
        throw new Error('admission authority signature verification failed');
    }
    if (!fields.hardwareProfileId.equals(HARDWARE_PROFILE_ID) ||
        !fields.attestationProfileId.equals(ATTESTATION_PROFILE_ID) ||
        !fields.verificationPolicyId.equals(VERIFICATION_POLICY_ID)) {
        throw new Error('D3 admission certificate profile pin mismatch');
    }
    const firmwareProfileId = await poseidon2Hash([
        Fr.fromBufferReduce(fields.taSignedHeaderMeasurement),
        Fr.fromBufferReduce(fields.taRuntimeMeasurement),
        Fr.fromBufferReduce(fields.teeRuntimeMeasurement),
        POLICY_EPOCH,
    ]);
    if (!fields.firmwareProfileId.equals(firmwareProfileId)) {
        throw new Error('D3 admission certificate firmware profile mismatch');
    }
    const authorityKeyHash = Fr.fromBufferReduce(sha256Bytes(authorityPublicKey));
    const registrationAuthorityId = Fr.fromBufferReduce(sha256Bytes(Buffer.concat([
        Buffer.from('MFG_REGISTRATION_AUTHORITY_V1', 'ascii'),
        authorityKeyHash.toBuffer(),
    ])));
    const admissionProfileCommitment = await poseidon2Hash([
        fields.hardwareProfileId,
        fields.firmwareProfileId,
        fields.attestationProfileId,
        fields.verificationPolicyId,
    ]);
    const hardwareLeaf = await poseidon2Hash([
        Fr.fromBufferReduce(fields.deviceId),
        Fr.fromBufferReduce(fields.attestationKeyId),
        authorityKeyHash,
        registrationAuthorityId,
        fields.hardwareProfileId,
    ]);
    const registeredCellLeaf = await poseidon2Hash([
        hardwareLeaf,
        fields.firmwareProfileId,
        fields.attestationProfileId,
        fields.verificationPolicyId,
    ]);
    if (fieldHex(registeredCellLeaf) !== profile.registered_cell_leaf ||
        fieldHex(admissionProfileCommitment) !== profile.policy_context) {
        throw new Error('registered-Cell leaf or policy-context derivation mismatch');
    }
    return {
        certificateId: computeAdmissionCertificateId(payload, authorityPublicKey, authoritySignature).toString('hex'),
        authorityKeyHash,
        ...fields,
        registeredCellLeaf,
        admissionProfileCommitment,
    };
}

export async function validateRegistrationEvidence(
    args: RegistrationEvidenceArgs,
    profile: RegistrationEvidenceProfile,
    profileSha256: string,
): Promise<Record<string, unknown>> {
    assertProofBackend(args.proofBackend);
    const runDir = resolve(args.runDir);
    const paths = {
        context: resolve(runDir, 'registration_context.json'),
        statement: resolve(runDir, 'registration_commitment_statement.json'),
        proof: resolve(runDir, 'device_reg_proof.json'),
        bundle: resolve(runDir, 'live_device_bundle.json'),
        manifest: resolve(runDir, 'deployment_manifest.json'),
        certificate: resolve(args.certificate),
        vk: resolve(args.vkArtifact),
        circuit: resolve(args.circuit),
    };
    const loaded = Object.fromEntries(Object.entries(paths).map(([name, path]) => [name, jsonFile(path, name)])) as
        Record<keyof typeof paths, { encoded: Buffer; value: Record<string, unknown> }>;
    const cert = await validateCertificate(loaded.certificate.encoded, profile);

    if (!SHA256_PATTERN.test(profileSha256)) throw new Error('registration evidence profile SHA-256 is invalid');
    if (sha256(loaded.vk.encoded) !== profile.device_reg_vk_sha256 ||
        sha256(loaded.circuit.encoded) !== profile.device_reg_circuit_sha256) {
        throw new Error('frozen Device-Reg circuit/VK lineage mismatch');
    }
    const vk = validateDeviceRegVkPublicShape(loaded.vk.value);
    if (vk.circuit_sha256 !== profile.device_reg_circuit_sha256 ||
        vk.public_input_count !== profile.public_input_count) {
        throw new Error('Device-Reg descriptor lineage mismatch');
    }

    const context = loaded.context.value;
    exactKeys(context, [
        'schema_version', 'generated_at', 'status', 'run_id', 'aztec_node_url', 'wallet_alias',
        'wallet_mode', 'cell_address', 'cell_operator_address_field', 'account_created',
        'sponsored_fpc_address', 'fee_payment_mode', 'fee_payer_address',
        'registry_address', 'registry_address_field', 'chain_context',
        'registered_cell_leaf', 'registration_nullifier', 'admission_authority_key_hash',
        'admission_profile_commitment', 'hardware_profile_id', 'firmware_profile_id',
        'attestation_profile_id', 'verification_policy_id', 'device_reg_vk_hash',
        'device_reg_vk_fields', 'device_admission_certificate_id', 'aztec_transactions',
    ], 'registration context');
    if (context.schema_version !== 'cell_registration_context_v1' ||
        context.status !== 'REGISTRY_DEPLOYED_AWAITING_TA_COMMITMENT' ||
        context.run_id !== args.expectedRunId ||
        context.device_admission_certificate_id !== cert.certificateId) {
        throw new Error('registration context identity mismatch');
    }
    sameField(context.registered_cell_leaf, cert.registeredCellLeaf.toString(), 'context D3 leaf');
    sameField(context.admission_profile_commitment, cert.admissionProfileCommitment.toString(), 'context D3 policy');
    sameField(context.admission_authority_key_hash, cert.authorityKeyHash.toString(), 'context authority');
    sameField(context.hardware_profile_id, cert.hardwareProfileId.toString(), 'context hardware profile');
    sameField(context.firmware_profile_id, cert.firmwareProfileId.toString(), 'context firmware profile');
    sameField(context.attestation_profile_id, cert.attestationProfileId.toString(), 'context attestation profile');
    sameField(context.verification_policy_id, cert.verificationPolicyId.toString(), 'context verification policy');
    sameField(context.device_reg_vk_hash, vk.vk_hash, 'context Device-Reg VK hash');
    sameArray(fieldArray(context.device_reg_vk_fields, 115, 'context VK fields'), vk.vk_as_fields, 'context VK fields');
    requireSuccessfulTransaction(context.aztec_transactions, 'device_registry_deploy');

    const registrationContext = buildRegistrationAttestationContextV1({
        chainContext: asField(context.chain_context, 'context chain'),
        registryAddress: asField(context.registry_address_field, 'context Registry field'),
        registeredCellLeaf: asField(context.registered_cell_leaf, 'context leaf'),
        registrationNullifier: asField(context.registration_nullifier, 'context nullifier'),
        cellOperatorAddress: asField(context.cell_operator_address_field, 'context operator'),
        authorityKeyHash: asField(context.admission_authority_key_hash, 'context authority'),
        hardwareProfileId: asField(context.hardware_profile_id, 'context hardware profile'),
        firmwareProfileId: asField(context.firmware_profile_id, 'context firmware profile'),
        attestationProfileId: asField(context.attestation_profile_id, 'context attestation profile'),
        verificationPolicyId: asField(context.verification_policy_id, 'context policy'),
    });
    const contextHash = registrationAttestationContextHash(registrationContext);

    const artifact = loaded.statement.value;
    exactKeys(artifact, [
        'schema_version', 'generated_at', 'run_id', 'purpose', 'statement_hex', 'statement_hash',
        'signature_hex', 'receipt_public_key_hex', 'receipt_public_key_hash', 'registration_context_hex',
        'registration_context_hash', 'platform_challenge', 'platform_attestation_evidence_hex',
        'platform_attestation_evidence_hash', 'chain_context', 'registry_address', 'registered_cell_leaf',
        'cell_commitment', 'commitment_epoch', 'challenge', 'policy_context',
    ], 'registration statement artifact');
    if (artifact.schema_version !== 'cell_registration_commitment_artifact_v1' ||
        artifact.run_id !== args.expectedRunId ||
        artifact.purpose !== 'registration') throw new Error('registration statement artifact identity mismatch');
    const statementBytes = exactHex(artifact.statement_hex, 266, 'statement_hex');
    const signature = exactHex(artifact.signature_hex, 64, 'signature_hex');
    const receiptPublicKey = exactHex(artifact.receipt_public_key_hex, 64, 'receipt_public_key_hex');
    const platformEvidence = exactHex(artifact.platform_attestation_evidence_hex, 442, 'platform evidence');
    const statement = parseCellCommitmentStatement(statementBytes);
    if (fieldHex(statement.registeredCellLeaf) !== profile.registered_cell_leaf ||
        fieldHex(statement.policyContext) !== profile.policy_context ||
        statement.commitmentEpoch !== BigInt(profile.commitment_epoch) ||
        statement.cellCommitment.isZero()) throw new Error('statement D3 leaf, policy, epoch, or commitment mismatch');
    const receiptHash = sha256Bytes(receiptPublicKey);
    if (receiptHash.toString('hex') !== profile.receipt_public_key_sha256 ||
        !statement.receiptPublicKeyHash.equals(receiptHash)) {
        throw new Error('receipt-key identity mismatch');
    }
    if (!statement.challenge.equals(computeRegistrationCommitmentChallenge(contextHash))) {
        throw new Error('registration statement challenge mismatch');
    }
    verifyCellCommitmentStatementSignature(statementBytes, signature, receiptPublicKey);
    const expectedPlatformChallenge = computeRegistrationPlatformChallenge(contextHash, statement.statementHash);
    const evidence = parseAndVerifyPlatformAttestationEvidence(platformEvidence, {
        purpose: 'registration',
        challenge: expectedPlatformChallenge,
        deviceId: cert.deviceId,
        attestationKeyId: cert.attestationKeyId,
        taSignedHeaderMeasurement: cert.taSignedHeaderMeasurement,
        taRuntimeMeasurement: cert.taRuntimeMeasurement,
        teeRuntimeMeasurement: cert.teeRuntimeMeasurement,
    });
    if (!evidence.receiptPublicKey.equals(receiptPublicKey)) throw new Error('platform evidence receipt key mismatch');
    const statementChecks: Array<[unknown, string, string]> = [
        [artifact.statement_hash, statement.statementHash.toString('hex'), 'statement hash'],
        [artifact.receipt_public_key_hash, receiptHash.toString('hex'), 'receipt-key hash'],
        [artifact.registration_context_hex, registrationContext.toString('hex'), 'registration context bytes'],
        [artifact.registration_context_hash, contextHash.toString('hex'), 'registration context hash'],
        [artifact.platform_challenge, expectedPlatformChallenge.toString('hex'), 'platform challenge'],
        [artifact.platform_attestation_evidence_hash, sha256Bytes(platformEvidence).toString('hex'), 'platform evidence hash'],
        [artifact.challenge, statement.challenge.toString('hex'), 'statement challenge'],
    ];
    for (const [actual, expected, label] of statementChecks) {
        if (actual !== expected) throw new Error(`${label} mismatch`);
    }
    for (const [actual, expected, label] of [
        [artifact.chain_context, context.chain_context, 'statement chain'],
        [artifact.registry_address, context.registry_address_field, 'statement Registry'],
        [artifact.registered_cell_leaf, context.registered_cell_leaf, 'statement leaf'],
        [artifact.policy_context, context.admission_profile_commitment, 'statement policy'],
    ] as const) sameField(actual, expected, label);
    sameField(artifact.cell_commitment, statement.cellCommitment.toString(), 'statement commitment');
    if (artifact.commitment_epoch !== String(profile.commitment_epoch)) {
        throw new Error('statement artifact epoch mismatch');
    }

    const proof = loaded.proof.value;
    exactKeys(proof, ['vkAsFields', 'vkHash', 'proofAsFields', 'publicInputs', 'metadata'], 'Device-Reg proof');
    const publicInputs = fieldArray(proof.publicInputs, profile.public_input_count, 'Device-Reg public inputs');
    const proofVkFields = fieldArray(proof.vkAsFields, 115, 'Device-Reg proof VK fields');
    fieldArray(proof.proofAsFields, undefined, 'Device-Reg recursive proof fields');
    sameArray(proofVkFields, vk.vk_as_fields, 'Device-Reg proof VK fields');
    sameField(proof.vkHash, vk.vk_hash, 'Device-Reg proof VK hash');
    const metadata = proof.metadata;
    if (!plain(metadata)) throw new Error('Device-Reg proof metadata missing');
    exactKeys(metadata, [
        'circuit', 'stage', 'certificate_id', 'device_id', 'attestation_key_id',
        'cell_commitment_statement_hash', 'commitment_epoch', 'cell_operator_address',
        'witnessTimeMs', 'provingTimeMs', 'verifyTimeMs', 'backend', 'threads',
        'memoryBeforeProveMb', 'memoryAfterProveMb', 'runtime',
    ], 'Device-Reg proof metadata');
    if (metadata.circuit !== 'device_reg' ||
        metadata.stage !== 'atomic-platform-attestation-v1' || metadata.certificate_id !== cert.certificateId ||
        metadata.device_id !== cert.deviceId.toString('hex') ||
        metadata.attestation_key_id !== cert.attestationKeyId.toString('hex') ||
        metadata.cell_commitment_statement_hash !== statement.statementHash.toString('hex') ||
        metadata.commitment_epoch !== String(profile.commitment_epoch) ||
        metadata.backend !== args.proofBackend || metadata.threads !== args.proofThreads ||
        typeof metadata.verifyTimeMs !== 'number' || metadata.verifyTimeMs < 0) {
        throw new Error('Device-Reg proof metadata mismatch');
    }
    const expectedPublicInputs: unknown[] = [
        context.registered_cell_leaf, context.registration_nullifier, context.admission_authority_key_hash,
        context.admission_profile_commitment, statement.cellCommitment.toString(), context.chain_context,
        context.registry_address_field, context.cell_operator_address_field,
    ];
    expectedPublicInputs.forEach((expected, index) => sameField(publicInputs[index], expected, `public input ${index}`));

    const bundle = parseAtomicRegistrationBundle(loaded.bundle.value);
    if (bundle.device_admission_certificate_id !== cert.certificateId ||
        bundle.commitment_epoch !== String(profile.commitment_epoch) ||
        bundle.cell_commitment_statement_hash !== statement.statementHash.toString('hex')) {
        throw new Error('registration bundle identity mismatch');
    }
    const bundleProof = bundle.deviceRegProof;
    sameArray(fieldArray(bundleProof.publicInputs, profile.public_input_count, 'bundle public inputs'), publicInputs, 'bundle public inputs');
    sameArray(fieldArray(bundleProof.vkAsFields, 115, 'bundle VK fields'), proofVkFields, 'bundle VK fields');
    sameArray(fieldArray(bundleProof.proofAsFields, undefined, 'bundle proof fields'), fieldArray(proof.proofAsFields, undefined, 'proof fields'), 'bundle proof fields');
    sameField(bundleProof.vkHash, proof.vkHash, 'bundle VK hash');
    for (const [key, expected] of [
        ['registered_cell_leaf', publicInputs[0]], ['registration_nullifier', publicInputs[1]],
        ['admission_authority_key_hash', publicInputs[2]], ['admission_profile_commitment', publicInputs[3]],
        ['cell_commitment', publicInputs[4]], ['chain_context', publicInputs[5]],
        ['registry_address', publicInputs[6]], ['cell_operator_address', publicInputs[7]],
    ] as const) sameField(bundle[key], expected, `bundle ${key}`);
    if (bundle.device_id !== cert.deviceId.toString('hex') ||
        bundle.attestation_key_id !== cert.attestationKeyId.toString('hex') ||
        bundle.ta_shdr_measurement !== cert.taSignedHeaderMeasurement.toString('hex') ||
        bundle.ta_runtime_measurement !== cert.taRuntimeMeasurement.toString('hex') ||
        bundle.tee_runtime_measurement !== cert.teeRuntimeMeasurement.toString('hex')) {
        throw new Error('registration bundle D3 measurement identity mismatch');
    }
    for (const [key, expected] of [
        ['hardware_profile_id', cert.hardwareProfileId.toString()],
        ['firmware_profile_id', cert.firmwareProfileId.toString()],
        ['attestation_profile_id', cert.attestationProfileId.toString()],
        ['verification_policy_id', cert.verificationPolicyId.toString()],
    ] as const) sameField(bundle[key], expected, `bundle ${key}`);

    const manifest = loaded.manifest.value;
    exactKeys(manifest, [
        'schema_version', 'generated_at', 'status', 'notes', 'run', 'parties', 'deployed',
        'fees', 'aztec_transactions', 'registry', 'availability', 'deal_terms',
        'artifact_paths', 'pending_for_live_open',
    ], 'deployment manifest');
    if (manifest.schema_version !== 'distributed_deployment_manifest_v1' || manifest.status !== 'CELL_REGISTERED_PRE_DEAL') {
        throw new Error('deployment manifest stop state mismatch');
    }
    const run = manifest.run;
    const deployed = manifest.deployed;
    const registry = manifest.registry;
    const availability = manifest.availability;
    if (!plain(run) || run.run_id !== args.expectedRunId ||
        !plain(deployed) || !plain(registry) || !plain(availability)) {
        throw new Error('deployment manifest structure mismatch');
    }
    exactKeys(run, ['run_id', 'opening_request_status', 'aztec_node_url'], 'deployment run');
    exactKeys(deployed, ['registry_address', 'token_address', 'channel_address'], 'deployment addresses');
    exactKeys(registry, [
        'registry_root', 'registry_address_field', 'chain_context', 'registered_cell_leaf',
        'registration_nullifier', 'admission_authority_key_hash', 'admission_profile_commitment',
        'device_reg_vk_hash', 'hardware_profile_id', 'firmware_profile_id',
        'attestation_profile_id', 'verification_policy_id', 'cell_operator_address',
    ], 'manifest Registry bindings');
    exactKeys(availability, [
        'cell_commitment', 'commitment_epoch', 'registration_commitment_statement_hash',
        'availability_epoch_snapshot', 'initial_mode',
    ], 'manifest availability');
    if (deployed.registry_address !== context.registry_address) throw new Error('manifest Registry address mismatch');
    for (const [key, expected] of [
        ['registry_address_field', publicInputs[6]], ['chain_context', publicInputs[5]],
        ['registered_cell_leaf', publicInputs[0]], ['registration_nullifier', publicInputs[1]],
        ['admission_authority_key_hash', publicInputs[2]], ['admission_profile_commitment', publicInputs[3]],
        ['cell_operator_address', publicInputs[7]], ['device_reg_vk_hash', proof.vkHash],
        ['hardware_profile_id', context.hardware_profile_id], ['firmware_profile_id', context.firmware_profile_id],
        ['attestation_profile_id', context.attestation_profile_id], ['verification_policy_id', context.verification_policy_id],
    ] as const) sameField(registry[key], expected, `manifest registry.${key}`);
    sameField(availability.cell_commitment, publicInputs[4], 'manifest production commitment');
    if (availability.commitment_epoch !== String(profile.commitment_epoch) ||
        availability.registration_commitment_statement_hash !== statement.statementHash.toString('hex') ||
        fieldHex(asField(availability.availability_epoch_snapshot, 'availability epoch snapshot')) !== '0'.repeat(64) ||
        availability.initial_mode !== 'AVAILABLE') {
        throw new Error('Registry initial AVAILABLE epoch-zero state mismatch');
    }
    const deviceRegistryDeployStatus = requireSuccessfulTransaction(
        manifest.aztec_transactions,
        'device_registry_deploy',
    );
    const registerLiveCellStatus = requireSuccessfulTransaction(
        manifest.aztec_transactions,
        'register_live_cell',
    );

    return {
        schema_version: 'registration_evidence_validation/v1',
        status: 'verified',
        run_id: args.expectedRunId,
        profile_sha256: profileSha256,
        stop_state: 'CELL_REGISTERED_PRE_DEAL',
        production_lineage: 'new_registered_cell_leaf_commitment',
        proof_verification: 'canonical_generator_verified_and_registry_recursive_verifier_accepted',
        proof_backend: args.proofBackend,
        proof_threads: args.proofThreads,
        public_input_count: profile.public_input_count,
        registered_cell_leaf: fieldHex(cert.registeredCellLeaf),
        policy_context: fieldHex(cert.admissionProfileCommitment),
        receipt_public_key_sha256: receiptHash.toString('hex'),
        receipt_public_key_pinned: true,
        cell_commitment: fieldHex(statement.cellCommitment),
        commitment_epoch: profile.commitment_epoch,
        registry_mode: 'AVAILABLE',
        availability_epoch: 0,
        registry_address: context.registry_address,
        chain_context: fieldHex(asField(context.chain_context, 'chain context')),
        transaction_statuses: {
            device_registry_deploy: deviceRegistryDeployStatus,
            register_live_cell: registerLiveCellStatus,
        },
        artifact_sha256: Object.fromEntries(
            Object.entries(loaded)
                .filter(([name]) => name !== 'circuit')
                .map(([name, item]) => [name, sha256(item.encoded)]),
        ),
        circuit_sha256: profile.device_reg_circuit_sha256,
        vk_sha256: profile.device_reg_vk_sha256,
    };
}

async function main(): Promise<void> {
    const args = parseArgs(process.argv.slice(2));
    const loaded = loadAndValidateRegistrationEvidenceProfile(resolve(args.profile));
    if (args.checkProfileOnly) {
        process.stdout.write(`${JSON.stringify({
            schema_version: 'registration_evidence_profile_validation/v1',
            status: 'valid',
            expected_run_id: args.expectedRunId,
            proof_backend: args.proofBackend,
            proof_threads: args.proofThreads,
            profile_sha256: loaded.sha256,
        })}\n`);
        return;
    }
    const evidence = args.evidence!;
    const result = await validateRegistrationEvidence(evidence, loaded.profile, loaded.sha256);
    writeFileSync(resolve(evidence.out), `${JSON.stringify(result, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
    process.stdout.write('REGISTRATION_EVIDENCE_VERIFIED\n');
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch(error => {
        const message = error instanceof Error ? error.message : 'unknown validation failure';
        process.stderr.write(`registration evidence validation failed: ${message}\n`);
        exit(1);
    });
}

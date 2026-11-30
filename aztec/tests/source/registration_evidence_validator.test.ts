import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { Fr } from '@aztec-labs/aztec.js/fields';
import { poseidon2Hash, cleanup } from '../../scripts/lib/vk_whitelist_tree.js';
import { afterAll, afterEach, describe, expect, test } from 'vitest';

import {
    buildRegistrationAttestationContextV1,
    registrationAttestationContextHash,
} from '../../scripts/lib/atomic_attestation_protocol.js';
import {
    buildCellCommitmentStatement,
    computeRegistrationCommitmentChallenge,
    signCellCommitmentStatement,
} from '../../scripts/lib/cell_commitment_statement.js';
import {
    ATTESTATION_PROFILE_ID,
    HARDWARE_PROFILE_ID,
    POLICY_EPOCH,
    VERIFICATION_POLICY_ID,
    buildAdmissionCertificatePayloadV1,
    computeAdmissionCertificateId,
} from '../../scripts/lib/device_admission_artifacts.js';
import {
    buildPlatformAttestationEvidence,
    buildPlatformAttestationTranscript,
    computeAttestationKeyId,
    computeRegistrationPlatformChallenge,
    normalizeP256LowS,
    sha256Bytes,
    signPlatformAttestationTranscript,
} from '../../scripts/lib/platform_attestation.js';
import {
    loadAndValidateRegistrationEvidenceProfile,
    type RegistrationEvidenceArgs,
    type RegistrationEvidenceProfile,
    validateRegistrationEvidence,
} from '../../scripts/validate_registration_evidence.js';

const directories: string[] = [];
const AZTEC_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function rawPublicKey(privateKey: KeyObject): Buffer {
    const jwk = createPublicKey(privateKey).export({ format: 'jwk' });
    if (jwk.crv !== 'P-256' || !jwk.x || !jwk.y) throw new Error('test key is not P-256');
    return Buffer.concat([Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
}

function sha(value: Buffer): string {
    return createHash('sha256').update(value).digest('hex');
}

function tx(label: string) {
    return {
        label,
        tx_hash: `0x${'a'.repeat(64)}`,
        status: 'checkpointed',
        execution_result: 'success',
        transaction_fee: '1',
        block_hash: `0x${'b'.repeat(64)}`,
        block_number: '1',
        epoch_number: '1',
    };
}

function writeJson(path: string, value: unknown): void {
    writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`);
}

function mutateJson(path: string, mutation: (value: Record<string, any>) => void): void {
    const value = JSON.parse(readFileSync(path, 'utf8'));
    mutation(value);
    writeJson(path, value);
}

function profileFile(value: unknown, raw?: string): string {
    const directory = mkdtempSync(join(tmpdir(), 'registration-evidence-profile-'));
    directories.push(directory);
    const path = join(directory, 'profile.json');
    writeFileSync(path, raw ?? `${JSON.stringify(value, null, 2)}\n`);
    return path;
}

async function makeFixture(runId = 'synthetic-registration-alpha'): Promise<{
    args: RegistrationEvidenceArgs;
    profile: RegistrationEvidenceProfile;
    profileSha256: string;
    paths: Record<string, string>;
}> {
    const runDir = mkdtempSync(join(tmpdir(), 'registration-evidence-'));
    directories.push(runDir);
    const authority = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const attestation = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const receipt = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const authorityPrivateKey = createPrivateKey(authority.privateKey.export({ type: 'pkcs8', format: 'pem' }));
    const attestationPrivateKey = createPrivateKey(attestation.privateKey.export({ type: 'pkcs8', format: 'pem' }));
    const receiptPrivateKey = createPrivateKey(receipt.privateKey.export({ type: 'pkcs8', format: 'pem' }));
    const authorityPublicKey = rawPublicKey(authorityPrivateKey);
    const attestationPublicKey = rawPublicKey(attestationPrivateKey);
    const receiptPublicKey = rawPublicKey(receiptPrivateKey);
    const deviceId = sha256Bytes(Buffer.from('registration-evidence-test-device'));
    const taShdr = sha256Bytes(Buffer.from('registration-evidence-test-ta-shdr'));
    const taRuntime = sha256Bytes(Buffer.from('registration-evidence-test-ta-runtime'));
    const teeRuntime = sha256Bytes(Buffer.from('registration-evidence-test-tee-runtime'));
    const blind = sha256Bytes(Buffer.from('registration-evidence-test-blind'));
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
    const certificate = {
        schema_version: 'mfg_admission_certificate/v1',
        payload_hex: payload.toString('hex'),
        authority_public_key_hex: authorityPublicKey.toString('hex'),
        authority_signature_hex: authoritySignature.toString('hex'),
    };
    const certificateId = computeAdmissionCertificateId(payload, authorityPublicKey, authoritySignature).toString('hex');
    const authorityKeyHash = Fr.fromBufferReduce(sha256Bytes(authorityPublicKey));
    const registrationAuthorityId = Fr.fromBufferReduce(sha256Bytes(Buffer.concat([
        Buffer.from('MFG_REGISTRATION_AUTHORITY_V1', 'ascii'), authorityKeyHash.toBuffer(),
    ])));
    const admissionProfileCommitment = await poseidon2Hash([
        HARDWARE_PROFILE_ID, firmwareProfileId, ATTESTATION_PROFILE_ID, VERIFICATION_POLICY_ID,
    ]);
    const hardwareLeaf = await poseidon2Hash([
        Fr.fromBufferReduce(deviceId), Fr.fromBufferReduce(computeAttestationKeyId(attestationPublicKey)),
        authorityKeyHash, registrationAuthorityId, HARDWARE_PROFILE_ID,
    ]);
    const registeredCellLeaf = await poseidon2Hash([
        hardwareLeaf, firmwareProfileId, ATTESTATION_PROFILE_ID, VERIFICATION_POLICY_ID,
    ]);
    const registrationNullifier = await poseidon2Hash([registeredCellLeaf, Fr.fromBufferReduce(blind)]);
    const chainContext = new Fr(11n);
    const registryAddress = new Fr(12n);
    const operator = new Fr(13n);
    const cellCommitment = await poseidon2Hash([registeredCellLeaf, new Fr(14n)]);
    const vkPath = resolve(AZTEC_ROOT, 'data/device_reg_vk_public.json');
    const circuitPath = resolve(AZTEC_ROOT, 'circuit/target/device_reg.json');
    const vkEncoded = readFileSync(vkPath);
    const circuitEncoded = readFileSync(circuitPath);
    const vk = JSON.parse(vkEncoded.toString('utf8'));
    const context = {
        schema_version: 'cell_registration_context_v1', generated_at: '2026-07-22T00:00:00Z',
        status: 'REGISTRY_DEPLOYED_AWAITING_TA_COMMITMENT', run_id: runId,
        aztec_node_url: 'http://203.0.113.10:8080', wallet_alias: 'test-wallet',
        wallet_mode: 'persistent_embedded_wallet', cell_address: operator.toString(),
        cell_operator_address_field: operator.toString(), account_created: true,
        sponsored_fpc_address: new Fr(15n).toString(), fee_payment_mode: 'sponsored',
        fee_payer_address: new Fr(15n).toString(), registry_address: registryAddress.toString(),
        registry_address_field: registryAddress.toString(), chain_context: chainContext.toString(),
        registered_cell_leaf: registeredCellLeaf.toString(), registration_nullifier: registrationNullifier.toString(),
        admission_authority_key_hash: authorityKeyHash.toString(),
        admission_profile_commitment: admissionProfileCommitment.toString(),
        hardware_profile_id: HARDWARE_PROFILE_ID.toString(), firmware_profile_id: firmwareProfileId.toString(),
        attestation_profile_id: ATTESTATION_PROFILE_ID.toString(), verification_policy_id: VERIFICATION_POLICY_ID.toString(),
        device_reg_vk_hash: vk.vk_hash, device_reg_vk_fields: vk.vk_as_fields,
        device_admission_certificate_id: certificateId, aztec_transactions: [tx('device_registry_deploy')],
    };
    const registrationContext = buildRegistrationAttestationContextV1({
        chainContext, registryAddress, registeredCellLeaf, registrationNullifier,
        cellOperatorAddress: operator, authorityKeyHash, hardwareProfileId: HARDWARE_PROFILE_ID,
        firmwareProfileId, attestationProfileId: ATTESTATION_PROFILE_ID,
        verificationPolicyId: VERIFICATION_POLICY_ID,
    });
    const contextHash = registrationAttestationContextHash(registrationContext);
    const statement = buildCellCommitmentStatement({
        purpose: 'registration', chainContext, registryAddress, registeredCellLeaf, cellCommitment,
        commitmentEpoch: 1n, challenge: computeRegistrationCommitmentChallenge(contextHash),
        receiptPublicKeyHash: sha256Bytes(receiptPublicKey), policyContext: admissionProfileCommitment,
    });
    const statementHash = sha256Bytes(statement);
    const signature = signCellCommitmentStatement(statement, receiptPrivateKey);
    const platformChallenge = computeRegistrationPlatformChallenge(contextHash, statementHash);
    const transcript = buildPlatformAttestationTranscript({
        purpose: 'registration', challenge: platformChallenge, deviceId,
        attestationKeyId: computeAttestationKeyId(attestationPublicKey), receiptPublicKey,
        taSignedHeaderMeasurement: taShdr, taRuntimeMeasurement: taRuntime,
        teeRuntimeMeasurement: teeRuntime,
    });
    const evidence = buildPlatformAttestationEvidence({
        transcript, attestationPublicKey,
        signature: signPlatformAttestationTranscript(transcript, attestationPrivateKey),
    });
    const artifact = {
        schema_version: 'cell_registration_commitment_artifact_v1', generated_at: '2026-07-22T00:00:00Z',
        run_id: runId, purpose: 'registration', statement_hex: statement.toString('hex'),
        statement_hash: statementHash.toString('hex'), signature_hex: signature.toString('hex'),
        receipt_public_key_hex: receiptPublicKey.toString('hex'),
        receipt_public_key_hash: sha256Bytes(receiptPublicKey).toString('hex'),
        registration_context_hex: registrationContext.toString('hex'),
        registration_context_hash: contextHash.toString('hex'), platform_challenge: platformChallenge.toString('hex'),
        platform_attestation_evidence_hex: evidence.toString('hex'),
        platform_attestation_evidence_hash: sha256Bytes(evidence).toString('hex'),
        chain_context: chainContext.toString(), registry_address: registryAddress.toString(),
        registered_cell_leaf: registeredCellLeaf.toString(), cell_commitment: cellCommitment.toString(),
        commitment_epoch: '1', challenge: computeRegistrationCommitmentChallenge(contextHash).toString('hex'),
        policy_context: admissionProfileCommitment.toString(),
    };
    const publicInputs = [
        registeredCellLeaf, registrationNullifier, authorityKeyHash, admissionProfileCommitment,
        cellCommitment, chainContext, registryAddress, operator,
    ].map(value => value.toString());
    const proofAsFields = [new Fr(99n).toString()];
    const proof = {
        vkAsFields: vk.vk_as_fields, vkHash: vk.vk_hash, proofAsFields, publicInputs,
        metadata: {
            circuit: 'device_reg', stage: 'atomic-platform-attestation-v1', certificate_id: certificateId,
            device_id: deviceId.toString('hex'), attestation_key_id: computeAttestationKeyId(attestationPublicKey).toString('hex'),
            cell_commitment_statement_hash: statementHash.toString('hex'), commitment_epoch: '1',
            cell_operator_address: operator.toString(), witnessTimeMs: 1, provingTimeMs: 1, verifyTimeMs: 1,
            backend: 'native-unix-socket', threads: 6, memoryBeforeProveMb: 1, memoryAfterProveMb: 1, runtime: {},
        },
    };
    const bundle = {
        schema_version: 'atomic_device_registration_bundle/v1', generated_at: '2026-07-22T00:00:00Z',
        device_admission_certificate_id: certificateId, device_id: deviceId.toString('hex'),
        attestation_key_id: computeAttestationKeyId(attestationPublicKey).toString('hex'),
        admission_authority_key_hash: publicInputs[2],
        hardware_profile_id: HARDWARE_PROFILE_ID.toString(), firmware_profile_id: firmwareProfileId.toString(),
        attestation_profile_id: ATTESTATION_PROFILE_ID.toString(), verification_policy_id: VERIFICATION_POLICY_ID.toString(),
        ta_shdr_measurement: taShdr.toString('hex'), ta_runtime_measurement: taRuntime.toString('hex'),
        tee_runtime_measurement: teeRuntime.toString('hex'),
        registered_cell_leaf: publicInputs[0], registration_nullifier: publicInputs[1],
        admission_profile_commitment: publicInputs[3],
        cell_commitment: publicInputs[4], chain_context: publicInputs[5], registry_address: publicInputs[6],
        cell_operator_address: publicInputs[7], commitment_epoch: '1',
        cell_commitment_statement_hash: statementHash.toString('hex'),
        deviceRegProof: { vkAsFields: vk.vk_as_fields, vkHash: vk.vk_hash, proofAsFields, publicInputs },
    };
    const registry = {
        registry_address_field: publicInputs[6], chain_context: publicInputs[5], registered_cell_leaf: publicInputs[0],
        registration_nullifier: publicInputs[1], admission_authority_key_hash: publicInputs[2],
        admission_profile_commitment: publicInputs[3], device_reg_vk_hash: vk.vk_hash,
        hardware_profile_id: HARDWARE_PROFILE_ID.toString(), firmware_profile_id: firmwareProfileId.toString(),
        attestation_profile_id: ATTESTATION_PROFILE_ID.toString(), verification_policy_id: VERIFICATION_POLICY_ID.toString(),
        cell_operator_address: publicInputs[7], registry_root: new Fr(20n).toString(),
    };
    const manifest = {
        schema_version: 'distributed_deployment_manifest_v1', generated_at: '2026-07-22T00:00:00Z',
        status: 'CELL_REGISTERED_PRE_DEAL', notes: [],
        run: {
            run_id: runId, opening_request_status: 'PENDING_CLIENT_SELECTION',
            aztec_node_url: 'http://203.0.113.10:8080',
        },
        parties: {},
        deployed: {
            registry_address: registryAddress.toString(), token_address: 'PENDING_CLIENT_PREP',
            channel_address: 'PENDING_AFTER_OPENING_AUTHORIZATION',
        },
        fees: {}, registry,
        availability: {
            cell_commitment: publicInputs[4], commitment_epoch: '1',
            registration_commitment_statement_hash: statementHash.toString('hex'),
            availability_epoch_snapshot: Fr.ZERO.toString(), initial_mode: 'AVAILABLE',
        },
        aztec_transactions: [tx('device_registry_deploy'), tx('register_live_cell')],
        deal_terms: {}, artifact_paths: {}, pending_for_live_open: [],
    };
    const paths = {
        certificate: join(runDir, 'device_admission_certificate.json'),
        context: join(runDir, 'registration_context.json'), statement: join(runDir, 'registration_commitment_statement.json'),
        proof: join(runDir, 'device_reg_proof.json'), bundle: join(runDir, 'live_device_bundle.json'),
        manifest: join(runDir, 'deployment_manifest.json'),
    };
    writeJson(paths.certificate, certificate);
    writeJson(paths.context, context);
    writeJson(paths.statement, artifact);
    writeJson(paths.proof, proof);
    writeJson(paths.bundle, bundle);
    writeJson(paths.manifest, manifest);
    const certificateEncoded = readFileSync(paths.certificate);
    const args = {
        runDir,
        certificate: paths.certificate,
        vkArtifact: vkPath,
        circuit: circuitPath,
        out: join(runDir, 'validation.json'),
        expectedRunId: runId,
        proofBackend: 'native-unix-socket',
        proofThreads: 6,
    };
    const profile: RegistrationEvidenceProfile = {
        schema_version: 'registration_evidence_profile/v1',
        certificate_sha256: sha(certificateEncoded),
        device_reg_vk_sha256: sha(vkEncoded),
        device_reg_circuit_sha256: sha(circuitEncoded),
        receipt_public_key_sha256: sha256Bytes(receiptPublicKey).toString('hex'),
        registered_cell_leaf: registeredCellLeaf.toBuffer().toString('hex'),
        policy_context: admissionProfileCommitment.toBuffer().toString('hex'),
        commitment_epoch: 1,
        public_input_count: 8,
    };
    const profileSha256 = sha(Buffer.from(JSON.stringify(profile)));
    return { args, profile, profileSha256, paths };
}

afterEach(() => {
    while (directories.length > 0) rmSync(directories.pop()!, { recursive: true, force: true });
});

describe('generic registration evidence validator', () => {
    test.each(['synthetic-registration-alpha', 'synthetic-registration-beta'])(
        'accepts complete cross-bound evidence for run ID %s',
        async runId => {
        const fixture = await makeFixture(runId);
        const result = await validateRegistrationEvidence(
            fixture.args, fixture.profile, fixture.profileSha256,
        );
        expect(result).toMatchObject({ status: 'verified', public_input_count: 8, registry_mode: 'AVAILABLE', availability_epoch: 0 });
    });

    test.each(['proposed', 'checkpointed', 'proven', 'finalized'])(
        'accepts and preserves successful registration transaction status %s',
        async status => {
            const fixture = await makeFixture();
            mutateJson(fixture.paths.manifest, value => {
                for (const label of ['device_registry_deploy', 'register_live_cell']) {
                    value.aztec_transactions.find(
                        (entry: Record<string, unknown>) => entry.label === label,
                    ).status = status;
                }
            });

            const result = await validateRegistrationEvidence(
                fixture.args,
                fixture.profile,
                fixture.profileSha256,
            );

            expect(result.transaction_statuses).toEqual({
                device_registry_deploy: status,
                register_live_cell: status,
            });
        },
    );

    test.each([
        'pending',
        'dropped',
        'unknown',
        'CHECKPOINTED',
        '',
        null,
        7,
    ])('rejects register_live_cell status %j before the proposed gate', async status => {
        const fixture = await makeFixture();
        mutateJson(fixture.paths.manifest, value => {
            value.aztec_transactions.find(
                (entry: Record<string, unknown>) => entry.label === 'register_live_cell',
            ).status = status;
        });

        await expect(validateRegistrationEvidence(
            fixture.args,
            fixture.profile,
            fixture.profileSha256,
        )).rejects.toThrow('proposed-or-later');
    });

    test('rejects a failed transaction at an otherwise accepted status', async () => {
        const fixture = await makeFixture();
        mutateJson(fixture.paths.manifest, value => {
            const transaction = value.aztec_transactions.find(
                (entry: Record<string, unknown>) => entry.label === 'register_live_cell',
            );
            transaction.status = 'proven';
            transaction.execution_result = 'reverted';
        });

        await expect(validateRegistrationEvidence(
            fixture.args,
            fixture.profile,
            fixture.profileSha256,
        )).rejects.toThrow('proposed-or-later');
    });

    test('rejects malformed transaction metadata at an accepted status', async () => {
        const fixture = await makeFixture();
        mutateJson(fixture.paths.manifest, value => {
            const transaction = value.aztec_transactions.find(
                (entry: Record<string, unknown>) => entry.label === 'register_live_cell',
            );
            transaction.status = 'finalized';
            transaction.tx_hash = 'not-a-transaction-hash';
        });

        await expect(validateRegistrationEvidence(
            fixture.args,
            fixture.profile,
            fixture.profileSha256,
        )).rejects.toThrow('proposed-or-later');
    });

    test('rejects an omitted public artifact', async () => {
        const fixture = await makeFixture();
        unlinkSync(fixture.paths.statement);
        await expect(validateRegistrationEvidence(
            fixture.args, fixture.profile, fixture.profileSha256,
        )).rejects.toThrow();
    });

    test('rejects Phase C diagnostic-leaf confusion', async () => {
        const fixture = await makeFixture();
        await expect(validateRegistrationEvidence(fixture.args, {
            ...fixture.profile, registered_cell_leaf: `${'0'.repeat(63)}3`,
        }, fixture.profileSha256)).rejects.toThrow('registered-Cell leaf');
    });

    test('rejects a receipt-key identity mismatch', async () => {
        const fixture = await makeFixture();
        await expect(validateRegistrationEvidence(fixture.args, {
            ...fixture.profile, receipt_public_key_sha256: '0'.repeat(64),
        }, fixture.profileSha256)).rejects.toThrow('receipt-key identity');
    });

    test.each([
        ['certificate_sha256', 'admission certificate SHA-256 mismatch'],
        ['device_reg_vk_sha256', 'circuit/VK lineage mismatch'],
        ['device_reg_circuit_sha256', 'circuit/VK lineage mismatch'],
    ] as const)('rejects a wrong profile identity for %s', async (name, message) => {
        const fixture = await makeFixture();
        await expect(validateRegistrationEvidence(fixture.args, {
            ...fixture.profile, [name]: '0'.repeat(64),
        }, fixture.profileSha256)).rejects.toThrow(message);
    });

    test('rejects commitment epoch drift', async () => {
        const fixture = await makeFixture();
        mutateJson(fixture.paths.statement, value => { value.commitment_epoch = '2'; });
        await expect(validateRegistrationEvidence(
            fixture.args, fixture.profile, fixture.profileSha256,
        )).rejects.toThrow('epoch mismatch');
    });

    test('rejects malformed atomic platform evidence', async () => {
        const fixture = await makeFixture();
        mutateJson(fixture.paths.statement, value => { value.platform_attestation_evidence_hex = '0'.repeat(884); });
        await expect(validateRegistrationEvidence(
            fixture.args, fixture.profile, fixture.profileSha256,
        )).rejects.toThrow('platform-attestation');
    });

    test('rejects any proof public-input count other than eight', async () => {
        const fixture = await makeFixture();
        mutateJson(fixture.paths.proof, value => { value.publicInputs.pop(); });
        await expect(validateRegistrationEvidence(
            fixture.args, fixture.profile, fixture.profileSha256,
        )).rejects.toThrow('field-count mismatch');
    });

    test('rejects cross-artifact production-commitment disagreement', async () => {
        const fixture = await makeFixture();
        mutateJson(fixture.paths.bundle, value => { value.cell_commitment = Fr.ZERO.toString(); });
        await expect(validateRegistrationEvidence(
            fixture.args, fixture.profile, fixture.profileSha256,
        )).rejects.toThrow('bundle cell_commitment mismatch');
    });

    test('rejects policy-context disagreement', async () => {
        const fixture = await makeFixture();
        await expect(validateRegistrationEvidence(fixture.args, {
            ...fixture.profile, policy_context: `${'0'.repeat(63)}4`,
        }, fixture.profileSha256)).rejects.toThrow('policy-context derivation');
    });

    test.each([
        [{ proofBackend: 'wasm' }, 'WASM is prohibited'],
        [{ proofThreads: 7 }, 'proof metadata mismatch'],
    ])('rejects proof run-configuration disagreement %j', async (patch, message) => {
        const fixture = await makeFixture();
        await expect(validateRegistrationEvidence(
            { ...fixture.args, ...patch }, fixture.profile, fixture.profileSha256,
        )).rejects.toThrow(message);
    });

    test.each(['wasm', 'wasm-worker'])('rejects %s even when expected and recorded backend metadata match', async backend => {
        const fixture = await makeFixture();
        mutateJson(fixture.paths.proof, value => { (value.metadata as Record<string, unknown>).backend = backend; });
        await expect(validateRegistrationEvidence({ ...fixture.args, proofBackend: backend }, fixture.profile, fixture.profileSha256))
            .rejects.toThrow('current v6 registration evidence requires a native proof backend; WASM is prohibited');
    });

    test('loads an exact flat public profile and binds its file hash', async () => {
        const fixture = await makeFixture();
        const path = profileFile(fixture.profile);
        const loaded = loadAndValidateRegistrationEvidenceProfile(path);
        expect(loaded.profile).toEqual(fixture.profile);
        expect(loaded.sha256).toBe(sha(readFileSync(path)));
    });

    test('rejects duplicate and malformed profile JSON', async () => {
        const fixture = await makeFixture();
        const duplicate = profileFile(fixture.profile, '{"schema_version":"registration_evidence_profile/v1","schema_version":"registration_evidence_profile/v1"}\n');
        const malformed = profileFile(fixture.profile, '{');
        expect(() => loadAndValidateRegistrationEvidenceProfile(duplicate)).toThrow('duplicate JSON key');
        expect(() => loadAndValidateRegistrationEvidenceProfile(malformed)).toThrow('not valid JSON');
    });

    test('rejects missing and extra public profile fields', async () => {
        const fixture = await makeFixture();
        const { policy_context: _omitted, ...missingPolicy } = fixture.profile;
        const missing = profileFile(missingPolicy);
        const extra = profileFile({ ...fixture.profile, unexpected: true });
        expect(() => loadAndValidateRegistrationEvidenceProfile(missing)).toThrow('schema allowlist');
        expect(() => loadAndValidateRegistrationEvidenceProfile(extra)).toThrow('schema allowlist');
    });

    test.each([
        ['public_input_count', 7],
        ['registered_cell_leaf', '03'],
        ['policy_context', '04'],
        ['certificate_sha256', '00'],
        ['receipt_public_key_sha256', null],
    ])('rejects malformed profile field %s', async (name, value) => {
        const fixture = await makeFixture();
        const path = profileFile({ ...fixture.profile, [name]: value });
        expect(() => loadAndValidateRegistrationEvidenceProfile(path)).toThrow();
    });

    test('rejects invocation/artifact run mismatch before accepting evidence', async () => {
        const fixture = await makeFixture('synthetic-registration-alpha');
        await expect(validateRegistrationEvidence(
            { ...fixture.args, expectedRunId: 'synthetic-registration-beta' },
            fixture.profile,
            fixture.profileSha256,
        )).rejects.toThrow('registration context identity mismatch');
    });
});

afterAll(async () => { await cleanup(); });

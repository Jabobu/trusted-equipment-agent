import {
    createECDH,
    createPrivateKey,
    generateKeyPairSync,
} from 'node:crypto';
import {
    chmodSync,
    mkdirSync,
    mkdtempSync,
    readFileSync,
    readdirSync,
    rmSync,
    statSync,
    writeFileSync,
} from 'node:fs';
import { join } from 'node:path';

import { afterAll, describe, expect, test } from 'vitest';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { poseidon2Hash as poseidon2HashSync } from '@aztec-labs/foundation/crypto/sync';

import {
    loadAndValidateDeviceAdmissionArtifactsOffline,
} from '../../scripts/lib/device_admission_artifacts.js';
import {
    LAB_OEM_CAPTURE_SCHEMA,
    LAB_OEM_CAPTURE_SOURCE,
    LAB_OEM_CEREMONY_MANIFEST_SCHEMA,
    LAB_OEM_ENROLLMENT_POLICY_SCHEMA,
    LAB_OEM_TEST_FAULT_BOUNDARIES,
    inspectLabOemCeremony,
    loadAndValidateLabOemEnrollment,
    provisionLabOem,
    publishValidatedLabOemCeremony,
    type LabOemExpectedInputHashes,
    type LabOemProvisioningPaths,
} from '../../scripts/lib/admission_authority.js';
import {
    buildPlatformAttestationEvidence,
    buildPlatformAttestationTranscript,
    computeAttestationKeyId,
    sha256Bytes,
    signPlatformAttestationTranscript,
} from '../../scripts/lib/platform_attestation.js';

const roots: string[] = [];

interface Fixture {
    root: string;
    paths: LabOemProvisioningPaths;
    expectedInputHashes: LabOemExpectedInputHashes;
    evidenceHex: string;
}

function deterministicP256PrivateKeyPem(): string {
    const privateScalar = Buffer.alloc(32);
    privateScalar[31] = 7;
    const ecdh = createECDH('prime256v1');
    ecdh.setPrivateKey(privateScalar);
    const publicPoint = ecdh.getPublicKey(undefined, 'uncompressed');
    return createPrivateKey({
        key: {
            kty: 'EC',
            crv: 'P-256',
            d: privateScalar.toString('base64url'),
            x: publicPoint.subarray(1, 33).toString('base64url'),
            y: publicPoint.subarray(33, 65).toString('base64url'),
        },
        format: 'jwk',
    }).export({ type: 'pkcs8', format: 'pem' }).toString();
}

function xy(key: any): Buffer {
    const jwk = key.export({ format: 'jwk' });
    return Buffer.concat([
        Buffer.from(jwk.x!, 'base64url'),
        Buffer.from(jwk.y!, 'base64url'),
    ]);
}

function writeMode(path: string, value: string | Buffer, mode: number): void {
    writeFileSync(path, value, { mode });
    chmodSync(path, mode);
}

function fileHash(path: string): string {
    return sha256Bytes(readFileSync(path)).toString('hex');
}

function createFixture(purpose: 'enrollment' | 'registration' = 'enrollment'): Fixture {
    const root = mkdtempSync('/tmp/lab-oem-transaction-test-');
    roots.push(root);
    const enrollmentDir = join(root, 'enrollment');
    const challengeDir = join(root, 'challenge');
    const policyDir = join(root, 'policy');
    const outputRoot = join(root, 'ceremonies');
    for (const directory of [enrollmentDir, challengeDir, policyDir, outputRoot]) {
        mkdirSync(directory, { mode: 0o700 });
    }

    const challenge = sha256Bytes(Buffer.from('lab-oem-enrollment-challenge'));
    const sessionId = sha256Bytes(Buffer.from('lab-oem-enrollment-session')).subarray(0, 16);
    const deviceId = sha256Bytes(Buffer.from('lab-oem-full-128-bit-ecid-derived-id'));
    const taShdr = sha256Bytes(Buffer.from('lab-oem-ta-shdr'));
    const taRuntime = sha256Bytes(Buffer.from('lab-oem-ta-runtime'));
    const teeRuntime = sha256Bytes(Buffer.from('lab-oem-tee-runtime'));
    const receipt = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const attestation = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const attestationPublicKey = xy(attestation.publicKey);
    const transcript = buildPlatformAttestationTranscript({
        purpose,
        challenge,
        deviceId,
        attestationKeyId: computeAttestationKeyId(attestationPublicKey),
        receiptPublicKey: xy(receipt.publicKey),
        taSignedHeaderMeasurement: taShdr,
        taRuntimeMeasurement: taRuntime,
        teeRuntimeMeasurement: teeRuntime,
    });
    const evidence = buildPlatformAttestationEvidence({
        transcript,
        attestationPublicKey,
        signature: signPlatformAttestationTranscript(transcript, attestation.privateKey),
    });
    const attestationCapture = join(enrollmentDir, 'atomic_enrollment_capture.json');
    const challengeRequest = join(challengeDir, 'enrollment_challenge_request.json');
    const measurementPolicy = join(policyDir, 'lab_oem_enrollment_policy.json');
    const policyProvenance = join(policyDir, 'lab_oem_enrollment_policy_provenance.json');
    writeMode(challengeRequest, `${JSON.stringify({
        schema_version: 'lab_oem_enrollment_challenge/v1',
        session_id: sessionId.toString('hex'),
        challenge_hex: challenge.toString('hex'),
    }, null, 2)}\n`, 0o600);
    writeMode(attestationCapture, `${JSON.stringify({
        schema_version: LAB_OEM_CAPTURE_SCHEMA,
        source: LAB_OEM_CAPTURE_SOURCE,
        session_id: sessionId.toString('hex'),
        challenge_hex: challenge.toString('hex'),
        evidence_hex: evidence.toString('hex'),
    }, null, 2)}\n`, 0o600);
    writeMode(measurementPolicy, `${JSON.stringify({
        schema_version: LAB_OEM_ENROLLMENT_POLICY_SCHEMA,
        receipt_public_key_sha256: sha256Bytes(xy(receipt.publicKey)).toString('hex'),
        ta_shdr_measurement: taShdr.toString('hex'),
        ta_runtime_measurement: taRuntime.toString('hex'),
        tee_runtime_measurement: teeRuntime.toString('hex'),
    }, null, 2)}\n`, 0o644);
    writeMode(policyProvenance, `${JSON.stringify({
        schema_version: 'synthetic_policy_provenance/v1',
        fixture: 'non-production',
    }, null, 2)}\n`, 0o600);
    const paths = {
        challengeRequest,
        attestationCapture,
        measurementPolicy,
        policyProvenance,
        outputRoot,
    };
    return {
        root,
        paths,
        expectedInputHashes: {
            challengeRequestSha256: fileHash(challengeRequest),
            attestationCaptureSha256: fileHash(attestationCapture),
            measurementPolicySha256: fileHash(measurementPolicy),
            policyProvenanceSha256: fileHash(policyProvenance),
            evidenceSha256: sha256Bytes(evidence).toString('hex'),
            receiptPublicKeySha256: sha256Bytes(xy(receipt.publicKey)).toString('hex'),
        },
        evidenceHex: evidence.toString('hex'),
    };
}

const testMaterial = {
    oemPrivateKeyPem: deterministicP256PrivateKeyPem(),
    oemRegistrationMaster: sha256Bytes(Buffer.from('explicit-lab-oem-test-master')),
};

function testOptions(fixture: Fixture, testFaultAfter?: typeof LAB_OEM_TEST_FAULT_BOUNDARIES[number]) {
    return {
        mode: 'test-fixture' as const,
        paths: fixture.paths,
        expectedInputHashes: fixture.expectedInputHashes,
        testMaterial,
        testRoot: fixture.root,
        ...(testFaultAfter === undefined ? {} : { testFaultAfter }),
    };
}

function inspectionOptions(fixture: Fixture) {
    return {
        mode: 'test-fixture' as const,
        paths: fixture.paths,
        expectedInputHashes: fixture.expectedInputHashes,
        testRoot: fixture.root,
    };
}

describe('recoverable offline lab admission-authority ceremony', () => {
    afterAll(async () => {
        for (const root of roots) rmSync(root, { recursive: true, force: true });
    });

    test('publishes one validated directory with exact modes and public-only manifest', async () => {
        const knownAnswers: Array<[bigint[], bigint]> = [
            [[1n, 2n], BigInt('0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383')],
            [[1n, 2n, 3n], BigInt('0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8')],
            [[1n, 2n, 3n, 4n], BigInt('0x130bf204a32cac1f0ace56c78b731aa3809f06df2731ebcf6b3464a15788b1b9')],
        ];
        for (const [inputs, expected] of knownAnswers) {
            expect(poseidon2HashSync(inputs.map(value => new Fr(value))).toBigInt()).toBe(expected);
        }
        const fixture = createFixture();
        const result = await provisionLabOem(testOptions(fixture));
        expect(result.existing).toBe(false);
        expect(readdirSync(fixture.paths.outputRoot)).toEqual([`lab-oem-d3-${result.ceremonyId}`]);
        const authority = join(result.finalDirectory, 'authority');
        const publicDir = join(result.finalDirectory, 'public');
        const privateDir = join(result.finalDirectory, 'private');
        expect(statSync(result.finalDirectory).mode & 0o777).toBe(0o700);
        expect(statSync(authority).mode & 0o777).toBe(0o700);
        expect(statSync(publicDir).mode & 0o777).toBe(0o700);
        expect(statSync(privateDir).mode & 0o777).toBe(0o700);
        expect(statSync(join(authority, 'admission_authority_private_key.pem')).mode & 0o777)
            .toBe(0o600);
        expect(statSync(join(authority, 'registration_blind_master.bin')).mode & 0o777)
            .toBe(0o600);
        expect(statSync(result.certificatePath).mode & 0o777).toBe(0o644);
        expect(statSync(result.witnessPath).mode & 0o777).toBe(0o600);
        expect(statSync(join(result.finalDirectory, 'ceremony_manifest.json')).mode & 0o777)
            .toBe(0o600);

        const validated = await loadAndValidateDeviceAdmissionArtifactsOffline(
            result.certificatePath,
            result.witnessPath,
            { enrollmentEvidenceHex: fixture.evidenceHex },
        );
        expect(validated.certificate.schema_version).toBe('mfg_admission_certificate/v1');
        const manifestText = readFileSync(
            join(result.finalDirectory, 'ceremony_manifest.json'),
            'utf8',
        );
        const manifest = JSON.parse(manifestText);
        expect(manifest.schema_version).toBe(LAB_OEM_CEREMONY_MANIFEST_SCHEMA);
        expect(manifest.completion_state).toBe('validated-for-publication');
        expect(manifest.certificate_sha256).toBe(result.certificateSha256);
        expect(manifest.witness_transport_sha256).toBe(result.witnessSha256);
        expect(manifest.authority_public_key_sha256).toBe(result.oemPublicKeyHash);
        expect(manifestText).not.toContain(testMaterial.oemPrivateKeyPem);
        expect(manifestText).not.toContain(testMaterial.oemRegistrationMaster.toString('hex'));
        expect(manifestText).not.toContain(validated.witness.oem_registration_blind);
    });

    test('returns a validated completed ceremony without issuing new material', async () => {
        const fixture = createFixture();
        const first = await provisionLabOem(testOptions(fixture));
        const privateKey = join(first.finalDirectory, 'authority', 'admission_authority_private_key.pem');
        const before = {
            entries: readdirSync(fixture.paths.outputRoot),
            keyHash: fileHash(privateKey),
            certificateHash: fileHash(first.certificatePath),
            keyMtime: statSync(privateKey).mtimeMs,
        };
        const second = await provisionLabOem(testOptions(fixture));
        expect(second.existing).toBe(true);
        expect(second).toEqual({ ...first, existing: true });
        expect(readdirSync(fixture.paths.outputRoot)).toEqual(before.entries);
        expect(fileHash(privateKey)).toBe(before.keyHash);
        expect(fileHash(first.certificatePath)).toBe(before.certificateHash);
        expect(statSync(privateKey).mtimeMs).toBe(before.keyMtime);
    });

    test.each(LAB_OEM_TEST_FAULT_BOUNDARIES)(
        'preserves an unpublished transaction after %s interruption',
        async boundary => {
            const fixture = createFixture();
            await expect(provisionLabOem(testOptions(fixture, boundary)))
                .rejects.toThrow(`injected test interruption after ${boundary}`);
            const entriesBefore = readdirSync(fixture.paths.outputRoot);
            expect(entriesBefore).toHaveLength(1);
            expect(entriesBefore[0]).toMatch(/^\.lab-oem-d3-[0-9a-f]{64}\.transaction-/);
            expect(entriesBefore.some(name => name.startsWith('lab-oem-d3-'))).toBe(false);
            const inspection = await inspectLabOemCeremony(inspectionOptions(fixture));
            expect(inspection.state).toBe(
                boundary === 'manifest' || boundary === 'validation'
                    ? 'complete-unpublished'
                    : 'incomplete-review',
            );
            expect(readdirSync(fixture.paths.outputRoot)).toEqual(entriesBefore);
            await expect(provisionLabOem(testOptions(fixture)))
                .rejects.toThrow('preserve it and obtain explicit human direction');
        },
    );

    test('explicitly publishes a complete validated interrupted transaction', async () => {
        const fixture = createFixture();
        await expect(provisionLabOem(testOptions(fixture, 'validation'))).rejects.toThrow();
        const inspected = await inspectLabOemCeremony(inspectionOptions(fixture));
        expect(inspected.state).toBe('complete-unpublished');
        const transactionName = inspected.transactionDirectory!.split('/').at(-1)!;
        const published = await publishValidatedLabOemCeremony(
            inspectionOptions(fixture),
            transactionName,
        );
        expect(published.finalDirectory).toBe(inspected.finalDirectory);
        expect(readdirSync(fixture.paths.outputRoot)).toEqual([
            `lab-oem-d3-${inspected.ceremonyId}`,
        ]);
        expect((await inspectLabOemCeremony(inspectionOptions(fixture))).state).toBe('completed');
    });

    test('rejects unexpected output-root entries instead of reporting ready', async () => {
        const fixture = createFixture();
        const unexpected = join(fixture.paths.outputRoot, 'operator-note.txt');
        writeMode(unexpected, 'preserve me\n', 0o600);
        const before = readFileSync(unexpected);

        const inspected = await inspectLabOemCeremony(inspectionOptions(fixture));
        expect(inspected.state).toBe('invalid-review');
        expect(inspected.reason).toContain('unexpected entries');
        await expect(provisionLabOem(testOptions(fixture)))
            .rejects.toThrow('preserve it and obtain explicit human direction');
        expect(readFileSync(unexpected)).toEqual(before);
        expect(readdirSync(fixture.paths.outputRoot)).toEqual(['operator-note.txt']);
    });

    test('recovery rejects a named transaction when another transaction conflicts', async () => {
        const fixture = createFixture();
        await expect(provisionLabOem(testOptions(fixture, 'validation'))).rejects.toThrow();
        const firstTransaction = readdirSync(fixture.paths.outputRoot)[0];
        const alternateSuffix = firstTransaction.endsWith('cd'.repeat(12))
            ? 'ef'.repeat(12)
            : 'cd'.repeat(12);
        const conflictingTransaction = firstTransaction.replace(/[0-9a-f]{24}$/, alternateSuffix);
        mkdirSync(join(fixture.paths.outputRoot, conflictingTransaction), { mode: 0o700 });

        const inspected = await inspectLabOemCeremony(inspectionOptions(fixture));
        expect(inspected.state).toBe('invalid-review');
        expect(inspected.reason).toContain('multiple interrupted transactions');
        await expect(publishValidatedLabOemCeremony(
            inspectionOptions(fixture),
            firstTransaction,
        )).rejects.toThrow('sole complete-unpublished state');
        expect(readdirSync(fixture.paths.outputRoot).sort()).toEqual(
            [firstTransaction, conflictingTransaction].sort(),
        );
    });

    test('classifies malformed complete and completed directories as invalid without mutation', async () => {
        const fixture = createFixture();
        await expect(provisionLabOem(testOptions(fixture, 'validation'))).rejects.toThrow();
        const transaction = join(
            fixture.paths.outputRoot,
            readdirSync(fixture.paths.outputRoot)[0],
        );
        const manifestPath = join(transaction, 'ceremony_manifest.json');
        writeMode(manifestPath, '{}\n', 0o600);
        const before = readFileSync(manifestPath);
        const invalid = await inspectLabOemCeremony(inspectionOptions(fixture));
        expect(invalid.state).toBe('invalid-review');
        expect(readFileSync(manifestPath)).toEqual(before);

        const completedFixture = createFixture();
        const completed = await provisionLabOem(testOptions(completedFixture));
        chmodSync(completed.certificatePath, 0o600);
        const completedInvalid = await inspectLabOemCeremony(inspectionOptions(completedFixture));
        expect(completedInvalid.state).toBe('invalid-review');
        expect(statSync(completed.certificatePath).mode & 0o777).toBe(0o600);
    });

    test('rejects existing final or temporary paths instead of replacing or merging', async () => {
        const finalFixture = createFixture();
        const ready = await inspectLabOemCeremony(inspectionOptions(finalFixture));
        mkdirSync(ready.finalDirectory, { mode: 0o700 });
        await expect(provisionLabOem(testOptions(finalFixture)))
            .rejects.toThrow('preserve it and obtain explicit human direction');

        const tempFixture = createFixture();
        const tempReady = await inspectLabOemCeremony(inspectionOptions(tempFixture));
        mkdirSync(
            join(tempFixture.paths.outputRoot, `.${`lab-oem-d3-${tempReady.ceremonyId}`}.transaction-${'ab'.repeat(12)}`),
            { mode: 0o700 },
        );
        await expect(provisionLabOem(testOptions(tempFixture)))
            .rejects.toThrow('preserve it and obtain explicit human direction');
    });

    test.each([
        'challengeRequestSha256',
        'attestationCaptureSha256',
        'measurementPolicySha256',
        'policyProvenanceSha256',
        'evidenceSha256',
        'receiptPublicKeySha256',
    ] as const)('rejects a wrong accepted %s before creating a transaction', async key => {
        const fixture = createFixture();
        fixture.expectedInputHashes[key] = '00'.repeat(32);
        await expect(provisionLabOem(testOptions(fixture))).rejects.toThrow('SHA-256 mismatch');
        expect(readdirSync(fixture.paths.outputRoot)).toEqual([]);
    });

    test.each([
        ['certificate', 'public/device_admission_certificate.json'],
        ['witness', 'private/device_admission_witness.json'],
        ['manifest', 'ceremony_manifest.json'],
        ['authority key', 'authority/admission_authority_private_key.pem'],
        ['registration master', 'authority/registration_blind_master.bin'],
    ])('detects malformed %s in a complete unpublished transaction', async (_label, relativePath) => {
        const fixture = createFixture();
        await expect(provisionLabOem(testOptions(fixture, 'validation'))).rejects.toThrow();
        const transaction = join(fixture.paths.outputRoot, readdirSync(fixture.paths.outputRoot)[0]);
        const target = join(transaction, relativePath);
        writeMode(target, 'malformed\n', statSync(target).mode & 0o777);
        expect((await inspectLabOemCeremony(inspectionOptions(fixture))).state).toBe('invalid-review');
    });

    test('rejects non-enrollment purpose, policy drift, and production injection', async () => {
        const wrongPurpose = createFixture('registration');
        await expect(loadAndValidateLabOemEnrollment(
            wrongPurpose.paths.challengeRequest,
            wrongPurpose.paths.attestationCapture,
            wrongPurpose.paths.measurementPolicy,
        )).rejects.toThrow('purpose mismatch');

        const drift = createFixture();
        const policy = JSON.parse(readFileSync(drift.paths.measurementPolicy, 'utf8'));
        policy.ta_runtime_measurement = 'ff'.repeat(32);
        writeMode(drift.paths.measurementPolicy, `${JSON.stringify(policy)}\n`, 0o644);
        drift.expectedInputHashes.measurementPolicySha256 = fileHash(drift.paths.measurementPolicy);
        await expect(provisionLabOem(testOptions(drift)))
            .rejects.toThrow('ta_runtime_measurement does not match');

        const production = createFixture();
        await expect(provisionLabOem({
            mode: 'production',
            paths: production.paths,
            expectedInputHashes: production.expectedInputHashes,
            testMaterial,
            testRoot: production.root,
        } as any)).rejects.toThrow('rejects injected test material or faults');
    });
});

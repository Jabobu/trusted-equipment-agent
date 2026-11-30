import { Fr } from '@aztec-labs/aztec.js/fields';
import { poseidon2Hash as poseidon2HashSync } from '@aztec-labs/foundation/crypto/sync';
import {
    createHash,
    createPublicKey,
    generateKeyPairSync,
    sign,
    type KeyObject,
} from 'node:crypto';
import {
    chmodSync,
    chownSync,
    mkdtempSync,
    renameSync,
    rmSync,
    symlinkSync,
    writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, test } from 'vitest';

import {
    ADMISSION_CERTIFICATE_PAYLOAD_SIZE,
    ATTESTATION_PROFILE_ID,
    DEVICE_ADMISSION_CERTIFICATE_SCHEMA,
    DEVICE_ADMISSION_WITNESS_SCHEMA,
    HARDWARE_PROFILE_ID,
    POLICY_EPOCH,
    VERIFICATION_POLICY_ID,
    buildAdmissionCertificatePayloadV1,
    computeAdmissionCertificateId,
    loadAndValidateDeviceAdmissionArtifacts,
    loadAndValidateDeviceAdmissionArtifactsOffline,
    validateDeviceAdmissionCertificateShape,
} from '../../scripts/lib/device_admission_artifacts.js';
import {
    buildPlatformAttestationEvidence,
    buildPlatformAttestationTranscript,
    computeAttestationKeyId,
    signPlatformAttestationTranscript,
} from '../../scripts/lib/platform_attestation.js';

const P256_ORDER = BigInt(
    '0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
);
const P256_HALF_ORDER = P256_ORDER >> 1n;
const tempPaths: string[] = [];

function sha256(value: Buffer): Buffer {
    return createHash('sha256').update(value).digest();
}

function publicKeyBytes(key: KeyObject): Buffer {
    const jwk = createPublicKey(key).export({ format: 'jwk' });
    return Buffer.concat([
        Buffer.from(jwk.x!, 'base64url'),
        Buffer.from(jwk.y!, 'base64url'),
    ]);
}

function lowS(signature: Buffer): Buffer {
    const out = Buffer.from(signature);
    const s = BigInt(`0x${out.subarray(32).toString('hex')}`);
    const canonical = s > P256_HALF_ORDER ? P256_ORDER - s : s;
    Buffer.from(canonical.toString(16).padStart(64, '0'), 'hex').copy(out, 32);
    return out;
}

async function fixture() {
    const root = mkdtempSync(join(tmpdir(), 'atomic-admission-'));
    tempPaths.push(root);
    chmodSync(root, 0o700);
    const certificatePath = join(root, 'certificate.json');
    const witnessPath = join(root, 'witness.json');
    const authority = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const attestation = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const receipt = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const authorityPublicKey = publicKeyBytes(authority.privateKey);
    const attestationPublicKey = publicKeyBytes(attestation.privateKey);
    const receiptPublicKey = publicKeyBytes(receipt.privateKey);
    const deviceId = sha256(Buffer.from('synthetic full ECID-derived device ID'));
    const attestationKeyId = computeAttestationKeyId(attestationPublicKey);
    const taSignedHeaderMeasurement = sha256(Buffer.from('ta shdr'));
    const taRuntimeMeasurement = sha256(Buffer.from('ta runtime'));
    const teeRuntimeMeasurement = sha256(Buffer.from('tee runtime'));
    const firmwareProfileId = poseidon2HashSync([
        Fr.fromBufferReduce(taSignedHeaderMeasurement),
        Fr.fromBufferReduce(taRuntimeMeasurement),
        Fr.fromBufferReduce(teeRuntimeMeasurement),
        POLICY_EPOCH,
    ]);
    const blind = sha256(Buffer.from('private registration blind'));
    const blindCommitment = sha256(blind);
    const payload = buildAdmissionCertificatePayloadV1({
        deviceId,
        attestationKeyId,
        hardwareProfileId: HARDWARE_PROFILE_ID,
        firmwareProfileId,
        attestationProfileId: ATTESTATION_PROFILE_ID,
        verificationPolicyId: VERIFICATION_POLICY_ID,
        taSignedHeaderMeasurement,
        taRuntimeMeasurement,
        teeRuntimeMeasurement,
        oemRegistrationBlindCommitment: blindCommitment,
    });
    const authoritySignature = lowS(Buffer.from(sign('sha256', payload, {
        key: authority.privateKey,
        dsaEncoding: 'ieee-p1363',
    })));
    const enrollmentChallenge = sha256(Buffer.from('authority challenge'));
    const transcript = buildPlatformAttestationTranscript({
        purpose: 'enrollment',
        challenge: enrollmentChallenge,
        deviceId,
        attestationKeyId,
        receiptPublicKey,
        taSignedHeaderMeasurement,
        taRuntimeMeasurement,
        teeRuntimeMeasurement,
    });
    const evidence = buildPlatformAttestationEvidence({
        transcript,
        attestationPublicKey,
        signature: signPlatformAttestationTranscript(transcript, attestation.privateKey),
    });
    const certificate = {
        schema_version: DEVICE_ADMISSION_CERTIFICATE_SCHEMA,
        payload_hex: payload.toString('hex'),
        authority_public_key_hex: authorityPublicKey.toString('hex'),
        authority_signature_hex: authoritySignature.toString('hex'),
    };
    const witness = {
        schema_version: DEVICE_ADMISSION_WITNESS_SCHEMA,
        certificate_id: computeAdmissionCertificateId(
            payload,
            authorityPublicKey,
            authoritySignature,
        ).toString('hex'),
        device_id: deviceId.toString('hex'),
        attestation_key_id: attestationKeyId.toString('hex'),
        oem_registration_blind: blind.toString('hex'),
        oem_registration_blind_commitment: blindCommitment.toString('hex'),
        enrollment_challenge: enrollmentChallenge.toString('hex'),
        enrollment_evidence_hash: sha256(evidence).toString('hex'),
    };
    writeFileSync(certificatePath, `${JSON.stringify(certificate)}\n`, { mode: 0o644 });
    writeFileSync(witnessPath, `${JSON.stringify(witness)}\n`, { mode: 0o600 });
    chmodSync(witnessPath, 0o600);
    return { certificatePath, witnessPath, certificate, evidence, authorityPublicKey };
}

afterEach(() => {
    for (const path of tempPaths.splice(0)) rmSync(path, { recursive: true, force: true });
});

describe('atomic device admission artifacts', () => {
    test('validates the 364-byte certificate, private witness, and enrollment evidence', async () => {
        const value = await fixture();
        expect(Buffer.from(value.certificate.payload_hex, 'hex')).toHaveLength(
            ADMISSION_CERTIFICATE_PAYLOAD_SIZE,
        );
        const result = await loadAndValidateDeviceAdmissionArtifactsOffline(
            value.certificatePath,
            value.witnessPath,
            {
                enrollmentEvidenceHex: value.evidence.toString('hex'),
                expectedAuthorityPublicKeyHex: value.authorityPublicKey.toString('hex'),
            },
        );
        expect(result.parsedCertificate.deviceId).toHaveLength(32);
        expect(result.certificateId).toHaveLength(64);
    });

    test('rejects legacy/raw-ECID fields and duplicate JSON keys', async () => {
        const value = await fixture();
        expect(() => validateDeviceAdmissionCertificateShape({
            ...value.certificate,
            ecid_hex: '00'.repeat(8),
        })).toThrow('schema allowlist');

        const duplicate = `{"schema_version":"${DEVICE_ADMISSION_CERTIFICATE_SCHEMA}",` +
            `"schema_version":"${DEVICE_ADMISSION_CERTIFICATE_SCHEMA}",` +
            `"payload_hex":"${value.certificate.payload_hex}",` +
            `"authority_public_key_hex":"${value.certificate.authority_public_key_hex}",` +
            `"authority_signature_hex":"${value.certificate.authority_signature_hex}"}`;
        writeFileSync(value.certificatePath, duplicate);
        await expect(loadAndValidateDeviceAdmissionArtifacts(
            value.certificatePath,
            value.witnessPath,
        )).rejects.toThrow('duplicate JSON key');
    });

    test('rejects high-s authority signatures', async () => {
        const value = await fixture();
        const signature = Buffer.from(value.certificate.authority_signature_hex, 'hex');
        const s = BigInt(`0x${signature.subarray(32).toString('hex')}`);
        Buffer.from((P256_ORDER - s).toString(16).padStart(64, '0'), 'hex')
            .copy(signature, 32);
        writeFileSync(value.certificatePath, `${JSON.stringify({
            ...value.certificate,
            authority_signature_hex: signature.toString('hex'),
        })}\n`);
        await expect(loadAndValidateDeviceAdmissionArtifacts(
            value.certificatePath,
            value.witnessPath,
        )).rejects.toThrow('canonical low-s');
    });

    test('requires the explicit root-traversable policy for the installed witness parent', async () => {
        const value = await fixture();
        await expect(loadAndValidateDeviceAdmissionArtifactsOffline(
            value.certificatePath,
            value.witnessPath,
            { witnessDirectoryPolicy: 'root-traversable' },
        )).rejects.toThrow('non-symlink 711 directory');
    });

    test('rejects an unsafe witness mode and a witness symlink', async () => {
        const wrongMode = await fixture();
        chmodSync(wrongMode.witnessPath, 0o640);
        await expect(loadAndValidateDeviceAdmissionArtifactsOffline(
            wrongMode.certificatePath,
            wrongMode.witnessPath,
        )).rejects.toThrow('mode must be 0600');

        const symlinked = await fixture();
        const realWitnessPath = `${symlinked.witnessPath}.real`;
        renameSync(symlinked.witnessPath, realWitnessPath);
        symlinkSync(realWitnessPath, symlinked.witnessPath);
        await expect(loadAndValidateDeviceAdmissionArtifactsOffline(
            symlinked.certificatePath,
            symlinked.witnessPath,
        )).rejects.toThrow('regular non-symlink file');
    });

    test.runIf(
        typeof process.seteuid === 'function' &&
        typeof process.setegid === 'function' &&
        process.geteuid?.() === 0,
    )('validates a real root-owned parent with an actor-owned witness', async () => {
        const value = await fixture();
        const witnessParent = join(value.witnessPath, '..');
        const actorUid = 12345;
        const actorGid = 12345;
        chmodSync(witnessParent, 0o711);
        chownSync(value.witnessPath, actorUid, actorGid);

        process.setegid!(actorGid);
        process.seteuid!(actorUid);
        try {
            await expect(loadAndValidateDeviceAdmissionArtifactsOffline(
                value.certificatePath,
                value.witnessPath,
            )).rejects.toThrow('non-symlink 700 directory');
            await expect(loadAndValidateDeviceAdmissionArtifactsOffline(
                value.certificatePath,
                value.witnessPath,
                { witnessDirectoryPolicy: 'root-traversable' },
            )).resolves.toMatchObject({ certificateId: expect.any(String) });
        } finally {
            process.seteuid!(0);
            process.setegid!(0);
        }

        chownSync(value.witnessPath, 0, 0);
        process.setegid!(actorGid);
        process.seteuid!(actorUid);
        try {
            await expect(loadAndValidateDeviceAdmissionArtifactsOffline(
                value.certificatePath,
                value.witnessPath,
                { witnessDirectoryPolicy: 'root-traversable' },
            )).rejects.toThrow('owned by the enrollment actor');
        } finally {
            process.seteuid!(0);
            process.setegid!(0);
        }
    });
});

import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import {
    PLATFORM_ATTESTATION_ALGORITHM_P256_SHA256,
    PLATFORM_ATTESTATION_EVIDENCE_SIZE,
    PLATFORM_ATTESTATION_PUBLIC_KEY_SIZE,
    PLATFORM_ATTESTATION_SIGNATURE_SIZE,
    buildPlatformAttestationEvidence,
    computeAttestationKeyId,
    parseAndVerifyPlatformAttestationEvidence,
    sha256Bytes,
} from '../../scripts/lib/platform_attestation.js';

interface Kat {
    device_id_hex: string;
    public_key_xy_hex: string;
    attestation_key_id_hex: string;
    transcript_hex: string;
    transcript_sha256_hex: string;
    signature_rs_hex: string;
}

const kat = JSON.parse(readFileSync(
    new URL('../fixtures/platform_attestation_v1_kat.json', import.meta.url),
    'utf8',
)) as Kat;

function katEvidence(): Buffer {
    return buildPlatformAttestationEvidence({
        transcript: Buffer.from(kat.transcript_hex, 'hex'),
        attestationPublicKey: Buffer.from(kat.public_key_xy_hex, 'hex'),
        signature: Buffer.from(kat.signature_rs_hex, 'hex'),
    });
}

describe('PlatformAttestationV1', () => {
    it('verifies the selected Task 23B.1 P-256 KAT and exact envelope', () => {
        const evidence = katEvidence();
        expect(evidence).toHaveLength(PLATFORM_ATTESTATION_EVIDENCE_SIZE);
        expect(evidence.readUInt16BE(308))
            .toBe(PLATFORM_ATTESTATION_ALGORITHM_P256_SHA256);
        expect(evidence.readUInt16BE(310)).toBe(PLATFORM_ATTESTATION_PUBLIC_KEY_SIZE);
        expect(evidence.readUInt16BE(376)).toBe(PLATFORM_ATTESTATION_SIGNATURE_SIZE);

        const parsed = parseAndVerifyPlatformAttestationEvidence(evidence, {
            purpose: 'opening',
            deviceId: Buffer.from(kat.device_id_hex, 'hex'),
            attestationKeyId: Buffer.from(kat.attestation_key_id_hex, 'hex'),
        });
        expect(parsed.transcriptHash.toString('hex')).toBe(kat.transcript_sha256_hex);
        expect(computeAttestationKeyId(parsed.attestationPublicKey).toString('hex'))
            .toBe(kat.attestation_key_id_hex);
    });

    it('extracts the receipt key from the real 442-byte transcript, never its prefix', () => {
        const evidence = katEvidence();
        const parsed = parseAndVerifyPlatformAttestationEvidence(evidence);

        expect(parsed.receiptPublicKey).toEqual(evidence.subarray(132, 196));
        expect(parsed.receiptPublicKey).not.toEqual(evidence.subarray(0, 64));
        expect(() => parseAndVerifyPlatformAttestationEvidence(evidence.subarray(0, 64)))
            .toThrow(/442/);
    });

    it('rejects old/alternate envelopes and every fixed header mutation', () => {
        const evidence = katEvidence();
        for (const [name, mutate] of [
            ['domain', (value: Buffer) => { value[0] ^= 1; }],
            ['version', (value: Buffer) => { value[28] = 2; }],
            ['length', (value: Buffer) => { value[32] ^= 1; }],
            ['purpose', (value: Buffer) => { value[33] = 4; }],
            ['reserved', (value: Buffer) => { value[34] = 1; }],
            ['UUID', (value: Buffer) => { value[196] ^= 1; }],
            ['algorithm', (value: Buffer) => { value[309] = 1; }],
            ['key length', (value: Buffer) => { value[311] = 63; }],
            ['signature length', (value: Buffer) => { value[377] = 63; }],
        ] as const) {
            const mutated = Buffer.from(evidence);
            mutate(mutated);
            expect(
                () => parseAndVerifyPlatformAttestationEvidence(mutated),
                name,
            ).toThrow();
        }
        expect(() => parseAndVerifyPlatformAttestationEvidence(evidence.subarray(0, 441)))
            .toThrow(/442/);
        expect(() => parseAndVerifyPlatformAttestationEvidence(
            Buffer.concat([evidence, Buffer.from([0])]),
        )).toThrow(/442/);
        expect(() => parseAndVerifyPlatformAttestationEvidence(Buffer.alloc(1700)))
            .toThrow(/442/);
    });

    it('rejects key-ID, signature, high-s, off-curve, and expected-context changes', () => {
        const evidence = katEvidence();

        const wrongKeyId = Buffer.from(evidence);
        wrongKeyId[100] ^= 1;
        expect(() => parseAndVerifyPlatformAttestationEvidence(wrongKeyId))
            .toThrow(/key ID/);

        const wrongSignature = Buffer.from(evidence);
        wrongSignature[378] ^= 1;
        expect(() => parseAndVerifyPlatformAttestationEvidence(wrongSignature))
            .toThrow(/signature verification/);

        const highS = Buffer.from(evidence);
        highS.fill(0xff, 410, 442);
        expect(() => parseAndVerifyPlatformAttestationEvidence(highS))
            .toThrow(/low-s/);

        const offCurve = Buffer.from(evidence);
        offCurve.fill(0xff, 312, 344);
        expect(() => parseAndVerifyPlatformAttestationEvidence(offCurve))
            .toThrow(/canonical|valid P-256 point/);

        expect(() => parseAndVerifyPlatformAttestationEvidence(evidence, {
            purpose: 'registration',
        })).toThrow(/purpose mismatch/);
        expect(() => parseAndVerifyPlatformAttestationEvidence(evidence, {
            challenge: sha256Bytes(Buffer.from('wrong challenge')),
        })).toThrow(/challenge mismatch/);
    });
});

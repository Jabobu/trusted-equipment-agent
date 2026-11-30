import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import {
    PLATFORM_ATTESTATION_EVIDENCE_SIZE,
    parseAndVerifyPlatformAttestationEvidence,
} from '../../scripts/lib/platform_attestation.js';

const utilsSource = readFileSync(
    new URL('../../scripts/lib/utils.ts', import.meta.url),
    'utf8',
);

describe('atomic attestation utility boundary', () => {
    it('does not retain the incompatible RSA evidence API', () => {
        for (const retiredName of [
            'parseAttestationEvidence',
            'buildAttestationEvidenceForDeal',
            'computeBigNumParams3072',
            'computeAttestationNonce',
            'ATTEST_EVIDENCE_V1_SIZE',
            'ATTEST_EVIDENCE_V2_SIZE',
        ]) {
            expect(utilsSource).not.toContain(retiredName);
        }
    });

    it('keeps the sole platform-evidence parser at the exact 442-byte boundary', () => {
        expect(PLATFORM_ATTESTATION_EVIDENCE_SIZE).toBe(442);
        expect(() => parseAndVerifyPlatformAttestationEvidence(Buffer.alloc(868)))
            .toThrow(/442/);
        expect(() => parseAndVerifyPlatformAttestationEvidence(Buffer.alloc(1700)))
            .toThrow(/442/);
    });
});

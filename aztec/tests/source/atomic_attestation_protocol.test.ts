import { Fr } from '@aztec-labs/aztec.js/fields';
import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import {
    OPENING_AUTHORIZATION_SIZE,
    OPENING_REQUEST_SIZE,
    REGISTRATION_CONTEXT_SIZE,
    buildOpeningAuthorizationV1,
    buildOpeningRequestV1,
    buildRegistrationAttestationContextV1,
    openingAuthorizationCommitment,
    openingRequestHash,
    parseOpeningAuthorizationV1,
    parseOpeningRequestV1,
    parseRegistrationAttestationContextV1,
    sampleNonzeroDealId,
    signOpeningAuthorizationV1,
    verifyOpeningAuthorizationV1,
} from '../../scripts/lib/atomic_attestation_protocol.js';

function generateTestKeypair(): {
    privateKey: KeyObject;
    pubkeyX: Buffer;
    pubkeyY: Buffer;
} {
    const { privateKey, publicKey } = generateKeyPairSync('ec', {
        namedCurve: 'prime256v1',
    });
    const jwk = publicKey.export({ format: 'jwk' });
    if (!jwk.x || !jwk.y) throw new Error('generated P-256 JWK is incomplete');
    return {
        privateKey,
        pubkeyX: Buffer.from(jwk.x, 'base64url'),
        pubkeyY: Buffer.from(jwk.y, 'base64url'),
    };
}

describe('atomic attestation protocol objects', () => {
    it('round-trips the exact 356-byte registration context', () => {
        const values = Array.from({ length: 10 }, (_, index) => new Fr(BigInt(index + 1)));
        const context = buildRegistrationAttestationContextV1({
            chainContext: values[0],
            registryAddress: values[1],
            registeredCellLeaf: values[2],
            registrationNullifier: values[3],
            cellOperatorAddress: values[4],
            authorityKeyHash: values[5],
            hardwareProfileId: values[6],
            firmwareProfileId: values[7],
            attestationProfileId: values[8],
            verificationPolicyId: values[9],
        });
        expect(context).toHaveLength(REGISTRATION_CONTEXT_SIZE);
        expect(parseRegistrationAttestationContextV1(context).registrationNullifier.equals(values[3]))
            .toBe(true);
        const badReserved = Buffer.from(context);
        badReserved[33] = 1;
        expect(() => parseRegistrationAttestationContextV1(badReserved)).toThrow(/reserved/);
    });

    it('round-trips a Client-created request and one exact authorization', () => {
        const client = generateTestKeypair();
        const clientPublicKey = Buffer.concat([client.pubkeyX, client.pubkeyY]);
        const request = buildOpeningRequestV1({
            dealId: new Fr(1n),
            chainContext: new Fr(2n),
            registryAddress: new Fr(3n),
            registryRoot: new Fr(4n),
            registeredCellLeaf: new Fr(5n),
            clientAuthorizationPublicKey: clientPublicKey,
        });
        expect(request).toHaveLength(OPENING_REQUEST_SIZE);
        expect(parseOpeningRequestV1(request).dealId.equals(new Fr(1n))).toBe(true);

        const authorization = buildOpeningAuthorizationV1({
            dealId: new Fr(1n),
            registryRoot: new Fr(4n),
            admissionProfileCommitment: new Fr(6n),
            deviceBindingCommitment: new Fr(7n),
            cellCommitment: new Fr(8n),
            availabilityEpochSnapshot: new Fr(9n),
            sessionReceiptKeyHash: Buffer.alloc(32, 10),
            openingRequestHash: openingRequestHash(request),
            openingStatementHash: Buffer.alloc(32, 11),
            platformEvidenceHash: Buffer.alloc(32, 12),
        });
        expect(authorization).toHaveLength(OPENING_AUTHORIZATION_SIZE);
        expect(parseOpeningAuthorizationV1(authorization).cellCommitment.equals(new Fr(8n)))
            .toBe(true);
        const signature = signOpeningAuthorizationV1(authorization, client.privateKey);
        verifyOpeningAuthorizationV1(authorization, signature, request);
        expect(openingAuthorizationCommitment(signature).isZero()).toBe(false);

        const mutated = Buffer.from(authorization);
        mutated[292] ^= 1;
        expect(() => verifyOpeningAuthorizationV1(mutated, signature, request)).toThrow();
    });

    it('rejection-samples nonzero canonical deal IDs and rejects malformed objects', () => {
        const dealId = sampleNonzeroDealId();
        expect(dealId.isZero()).toBe(false);
        expect(dealId.toBuffer()).toHaveLength(32);
        expect(() => parseOpeningRequestV1(Buffer.alloc(OPENING_REQUEST_SIZE))).toThrow();
        expect(() => parseOpeningAuthorizationV1(Buffer.alloc(OPENING_AUTHORIZATION_SIZE + 1)))
            .toThrow(/356/);
    });
});

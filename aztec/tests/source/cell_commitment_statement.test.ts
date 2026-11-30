import { Fr } from '@aztec-labs/aztec.js/fields';
import { describe, expect, it } from 'vitest';

import {
    CELL_COMMITMENT_DOMAIN,
    CELL_COMMITMENT_STATEMENT_SIZE,
    assertCellCommitmentFields,
    buildCellCommitmentStatement,
    canonicalFieldFromBuffer,
    computeAztecChainContext,
    computeOpeningCommitmentChallenge,
    computeRegistrationCommitmentChallenge,
    parseCellCommitmentStatement,
    sha256Bytes,
    signCellCommitmentStatement,
    verifyCellCommitmentStatementSignature,
} from '../../scripts/lib/cell_commitment_statement.js';
import { generateTestKeypair } from '../../scripts/lib/utils.js';
import {
    computeOpeningPlatformChallenge,
    computeRegistrationPlatformChallenge,
} from '../../scripts/lib/platform_attestation.js';
import { cleanup, poseidon2Hash } from '../../scripts/lib/vk_whitelist_tree.js';

const MODULUS = BigInt(
    '0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001',
);

describe('CellCommitmentStatementV2', () => {
    it('matches the C and Noir Poseidon2 BN254 vectors', async () => {
        const vectors: Array<[bigint, bigint, bigint]> = [
            [0n, 0n, BigInt('0x0b63a53787021a4a962a452c2921b3663aff1ffd8d5510540f8e659e782956f1')],
            [0n, 1n, BigInt('0x0dd6d785caa3fe1ad139a40b6bd26fccbd6c8697573b0e34489c740533db5cc8')],
            [1n, MODULUS - 1n, BigInt('0x1ebf084e691032f70ba6facbde2ceb7ab6b07632160f6ff1c55ca18b995152f1')],
            [
                0x0123456789abcdefn,
                BigInt('0x02f123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd'),
                BigInt('0x0831064cbadde422f6ea80b7a940fb834ee1d93a1bfd71b1bd4544e4a28c5956'),
            ],
            [
                MODULUS - 1n,
                MODULUS - 1n,
                BigInt('0x16ab2bdbff8e66f191cd6d39f6ad3af51d8a7e41f4c59942dd21713e4aebcc2d'),
            ],
        ];
        for (const [left, right, expected] of vectors) {
            expect((await poseidon2Hash([new Fr(left), new Fr(right)])).toBigInt())
                .toBe(expected);
        }
        await cleanup();
    });

    it('packs, parses, and verifies the exact signed statement', () => {
        const key = generateTestKeypair();
        const receiptPublicKey = Buffer.concat([key.pubkeyX, key.pubkeyY]);
        const receiptPublicKeyHash = sha256Bytes(receiptPublicKey);
        const chainContext = new Fr(11n);
        const registryAddress = new Fr(12n);
        const registeredCellLeaf = new Fr(13n);
        const policyContext = new Fr(14n);
        const registrationContextHash = sha256Bytes(Buffer.from('registration context'));
        const challenge = computeRegistrationCommitmentChallenge(registrationContextHash);
        const fields = {
            purpose: 'registration' as const,
            chainContext,
            registryAddress,
            registeredCellLeaf,
            cellCommitment: new Fr(16n),
            commitmentEpoch: 1n,
            challenge,
            receiptPublicKeyHash,
            policyContext,
        };
        const statement = buildCellCommitmentStatement(fields);
        const signature = signCellCommitmentStatement(statement, key.privateKey);
        const parsed = parseCellCommitmentStatement(statement);

        expect(statement).toHaveLength(CELL_COMMITMENT_STATEMENT_SIZE);
        expect(statement.subarray(0, 22)).toEqual(CELL_COMMITMENT_DOMAIN);
        verifyCellCommitmentStatementSignature(statement, signature, receiptPublicKey);
        assertCellCommitmentFields(parsed, fields);
        expect(computeRegistrationPlatformChallenge(
            registrationContextHash,
            sha256Bytes(statement),
        )).toHaveLength(32);
    });

    it('derives opening challenges over every deal-specific binding', () => {
        const requestHash = sha256Bytes(Buffer.from('opening request'));
        const availabilityEpochSnapshot = new Fr(6n);
        const challenge = computeOpeningCommitmentChallenge(
            requestHash,
            availabilityEpochSnapshot,
        );
        expect(computeOpeningCommitmentChallenge(
            sha256Bytes(Buffer.from('different request')),
            availabilityEpochSnapshot,
        )).not.toEqual(challenge);
        expect(computeOpeningCommitmentChallenge(
            requestHash,
            new Fr(7n),
        )).not.toEqual(challenge);
        expect(computeOpeningPlatformChallenge(
            requestHash,
            sha256Bytes(Buffer.alloc(266, 1)),
        )).toHaveLength(32);
    });

    it('rejects purpose, reserved, signature, key, and non-canonical field mutations', () => {
        const key = generateTestKeypair();
        const other = generateTestKeypair();
        const receiptPublicKey = Buffer.concat([key.pubkeyX, key.pubkeyY]);
        const statement = buildCellCommitmentStatement({
            purpose: 'opening',
            chainContext: new Fr(1n),
            registryAddress: new Fr(2n),
            registeredCellLeaf: new Fr(3n),
            cellCommitment: new Fr(4n),
            commitmentEpoch: 1n,
            challenge: Buffer.alloc(32, 5),
            receiptPublicKeyHash: sha256Bytes(receiptPublicKey),
            policyContext: new Fr(6n),
        });
        const signature = signCellCommitmentStatement(statement, key.privateKey);

        const badPurpose = Buffer.from(statement);
        badPurpose[26] = 3;
        expect(() => parseCellCommitmentStatement(badPurpose)).toThrow(/purpose/);

        const badReserved = Buffer.from(statement);
        badReserved[27] = 1;
        expect(() => parseCellCommitmentStatement(badReserved)).toThrow(/reserved/);

        const badSignature = Buffer.from(signature);
        badSignature[0] ^= 1;
        expect(() => verifyCellCommitmentStatementSignature(
            statement,
            badSignature,
            receiptPublicKey,
        )).toThrow(/signature/);
        expect(() => verifyCellCommitmentStatementSignature(
            statement,
            signature,
            Buffer.concat([other.pubkeyX, other.pubkeyY]),
        )).toThrow(/signature/);

        const modulus = Buffer.from(MODULUS.toString(16).padStart(64, '0'), 'hex');
        expect(() => canonicalFieldFromBuffer(modulus, 'test_field')).toThrow(/canonical/);
    });

    it('rejects altered leaf, commitment, context, challenge, key hash, and epoch bindings', () => {
        const fields = {
            purpose: 'opening' as const,
            chainContext: new Fr(21n),
            registryAddress: new Fr(22n),
            registeredCellLeaf: new Fr(23n),
            cellCommitment: new Fr(24n),
            commitmentEpoch: 7n,
            challenge: Buffer.alloc(32, 25),
            receiptPublicKeyHash: Buffer.alloc(32, 26),
            policyContext: new Fr(27n),
        };
        const parsed = parseCellCommitmentStatement(buildCellCommitmentStatement(fields));
        const mutations = [
            { ...fields, purpose: 'registration' as const },
            { ...fields, chainContext: new Fr(31n) },
            { ...fields, registryAddress: new Fr(32n) },
            { ...fields, registeredCellLeaf: new Fr(33n) },
            { ...fields, cellCommitment: new Fr(34n) },
            { ...fields, commitmentEpoch: 8n },
            { ...fields, challenge: Buffer.alloc(32, 35) },
            { ...fields, receiptPublicKeyHash: Buffer.alloc(32, 36) },
            { ...fields, policyContext: new Fr(37n) },
        ];
        for (const mutation of mutations) {
            expect(() => assertCellCommitmentFields(parsed, mutation)).toThrow(/mismatch/);
        }
    });

    it('derives a stable chain context and binds every chain identity component', () => {
        const base = {
            l1ChainId: 31337,
            rollupVersion: 1,
            rollupAddress: '0x1111111111111111111111111111111111111111',
        };
        const context = computeAztecChainContext(base);
        expect(computeAztecChainContext(base).equals(context)).toBe(true);
        expect(computeAztecChainContext({ ...base, l1ChainId: 31338 }).equals(context)).toBe(false);
        expect(computeAztecChainContext({ ...base, rollupVersion: 2 }).equals(context)).toBe(false);
        expect(computeAztecChainContext({
            ...base,
            rollupAddress: '0x2222222222222222222222222222222222222222',
        }).equals(context)).toBe(false);
    });
});

// deal_terms_commitment_v5 cross-language golden vectors (B10).
//
// AZTEC_SPEC section 16.13 requires fixed-input golden-vector tests that
// match across Noir tests, the TypeScript helper (scripts/lib/utils.ts:
// computeDealTermsCommitment), and any contract-side helper path. The
// matching Noir tests live in
// circuit/receipt_lib/src/deal_terms_commitment.nr; both files share the
// same expected hex literals which were generated once by
// scripts/deal_terms_golden_vectors.ts via the bb.js poseidon2 the runtime
// uses.
//
// transcript-v4 delta: token_address appended as the 12th absorbed field;
// vectors carry an extra `tokenAddress` input. The v3 11-field prefix is
// preserved in field order so a v3 -> v4 diff is one extra input per vector
// plus one new expected hash per vector.
//
// If poseidon2_parity in receipt_lib goes red, this file will too -- the
// golden vectors collapse into the parity-of-poseidon2 invariant.

import { describe, expect, test } from 'vitest';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { computeDealTermsCommitment } from '../../scripts/lib/utils.js';

// BN254 scalar field order (mirrors the constant the contract / circuit use).
const BN254_ORDER =
    21888242871839275222246405745257275088548364400416034343698204186575808495617n;

interface Vector {
    name: string;
    inputs: {
        dealId: bigint;
        rulesCid: bigint;
        escrowAmount: bigint;
        maxTransitions: bigint;
        registryRoot: bigint;
        admissionProfileCommitment: bigint;
        deviceBindingCommitment: bigint;
        cellCommitment: bigint;
        availabilityEpochSnapshot: bigint;
        openingAuthorizationHash: bigint;
        cellAddress: bigint;
        clientAddress: bigint;
        tokenAddress: bigint;
    };
    expected: string;
}

const VECTORS: Vector[] = [
    {
        name: 'trivial',
        inputs: {
            dealId: 1n,
            rulesCid: 2n,
            escrowAmount: 3n,
            maxTransitions: 4n,
            registryRoot: 5n,
            admissionProfileCommitment: 6n,
            deviceBindingCommitment: 7n,
            cellCommitment: 8n,
            availabilityEpochSnapshot: 9n,
            openingAuthorizationHash: 10n,
            cellAddress: 11n,
            clientAddress: 12n,
            tokenAddress: 13n,
        },
        expected: '0x135eb5e4eb1ff3e4edbf6a390881dd693797b4f1d476704af062eb5537da98d0',
    },
    {
        name: 'interesting',
        inputs: {
            dealId: 0x0c5b8b6c0a4cae8c1bc02e3e2dbc3d0a47e3a4dc15f73f3a05d57d1f02ba39adn,
            rulesCid: 0x12345678deadbeefcafebabe1337d00d12345678deadbeefcafebabe1337d00dn,
            escrowAmount: 1_000_000_000n,
            maxTransitions: 256n,
            registryRoot:
                0x14ccf2aeaa0e72bb31ce4dd32278f74c555cb7dafc808c3d8f9cb4ecf7a19f87n,
            admissionProfileCommitment:
                0x09f4d318f495abed101112131415161718191a1b1c1d1e1f20212223242526n,
            deviceBindingCommitment:
                0x2cf3b4a4e7c0a7912f118dd7d63cea6802fc66dc2d0f7c0a40e83b412b5c6d9en,
            cellCommitment:
                0x1f0e9d8c7b6a5f4e3d2c1b0a09080706050403020100ff00ffeeddccbbaa9988n,
            availabilityEpochSnapshot: 7n,
            openingAuthorizationHash:
                0x036a8b1cb29f4127d6cb91c08bcfd44b2dba7a96e3b32b0a3e4f56b8c9d0e1f2n,
            cellAddress:
                0x01234567890abcdef1234567890abcdef1234567890abcdef1234567890abcden,
            clientAddress:
                0x00bcdef1234567890abcdef1234567890abcdef1234567890abcdef123456789n,
            tokenAddress:
                0x0aabbccddeeff00112233445566778899aabbccddeeff0011223344556677889n,
        },
        expected: '0x2ce55f17208a18a1b7509453c99a09577c947ab3eb1b30265a704683c9ae726c',
    },
    {
        name: 'mixed-zero',
        // Half the inputs are zero, the rest are small distinct primes;
        // catches helpers that silently absorb-skip a zero field.
        inputs: {
            dealId: 13n,
            rulesCid: 0n,
            escrowAmount: 17n,
            maxTransitions: 0n,
            registryRoot: 19n,
            admissionProfileCommitment: 0n,
            deviceBindingCommitment: 23n,
            cellCommitment: 0n,
            availabilityEpochSnapshot: 29n,
            openingAuthorizationHash: 0n,
            cellAddress: 31n,
            clientAddress: 0n,
            tokenAddress: 37n,
        },
        expected: '0x1b8daab9c1e45950c299d701d08982c38093b6a0ee01dc7b91314cd42ac449a6',
    },
    {
        name: 'near-modulus',
        inputs: {
            // BN254_ORDER - small_offset, exercising the path where Poseidon2
            // inputs are within 2^16 of the modulus boundary.
            dealId: BN254_ORDER - 1n,
            rulesCid: BN254_ORDER - 2n,
            escrowAmount: BN254_ORDER - 3n,
            maxTransitions: BN254_ORDER - 4n,
            registryRoot: BN254_ORDER - 5n,
            admissionProfileCommitment: BN254_ORDER - 6n,
            deviceBindingCommitment: BN254_ORDER - 7n,
            cellCommitment: BN254_ORDER - 8n,
            availabilityEpochSnapshot: BN254_ORDER - 9n,
            openingAuthorizationHash: BN254_ORDER - 10n,
            cellAddress: BN254_ORDER - 11n,
            clientAddress: BN254_ORDER - 12n,
            tokenAddress: BN254_ORDER - 13n,
        },
        expected: '0x19a06bdf9732341dab55353ede83b9548aa03541e6a8be21506f5f04de714607',
    },
];

describe('deal_terms_commitment_v5 golden vectors (B10)', () => {
    for (const v of VECTORS) {
        test(`${v.name} vector matches Noir + contract helper`, async () => {
            const got = await computeDealTermsCommitment({
                dealId: new Fr(v.inputs.dealId),
                rulesCid: new Fr(v.inputs.rulesCid),
                escrowAmount: new Fr(v.inputs.escrowAmount),
                maxTransitions: new Fr(v.inputs.maxTransitions),
                registryRoot: new Fr(v.inputs.registryRoot),
                admissionProfileCommitment: new Fr(v.inputs.admissionProfileCommitment),
                deviceBindingCommitment: new Fr(v.inputs.deviceBindingCommitment),
                cellCommitment: new Fr(v.inputs.cellCommitment),
                availabilityEpochSnapshot: new Fr(v.inputs.availabilityEpochSnapshot),
                openingAuthorizationHash: new Fr(v.inputs.openingAuthorizationHash),
                cellAddress: AztecAddress.fromBigIntUnsafe(v.inputs.cellAddress),
                clientAddress: AztecAddress.fromBigIntUnsafe(v.inputs.clientAddress),
                tokenAddress: AztecAddress.fromBigIntUnsafe(v.inputs.tokenAddress),
            });
            expect(got.toString()).toBe(v.expected);
        });
    }
});

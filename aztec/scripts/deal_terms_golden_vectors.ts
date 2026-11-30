// One-shot helper: print deal_terms_commitment_v5 golden vectors for the
// B10 cross-language fixture suite (AZTEC_SPEC §16.13).
//
// Four fixed-input tuples are printed:
//   - "trivial" -- small unsigned integers
//   - "interesting" -- realistic 32-byte commitments + non-zero addresses
//   - "mixed-zero" -- alternating zero/non-zero inputs (catches absorb-skip
//                      regressions)
//   - "near-modulus" -- field values within 2^16 of the BN254 scalar order
//
// The outputs are pasted into both:
//   - circuit/receipt_lib/src/deal_terms_commitment.nr (Noir #[test])
//   - tests/source/deal_terms_commitment.test.ts         (Vitest)
//
// Run via the Docker test harness so we hit the same bb.js poseidon2 the
// vitest tests use:
//   docker run --rm --network=host --entrypoint bash \
//     -v "$(pwd):$(pwd)" -w "$(pwd)" \
//     -e HOME=$HOME -v $HOME:$HOME \
//     azteclabs/aztec:6.0.0@sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d \
//     -c "npx tsx aztec/scripts/deal_terms_golden_vectors.ts"

import { Fr } from '@aztec-labs/aztec.js/fields';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { computeDealTermsCommitment } from './lib/utils.js';

// BN254 scalar field order. Mirrors the constant the contract / circuit use.
const BN254_ORDER =
    21888242871839275222246405745257275088548364400416034343698204186575808495617n;

interface Vector {
    name: string;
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
}

const VECTORS: Vector[] = [
    {
        name: 'trivial',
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
    {
        name: 'interesting',
        // Mix of realistic 32-byte field-shaped values plus a 2^32 escrow
        // and 256 max_transitions. The dealId is the SHA256 image of "deal-#42"
        // reduced to Fr (mirrors how a real client would derive deal_id).
        dealId: 0x0c5b8b6c0a4cae8c1bc02e3e2dbc3d0a47e3a4dc15f73f3a05d57d1f02ba39adn,
        rulesCid: 0x12345678deadbeefcafebabe1337d00d12345678deadbeefcafebabe1337d00dn,
        escrowAmount: 1_000_000_000n,
        maxTransitions: 256n,
        registryRoot: 0x14ccf2aeaa0e72bb31ce4dd32278f74c555cb7dafc808c3d8f9cb4ecf7a19f87n,
        admissionProfileCommitment:
            0x09f4d318f495abed101112131415161718191a1b1c1d1e1f20212223242526n,
        deviceBindingCommitment:
            0x2cf3b4a4e7c0a7912f118dd7d63cea6802fc66dc2d0f7c0a40e83b412b5c6d9en,
        cellCommitment:
            0x1f0e9d8c7b6a5f4e3d2c1b0a09080706050403020100ff00ffeeddccbbaa9988n,
        availabilityEpochSnapshot: 7n,
        openingAuthorizationHash:
            0x036a8b1cb29f4127d6cb91c08bcfd44b2dba7a96e3b32b0a3e4f56b8c9d0e1f2n,
        cellAddress: 0x01234567890abcdef1234567890abcdef1234567890abcdef1234567890abcden,
        clientAddress: 0x00bcdef1234567890abcdef1234567890abcdef1234567890abcdef123456789n,
        // transcript-v4: token_address absorbed as the 12th field. Picked a
        // distinct 32-byte field-shaped value so a token-mistracking
        // regression at any of the helper paths makes this vector go red.
        tokenAddress: 0x0aabbccddeeff00112233445566778899aabbccddeeff0011223344556677889n,
    },
    {
        // Mixed-zero edge case: half the inputs are zero, the other half are
        // small non-zero distinct primes. Catches helpers that silently treat
        // a zero field as "absorb-skip" instead of an actual input.
        name: 'mixed-zero',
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
    {
        name: 'near-modulus',
        // Each field is BN254_ORDER - small_offset, exercising the path
        // where Poseidon2 inputs are within 2^16 of the modulus boundary.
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
        // Aztec addresses must fit in a Field, so use small offsets near
        // the modulus rather than a 32-byte raw value above the order.
        cellAddress: BN254_ORDER - 11n,
        clientAddress: BN254_ORDER - 12n,
        tokenAddress: BN254_ORDER - 13n,
    },
];

async function main() {
    console.log('// AUTO-GENERATED by aztec/scripts/deal_terms_golden_vectors.ts');
    console.log('// Do not edit by hand. Regenerate via the docker harness when');
    console.log('// computeDealTermsCommitment / compute_deal_terms_commitment changes.');
    console.log('');
    for (const v of VECTORS) {
        const result = await computeDealTermsCommitment({
            dealId: new Fr(v.dealId),
            rulesCid: new Fr(v.rulesCid),
            escrowAmount: new Fr(v.escrowAmount),
            maxTransitions: new Fr(v.maxTransitions),
            registryRoot: new Fr(v.registryRoot),
            admissionProfileCommitment: new Fr(v.admissionProfileCommitment),
            deviceBindingCommitment: new Fr(v.deviceBindingCommitment),
            cellCommitment: new Fr(v.cellCommitment),
            availabilityEpochSnapshot: new Fr(v.availabilityEpochSnapshot),
            openingAuthorizationHash: new Fr(v.openingAuthorizationHash),
            cellAddress: AztecAddress.fromBigIntUnsafe(v.cellAddress),
            clientAddress: AztecAddress.fromBigIntUnsafe(v.clientAddress),
            tokenAddress: AztecAddress.fromBigIntUnsafe(v.tokenAddress),
        });
        console.log(`// ----- ${v.name} -----`);
        console.log(`// expected = ${result.toString()}`);
    }
}

main().catch(e => { console.error(e); process.exit(1); });

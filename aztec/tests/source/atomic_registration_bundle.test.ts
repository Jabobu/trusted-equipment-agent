import { Fr } from '@aztec-labs/aztec.js/fields';
import { describe, expect, test } from 'vitest';

import {
    buildAtomicRegistrationBundle,
    type RegistrationBundleIdentity,
    type RegistrationProofDocument,
} from '../../apps/cell/assemble_registration_bundle.js';
import {
    assertAtomicRegistrationProofBindings,
    parseAtomicRegistrationBundle,
} from '../../scripts/lib/atomic_registration_bundle.js';

const fields = Array.from({ length: 8 }, (_, index) => new Fr(BigInt(index + 1)).toString());
const identity: RegistrationBundleIdentity = {
    deviceAdmissionCertificateId: '1'.repeat(64),
    deviceId: '2'.repeat(64),
    attestationKeyId: '3'.repeat(64),
    admissionAuthorityKeyHash: fields[2],
    hardwareProfileId: fields[0],
    firmwareProfileId: fields[1],
    attestationProfileId: fields[2],
    verificationPolicyId: fields[3],
    taShdrMeasurement: '4'.repeat(64),
    taRuntimeMeasurement: '5'.repeat(64),
    teeRuntimeMeasurement: '6'.repeat(64),
};
const proof: RegistrationProofDocument = {
    vkAsFields: [fields[0]],
    vkHash: fields[1],
    proofAsFields: [fields[2]],
    publicInputs: fields,
    metadata: {
        commitment_epoch: '1',
        cell_commitment_statement_hash: 'a'.repeat(64),
    },
};
const context = {
    registered_cell_leaf: fields[0],
    registration_nullifier: fields[1],
    admission_authority_key_hash: fields[2],
    admission_profile_commitment: fields[3],
    chain_context: fields[5],
    registry_address_field: fields[6],
    cell_operator_address_field: fields[7],
};

function producerBundle() {
    return buildAtomicRegistrationBundle(identity, proof, '2026-07-22T00:00:00.000Z');
}

describe('atomic registration bundle producer/completion boundary', () => {
    test('feeds the real producer snake_case shape into the completion binding check', () => {
        const bundle = producerBundle();

        expect(bundle.cell_commitment).toBe(fields[4]);
        expect(bundle.cell_commitment_statement_hash).toBe('a'.repeat(64));
        expect('cellCommitment' in bundle).toBe(false);
        expect('cellCommitmentStatementHash' in bundle).toBe(false);
        expect(() => assertAtomicRegistrationProofBindings(bundle, context)).not.toThrow();
    });

    test('rejects an exact-schema mismatch', () => {
        const bundle = { ...producerBundle(), schema_version: 'atomic_device_registration_bundle/v0' };
        expect(() => parseAtomicRegistrationBundle(bundle)).toThrow(
            'atomic registration bundle schema mismatch',
        );
    });

    test('requires the frozen commitment statement hash field', () => {
        const bundle = { ...producerBundle() } as Record<string, unknown>;
        delete bundle.cell_commitment_statement_hash;
        expect(() => parseAtomicRegistrationBundle(bundle)).toThrow('registration bundle keys mismatch');
    });

    test('rejects a producer-shape cell commitment/public-input mismatch', () => {
        const bundle = producerBundle();
        const changed = parseAtomicRegistrationBundle({
            ...bundle,
            cell_commitment: new Fr(99n).toString(),
        });
        expect(() => assertAtomicRegistrationProofBindings(changed, context)).toThrow(
            'device_reg public_inputs[4] differs from registration bundle',
        );
    });

    test('rejects a context/public-input mismatch', () => {
        const bundle = producerBundle();
        expect(() => assertAtomicRegistrationProofBindings(bundle, {
            ...context,
            cell_operator_address_field: new Fr(99n).toString(),
        })).toThrow('device_reg public_inputs[7] differs from registration context');
    });
});

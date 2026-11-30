// Atomic-attestation cutover sanity check: drives Noir witness generation for
// accept_and_open against the default golden builder. Confirms that:
//   - the 256-byte request and 442-byte atomic P-256 evidence parse exactly,
//   - the 356-byte opening authorization verifies in-circuit,
//   - the frozen registered_cell_leaf (C14) and minimal
//     device_binding_commitment (C17) match the off-chain TS helpers,
//   - the 14-slot public-input vector lines up with the packer.
//
// Witness generation is the cheapest end-to-end check that exercises the
// atomic layout without a full bb proof pass. The full proof flow is
// covered by the bundle-dependent N-series tests once the sandbox-driven
// `yarn data:bundle` regen runs.

import { describe, expect, test } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import { NativeNoir as Noir } from '../../scripts/lib/native_witness.js';
import { buildGoldenHeavyOpenPackage } from '../helpers/accept_and_open_builder.js';
import {
    buildAcceptAndOpenInputs,
} from '../../scripts/generate_accept_and_open_proof.js';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { packHeavyOpenPublicInputs } from '../../scripts/lib/utils.js';

const CIRCUIT_PATH = 'circuit/target/accept_and_open.json';

describe('accept_and_open atomic witness generation', () => {
    test('default atomic package executes and emits the 14-slot public-input vector', async () => {
        if (!existsSync(CIRCUIT_PATH)) {
            throw new Error(
                `${CIRCUIT_PATH} not found. Run: cd circuit && nargo compile --package accept_and_open`,
            );
        }
        const circuitJson = JSON.parse(readFileSync(CIRCUIT_PATH, 'utf-8'));

        const golden = await buildGoldenHeavyOpenPackage();
        const inputs = buildAcceptAndOpenInputs(golden);

        expect(inputs.opening_request.length).toBe(256);
        expect(inputs.platform_attestation_evidence.length).toBe(442);
        expect(golden.openingAuthorization.length).toBe(356);

        const noir = new Noir(circuitJson as any);
        const { returnValue } = await noir.execute(inputs as any);

        // Noir returns the public-output array as 14 hex Field strings.
        const ret = returnValue as unknown as string[];
        expect(ret.length).toBe(14);

        const expected = packHeavyOpenPublicInputs(golden.heavyOpenPublicInputs);
        for (let i = 0; i < 14; i++) {
            const lhs = new Fr(BigInt(ret[i]));
            const rhs = expected[i];
            expect(lhs.equals(rhs)).toBe(true);
        }
    }, 300_000);
});

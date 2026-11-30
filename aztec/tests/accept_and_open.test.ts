/** Focused atomic accept_and_open witness/format regression matrix. */

import { NativeNoir as Noir } from '../scripts/lib/native_witness.js';
import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';

import {
    buildAcceptAndOpenInputs,
} from '../scripts/generate_accept_and_open_proof.js';
import {
    buildGoldenHeavyOpenPackage,
    rebindGoldenHeavyOpenPackageToRegistry,
} from '../scripts/lib/accept_and_open_builder.js';
import { Fr } from '@aztec-labs/aztec.js/fields';
import {
    PLATFORM_ATTESTATION_EVIDENCE_SIZE,
    parseAndVerifyPlatformAttestationEvidence,
} from '../scripts/lib/platform_attestation.js';
import {
    OPENING_AUTHORIZATION_SIZE,
    OPENING_REQUEST_SIZE,
} from '../scripts/lib/atomic_attestation_protocol.js';

const CIRCUIT_PATH = 'circuit/target/accept_and_open.json';

function circuit(): Noir {
    if (!existsSync(CIRCUIT_PATH)) throw new Error(`missing ${CIRCUIT_PATH}`);
    return new Noir(JSON.parse(readFileSync(CIRCUIT_PATH, 'utf8')));
}

describe('accept_and_open atomic protocol', () => {
    test('registry rebinding preserves the client, receipt, and device identity', async () => {
        const golden = await buildGoldenHeavyOpenPackage();
        const rebound = await rebindGoldenHeavyOpenPackageToRegistry({
            golden,
            registryAddress: new Fr(golden.registryAddress.toBigInt() + 1n),
        });

        expect(rebound.registryAddress.equals(golden.registryAddress)).toBe(false);
        expect(rebound.registeredCellLeaf.equals(golden.registeredCellLeaf)).toBe(true);
        expect(rebound.deviceBindingCommitment.equals(
            golden.deviceBindingCommitment,
        )).toBe(true);
        expect(rebound.clientAuthorizationKeyCommitment.equals(
            golden.clientAuthorizationKeyCommitment,
        )).toBe(true);
        expect(rebound.sessionReceiptKeyCommitment.equals(
            golden.sessionReceiptKeyCommitment,
        )).toBe(true);
        expect(rebound.receipt0Bytes.equals(golden.receipt0Bytes)).toBe(true);
        expect(rebound.receipt0Hash.equals(golden.receipt0Hash)).toBe(true);
    });

    test('baseline exact objects execute and emit the unchanged 14-slot ABI', async () => {
        const golden = await buildGoldenHeavyOpenPackage();
        expect(golden.openingRequest).toHaveLength(OPENING_REQUEST_SIZE);
        expect(golden.attestationEvidence).toHaveLength(
            PLATFORM_ATTESTATION_EVIDENCE_SIZE,
        );
        expect(golden.openingAuthorization).toHaveLength(OPENING_AUTHORIZATION_SIZE);
        const result = await circuit().execute(buildAcceptAndOpenInputs(golden) as any);
        expect(result.returnValue).toHaveLength(14);
    }, 300_000);

    test('retired 1700-byte split evidence is rejected by the sole host parser', () => {
        expect(() => parseAndVerifyPlatformAttestationEvidence(Buffer.alloc(1700)))
            .toThrow('must be 442 bytes');
    });

    test('platform evidence signature mutation is rejected in-circuit', async () => {
        const golden = await buildGoldenHeavyOpenPackage();
        const inputs = buildAcceptAndOpenInputs(golden);
        inputs.platform_attestation_evidence[441] = String(
            Number(inputs.platform_attestation_evidence[441]) ^ 1,
        );
        await expect(circuit().execute(inputs as any)).rejects.toThrow();
    }, 300_000);

    test('opening request mutation breaks the request/statement/evidence chain', async () => {
        const golden = await buildGoldenHeavyOpenPackage();
        const inputs = buildAcceptAndOpenInputs(golden);
        inputs.opening_request[40] = String(Number(inputs.opening_request[40]) ^ 1);
        await expect(circuit().execute(inputs as any)).rejects.toThrow();
    }, 300_000);

    test('noncanonical high-s authorization signature is rejected', async () => {
        const golden = await buildGoldenHeavyOpenPackage();
        const inputs = buildAcceptAndOpenInputs(golden);
        const order = BigInt(
            '0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
        );
        const signature = Buffer.from(inputs.opening_auth_signature.map(Number));
        const lowS = BigInt(`0x${signature.subarray(32).toString('hex')}`);
        const highS = Buffer.from((order - lowS).toString(16).padStart(64, '0'), 'hex');
        highS.copy(signature, 32);
        inputs.opening_auth_signature = Array.from(signature, value => String(value));
        await expect(circuit().execute(inputs as any)).rejects.toThrow();
    }, 300_000);
});

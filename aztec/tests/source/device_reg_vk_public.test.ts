import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, test } from 'vitest';

import {
    loadAndValidateDeviceRegVkPublic,
    validateDeviceRegVkPublicShape,
} from '../../scripts/lib/device_reg_vk_public.js';
import { cleanup } from '../../scripts/lib/vk_whitelist_tree.js';

const ARTIFACT_PATH = 'data/device_reg_vk_public.json';
const CIRCUIT_PATH = 'circuit/target/device_reg.json';
const FIXTURE_PATH = 'data/test_device_bundle.json';

describe('public device_reg VK artifact', () => {
    afterAll(async () => {
        await cleanup();
    });

    test('binds the exact compiled circuit, verifier target, and eight-field public ABI', async () => {
        const encoded = readFileSync(ARTIFACT_PATH);
        const expectedSha256 = createHash('sha256').update(encoded).digest('hex');
        const circuitSha256 = createHash('sha256')
            .update(readFileSync(CIRCUIT_PATH))
            .digest('hex');
        const artifact = await loadAndValidateDeviceRegVkPublic(ARTIFACT_PATH, {
            circuitPath: CIRCUIT_PATH,
            expectedSha256,
        });

        expect(Object.keys(artifact).sort()).toEqual([
            'circuit',
            'circuit_sha256',
            'public_input_count',
            'schema_version',
            'verifier_target',
            'vk_as_fields',
            'vk_hash',
        ]);
        expect(artifact.schema_version).toBe('device_reg_vk_public/v2');
        expect(artifact.circuit_sha256).toBe(circuitSha256);
        expect(artifact.verifier_target).toBe('noir-recursive');
        expect(artifact.public_input_count).toBe(8);
        expect(artifact.vk_as_fields).toHaveLength(115);
    });

    test('retains the historical fixture only as a regression comparison', async () => {
        const artifact = await loadAndValidateDeviceRegVkPublic(ARTIFACT_PATH, {
            circuitPath: CIRCUIT_PATH,
        });
        const fixture = JSON.parse(readFileSync(FIXTURE_PATH, 'utf-8'));

        expect(artifact.vk_as_fields).toEqual(fixture.deviceRegProof.vkAsFields);
        expect(artifact.vk_hash).toBe(fixture.deviceRegProof.vkHash);
        expect(fixture.deviceRegProof.publicInputs).toHaveLength(8);
    });

    test('rejects an unexpected top-level field', () => {
        const artifact = JSON.parse(readFileSync(ARTIFACT_PATH, 'utf-8'));
        artifact.unexpected = 'not-allowlisted';
        expect(() => validateDeviceRegVkPublicShape(artifact)).toThrow(
            'must contain only the schema allowlist',
        );
    });

    test('rejects malformed VK field encoding', () => {
        const artifact = JSON.parse(readFileSync(ARTIFACT_PATH, 'utf-8'));
        artifact.vk_as_fields[0] = '0x01';
        expect(() => validateDeviceRegVkPublicShape(artifact)).toThrow(
            'vk_as_fields[0] must be a 32-byte lowercase 0x field',
        );
    });

    test('rejects a verifier target other than noir-recursive', () => {
        const artifact = JSON.parse(readFileSync(ARTIFACT_PATH, 'utf-8'));
        artifact.verifier_target = 'ultra_honk';
        expect(() => validateDeviceRegVkPublicShape(artifact)).toThrow(
            'verifier_target must be noir-recursive',
        );
    });

    test('rejects bytecode mutation even when the ABI remains unchanged', async () => {
        const directory = mkdtempSync(join(tmpdir(), 'device-reg-circuit-'));
        try {
            const circuit = JSON.parse(readFileSync(CIRCUIT_PATH, 'utf-8'));
            const originalAbi = structuredClone(circuit.abi);
            const final = circuit.bytecode.slice(-1);
            circuit.bytecode = `${circuit.bytecode.slice(0, -1)}${final === '0' ? '1' : '0'}`;
            expect(circuit.abi).toEqual(originalAbi);
            const path = join(directory, 'mutated-device-reg.json');
            writeFileSync(path, JSON.stringify(circuit));

            await expect(
                loadAndValidateDeviceRegVkPublic(ARTIFACT_PATH, { circuitPath: path }),
            ).rejects.toThrow('compiled device_reg SHA-256 mismatch');
        } finally {
            rmSync(directory, { recursive: true, force: true });
        }
    });

    test('rejects a file SHA-256 mismatch before accepting the artifact', async () => {
        await expect(
            loadAndValidateDeviceRegVkPublic(ARTIFACT_PATH, {
                circuitPath: CIRCUIT_PATH,
                expectedSha256: '0'.repeat(64),
            }),
        ).rejects.toThrow('public device_reg VK SHA-256 mismatch');
    });

    test('rejects a VK hash that does not match the 115 fields', async () => {
        const directory = mkdtempSync(join(tmpdir(), 'device-reg-vk-public-'));
        try {
            const artifact = JSON.parse(readFileSync(ARTIFACT_PATH, 'utf-8'));
            artifact.vk_hash = `0x${'0'.repeat(64)}`;
            const path = join(directory, 'wrong-hash.json');
            writeFileSync(path, JSON.stringify(artifact, null, 2) + '\n');
            await expect(
                loadAndValidateDeviceRegVkPublic(path, { circuitPath: CIRCUIT_PATH }),
            ).rejects.toThrow('public device_reg VK hash mismatch');
        } finally {
            rmSync(directory, { recursive: true, force: true });
        }
    });
});

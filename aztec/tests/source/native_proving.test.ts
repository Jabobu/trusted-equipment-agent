import { BackendType, UltraHonkVerifierBackend } from '@aztec-foundation/bb.js';
import { afterAll, describe, expect, test } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import {
    DEFAULT_PROVING_BACKEND,
    createNativeBarretenberg,
    parseProvingBackendLabel,
    provingBackendConfig,
    provingBackendLabelFromType,
} from '../../scripts/lib/proving_backend.js';
import { NativeUltraHonkBackend } from '../../scripts/lib/native_ultrahonk.js';
import { NativeNoir, inspectNativeExecutable, nativeToolchainPin } from '../../scripts/lib/native_witness.js';

const nativeBB = await createNativeBarretenberg({ threads: 1 });
afterAll(async () => { await nativeBB.destroy(); });

describe('native proof policy and independent verifier', () => {
    test('rejects explicit WASM labels and enum values, including unchecked programmatic callers', async () => {
        expect(DEFAULT_PROVING_BACKEND).toBe('native-unix-socket');
        for (const label of ['wasm', 'wasm-worker', 'wasmworker', ' WASM ']) {
            expect(() => parseProvingBackendLabel(label)).toThrow('WASM proof generation is prohibited');
        }
        for (const backend of [BackendType.Wasm, BackendType.WasmWorker]) {
            expect(() => provingBackendLabelFromType(backend)).toThrow('WASM proof generation is prohibited');
            await expect(createNativeBarretenberg({ backend })).rejects.toThrow('WASM proof generation is prohibited');
        }
        expect(() => provingBackendConfig('wasm')).toThrow('WASM proof generation is prohibited');
    });

    test('refuses non-ZK and non-recursive proof variants before proving', async () => {
        const circuit = JSON.parse(readFileSync('circuit/target/terminal_release.json', 'utf8'));
        const backend = new NativeUltraHonkBackend(circuit.bytecode, nativeBB);
        for (const verifierTarget of ['noir-recursive-no-zk', 'evm', 'noir-rollup'] as const) {
            await expect(backend.generateProof(new Uint8Array(), { verifierTarget })).rejects.toThrow('proof type 6');
        }
        await expect(backend.generateProof(new Uint8Array())).rejects.toThrow('proof type 6');
    });

    test('missing and incompatible native executables fail closed', async () => {
        await expect(inspectNativeExecutable('/nonexistent/lease-bb', '6.0.0')).rejects.toThrow('no WASM fallback');
        await expect(inspectNativeExecutable(process.execPath, '6.0.0')).rejects.toThrow('incompatible native binary');
        await expect(inspectNativeExecutable(process.execPath, '6.0.0', nativeToolchainPin('bb'))).rejects.toThrow('SHA-256 does not match the canonical toolchain');
        const previous = process.env.NOIR_EXECUTE;
        process.env.NOIR_EXECUTE = '/nonexistent/lease-noir-execute';
        try {
            const circuit = JSON.parse(readFileSync('circuit/target/terminal_release.json', 'utf8'));
            await expect(new NativeNoir(circuit).execute({})).rejects.toThrow('no WASM fallback');
        } finally {
            if (previous === undefined) delete process.env.NOIR_EXECUTE;
            else process.env.NOIR_EXECUTE = previous;
        }
    });

    test('v6 native standalone verifier accepts the generated application proof and rejects changed proof, PI, and old VK', async () => {
        const proofPath = 'data/terminal_release_proof.json';
        expect(existsSync(proofPath), 'generate the native terminal release fixture first').toBe(true);
        const artifact = JSON.parse(readFileSync(proofPath, 'utf8'));
        const verifier = new UltraHonkVerifierBackend(nativeBB);
        const fields = (values: string[]) => new Uint8Array(Buffer.concat(values.map(value => Buffer.from(BigInt(value).toString(16).padStart(64, '0'), 'hex'))));
        const proof = {
            proof: fields(artifact.proofAsFields),
            publicInputs: artifact.publicInputs as string[],
            verificationKey: fields(artifact.vkAsFields),
        };
        expect(artifact.proofAsFields).toHaveLength(458);
        expect(artifact.vkAsFields).toHaveLength(115);
        expect(await verifier.verifyProof(proof, { verifierTarget: 'noir-recursive' })).toBe(true);
        const changedProof = new Uint8Array(proof.proof);
        changedProof[31] ^= 1;
        expect(await verifier.verifyProof({ ...proof, proof: changedProof }, { verifierTarget: 'noir-recursive' })).toBe(false);
        const changedPI = [...proof.publicInputs];
        changedPI[1] = `0x${(BigInt(changedPI[1]) + 1n).toString(16).padStart(64, '0')}`;
        expect(await verifier.verifyProof({ ...proof, publicInputs: changedPI }, { verifierTarget: 'noir-recursive' })).toBe(false);
        const old = JSON.parse(readFileSync('tests/fixtures/device_reg_vk_public_v5.json', 'utf8'));
        await expect(verifier.verifyProof({ ...proof, verificationKey: fields(old.vk_as_fields) }, { verifierTarget: 'noir-recursive' })).rejects.toThrow('num_public_inputs mismatch');
    }, 120_000);
});

/** Native acceptance without a test runner or any WebAssembly initialization. */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { UltraHonkVerifierBackend, BackendType } from '@aztec-foundation/bb.js';
import { assertNativeWasmGuard, NativeNoir, inspectNativeExecutable, nativeToolchainPin } from '../scripts/lib/native_witness.js';
import { createNativeBarretenberg, parseProvingBackendLabel, benchmarkRuntimeMetadata } from '../scripts/lib/proving_backend.js';
import { NativeUltraHonkBackend } from '../scripts/lib/native_ultrahonk.js';

assertNativeWasmGuard();
assert.throws(() => new (globalThis as any).WebAssembly.Module(new Uint8Array()), /WebAssembly execution is disabled/);
for (const label of ['wasm', 'wasm-worker', 'wasmworker']) assert.throws(() => parseProvingBackendLabel(label), /WASM proof generation is prohibited/);
for (const backend of [BackendType.Wasm, BackendType.WasmWorker]) await assert.rejects(createNativeBarretenberg({ backend }), /WASM proof generation is prohibited/);
await assert.rejects(inspectNativeExecutable('/missing/noir-execute', '1.0.0-rc.3'), /no WASM fallback/);
await assert.rejects(inspectNativeExecutable(process.execPath, '6.0.0', nativeToolchainPin('bb')), /SHA-256 does not match the canonical toolchain/);

const fields = (values: string[]) => new Uint8Array(Buffer.concat(values.map(value => Buffer.from(BigInt(value).toString(16).padStart(64, '0'), 'hex'))));
const api = await createNativeBarretenberg({ threads: 1 });
try {
    const verifier = new UltraHonkVerifierBackend(api);
    for (const name of ['test_device_bundle', 'accept_and_open_proof', 'receipt_only_proof', 'terminal_release_proof']) {
        const data = JSON.parse(readFileSync(`data/${name}.json`, 'utf8'));
        const artifact = name === 'test_device_bundle' ? data.deviceRegProof : data;
        assert.equal(artifact.proofAsFields.length, 458);
        assert.equal(artifact.vkAsFields.length, 115);
        const proof = { proof: fields(artifact.proofAsFields), publicInputs: artifact.publicInputs as string[], verificationKey: fields(artifact.vkAsFields) };
        assert.equal(await verifier.verifyProof(proof, { verifierTarget: 'noir-recursive' }), true, name);
        const mutated = new Uint8Array(proof.proof);
        mutated[31] ^= 1;
        assert.equal(await verifier.verifyProof({ ...proof, proof: mutated }, { verifierTarget: 'noir-recursive' }), false, `${name} altered proof`);
        const publicInputs = [...proof.publicInputs];
        publicInputs[1] = `0x${(BigInt(publicInputs[1]) + 1n).toString(16).padStart(64, '0')}`;
        assert.equal(await verifier.verifyProof({ ...proof, publicInputs }, { verifierTarget: 'noir-recursive' }), false, `${name} altered public input`);
        console.log(`NATIVE_STANDALONE_VERIFIED=${name}`);
    }
    const terminal = JSON.parse(readFileSync('data/terminal_release_proof.json', 'utf8'));
    const old = JSON.parse(readFileSync('tests/fixtures/device_reg_vk_public_v5.json', 'utf8'));
    await assert.rejects(verifier.verifyProof({ proof: fields(terminal.proofAsFields), publicInputs: terminal.publicInputs, verificationKey: fields(old.vk_as_fields) }, { verifierTarget: 'noir-recursive' }), /num_public_inputs mismatch/);
    const circuit = JSON.parse(readFileSync('circuit/target/terminal_release.json', 'utf8'));
    const backend = new NativeUltraHonkBackend(circuit.bytecode, api);
    await assert.rejects(backend.generateProof(new Uint8Array(), { verifierTarget: 'noir-recursive-no-zk' }), /proof type 6/);
    await assert.rejects(new NativeNoir(circuit).execute({ terminal_receipt_bytes: Array(334).fill('0'), jetson_pubkey_x: Array(32).fill('0'), jetson_pubkey_y: Array(32).fill('0') }), /native noir-execute failed/);
    console.log(JSON.stringify({ marker: 'NATIVE_STANDALONE_ACCEPTANCE_PASS', runtime: benchmarkRuntimeMetadata() }, null, 2));
} finally { await api.destroy(); }

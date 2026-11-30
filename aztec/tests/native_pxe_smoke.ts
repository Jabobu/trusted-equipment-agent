/** Native-only simulator smoke without Vitest's WASM-based Vite parser. */
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import type { FunctionArtifactWithContractName } from '@aztec-labs/stdlib/abi';
import type { NoirCompiledCircuitWithName } from '@aztec-labs/stdlib/noir';
import { NativePXESimulatorPrototype } from '../scripts/lib/native_pxe_simulator.js';

assert.equal((globalThis as any)[Symbol.for('secure-leasing.native-wasm-disabled')], true);
const wasm = (globalThis as any).WebAssembly;
assert.throws(() => new wasm.Module(new Uint8Array()), /WebAssembly execution is disabled/);
const circuit = JSON.parse(await readFile(new URL('./fixtures/native_pxe/oracle.json', import.meta.url), 'utf8'));
const artifact = { name: 'oracle', contractName: 'NativeTest', bytecode: Buffer.from(circuit.bytecode, 'base64') } as FunctionArtifactWithContractName;
const protocol = { ...circuit, name: 'oracle' } as NoirCompiledCircuitWithName;
const binary = process.env.NATIVE_NOIR_EXECUTE!;
const inputs = () => new Map([[0, '0x04'], [1, '0x10']]);
const oracle = async (value: string[]) => {
    assert.deepEqual(value.map(v => BigInt(v)), [4n, 16n]);
    return [['0x02', '0x04']];
};
const simulator = new NativePXESimulatorPrototype(binary);
const user = await simulator.executeUserCircuit(inputs(), artifact, { getSqrt: oracle });
assert.deepEqual([...user.returnWitness.keys()], [2, 3]);
assert.deepEqual([...user.returnWitness.values()].map(v => BigInt(v)), [2n, 4n]);
const callback = async (name: string, args: string[][]) => {
    assert.equal(name, 'getSqrt');
    return oracle(args[0]);
};
const protocolWitness = await simulator.executeProtocolCircuitToWitness(inputs(), protocol, callback);
assert.equal(BigInt(protocolWitness.witness.get(2)!), 2n);
const protocolReturn = await simulator.executeProtocolCircuit({ input: ['4', '16'] }, protocol, callback);
assert.deepEqual((protocolReturn.returnValue as string[]).map(v => BigInt(v)), [2n, 4n]);
await assert.rejects(simulator.executeUserCircuit(inputs(), artifact, { getSqrt: async () => { throw new Error('oracle deliberately rejected'); } }), /oracle deliberately rejected/);
const assertion = JSON.parse(await readFile(new URL('./fixtures/native_pxe/assertion.json', import.meta.url), 'utf8'));
const assertionArtifact = { name: 'assertion', contractName: 'NativeTest', bytecode: Buffer.from(assertion.bytecode, 'base64'),
    errorTypes: assertion.abi.error_types, debugSymbols: assertion.debug_symbols, debug: { files: assertion.file_map } } as unknown as FunctionArtifactWithContractName;
await assert.rejects(simulator.executeUserCircuit(new Map([[0, '0x00']]), assertionArtifact, {}), /R7: ticket_randomness must be nonzero/);
await assert.rejects(new NativePXESimulatorPrototype('/missing/noir-execute').executeUserCircuit(inputs(), artifact, { getSqrt: oracle }), /required native executable not found/);
console.log('Guarded native user/protocol oracle, return witness and fail-closed checks passed');

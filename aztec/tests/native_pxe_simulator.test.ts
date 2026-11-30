/** Native-only prototype verification. Set NATIVE_NOIR_EXECUTE to rc.3. */
import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import type { FunctionArtifactWithContractName } from '@aztec-labs/stdlib/abi';
import type { NoirCompiledCircuitWithName } from '@aztec-labs/stdlib/noir';
import { NativePXESimulatorPrototype } from '../scripts/lib/native_pxe_simulator.js';

const binary = process.env.NATIVE_NOIR_EXECUTE;
const circuit = JSON.parse(readFileSync(new URL('./fixtures/native_pxe/oracle.json', import.meta.url), 'utf8'));
const artifact = { name: 'oracle', contractName: 'NativeTest', bytecode: Buffer.from(circuit.bytecode, 'base64') } as FunctionArtifactWithContractName;
const protocol = { ...circuit, name: 'oracle' } as NoirCompiledCircuitWithName;
const inputs = () => new Map([[0, '0x04'], [1, '0x10']]);
const output = async (value: string[]) => {
    expect(value.map(v => BigInt(v))).toEqual([4n, 16n]);
    return [['0x02', '0x04']];
};

describe.skipIf(!binary)('native PXE simulator prototype', () => {
    test('solves a user circuit with an oracle and selects its actual return witnesses', async () => {
        const result = await new NativePXESimulatorPrototype(binary!).executeUserCircuit(inputs(), artifact, { getSqrt: output });
        expect([...result.returnWitness.keys()]).toEqual([2, 3]);
        expect([...result.returnWitness.values()].map(v => BigInt(v))).toEqual([2n, 4n]);
    });

    test('solves protocol circuits from witness and ABI inputs with native oracles', async () => {
        const simulator = new NativePXESimulatorPrototype(binary!);
        const callback = async (name: string, args: string[][]) => {
            expect(name).toBe('getSqrt');
            return output(args[0]);
        };
        const witness = await simulator.executeProtocolCircuitToWitness(inputs(), protocol, callback);
        expect(BigInt(witness.witness.get(2)!)).toBe(2n);
        const result = await simulator.executeProtocolCircuit({ input: ['4', '16'] }, protocol, callback);
        expect((result.returnValue as string[]).map(v => BigInt(v))).toEqual([2n, 4n]);
    });

    test('reports the matched literal assertion without diagnostic witness data', async () => {
        const circuit = JSON.parse(readFileSync(new URL('./fixtures/native_pxe/assertion.json', import.meta.url), 'utf8'));
        const artifact = { name: 'assertion', contractName: 'NativeTest', bytecode: Buffer.from(circuit.bytecode, 'base64'),
            errorTypes: circuit.abi.error_types, debugSymbols: circuit.debug_symbols, debug: { files: circuit.file_map } } as unknown as FunctionArtifactWithContractName;
        await expect(new NativePXESimulatorPrototype(binary!).executeUserCircuit(new Map([[0, '0x00']]), artifact, {}))
            .rejects.toThrow('Native Noir assertion failed: R7: ticket_randomness must be nonzero');
    });

    test('propagates oracle errors and missing executor errors without a fallback', async () => {
        await expect(new NativePXESimulatorPrototype(binary!).executeUserCircuit(inputs(), artifact, {
            getSqrt: async () => { throw new Error('oracle deliberately rejected'); },
        })).rejects.toThrow('oracle deliberately rejected');
        await expect(new NativePXESimulatorPrototype('/missing/noir-execute').executeUserCircuit(inputs(), artifact, { getSqrt: output }))
            .rejects.toThrow(/required native executable not found/);
    });
});

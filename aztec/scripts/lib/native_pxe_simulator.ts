/**
 * Experimental native ACVM bridge for Aztec 6.0.0 / Noir 1.0.0-rc.3.
 *
 * The wallet factory and this simulator both require a role-owned network/PID
 * namespace. The RPC listener is loopback only, but its URL appears in the
 * executor's process arguments. Full transaction verification remains required.
 */
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync, gzipSync } from 'node:zlib';
import { Packr, Unpackr } from 'msgpackr';
import type { ACIRCallback, ACIRExecutionResult, ACVMWitness } from '@aztec-labs/simulator/client';
import type { FunctionArtifactWithContractName } from '@aztec-labs/stdlib/abi';
import type { NoirCompiledCircuitWithName } from '@aztec-labs/stdlib/noir';
import type { ForeignCallHandler, ForeignCallInput, ForeignCallOutput } from '@aztec-foundation/noir-acvm_js';
import type { InputMap } from '@aztec-foundation/noir-types';
import { inspectNativeExecutable, nativeToolchainPin, staticAssertion } from './native_witness.js';
import { kernelInputsFor, bindKernelReturn } from './native_kernel_abi.mjs';
import { assertNativeActorIsolation } from './native_pxe_isolation.js';
import { measureNativeProcessTree } from './native_process_metrics.js';

const FORMAT = 3;
const DEBUG_SYMBOLS = 'q1ZKSU0qTY/PzEvLL1ayio6tBQA=';
const packer = new Packr({ useRecords: false });
const unpacker = new Unpackr({ mapsAsObjects: false });

type Callback = (name: string, inputs: ForeignCallInput[]) => Promise<ForeignCallOutput[]>;

function decode(data: Buffer): unknown {
    const raw = gunzipSync(data);
    if (raw[0] !== FORMAT) throw new Error('Unsupported native Noir serialization format');
    return unpacker.unpack(raw.subarray(1));
}

export function serializeNativeWitnessStack(witness: ACVMWitness): Buffer {
    const fields = new Map<number, Buffer>();
    for (const [index, value] of [...witness].sort(([a], [b]) => a - b)) {
        if (!Number.isSafeInteger(index) || index < 0 || !/^0x[0-9a-fA-F]{1,64}$/.test(value)) {
            throw new Error('Invalid ACVM input witness');
        }
        fields.set(index, Buffer.from(value.slice(2).padStart(64, '0'), 'hex'));
    }
    return Buffer.concat([Buffer.from([FORMAT]), packer.pack([[[0, fields]]])]);
}

function encodeWitness(witness: ACVMWitness): Buffer {
    return gzipSync(serializeNativeWitnessStack(witness));
}

function decodeWitness(data: Buffer): ACVMWitness {
    const stack = decode(data);
    if (!Array.isArray(stack) || stack.length !== 1 || !Array.isArray(stack[0]) || stack[0].length !== 1 ||
        !Array.isArray(stack[0][0]) || stack[0][0][0] !== 0 || !(stack[0][0][1] instanceof Map)) {
        throw new Error('Unsupported native Noir witness stack');
    }
    const result: ACVMWitness = new Map();
    for (const [index, value] of stack[0][0][1]) {
        if (!Number.isSafeInteger(index) || index < 0 || !(value instanceof Uint8Array) || value.length !== 32) {
            throw new Error('Invalid native Noir witness entry');
        }
        result.set(index, `0x${Buffer.from(value).toString('hex')}`);
    }
    return result;
}

function returnIndices(bytecode: Buffer): number[] {
    const program = decode(bytecode);
    if (!Array.isArray(program) || !Array.isArray(program[0]) || !Array.isArray(program[0][0]) ||
        program[0][0].length !== 6 || !Array.isArray(program[0][0][4])) {
        throw new Error('Unsupported Noir rc.3 ACIR circuit layout');
    }
    const indices = program[0][0][4] as unknown[];
    if (indices.some(i => !Number.isSafeInteger(i) || (i as number) < 0)) throw new Error('Invalid ACIR return indices');
    return indices as number[];
}

async function withOracle<T>(callback: Callback | undefined, action: (url: string) => Promise<T>): Promise<T> {
    const token = randomBytes(32).toString('hex');
    let callbackError: unknown;
    const server = createServer(async (req, res) => {
        if (req.method !== 'POST' || req.url !== `/${token}`) { res.writeHead(404).end(); return; }
        try {
            const chunks: Buffer[] = [];
            let length = 0;
            for await (const chunk of req) {
                length += chunk.length;
                if (length > 64 * 1024 * 1024) throw new Error('Oracle request too large');
                chunks.push(chunk);
            }
            const rpc = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            const call = rpc?.params?.[0];
            if (rpc?.jsonrpc !== '2.0' || rpc.method !== 'resolve_foreign_call' || !callback ||
                !call || typeof call.function !== 'string' || !Array.isArray(call.inputs)) {
                throw new Error('Invalid or unsupported oracle request');
            }
            const inputs = call.inputs.map((input: unknown) => {
                const values = typeof input === 'string' ? [input] : input;
                if (!Array.isArray(values) || values.some(v => typeof v !== 'string' || !/^(?:0x)?[0-9a-fA-F]{1,64}$/.test(v))) throw new Error('Invalid oracle input');
                return values.map(v => v.startsWith('0x') ? v : `0x${v}`);
            });
            const values = await callback(call.function, inputs);
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { values } }));
        } catch (error) {
            callbackError ??= error;
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32000, message: 'Oracle callback failed' } }));
        }
    });
    await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('Failed to bind native oracle');
    try {
        const result = await action(`http://127.0.0.1:${address.port}/${token}`);
        if (callbackError) throw callbackError;
        return result;
    } catch (error) {
        throw callbackError ?? error;
    } finally {
        server.closeAllConnections();
        await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    }
}

async function run(binary: string, args: string[], errorTypes: unknown): Promise<void> {
    await new Promise<void>((resolve, reject) => {
        const child = spawn(binary, args, { stdio: ['ignore', 'ignore', 'pipe'] });
        const stderr: Buffer[] = [];
        child.stderr.on('data', (chunk: Buffer) => stderr.push(chunk));
        child.once('error', reject);
        child.once('close', code => {
            if (code === 0) return resolve();
            const literal = staticAssertion(Buffer.concat(stderr).toString('utf8'), errorTypes);
            reject(new Error(literal ? `Native Noir assertion failed: ${literal}` : `Native Noir execution failed (exit ${code})`));
        });
    });
}

export class NativePXESimulatorPrototype {
    constructor(private readonly binary: string) {}

    private async execute(artifact: object, bytecode: Buffer, input: ACVMWitness | InputMap, callback?: Callback, abiInput = false) {
        await assertNativeActorIsolation();
        const executable = await inspectNativeExecutable(this.binary, '1.0.0-rc.3', nativeToolchainPin('noir-execute'));
        const directory = await mkdtemp(join(tmpdir(), 'native-pxe-'));
        const stopMeasurement = measureNativeProcessTree();
        try {
            const artifactFile = join(directory, 'artifact.json');
            const inputFile = join(directory, abiInput ? 'input.json' : 'input.gz');
            await writeFile(artifactFile, JSON.stringify(artifact), { mode: 0o600 });
            await writeFile(inputFile, abiInput ? JSON.stringify(input) : encodeWitness(input as ACVMWitness), { mode: 0o600 });
            const started = performance.now();
            await withOracle(callback, url => run(executable.path, [
                'execute', '--artifact-path', artifactFile,
                ...(abiInput ? ['--prover-file', inputFile, '--overwrite-return'] : ['--witness-file', inputFile]),
                '--output-dir', directory, '--witness-name', 'witness', '--oracle-resolver', url,
            ], (artifact as { abi?: { error_types?: unknown } }).abi?.error_types));
            const witness = decodeWitness(await readFile(join(directory, 'witness.gz')));
            return { witness, indices: returnIndices(bytecode), duration: performance.now() - started,
                ...(abiInput ? { input: JSON.parse(await readFile(inputFile, 'utf8')) } : {}) };
        } finally {
            stopMeasurement();
            await rm(directory, { recursive: true, force: true });
        }
    }

    async executeUserCircuit(input: ACVMWitness, artifact: FunctionArtifactWithContractName, callbacks: ACIRCallback): Promise<ACIRExecutionResult> {
        const callback: Callback = async (name, args) => {
            const fn = Object.hasOwn(callbacks, name) ? callbacks[name] : undefined;
            if (typeof fn !== 'function') throw new Error(`Unknown oracle: ${name}`);
            return await fn.call(callbacks, ...args);
        };
        const result = await this.execute({ noir_version: '1.0.0-rc.3', hash: 0,
            abi: { abi_version: 1, parameters: [], return_type: null, error_types: artifact.errorTypes ?? {} },
            bytecode: artifact.bytecode.toString('base64'),
            debug_symbols: artifact.debug?.files && artifact.debugSymbols ? artifact.debugSymbols : DEBUG_SYMBOLS,
            file_map: artifact.debug?.files ?? {} }, artifact.bytecode, input, callback);
        const returnWitness: ACVMWitness = new Map();
        for (const index of result.indices) {
            const value = result.witness.get(index);
            if (value === undefined) throw new Error('Native Noir omitted a return witness');
            returnWitness.set(index, value);
        }
        return { partialWitness: result.witness, returnWitness };
    }

    async executeProtocolCircuitToWitness(input: ACVMWitness, artifact: NoirCompiledCircuitWithName, callback?: ForeignCallHandler) {
        const bytecode = Buffer.from(artifact.bytecode, 'base64');
        const abiInputs = kernelInputsFor(input, artifact.abi);
        const result = await this.execute(
            { ...artifact, noir_version: '1.0.0-rc.3', debug_symbols: DEBUG_SYMBOLS, file_map: {} },
            bytecode, abiInputs ?? input, callback, abiInputs !== undefined,
        );
        if (abiInputs !== undefined) bindKernelReturn(result.witness, artifact.abi, result.input.return);
        return { status: 0 as const, witness: result.witness, duration: result.duration };
    }

    async executeProtocolCircuit<ReturnType>(input: InputMap, artifact: NoirCompiledCircuitWithName, callback?: ForeignCallHandler) {
        const bytecode = Buffer.from(artifact.bytecode, 'base64');
        const result = await this.execute({ ...artifact, noir_version: '1.0.0-rc.3', debug_symbols: DEBUG_SYMBOLS, file_map: {} }, bytecode, input, callback, true);
        return { returnValue: result.input.return as ReturnType, duration: result.duration };
    }
}

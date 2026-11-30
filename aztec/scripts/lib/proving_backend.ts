import { Barretenberg, BackendType } from '@aztec-foundation/bb.js';
import { createHash } from 'node:crypto';
import { measureNativeProcessTree, nativeProcessTreeMetrics } from './native_process_metrics.js';
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { assertNativeWasmGuard, inspectNativeExecutable, nativeToolchainPin, nativeWitnessRuntimeMetadata, type NativeExecutableMetadata } from './native_witness.js';
import {
    arch as osArch,
    cpus,
    platform as osPlatform,
    release as osRelease,
    totalmem,
    hostname,
    type as osType,
} from 'node:os';
import {
    arch as processArch,
    argv,
    cwd,
    platform as processPlatform,
    version as nodeVersion,
    versions as processVersions,
} from 'node:process';

export type ProvingBackendLabel =
    | 'wasm'
    | 'wasm-worker'
    | 'native-unix-socket'
    | 'native-shared-memory';

export interface ProvingBackendConfig {
    backend: BackendType;
    backendLabel: ProvingBackendLabel;
    threads: number;
}

export const DEFAULT_PROVING_BACKEND: ProvingBackendLabel = 'native-unix-socket';
export const DEFAULT_PROVING_THREADS = 1;
export const LEGACY_NATIVE_BACKEND: ProvingBackendLabel = 'native-unix-socket';

export function parseProvingBackendLabel(value: string): ProvingBackendLabel {
    switch (value.trim().toLowerCase()) {
        case 'wasm':
        case 'wasm-worker':
        case 'wasmworker':
            throw new Error('WASM proof generation is prohibited; select a native backend');
        case 'native':
        case 'native-unix-socket':
        case 'nativeunixsocket':
        case 'native-socket':
            return 'native-unix-socket';
        case 'native-shared-memory':
        case 'nativesharedmemory':
        case 'native-shm':
            return 'native-shared-memory';
        default:
            throw new Error(
                `unknown proof backend: ${value}. ` +
                `Expected native-unix-socket or native-shared-memory (WASM is prohibited).`,
            );
    }
}

export function parseProvingThreads(value: string): number {
    const threads = Number.parseInt(value, 10);
    if (!Number.isInteger(threads) || threads < 1 || `${threads}` !== value.trim()) {
        throw new Error(`--threads must be a positive integer, got: ${value}`);
    }
    return threads;
}

export function provingBackendType(label: ProvingBackendLabel): BackendType {
    switch (label) {
        case 'wasm':
        case 'wasm-worker':
            throw new Error('WASM proof generation is prohibited; select a native backend');
        case 'native-unix-socket':
            return BackendType.NativeUnixSocket;
        case 'native-shared-memory':
            return BackendType.NativeSharedMemory;
        default:
            throw new Error(`unsupported proof backend: ${String(label)}`);
    }
}

export function provingBackendLabelFromType(backend: BackendType): ProvingBackendLabel {
    switch (backend) {
        case BackendType.Wasm:
        case BackendType.WasmWorker:
            throw new Error('WASM proof generation is prohibited; select a native backend');
        case BackendType.NativeUnixSocket:
            return 'native-unix-socket';
        case BackendType.NativeSharedMemory:
            return 'native-shared-memory';
        default:
            throw new Error(`unsupported proof backend enum value: ${backend}`);
    }
}

export function provingBackendConfig(
    backendLabel: ProvingBackendLabel = DEFAULT_PROVING_BACKEND,
    threads = DEFAULT_PROVING_THREADS,
): ProvingBackendConfig {
    parseProvingThreads(String(threads));
    return {
        backend: provingBackendType(backendLabel),
        backendLabel,
        threads,
    };
}

export const NATIVE_BB_VERSION = '6.0.0';
let nativeBBMetadata: NativeExecutableMetadata | undefined;

/** Never call Barretenberg.new without an explicitly checked native backend. */
export async function createNativeBarretenberg(options: { backend?: BackendType; threads?: number } = {}): Promise<Barretenberg> {
    const backend = options.backend ?? BackendType.NativeUnixSocket;
    provingBackendLabelFromType(backend); // Reject WASM enum values before spawning anything.
    const threads = parseProvingThreads(String(options.threads ?? DEFAULT_PROVING_THREADS));
    const binary = await nativeBBExecutable();
    const stopMeasurement = measureNativeProcessTree();
    try {
        const api = await Barretenberg.new({ backend, threads, bbPath: binary.path });
        const destroy = api.destroy.bind(api);
        api.destroy = async () => { try { await destroy(); } finally { stopMeasurement(); } };
        return api;
    } catch (error) { stopMeasurement(); throw error; }
}

export async function nativeBBExecutable(): Promise<NativeExecutableMetadata> {
    let candidate = process.env.NATIVE_BB ?? process.env.BB ?? process.env.BB_BINARY_PATH;
    if (!candidate) {
        const architecture = processArch === 'x64' ? 'amd64' : processArch === 'arm64' ? 'arm64' : null;
        if (!architecture || processPlatform !== 'linux') {
            throw new Error(`set BB to the pinned native v6 binary for ${processPlatform}/${processArch}`);
        }
        let root = dirname(createRequire(import.meta.url).resolve('@aztec-foundation/bb.js'));
        for (let depth = 0; depth < 8; depth++, root = dirname(root)) {
            const bundled = join(root, 'build', `${architecture}-linux`, 'bb');
            if (existsSync(bundled)) { candidate = bundled; break; }
        }
    }
    if (!candidate) throw new Error('native bb v6 binary not found; no WASM fallback is permitted');
    assertNativeWasmGuard();
    nativeBBMetadata = await inspectNativeExecutable(candidate, NATIVE_BB_VERSION, nativeToolchainPin('bb'));
    if (process.env.NATIVE_BB_SHA256 && process.env.NATIVE_BB_SHA256 !== nativeBBMetadata.sha256) {
        throw new Error('native Barretenberg SHA-256 does not match NATIVE_BB_SHA256');
    }
    return nativeBBMetadata;
}

export function provingBackendSummary(config: ProvingBackendConfig): string {
    return `${config.backendLabel} backend, threads=${config.threads}`;
}

export function rssMb(): number {
    return Math.round(process.memoryUsage().rss / 1024 / 1024);
}

export function fileSha256(path: string): string | null {
    if (!existsSync(path)) {
        return null;
    }
    return createHash('sha256').update(readFileSync(path)).digest('hex');
}

export function benchmarkRuntimeMetadata(options: { circuitPath?: string } = {}) {
    const cpuList = cpus();
    return {
        commandLine: argv.slice(),
        witnessBackend: 'native-noir-execute',
        webAssemblyDisabled: (globalThis as any)[Symbol.for('secure-leasing.native-wasm-disabled')] === true,
        nativeExecutor: nativeWitnessRuntimeMetadata(),
        nativeProver: nativeBBMetadata ?? null,
        ...nativeProcessTreeMetrics(),
        cwd: cwd(),
        nodeVersion,
        provingHost: hostname(),
        platform: processPlatform,
        arch: processArch,
        osType: osType(),
        osRelease: osRelease(),
        osPlatform: osPlatform(),
        osArch: osArch(),
        glibcVersion: processVersions.glibc ?? null,
        cpuModel: cpuList[0]?.model ?? null,
        cpuCount: cpuList.length,
        totalMemMb: Math.round(totalmem() / 1024 / 1024),
        circuitPath: options.circuitPath ?? null,
        circuitSha256: options.circuitPath ? fileSha256(options.circuitPath) : null,
    };
}

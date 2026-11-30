/** Native ACVM execution. Private inputs and witnesses never leave this process's host. */
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { measureNativeProcessTree } from './native_process_metrics.js';

const runFile = promisify(execFile);
export const NATIVE_NOIR_VERSION = '1.0.0-rc.3';
export interface NativeExecutableMetadata {
    path: string;
    sha256: string;
    version: string;
}
let lastExecutor: NativeExecutableMetadata | undefined;

/** Resolve an executable, retaining a concrete path for hashing and provenance. */
export function resolveNativeExecutable(value: string): string {
    if (!value || /[\r\n\0]/.test(value)) throw new Error('invalid native executable path');
    const candidates = value.includes('/')
        ? [resolve(value)]
        : (process.env.PATH ?? '').split(delimiter).map(dir => join(dir, value));
    for (const candidate of candidates) {
        try { return realpathSync(candidate); } catch { /* try next PATH entry */ }
    }
    throw new Error(`required native executable not found: ${value}; no WASM fallback is permitted`);
}

export function assertNativeWasmGuard(): void {
    if (!(globalThis as any)[Symbol.for('secure-leasing.native-wasm-disabled')]) {
        throw new Error('native proof execution requires scripts/lib/disable_wasm.mjs preloaded before SDK imports');
    }
}

export function nativeToolchainPin(tool: 'bb' | 'noir-execute'): string {
    const manifest = JSON.parse(readFileSync(new URL('../../native-toolchain.json', import.meta.url), 'utf8'));
    if (process.platform !== 'linux' || manifest.aztec !== '6.0.0' || manifest.noir !== NATIVE_NOIR_VERSION) {
        throw new Error('native toolchain manifest does not support this release/platform');
    }
    const digest = manifest.linux?.[process.arch]?.[tool];
    if (typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) throw new Error(`missing trusted ${tool} digest for ${process.arch}`);
    return digest;
}

export async function inspectNativeExecutable(value: string, expectedVersion: string, expectedSha256?: string): Promise<NativeExecutableMetadata> {
    const path = resolveNativeExecutable(value);
    const bytes = readFileSync(path);
    // A script can silently invoke a different tool or runtime, defeating the binary provenance.
    if (!bytes.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46])) &&
        !['cffaedfe', 'cefaedfe', 'feedfacf', 'feedface', 'cafebabe'].includes(bytes.subarray(0, 4).toString('hex'))) {
        throw new Error(`native executable must be an ELF or Mach-O binary: ${path}`);
    }
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    if (expectedSha256 && sha256 !== expectedSha256) throw new Error(`native binary SHA-256 does not match the canonical toolchain: ${path}`);
    const { stdout, stderr } = await runFile(path, ['--version'], { maxBuffer: 1024 * 1024 });
    const version = `${stdout}\n${stderr}`.trim();
    if (!new RegExp(`(?:^|[^0-9A-Za-z.-])${expectedVersion.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:$|[^0-9A-Za-z.-])`).test(version)) {
        throw new Error(`incompatible native binary ${path}: expected ${expectedVersion}, got ${version}`);
    }
    return { path, sha256, version };
}

export function staticAssertion(stderr: string, errorTypes: unknown): string | undefined {
    if (!errorTypes || typeof errorTypes !== 'object') return undefined;
    const lines = stderr.split(/\r?\n/);
    for (const item of Object.values(errorTypes)) {
        if (!item || typeof item !== 'object' || !('error_kind' in item) || item.error_kind !== 'string' ||
            !('string' in item) || typeof item.string !== 'string' || /[\r\n]/.test(item.string)) continue;
        // Only forward literal artifact messages. Native diagnostics can carry
        // formatted private witness data or source snippets, which must not be logged.
        if (lines.some(line => line === `error: Assertion failed: ${item.string}`)) return item.string;
    }
    return undefined;
}

export function nativeWitnessRuntimeMetadata(): NativeExecutableMetadata | null {
    return lastExecutor ?? null;
}

/** Deliberately exposes the small execute surface used by application circuits/tests. */
export class NativeNoir {
    constructor(private readonly circuit: any) {}

    async execute(inputs: Record<string, unknown>): Promise<{ witness: Uint8Array; returnValue: any }> {
        assertNativeWasmGuard();
        if (!this.circuit?.bytecode || !this.circuit?.abi) throw new Error('invalid compiled Noir artifact');
        if (this.circuit.noir_version && this.circuit.noir_version.split('+')[0] !== NATIVE_NOIR_VERSION) {
            throw new Error(`artifact Noir version ${this.circuit.noir_version} is incompatible with native ${NATIVE_NOIR_VERSION}`);
        }
        const executor = await inspectNativeExecutable(process.env.NATIVE_NOIR_EXECUTE ?? process.env.NOIR_EXECUTE ?? 'noir-execute', NATIVE_NOIR_VERSION, nativeToolchainPin('noir-execute'));
        if (process.env.NATIVE_NOIR_EXECUTE_SHA256 && process.env.NATIVE_NOIR_EXECUTE_SHA256 !== executor.sha256) {
            throw new Error('native Noir executor SHA-256 does not match NATIVE_NOIR_EXECUTE_SHA256');
        }
        lastExecutor = executor;
        const work = mkdtempSync(join(process.env.NATIVE_WITNESS_TMPDIR ?? tmpdir(), 'lease-native-witness-'));
        chmodSync(work, 0o700);
        const stopMeasurement = measureNativeProcessTree();
        const artifactPath = join(work, 'circuit.json');
        const proverPath = join(work, 'Prover.json');
        try {
            writeFileSync(artifactPath, JSON.stringify(this.circuit), { mode: 0o600 });
            writeFileSync(proverPath, JSON.stringify(inputs), { mode: 0o600 });
            try {
                await runFile(executor.path, [
                    'execute', '--artifact-path', artifactPath,
                    '--prover-file', proverPath,
                    '--output-dir', work,
                    '--witness-name', 'witness',
                    '--overwrite-return',
                ], { maxBuffer: 8 * 1024 * 1024, env: { ...process.env, NOIR_LOG: '' } });
            } catch (error: any) {
                const assertion = staticAssertion(String(error.stderr ?? ''), this.circuit.abi.error_types);
                throw new Error(assertion ? `native noir-execute failed: ${assertion}` : 'native noir-execute failed');
            }
            const witness = new Uint8Array(readFileSync(join(work, 'witness.gz')));
            if (witness.length < 2 || witness[0] !== 0x1f || witness[1] !== 0x8b) {
                throw new Error('native noir-execute did not emit a gzip witness stack');
            }
            const decoded = JSON.parse(readFileSync(proverPath, 'utf8'));
            return { witness, returnValue: decoded.return };
        } finally {
            stopMeasurement();
            rmSync(work, { recursive: true, force: true });
        }
    }
}

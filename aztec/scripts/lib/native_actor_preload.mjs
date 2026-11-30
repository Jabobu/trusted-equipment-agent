// Run before actor imports: bb.js has one process-global async singleton and
// otherwise silently selects a fallback backend when first initialized.
import './native_http_fetch.mjs';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { Barretenberg, BackendType } from '@aztec-foundation/bb.js';
const manifest = JSON.parse(await readFile(new URL('../../native-toolchain.json', import.meta.url), 'utf8'));
const bb = process.env.NATIVE_BB;
const rawThreads = process.env.NATIVE_PXE_THREADS;
if (process.platform !== 'linux' || !bb?.startsWith('/') || !rawThreads || !/^[1-9][0-9]*$/.test(rawThreads) || Number(rawThreads) > 1024) {
    throw new Error('Native actor requires a pinned Linux bb binary and explicit positive thread count');
}
const bytes = await readFile(bb);
const pin = manifest.linux?.[process.arch]?.bb;
if (manifest.aztec !== '6.0.0' || bytes.subarray(0, 4).toString('hex') !== '7f454c46' ||
    createHash('sha256').update(bytes).digest('hex') !== pin) throw new Error('Native actor bb pin mismatch');
const instance = await Barretenberg.initSingleton({ backend: BackendType.NativeUnixSocket, bbPath: bb, threads: Number(rawThreads) });
if (instance.options?.backend !== BackendType.NativeUnixSocket || instance.options.bbPath !== bb || instance.options.threads !== Number(rawThreads)) {
    throw new Error('Existing Barretenberg singleton is not the pinned native backend');
}

// The native socket is initially referenced until its first completed request.
// Warm it with a deterministic native hash so CLI actors and Vitest workers can
// exit naturally even when they never create a wallet.
const probe = await instance.poseidon2Hash({ inputs: [new Uint8Array(32)] });
if (probe.hash.length !== 32) throw new Error('Native bb health probe returned an invalid field');

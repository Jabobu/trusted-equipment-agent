// Isolated negative checks. Run with Node 24 and the project's disable_wasm preload.
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
const aztec = resolve(process.env.AZTEC_DIR || '');
if (!process.env.AZTEC_DIR) throw Error('set AZTEC_DIR');
const w = await import(pathToFileURL(`${aztec}/scripts/lib/native_witness.ts`));
const b = await import(pathToFileURL(`${aztec}/scripts/lib/proving_backend.ts`));
w.assertNativeWasmGuard();
for (const label of ['wasm', 'wasm-worker']) assert.throws(() => b.parseProvingBackendLabel(label), /WASM proof generation is prohibited/);
assert.throws(() => new WebAssembly.Module(new Uint8Array()), /WebAssembly execution is disabled/);
await assert.rejects(w.inspectNativeExecutable('/missing/noir-execute', '1.0.0-rc.3'), /no WASM fallback/);
await assert.rejects(w.inspectNativeExecutable(process.execPath, '1.0.0-rc.3', w.nativeToolchainPin('noir-execute')), /SHA-256 does not match/);
process.env.NATIVE_BB = '/missing/bb';
await assert.rejects(b.nativeBBExecutable(), /no WASM fallback/);
process.env.NATIVE_BB = process.execPath;
await assert.rejects(b.nativeBBExecutable(), /SHA-256 does not match/);
console.log('NATIVE_NEGATIVES_PASS missing-and-mismatch-bb-and-noir wasm');

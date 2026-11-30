// This preload precedes all SDK imports in native actors and test workers.
import './native_http_fetch.mjs';
import { createRequire, registerHooks } from 'node:module';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const blocked = new URL('./disabled_noir_wasm.mjs', import.meta.url).href;
const kernel = new URL('./native_kernel_abi.mjs', import.meta.url).href;
const project = new URL('../../', import.meta.url).href;
const require = createRequire(import.meta.url);
function projectTs(url) {
    return url.startsWith(project) && !url.includes('/node_modules/') && url.endsWith('.ts');
}
registerHooks({
    resolve(specifier, context, nextResolve) {
        if (specifier === '@aztec-foundation/noir-noirc_abi' || specifier === '@aztec-foundation/noir-acvm_js') {
            const kernelConverter = specifier === '@aztec-foundation/noir-noirc_abi' &&
                context.parentURL?.endsWith('/@aztec-labs/noir-protocol-circuits-types/dest/execution/client.js');
            return { url: kernelConverter ? kernel : blocked, shortCircuit: true };
        }
        if (context.parentURL?.startsWith(project) && specifier.startsWith('.') && specifier.endsWith('.js')) {
            const ts = new URL(specifier.slice(0, -3) + '.ts', context.parentURL).href;
            if (projectTs(ts) && existsSync(fileURLToPath(ts))) return { url: ts, shortCircuit: true };
        }
        return nextResolve(specifier, context);
    },
    load(url, context, nextLoad) {
        if (!projectTs(url)) return nextLoad(url, context);
        // Both tsx's lexer and Node 24's built-in TS parser use WASM.
        const ts = require('typescript');
        const { outputText } = ts.transpileModule(readFileSync(fileURLToPath(url), 'utf8'), {
            fileName: fileURLToPath(url),
            compilerOptions: { target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.ESNext, verbatimModuleSyntax: true },
        });
        return { format: 'module', source: outputText, shortCircuit: true };
    },
});

// Preserve non-executing JS types (e.g. RuntimeError) used in error handling.
// Reject eager module initialization as well as later backend fallback.
if (globalThis.WebAssembly) {
    function denyWasm() { throw new Error('WebAssembly execution is disabled in this native process'); }
    for (const key of ['Module', 'Instance', 'compile', 'compileStreaming', 'instantiate', 'instantiateStreaming']) {
        Object.defineProperty(WebAssembly, key, { value: denyWasm, configurable: false, writable: false });
    }
}
Object.defineProperty(globalThis, Symbol.for('secure-leasing.native-wasm-disabled'), { value: true });

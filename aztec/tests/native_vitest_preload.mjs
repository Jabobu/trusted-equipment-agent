// Vite 7 bundles es-module-lexer instead of resolving its public JS alternative.
// Substitute upstream's same-version ASM.js parser only for the test harness.
import '../scripts/lib/disable_wasm.mjs';
import { registerHooks } from 'node:module';
const region = '//#region ../../node_modules/.pnpm/es-module-lexer@1.7.0/node_modules/es-module-lexer/dist/lexer.js';
registerHooks({
    resolve(name, context, nextResolve) {
        if (name === 'es-module-lexer') {
            return { url: new URL('./native_test_lexer.mjs', import.meta.url).href, shortCircuit: true };
        }
        return nextResolve(name, context);
    },
    load(url, context, nextLoad) {
        const entry = nextLoad(url, context);
        if (!url.endsWith('/node_modules/vite/dist/node/chunks/config.js')) return entry;
        const source = Buffer.from(entry.source).toString();
        const from = source.indexOf(region);
        const to = source.indexOf('//#endregion', from);
        if (from < 0 || to < 0 || !source.slice(from, to).includes('const init = WebAssembly.compile(')) {
            throw new Error('Unrecognized Vite lexer: review the pinned test harness');
        }
        return { ...entry, source: source.slice(0, from) +
            "import { parse } from 'es-module-lexer/js';\nconst init = Promise.resolve();\n" + source.slice(to) };
    },
});

/** Small buffered fetch transport for the actor's fixed local HTTP relays.
 * Node 24's built-in fetch uses a WASM llhttp parser, so guarded actors use
 * the native Node HTTP client instead. The relay is the only network route.
 */
import http from 'node:http';
import https from 'node:https';

globalThis.fetch = async function nativeFetch(input, options = {}) {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Unsupported fetch protocol');
    if (typeof input !== 'string' && !(input instanceof URL)) throw new Error('Request objects are not supported by native actor fetch');
    if (options.redirect && options.redirect !== 'error' && options.redirect !== 'manual') {
        throw new Error('Automatic redirects are not supported by native actor fetch');
    }
    if (options.body != null && typeof options.body !== 'string' && !(options.body instanceof Uint8Array)) {
        throw new Error('Streaming fetch request bodies are not supported');
    }
    return await new Promise((resolve, reject) => {
        const request = (url.protocol === 'https:' ? https : http).request(url, {
            method: options.method ?? 'GET', headers: Object.fromEntries(new Headers(options.headers).entries()), signal: options.signal,
        }, response => {
            const chunks = [];
            response.on('data', chunk => chunks.push(Buffer.from(chunk)));
            response.on('error', reject);
            response.on('end', () => {
                const status = response.statusCode ?? 500;
                if (status >= 300 && status < 400 && options.redirect !== 'manual') return reject(new Error('Unexpected HTTP redirect'));
                const headers = new Headers();
                for (let i = 0; i < response.rawHeaders.length; i += 2) headers.append(response.rawHeaders[i], response.rawHeaders[i + 1]);
                const body = [101, 204, 205, 304].includes(status) ? null : Buffer.concat(chunks);
                resolve(new Response(body, { status, statusText: response.statusMessage, headers }));
            });
        });
        request.on('error', reject);
        if (options.body != null) request.write(options.body);
        request.end();
    });
};

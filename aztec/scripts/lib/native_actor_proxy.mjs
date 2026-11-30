// PID 1 inside the actor's private container network and PID namespaces.
// Only the fixed host relays are accessible across the Unix socket mount.
import { spawn } from 'node:child_process';
import { createConnection, createServer } from 'node:net';
const [socketDirectory, separator, ...command] = process.argv.slice(2);
if (!socketDirectory || separator !== '--' || !command.length) throw new Error('Expected socket directory -- command [args...]');
const servers = [];
const sockets = new Set();
function closeAll() {
    for (const socket of sockets) socket.destroy();
    for (const server of servers) server.close();
}
async function startProxy(name, original) {
    const server = createServer(client => {
        sockets.add(client);
        const relay = createConnection(`${socketDirectory}/${name}.sock`);
        client.once('close', () => { sockets.delete(client); relay.destroy(); });
        relay.once('close', () => client.destroy());
        client.on('error', () => relay.destroy());
        relay.on('error', () => client.destroy());
        client.pipe(relay).pipe(client);
    });
    servers.push(server);
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    const suffix = original ? new URL(original).pathname.replace(/\/$/, '') : '';
    return `http://127.0.0.1:${server.address().port}${suffix}`;
}
try {
    const node = await startProxy('node');
    const anvil = process.env.NATIVE_ACTOR_ANVIL_URL ? await startProxy('anvil', process.env.NATIVE_ACTOR_ANVIL_URL) : undefined;
    const replacements = { '{AZTEC_NODE_URL}': node, '{ANVIL_RPC_URL}': anvil };
    const args = command.slice(1).map(arg => replacements[arg] ?? arg);
    const vitest = command[0] === 'node' && args.some(arg => arg.endsWith('/node_modules/vitest/vitest.mjs') || arg.endsWith('/node_modules/.bin/vitest'));
    const guard = new URL(vitest ? '../../tests/native_vitest_preload.mjs' : './disable_wasm.mjs', import.meta.url).href;
    const native = new URL('./native_actor_preload.mjs', import.meta.url).href;
    // NODE_OPTIONS is replaced, never extended with untrusted caller options.
    // It is inherited by Vitest workers before they load any SDK modules.
    const child = spawn(command[0], args, { stdio: 'inherit', env: { ...process.env, NODE_OPTIONS: `--import=${guard} --import=${native}`, AZTEC_NODE_URL: node,
        ...(anvil ? { ANVIL_RPC_URL: anvil } : {}) } });
    for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => child.kill(signal));
    child.on('error', error => { console.error(`Actor failed: ${error.message}`); closeAll(); process.exitCode = 1; });
    child.on('exit', (code, signal) => { closeAll(); process.exitCode = code ?? (signal ? 1 : 0); });
} catch (error) {
    console.error(`Actor proxy failed: ${error.message}`);
    closeAll();
    process.exitCode = 1;
}

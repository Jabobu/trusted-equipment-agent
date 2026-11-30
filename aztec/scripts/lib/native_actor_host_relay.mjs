// The relay has one fixed destination and is reachable only by the owner of
// the mode-0700 socket directory. No application data are logged.
import { chmodSync } from 'node:fs';
import { createConnection, createServer } from 'node:net';
const [socketPath, nodeUrl] = process.argv.slice(2);
if (!socketPath || !nodeUrl) throw new Error('Expected socket path and node URL');
const target = new URL(nodeUrl);
if (target.protocol !== 'http:' || target.username || target.password || target.search || target.hash) {
    throw new Error('Node relay requires an http URL without credentials, query or fragment');
}
const port = Number(target.port || 80);
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid node port');
const sockets = new Set();
const server = createServer(client => {
    sockets.add(client);
    const upstream = createConnection({ host: target.hostname, port });
    client.once('close', () => { sockets.delete(client); upstream.destroy(); });
    upstream.once('close', () => client.destroy());
    client.on('error', () => upstream.destroy());
    upstream.on('error', () => client.destroy());
    client.pipe(upstream).pipe(client);
});
server.on('error', error => { console.error(`Node relay failed: ${error.message}`); process.exitCode = 1; });
server.listen(socketPath, () => chmodSync(socketPath, 0o600));
process.on('SIGTERM', () => { for (const socket of sockets) socket.destroy(); server.close(); });

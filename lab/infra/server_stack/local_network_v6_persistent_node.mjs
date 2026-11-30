#!/usr/bin/env node
// The v6 CLI discards realProofs/prefundAddresses for --local-network. Invoke
// the pinned upstream service directly and retain its canonical RPC schemas.
// Neutral-layout entry point for new generations (local_v6_persistent_generation/v2).
// local_network_v6_persistent.mjs stays byte-identical for legacy generations,
// whose journal sourceSha binds its bytes and the /opt/stage-e-serial-forge mount.
// The shared modules (and their blob-client global) are common to both layouts.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createRequire, registerHooks } from 'node:module';
import { pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';

// Static imports in the upstream node include browser-only Noir helpers. They
// are unused in the verifier service: prevent their eager WASM initialization
// and reject every attempted call, rather than supplying an execution fallback.
const disabledNoir = `function unavailable() { throw new Error('Noir WASM helpers are disabled in the native v6 node'); }
export default unavailable;
export { unavailable as abiDecode, unavailable as abiDecodeError, unavailable as abiEncode,
 unavailable as compressWitnessStack, unavailable as decompressWitness, unavailable as deserializeWitness,
 unavailable as deserializeWitnessStack, unavailable as serializeWitness, unavailable as serializeWitnessStack,
 unavailable as executeCircuit, unavailable as executeCircuitWithReturnWitness, unavailable as executeProgram,
 unavailable as blake2s256, unavailable as ecdsa_secp256r1_verify, unavailable as ecdsa_secp256k1_verify,
 unavailable as xor, unavailable as and };`;
registerHooks({ resolve(specifier, context, nextResolve) {
  if (specifier === '@aztec-labs/blob-client/client') return { url: 'file:///usr/src/yarn-project/aztec/dest/local-network/local_network_v6_blob_factory.mjs', shortCircuit: true };
  if (['@aztec-foundation/noir-noirc_abi', '@aztec-foundation/noir-acvm_js'].includes(specifier)) {
    return { url: `data:text/javascript,${encodeURIComponent(disabledNoir)}`, shortCircuit: true };
  }
  if (specifier === '@chainsafe/libp2p-noise') {
    return { url: `data:text/javascript,${encodeURIComponent("export function noise() { throw new Error('P2P is disabled in the guarded local node'); }")}`, shortCircuit: true };
  }
  return nextResolve(specifier, context);
} });

// Reject all WebAssembly execution in the node, including eager SDK imports.
// Keep non-executing error types for upstream error handling.
if (globalThis.WebAssembly) {
  function denyWasm() { throw new Error('WebAssembly execution is disabled in the native v6 node'); }
  for (const key of ['Module', 'Instance', 'compile', 'compileStreaming', 'instantiate', 'instantiateStreaming']) {
    Object.defineProperty(WebAssembly, key, { value: denyWasm, configurable: false, writable: false });
  }
}

// Node 24 fetch eagerly runs WASM llhttp; retain native HTTP parsing under the hard guard.
await import('/opt/native_http_fetch.mjs');
const requireImage = createRequire('/usr/src/yarn-project/aztec/package.json');
const imageImport = specifier => import(pathToFileURL(requireImage.resolve(specifier)).href);
const addressFile = process.env.LOCAL_V6_GENESIS_ADDRESSES_FILE;
if (!addressFile) throw new Error('LOCAL_V6_GENESIS_ADDRESSES_FILE is required');
const prefundAddresses = JSON.parse(readFileSync(addressFile, 'utf8'));
if (!Array.isArray(prefundAddresses) || prefundAddresses.length < 2 ||
    prefundAddresses.some(a => typeof a !== 'string' || !/^0x[0-9a-f]{64}$/.test(a) || /^0x0+$/.test(a)) ||
    new Set(prefundAddresses).size !== prefundAddresses.length) {
  throw new Error('genesis addresses must contain distinct nonzero canonical account and FPC addresses');
}
const l1RpcUrl = process.env.ETHEREUM_HOSTS;
if (!l1RpcUrl || !/^http:\/\/[^/]+:\d+\/?$/.test(l1RpcUrl)) throw new Error('one explicit local L1 HTTP URL is required');
// The image's BB_BINARY_PATH points to its AVM engine. Proof operations use
// the separately pinned proof binary, never that environment default.
const bbPath = '/usr/src/yarn-project/node_modules/@aztec-foundation/bb.js/build/amd64-linux/bb';
if (!execFileSync(bbPath, ['--version'], { encoding: 'utf8' }).trim().startsWith('6.0.0')) {
  throw new Error('native bb 6.0.0 is required');
}
// Match the SDK's ESM export exactly. createRequire.resolve selects CJS and
// would instantiate a second set of singletons with colliding IPC names.
const { Barretenberg, BarretenbergSync, BackendType } = await import('/usr/src/yarn-project/node_modules/@aztec-foundation/bb.js/dest/node/index.js');
// Upstream defaults permit a WASM fallback. Make every constructor reached in
// this process choose native explicitly, including eager foundation imports.
for (const [api, fallback] of [[Barretenberg, BackendType.NativeUnixSocket], [BarretenbergSync, BackendType.NativeSharedMemory]]) {
  const create = api.new.bind(api);
  api.new = options => {
    const backend = options?.backend ?? fallback;
    if (![BackendType.NativeUnixSocket, BackendType.NativeSharedMemory].includes(backend)) {
      throw new Error('WASM Barretenberg backends are forbidden');
    }
    return create({ ...options, backend, bbPath });
  };
}
await BarretenbergSync.initSingleton({ backend: BackendType.NativeSharedMemory, bbPath });
await Barretenberg.initSingleton({ backend: BackendType.NativeUnixSocket, bbPath });

const { createLocalNetwork } = await import('/usr/src/yarn-project/aztec/dest/local-network/local_network_v6_upstream_persistent.mjs');
const { openPersistence } = await import('/usr/src/yarn-project/aztec/dest/local-network/local_network_v6_persistence.mjs');
const { registerAztecNodeRpcHandlers } = await imageImport('@aztec-labs/aztec-node');
const { createNamespacedSafeJsonRpcServer, startHttpRpcServer } = await imageImport('@aztec-labs/foundation/json-rpc/server');
const { createLogger } = await imageImport('@aztec-labs/foundation/log');
const logger = createLogger('lease:v6-local-network');
if (process.argv.slice(2).includes('--check-native-imports')) {
  Barretenberg.destroySingleton();
  BarretenbergSync.destroySingleton();
  console.log('NATIVE_V6_NODE_IMPORTS_OK_WASM_DISABLED');
  process.exit(0);
}
const sourceFiles = ['/opt/local_network_v6_persistent_node.mjs',
  '/usr/src/yarn-project/aztec/dest/local-network/local_network_v6_upstream_persistent.mjs',
  '/usr/src/yarn-project/aztec/dest/local-network/local_network_v6_persistence.mjs',
  '/usr/src/yarn-project/aztec/dest/local-network/local_network_v6_blob_store.mjs',
  '/usr/src/yarn-project/aztec/dest/local-network/local_network_v6_blob_factory.mjs',
  '/usr/src/yarn-project/aztec/dest/local-network/local_network_v6_checkpoint.mjs', '/opt/native_http_fetch.mjs',
  '/opt/local-v6-serial-forge'];
const sha = data => createHash('sha256').update(data).digest('hex');
const sourceSha = sha(Buffer.concat(sourceFiles.map(path => Buffer.from(sha(readFileSync(path)), 'hex'))));
const persistence = openPersistence({mode:process.env.LOCAL_V6_PERSIST_MODE,
  generation:process.env.LOCAL_V6_PERSIST_GENERATION, l1Url:l1RpcUrl,
  genesisSha:sha(readFileSync(addressFile)), sourceSha});
globalThis.__stageEBlobClient = persistence.blobClient;
const { node, stop } = await createLocalNetwork({
  __leasePersistence:persistence,
  l1RpcUrls: [l1RpcUrl],
  realProofs: true,
  testAccounts: false,
  p2pEnabled: false,
  prefundAddresses,
  dataDirectory: '/data/node',
  bbBinaryPath: bbPath,
}, message => logger.info(message));
await persistence.verifyStartedNode(node);
const info = await node.getNodeInfo();
if (info.realProofs !== true) { await stop(); throw new Error('local node did not enable real proof verification'); }
const services = {};
registerAztecNodeRpcHandlers(node, services); // Expose canonical public RPC, without admin/debug mutation APIs.
// Opt-in lab maintenance: exactly one mutation, an empty L2 block (no transaction, no
// state change beyond the block itself). Needed after a long idle: every transaction
// expires 24 h after its anchor block, so a chain whose newest block is older can only
// move again through an empty block. Off unless LOCAL_V6_LAB_MINE_EMPTY_BLOCK=1.
if (process.env.LOCAL_V6_LAB_MINE_EMPTY_BLOCK === '1') {
  const { AztecNodeDebugApiSchema } = await imageImport('@aztec-labs/stdlib/interfaces/client');
  services.labMaintenance = [{ mineBlock: () => node.mineBlock() }, { mineBlock: AztecNodeDebugApiSchema.mineBlock }];
  logger.info('LAB_MAINTENANCE_MINE_EMPTY_BLOCK_ENABLED');
}
const rpc = createNamespacedSafeJsonRpcServer(services, { http200OnError: false, log: logger });
const server = await startHttpRpcServer(rpc, { host: '0.0.0.0', port: 8080 });
logger.info('NATIVE_V6_LOCAL_NETWORK_READY', { realProofs: info.realProofs, testAccounts: false, prefundAddresses });
let stopping = false;
for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, async () => {
  if (stopping) return;
  stopping = true;
  server.close();
  const l2Checkpoint = await persistence.nodeCheckpoint(node);
  await stop();
  await persistence.cleanStop(l2Checkpoint);
  Barretenberg.destroySingleton();
  BarretenbergSync.destroySingleton();
  process.exit(0);
});

// Run one Aztec actor's `main(args)` with transaction capture and guards.
//
//   node run_actor.mjs SPEC.json NODE_URL
//
// SPEC (schema lease_acceptance_actor/v1):
//   actor          actor module, relative to the aztec directory
//   args           actor arguments; "{node}" is replaced by NODE_URL
//   capture_dir    existing 0700 directory for captured transactions
//   transactions   exact number of transactions the actor must send (0 = none)
//   account        {alias, address} to require the existing role account, or null
//   anchor         {number, hash} of a block that identifies the expected chain, or null
//   seed_capture   {channel_class_id} to capture a new channel's seed, or null
//   valid_seconds  how long after the step's own chain observation sends may happen
//   result_out     path for the result record
//   staged_outputs optional mapping from output flags to per-action file paths
//
//   aztec_dir      the aztec directory (default $AZTEC_DIR, then ../.. from here)
// The result lists the hash of every transaction the node accepted (`sent`).
// It is written on failure too, but a transaction whose RPC reply was lost is
// not in `sent`: the capture directory's tx-NN-forward-*.json records are the
// evidence of what may have reached the node, and the harness judges side
// effects from them.
import {readFileSync, writeFileSync, openSync, closeSync, fsyncSync, lstatSync, readdirSync} from 'node:fs';
import {resolve, dirname, join} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {createDurableWriter, installSeedCapture, installTransactionCapture} from './capture.mjs';
import {installExistingAccountGuard, observeChain, makeSequentialReadiness} from './guards.mjs';

const [specPath, nodeUrl] = process.argv.slice(2);
if (!specPath || !nodeUrl || process.argv.length !== 4) {
  console.error('usage: node run_actor.mjs SPEC.json NODE_URL');
  process.exit(2);
}
const spec = JSON.parse(readFileSync(specPath, 'utf8'));
if (spec.schema !== 'lease_acceptance_actor/v1') throw Error('unexpected actor spec schema');
const here = dirname(fileURLToPath(import.meta.url));
const az = resolve(spec.aztec_dir || process.env.AZTEC_DIR || join(here, '../..'));
const imp = p => import(pathToFileURL(join(az, p)).href);
process.env.LEASE_ACCEPTANCE_AZTEC_DIR = az;
// Runtime actors ("lease_acceptance:NAME") live next to this file; all others are under the aztec directory.
const loadActor = p => p.startsWith('lease_acceptance:') ? import(pathToFileURL(join(here, p.slice(17))).href) : imp(p);

const result = {schema: 'lease_acceptance_actor_result/v1', actor: spec.actor, started_unix: Date.now() / 1000,
  expected_transactions: spec.transactions, sent: [], ok: false};
const finish = () => {
  const fd = openSync(spec.result_out, 'w', 0o600);
  try { writeFileSync(fd, JSON.stringify(result, null, 2) + '\n'); fsyncSync(fd); }
  finally { closeSync(fd); }
  const dir = openSync(dirname(spec.result_out), 'r');
  try { fsyncSync(dir); } finally { closeSync(dir); }
};

let restores = [];
let exitAfterRecord = false;
try {
  const [{createAztecNodeClient}, {BaseWallet}, {EmbeddedWallet}, {Fr}, {Tx, TxHash}, {SerializableContractInstance}, {jsonStringify}] =
    await Promise.all([
      imp('node_modules/@aztec-labs/aztec.js/dest/api/node.js'),
      imp('node_modules/@aztec-labs/wallet-sdk/dest/base-wallet/index.js'),
      imp('node_modules/@aztec-labs/wallets/dest/embedded/embedded_wallet.js'),
      imp('node_modules/@aztec-labs/foundation/dest/curves/bn254/index.js'),
      imp('node_modules/@aztec-labs/stdlib/dest/tx/index.js'),
      imp('node_modules/@aztec-labs/stdlib/dest/contract/index.js'),
      imp('node_modules/@aztec-labs/foundation/dest/json-rpc/convert.js'),
    ]);
  let proto = EmbeddedWallet.prototype, sameSdk = false;
  while (proto) { if (proto === BaseWallet.prototype) sameSdk = true; proto = Object.getPrototypeOf(proto); }
  if (!sameSdk) throw Error('SDK class identity mismatch: duplicate Aztec packages');

  const node = createAztecNodeClient(nodeUrl);
  const start = await observeChain(node, spec.anchor);
  result.chain_at_start = start;
  const capture = resolve(spec.capture_dir);
  const write = createDurableWriter(capture);

  const accountGuard = spec.account ? installExistingAccountGuard({EmbeddedWallet, ...spec.account}) : null;
  if (accountGuard) restores.push(accountGuard);
  let seed = null;
  if (spec.seed_capture) {
    const {ManufacturingChannelContract} = await imp('contract/artifacts/ManufacturingChannel.ts');
    seed = installSeedCapture({BaseWallet, channelArtifact: ManufacturingChannelContract.artifact,
      channelClassId: spec.seed_capture.channel_class_id, isSeed: x => x instanceof Fr,
      serializeInstance: x => new SerializableContractInstance(x).toBuffer(), write});
    restores.push(seed);
  }
  const readCapturedHash = n => JSON.parse(readFileSync(join(capture, `tx-${String(n).padStart(2, '0')}-meta.json`))).tx_hash;
  const ready = spec.transactions > 0 ? makeSequentialReadiness({node, start, count: spec.transactions, anchor: spec.anchor,
    readCapturedHash, txHash: TxHash.fromString, extraReady: () => !seed || seed.isCaptured(),
    validSeconds: spec.valid_seconds ?? 300}) : async () => false;
  const hook = installTransactionCapture({BaseWallet, nodeUrl, serializeTx: jsonStringify, isTx: x => x instanceof Tx,
    write, ready, maxTransactions: spec.transactions});
  restores.push(hook);

  const args = spec.args.map(a => a === '{node}' ? nodeUrl : a);
  for (const [flag, path] of Object.entries(spec.staged_outputs ?? {})) {
    args[args.indexOf(flag) + 1] = path;
  }
  const {main} = await loadActor(spec.actor);
  if (typeof main !== 'function') throw Error(`${spec.actor} exports no main()`);
  try {
    await main(args);
  } finally {
    result.sent = hook.sent();
    result.captured = readdirSync(capture).filter(f => /^tx-\d+-meta\.json$/.test(f)).length;
  }
  if (hook.count() !== spec.transactions) throw Error(`actor sent ${hook.count()} transactions, expected ${spec.transactions}`);
  if (accountGuard && !accountGuard.checked()) throw Error('the account guard never ran: the actor did not list wallet accounts through the guarded SDK class');
  result.ok = true;
} catch (error) {
  result.error = String(error?.stack || error);
  exitAfterRecord = error?.code === 'RECEIPT_SYNC_TIMEOUT';
  process.exitCode = 1;
} finally {
  for (const r of restores.reverse()) { try { r.restore(); } catch {} }
  result.finished_unix = Date.now() / 1000;
  try { finish(); }
  catch (error) {
    // The forward capture remains the source of truth if result writing fails.
    console.error('actor result write failed:', error);
    throw error;
  }
  finally {
    // Promise.race cannot cancel a hung PXE socket. Once the captured result
    // is durably written, exit so a stale handle cannot retain the wallet lock.
    if (exitAfterRecord) process.exit(1);
  }
}

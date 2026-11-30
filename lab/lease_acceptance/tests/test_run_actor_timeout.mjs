// Run the real imported-main wrapper with a fake SDK and no node or network.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const wrapper = join(root, 'aztec/scripts/actor_runtime/run_actor.mjs');
const syncLib = pathToFileURL(join(root, 'aztec/scripts/lib/receipt_sync.ts')).href;
function put(root, name, value) {
  const path = join(root, name);
  mkdirSync(dirname(path), {recursive: true});
  writeFileSync(path, value);
}

test('imported actor with hung PXE handle exits after durable timeout result', () => {
  const dir = mkdtempSync(join(tmpdir(), 'r4-actor-'));
  try {
    put(dir, 'package.json', '{"type":"module"}');
    put(dir, 'node_modules/package.json', '{"type":"module"}');
    put(dir, 'node_modules/@aztec-labs/aztec.js/dest/api/node.js',
      "export const createAztecNodeClient = () => ({getBlockNumber: async () => 42, getBlock: async () => ({hash:'0xabc'}), getPendingTxs: async () => []});");
    put(dir, 'node_modules/@aztec-labs/wallet-sdk/dest/base-wallet/index.js',
      'export class BaseWallet { async sendTx() {} }');
    put(dir, 'node_modules/@aztec-labs/wallets/dest/embedded/embedded_wallet.js',
      "import {BaseWallet} from '../../../wallet-sdk/dest/base-wallet/index.js'; export class EmbeddedWallet extends BaseWallet {};");
    put(dir, 'node_modules/@aztec-labs/foundation/dest/curves/bn254/index.js', 'export class Fr {}');
    put(dir, 'node_modules/@aztec-labs/stdlib/dest/tx/index.js', 'export class Tx {} export class TxHash {}');
    put(dir, 'node_modules/@aztec-labs/stdlib/dest/contract/index.js', 'export class SerializableContractInstance {}');
    put(dir, 'node_modules/@aztec-labs/foundation/dest/json-rpc/convert.js', 'export const jsonStringify = JSON.stringify;');
    put(dir, 'actor.mjs', `import {waitForReceiptSync, stopWalletAfterReceiptSync} from ${JSON.stringify(syncLib)};
export async function main() {
  const handle = setInterval(() => {}, 10000);
  const wallet = {pxe: {sync: () => new Promise(() => {}), getSyncedBlockHeader: async () => ({})},
                  stop: () => new Promise(() => {})};
  try { await waitForReceiptSync(wallet, {blockNumber: 7}, {timeoutMs: 15}); }
  finally { await stopWalletAfterReceiptSync(wallet, 15); }
  clearInterval(handle);
}`);
    const capture = join(dir, 'capture');
    mkdirSync(capture, {mode: 0o700});
    const result = join(dir, 'result.json');
    const spec = {schema:'lease_acceptance_actor/v1', actor:'actor.mjs', args:[], capture_dir:capture,
      transactions:0, account:null, anchor:null, seed_capture:null, result_out:result, aztec_dir:dir};
    const specPath = join(dir, 'spec.json');
    writeFileSync(specPath, JSON.stringify(spec));
    const child = spawnSync(process.execPath, [wrapper, specPath, 'http://node.invalid'],
      {stdio:'ignore', timeout:3000});
    assert.equal(child.error, undefined, child.error?.message);
    assert.equal(child.status, 1);
    const recorded = JSON.parse(readFileSync(result, 'utf8'));
    assert.equal(recorded.ok, false);
    assert.deepEqual(recorded.sent, []);
    assert.equal(recorded.captured, 0);
    assert.match(recorded.error, /Timed out waiting for PXE to sync receipt block 7/);
  } finally { rmSync(dir, {recursive:true, force:true}); }
});

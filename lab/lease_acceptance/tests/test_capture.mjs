// node --test lab/lease_acceptance/tests/test_capture.mjs
// Transaction capture: bytes are durable before forwarding, counts are exact,
// and any deviation poisons the hook.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, readdirSync, readFileSync, chmodSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createDurableWriter, installTransactionCapture} from '../../../aztec/scripts/actor_runtime/capture.mjs';
import {installExistingAccountGuard} from '../../../aztec/scripts/actor_runtime/guards.mjs';

const NODE = 'http://127.0.0.1:9999';

function fakeTx(n) {
  const hash = '0x' + String(n).padStart(64, '0');
  return {hash, validateTxHash: async () => true, getTxHash: () => hash, toBuffer: () => Buffer.from(`tx${n}`), json: `{"tx":${n}}`};
}

function setup({max, ready = async () => true}) {
  const dir = mkdtempSync(join(tmpdir(), 'capture-'));
  chmodSync(dir, 0o700);
  const forwarded = [];
  globalThis.fetch = async (url, options) => { forwarded.push({url, body: options.body}); return {ok: true}; };
  class BaseWallet {
    constructor() { this.aztecNode = {sendTx: async tx => fetch(NODE, {method: 'POST', body: JSON.stringify({method: 'aztec_sendTx', params: [JSON.parse(tx.json)]})})}; }
    async sendTx(tx) { return this.aztecNode.sendTx(tx); }
  }
  const hook = installTransactionCapture({BaseWallet, nodeUrl: NODE, serializeTx: tx => tx.json, isTx: () => true,
    write: createDurableWriter(dir), ready, maxTransactions: max});
  return {dir, forwarded, wallet: new BaseWallet(), hook};
}

test('captures each transaction before forwarding it', async () => {
  const {dir, forwarded, wallet, hook} = setup({max: 2});
  await wallet.sendTx(fakeTx(1));
  await wallet.sendTx(fakeTx(2));
  assert.equal(hook.count(), 2);
  assert.equal(forwarded.length, 2);
  const files = readdirSync(dir).sort();
  for (const n of ['01', '02']) {
    assert.ok(files.includes(`tx-${n}.bin`) && files.includes(`tx-${n}-meta.json`) && files.includes(`tx-${n}-rpc.json`));
  }
  assert.equal(JSON.parse(readFileSync(join(dir, 'tx-01-meta.json'))).tx_hash, fakeTx(1).hash);
  assert.deepEqual(hook.sent(), [fakeTx(1).hash, fakeTx(2).hash]);
  hook.restore();
});

test('zero allowed transactions means nothing can be sent', async () => {
  const {forwarded, wallet, hook} = setup({max: 0});
  await assert.rejects(wallet.sendTx(fakeTx(1)), /outside capture boundary/);
  assert.equal(forwarded.length, 0);
  hook.restore();
});

test('a transaction beyond the allowed count is refused and poisons the hook', async () => {
  const {forwarded, wallet, hook} = setup({max: 1});
  await wallet.sendTx(fakeTx(1));
  await assert.rejects(wallet.sendTx(fakeTx(2)), /outside capture boundary/);
  await assert.rejects(wallet.sendTx(fakeTx(3)), /ambiguous|poisoned/);
  assert.equal(forwarded.length, 1);
  hook.restore();
});

test('readiness false at the forward boundary stops the send after capture', async () => {
  const {dir, forwarded, wallet, hook} = setup({max: 1, ready: async ({stage}) => stage === 'capture'});
  await assert.rejects(wallet.sendTx(fakeTx(1)), /no longer ready/);
  assert.equal(forwarded.length, 0);
  assert.ok(readdirSync(dir).includes('tx-01.bin'), 'captured bytes stay for reconciliation');
  hook.restore();
});

test('account guard refuses creation and a mismatched alias', async () => {
  class EmbeddedWallet {
    async getAccounts() { return [{alias: 'customer', item: '0x' + 'a'.repeat(64)}]; }
    async createSchnorrAccount() { return 'created'; }
    async getContractMetadata() { return {initializationStatus: 'INITIALIZED'}; }
  }
  const guard = installExistingAccountGuard({EmbeddedWallet, alias: 'customer', address: '0x' + 'b'.repeat(64)});
  await assert.rejects(new EmbeddedWallet().getAccounts(), /does not resolve/);
  assert.equal(guard.checked(), false);
  await assert.rejects(new EmbeddedWallet().createSchnorrAccount(), /not allowed/);
  guard.restore();
  assert.equal(await new EmbeddedWallet().createSchnorrAccount(), 'created');
});

test('account guard reports that it checked a matching alias', async () => {
  const address = '0x' + 'a'.repeat(64);
  class EmbeddedWallet {
    async getAccounts() { return [{alias: 'customer', item: address}]; }
    async createSchnorrAccount() {}
    async getContractMetadata() { return {initializationStatus: 'INITIALIZED'}; }
  }
  const guard = installExistingAccountGuard({EmbeddedWallet, alias: 'customer', address});
  assert.equal(guard.checked(), false);
  await new EmbeddedWallet().getAccounts();
  assert.equal(guard.checked(), true);
  guard.restore();
});

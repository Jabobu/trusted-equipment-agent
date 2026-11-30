import assert from 'node:assert/strict';
import {test} from 'node:test';
import {readChannelViews, readFinalizedChannels, readRetiredChannelObservation} from '../../../aztec/scripts/actor_runtime/chain_read.mjs';

test('channel view actor reads each named view at one stable head', async () => {
  const names = ['status', 'acceptance_deadline_block', 'challenge_window', 'deal_terms_commitment',
    'latest_receipt_hash', 'settled_sequence', 'final_receipt_hash'];
  const seen = [];
  const account = {};
  const channel = {methods: Object.fromEntries(names.map((name, i) => [`get_${name}`, () => ({
    async simulate(options) { assert.equal(options.from, account); seen.push(name); return {result: i + 1}; },
  })]))};
  const node = {async getBlockNumber(tag) { assert.equal(tag, 'proposed'); return 50; },
    async getBlock() { return {hash: async () => 'head'}; }};
  const value = await readChannelViews(node, channel, account, n => ({toString: () => `0x${n}`}));
  assert.deepEqual(seen, names);
  assert.equal(value.block, 50);
  assert.equal(value.final_receipt_hash, '0x7');
  let height = 0;
  await assert.rejects(() => readChannelViews({getBlockNumber: async () => height++, getBlock: async () => ({hash: async () => 'head'})}, channel, account,
    n => ({toString: () => `0x${n}`})), /head changed/);
  let calls = 0;
  await assert.rejects(() => readChannelViews({getBlockNumber: async () => 50,
    getBlock: async () => ({hash: async () => calls++ ? 'second' : 'first'})}, channel, account,
    n => ({toString: () => `0x${n}`})), /head changed/);
  await assert.rejects(() => readChannelViews({getBlockNumber: async () => 50,
    getBlock: async () => undefined}, channel, account, n => ({toString: () => `0x${n}`})), /block unavailable/);
  calls = 0;
  await assert.rejects(() => readChannelViews({getBlockNumber: async () => 50,
    getBlock: async () => calls++ ? {hash: async () => null} : {hash: async () => 'head'}},
    channel, account, n => ({toString: () => `0x${n}`})), /hash unavailable/);
});

test('channel view actor reads the node BlockResponse hash value (pinned SDK schema)', async () => {
  // normal_paid_lifecycle-20261112T171714Z: getBlock() returns {hash: BlockHash}, not hash().
  const {BlockHash} = await import('../../../aztec/node_modules/@aztec-labs/stdlib/dest/block/block_hash.js');
  const head = BlockHash.random();
  const names = ['status', 'acceptance_deadline_block', 'challenge_window', 'deal_terms_commitment',
    'latest_receipt_hash', 'settled_sequence', 'final_receipt_hash'];
  const channel = {methods: Object.fromEntries(names.map((name, i) => [`get_${name}`, () => ({
    async simulate() { return {result: i + 1}; }})]))};
  const node = {getBlockNumber: async () => 583, getBlock: async () => ({number: 583, hash: head})};
  const value = await readChannelViews(node, channel, {}, n => ({toString: () => `0x${n}`}));
  assert.equal(value.block, 583);
  assert.equal(value.challenge_window, '0x3');
});

const word = n => n.toString(16).padStart(64, '0');
const hash = n => '0x' + word(n);
const request = i => ({lease_id: word(i), channel: hash(i + 10), open_tx: hash(i + 20)});
const retiredRequest = i => ({kind: 'retired_unopened', lease_id: word(i), channel: hash(i + 10)});

test('retired-unopened views decode pinned SDK fields', async () => {
  const {Fr} = await import('../../../aztec/node_modules/@aztec-labs/aztec.js/dest/api/fields.js');
  const values = {status: 4n, latest_receipt_hash: 1n, final_receipt_hash: 2n, settled_sequence: 3n};
  const account = {};
  const names = [];
  const channel = {methods: Object.fromEntries(Object.entries(values).map(([name, value]) =>
    [`get_${name}`, () => ({async simulate(options) {
      assert.equal(options.from, account); names.push(name); return {result: new Fr(value)};
    }})]))};
  const result = await readRetiredChannelObservation(channel, account, value => value);
  assert.deepEqual(names, Object.keys(values));
  assert.deepEqual(result, {status: 4, latest_receipt_hash: hash(1), final_receipt_hash: hash(2), settled_sequence: 3});
});

test('finalized channel read requires a matching successful mined OPEN receipt', async () => {
  const {BlockHash} = await import('../../../aztec/node_modules/@aztec-labs/stdlib/dest/block/block_hash.js');
  const {TxHash} = await import('../../../aztec/node_modules/@aztec-labs/stdlib/dest/tx/tx_hash.js');
  const {DroppedTxReceipt, MinedTxReceipt} = await import('../../../aztec/node_modules/@aztec-labs/stdlib/dest/tx/tx_receipt.js');
  const head = BlockHash.random();
  const requests = Array.from({length: 9}, (_, i) => request(i));
  const targets = [];
  const queries = [];
  const node = {
    async getBlockNumber(tag) { assert.equal(tag, 'proposed'); return 51; },
    async getBlock(number) { assert.equal(number, 51); return {hash: head}; },
    async getTxReceipt(tx) {
      assert(tx instanceof TxHash);
      queries.push(String(tx));
      const index = requests.findIndex(row => row.open_tx === String(tx));
      if (index === 2) return new DroppedTxReceipt(tx);
      if (index === 3) return new MinedTxReceipt(tx, 'proposed', 'app_logic_reverted', 0n, head, 49);
      if (index === 4) return new MinedTxReceipt(TxHash.fromString(hash(100)), 'proposed', 'success', 0n, head, 49);
      if (index === 5) return new MinedTxReceipt(tx, 'proposed', 'success', 0n, head, 52);
      if (index === 8) throw Error('receipt unavailable');
      return new MinedTxReceipt(tx, 'proposed', 'success', 0n, head, 49);
    },
  };
  const result = await readFinalizedChannels(node, requests, 50, async channel => {
    targets.push(channel);
    if (channel === requests[1].channel) return 2;
    if (channel === requests[6].channel) throw Error('channel unavailable');
    if (channel === requests[7].channel) return 9;
    return 4;
  }, TxHash);
  assert.deepEqual(result.before, {number: 51, hash: String(head)});
  assert.deepEqual(result.before, result.after);
  assert.deepEqual(targets, requests.map(row => row.channel));
  assert.deepEqual(queries, [0, 2, 3, 4, 5, 8].map(i => requests[i].open_tx));
  assert.deepEqual(result.rows, requests.map((row, i) => ({
    ...row, status: [4, 2, 4, 4, 4, 4, null, null, 4][i], open_mined: i === 0,
  })));
});

test('finalized channel read refuses invalid requests or a moved or malformed head', async () => {
  const forbidden = () => assert.fail('must not query invalid input');
  const idleNode = {getBlockNumber: forbidden};
  for (const requests of [[], [request(0), request(0)], [{...request(0), channel: '0x1'}],
    [{...request(0), extra: false}], Array.from({length: 17}, (_, i) => request(i))]) {
    await assert.rejects(() => readFinalizedChannels(idleNode, requests, 50, forbidden, null), /invalid.*request/);
  }
  let calls = 0;
  const read = (heights, heads, minimumBlock = 50) => {
    calls = 0;
    return readFinalizedChannels({
      getBlockNumber: async () => heights[calls],
      getBlock: async () => ({hash: heads[calls++]}),
    }, [request(0)], minimumBlock, async () => 2, null);
  };
  await assert.rejects(() => read([50, 51], [hash(1), hash(1)]), /head changed/);
  await assert.rejects(() => read([50, 50], [hash(1), hash(2)]), /head changed/);
  await assert.rejects(() => read([50, 50], ['malformed', hash(1)]), /invalid.*head/);
  await assert.rejects(() => read([49, 50], [hash(1), hash(1)]), /invalid.*height/);
});

test('retired-unopened rows share a guarded head and batch bound with finalized rows', async () => {
  const {BlockHash} = await import('../../../aztec/node_modules/@aztec-labs/stdlib/dest/block/block_hash.js');
  const {TxHash} = await import('../../../aztec/node_modules/@aztec-labs/stdlib/dest/tx/tx_hash.js');
  const {MinedTxReceipt} = await import('../../../aztec/node_modules/@aztec-labs/stdlib/dest/tx/tx_receipt.js');
  const head = BlockHash.random();
  const requests = [request(0), ...Array.from({length: 15}, (_, i) => retiredRequest(i + 1))];
  let receiptReads = 0;
  const node = {getBlockNumber: async () => 51, getBlock: async () => ({hash: head}),
    getTxReceipt: async tx => { receiptReads++; return new MinedTxReceipt(tx, 'proposed', 'success', 0n, head, 49); }};
  const observed = {status: 4, latest_receipt_hash: hash(0), final_receipt_hash: hash(0), settled_sequence: 0};
  const result = await readFinalizedChannels(node, requests, 50,
    async (channel, kind) => kind === 'retired_unopened' ? observed : 4, TxHash);
  assert.deepEqual(result.before, {number: 51, hash: String(head)});
  assert.deepEqual(result.before, result.after);
  assert.deepEqual(result.rows[0], {...requests[0], status: 4, open_mined: true});
  assert.deepEqual(result.rows.slice(1), requests.slice(1).map(row => ({...row, ...observed})));
  assert.equal(receiptReads, 1);

  const forbidden = () => assert.fail('must not query invalid input');
  for (const invalid of [[...requests, retiredRequest(16)], [retiredRequest(1), retiredRequest(1)],
    [request(0), {...retiredRequest(1), channel: request(0).channel}],
    [{...retiredRequest(1), lease_id: '00'}], [{...retiredRequest(1), channel: '0x1'}],
    [{...retiredRequest(1), kind: 'other'}], [{...retiredRequest(1), extra: true}]]) {
    await assert.rejects(() => readFinalizedChannels({getBlockNumber: forbidden}, invalid, 50, forbidden, TxHash), /invalid.*request/);
  }
});

test('retired-unopened malformed observations defer and moved head rejects the batch', async () => {
  const {BlockHash} = await import('../../../aztec/node_modules/@aztec-labs/stdlib/dest/block/block_hash.js');
  const head = BlockHash.random();
  const request = retiredRequest(1);
  const node = {getBlockNumber: async () => 51, getBlock: async () => ({hash: head})};
  const malformed = {status: 4, latest_receipt_hash: '0x0', final_receipt_hash: hash(0), settled_sequence: 0};
  const result = await readFinalizedChannels(node, [request], 50, async () => malformed, null);
  assert.deepEqual(result.rows, [{...request, status: null, latest_receipt_hash: null,
    final_receipt_hash: null, settled_sequence: null}]);
  let calls = 0;
  await assert.rejects(() => readFinalizedChannels({getBlockNumber: async () => 51 + calls++,
    getBlock: async () => ({hash: head})}, [request], 50, async () => ({status: 0,
      latest_receipt_hash: hash(0), final_receipt_hash: hash(0), settled_sequence: 0}), null), /head changed/);
});

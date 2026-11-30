import assert from 'node:assert/strict';
import {test} from 'node:test';
import {observeChain, makeSequentialReadiness} from '../../../aztec/scripts/actor_runtime/guards.mjs';

const H = '0x' + '11'.repeat(32), A = '0x' + '22'.repeat(32), FORK = '0x' + '33'.repeat(32);
const block = hash => ({hash: async () => ({toString: () => hash})});

test('observes async SDK block hashes and verifies the anchor', async () => {
  const node = {getBlockNumber: async () => 7, getPendingTxs: async () => [],
    getBlock: async n => block(n === 1 ? A : H)};
  const anchor = {number: 1, hash: A};
  const start = await observeChain(node, anchor);
  assert.equal(start.head_hash, H);
  await assert.rejects(() => observeChain(node, {number: 1, hash: FORK}), /anchor block 1 does not match/);
  await assert.rejects(() => observeChain({...node, getBlock: async () => ({})}, null), /hash unavailable/);
});

test('readiness rejects a same-height fork, a changed anchor and unavailable hashes', async () => {
  let head = H, anchorValue = A, unavailable = false;
  const node = {getBlockNumber: async () => 7, getPendingTxs: async () => [],
    getBlock: async n => unavailable ? {} : block(n === 1 ? anchorValue : head)};
  const start = {head_number: '7', head_hash: H, observed_unix: 0};
  const ready = makeSequentialReadiness({node, start, count: 1, anchor: {number: 1, hash: A},
    readCapturedHash: () => '', txHash: x => x, now: () => 1});
  assert.equal(await ready({stage: 'capture', ordinal: 1}), true);
  head = FORK;
  assert.equal(await ready({stage: 'capture', ordinal: 1}), false);
  head = H; anchorValue = FORK;
  assert.equal(await ready({stage: 'forward', ordinal: 1}), false);
  anchorValue = A; unavailable = true;
  await assert.rejects(() => ready({stage: 'capture', ordinal: 1}), /hash unavailable/);
});

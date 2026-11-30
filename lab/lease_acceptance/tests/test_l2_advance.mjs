import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, writeFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {advance, parseArgs} from '../actors/advance_l2_blocks.mjs';

const argv = n => ['--node','node','--manifest','manifest','--wallet-alias','customer','--count',n,'--out','out'];
test('validates count and rejects malformed options', () => {
  assert.equal(parseArgs(argv('0'))['--count'], '0');
  assert.equal(parseArgs(argv('16'))['--count'], '16');
  for (const n of ['-1', '01', '17', '1.5']) assert.throws(() => parseArgs(argv(n)), /count/);
  assert.throws(() => parseArgs([...argv('2'), '--count', '1']), /bad argument/);
});
test('uses the customer wallet and manifest fields for the requested count', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'l2-advance-'));
  try {
    const a = parseArgs(argv('3')); a['--manifest'] = join(dir, 'manifest.json');
    writeFileSync(a['--manifest'], '{"registry":{}}');
    let stopped = false, sent, output;
    const wallet = {stop: async () => {stopped = true;}};
    let reads = 0;
    await advance(a, {node: {getBlockNumber: async () => ++reads === 1 ? 5 : 8},
      createTestWallet: async (node, opts) => {assert.equal(node, 'node'); assert.deepEqual(opts,
        {alias: 'customer', ephemeral: false, reuseExisting: true}); return {wallet, sendOpts: {from: 'customer'}};},
      registryFields: m => {assert.deepEqual(m, {registry: {}}); return {chainContext: 'bound'};},
      DeviceRegistryContract: 'registry', advanceBlocksByDeploy: async x => {sent = x;},
      write: (_path, data) => {output = JSON.parse(data);}});
    assert.equal(sent.n, 3); assert.equal(sent.wallet, wallet); assert.equal(sent.chainContext, 'bound');
    assert.deepEqual(output, {schema:'lease_acceptance_l2_advance/v1', count:3, start_block:5, end_block:8});
    assert.ok(stopped);
  } finally {rmSync(dir, {recursive:true, force:true});}
});
test('does not report success if chain did not advance and closes the wallet', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'l2-advance-'));
  try {
    const a = parseArgs(argv('2')); a['--manifest'] = join(dir, 'm'); writeFileSync(a['--manifest'], '{}');
    let stopped = false;
    await assert.rejects(advance(a, {node:{getBlockNumber: async () => 5},
      createTestWallet: async () => ({wallet: {stop: async () => {stopped = true;}}, sendOpts:{}}),
      registryFields: () => ({}), DeviceRegistryContract: {}, advanceBlocksByDeploy: async () => {},
      write: () => assert.fail('must not write success')}), /did not advance/);
    assert.ok(stopped);
  } finally {rmSync(dir, {recursive:true, force:true});}
});
test('an expected head refuses before any send when the chain moved', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'l2-advance-'));
  try {
    assert.equal(parseArgs([...argv('2'), '--expected-head', '1284'])['--expected-head'], '1284');
    for (const h of ['', 'x', '-1', '01']) assert.throws(() => parseArgs([...argv('2'), '--expected-head', h]));
    const a = parseArgs([...argv('2'), '--expected-head', '1284']); a['--manifest'] = join(dir, 'm');
    writeFileSync(a['--manifest'], '{}');
    let stopped = false, sends = 0;
    await assert.rejects(advance(a, {node: {getBlockNumber: async () => 1285},
      createTestWallet: async () => ({wallet: {stop: async () => {stopped = true;}}, sendOpts: {}}),
      registryFields: () => ({}), DeviceRegistryContract: {}, advanceBlocksByDeploy: async () => {sends++;},
      write: () => assert.fail('must not write success')}), /not the expected head 1284; nothing sent/);
    assert.equal(sends, 0); assert.ok(stopped);
    let reads = 0, sent;
    await advance(a, {node: {getBlockNumber: async () => ++reads === 1 ? 1284 : 1286},
      createTestWallet: async () => ({wallet: {}, sendOpts: {}}), registryFields: () => ({}),
      DeviceRegistryContract: {}, advanceBlocksByDeploy: async x => {sent = x.n;}, write: () => {}});
    assert.equal(sent, 2);
  } finally {rmSync(dir, {recursive:true, force:true});}
});

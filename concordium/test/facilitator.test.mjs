import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { request } from 'node:http';
import { AccountAddress, CcdAmount, buildBasicAccountSigner } from '@concordium/web-sdk';
import { Transaction } from '@concordium/web-sdk/transactions';
import { holdMac, sponsorFixture, testHoldKey } from './sponsor-fixture.mjs';
import { sponsorHttpServer } from '../facilitator/server.mjs';
import { checkTime, validateQuote } from '../facilitator/policy.mjs';
import { checkPreparedTransfer, hashJson, quoteUrl, toSignableSponsorTx } from '../worker/src/browser/session-terms.js';
import { FACILITATOR, SPONSOR, config, sha256 } from '../src/config.mjs';
import { payTo, payer, addressFor } from './registry-fixture.mjs';

function setup(t, options) {
  const f = sponsorFixture(options);
  t.after(() => f.store.close());
  return f;
}
const events = f => f.store.db.prepare('SELECT * FROM budget_events').all();
function dbPath(t) {
  const dir = mkdtempSync(join(tmpdir(), 'ccd-sponsor-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'sponsor.sqlite');
}

for (const [field, value] of Object.entries({ v: 1, kind: 'report', robot_id: 'cell-2', origin: 'https://elsewhere.test',
  pay_to: payer, fee_payer: payTo, amount: '2', asset: 'USD', network: 'mainnet', scope_mask: 2,
  session_id: '0', job_id: null, opening_challenge: {}, opening_attestation_hash: 'AB'.repeat(32),
  hardware_profile_sha256: 'ff'.repeat(32), unexpected: true })) {
  test('sponsor policy rejects altered ' + field, async t => {
    const f = setup(t), { cli } = await f.requests();
    cli.fields[field] = value;
    assert.throws(() => validateQuote(cli, f.config), /invalid_payload/);
  });
}

for (const [name, change] of Object.entries({
  memo: tx => { tx.payload.memo += '00'; },
  payload: tx => { tx.payload.type = 'transfer'; },
  recipient: tx => { tx.payload.toAddress = payer; },
  amount: tx => { tx.payload.amount = '9'; },
  sponsor: tx => { tx.header.sponsor.account = payer; },
  'sender signatures': tx => { tx.header.numSignatures = 2; },
  'sponsor signature count': tx => { tx.header.sponsor.numSignatures = 2; },
  'prefilled sponsor signature': tx => { tx.signatures.sponsor = tx.signatures.sender; },
  'signature bytes': tx => { tx.signatures.sender[0][0] = '00'.repeat(64); },
  'signature indices': tx => { tx.signatures.sender = { 256: tx.signatures.sender[0] }; },
  energy: tx => { tx.header.executionEnergyAmount = 999; },
  nonce: tx => { tx.header.nonce = 2; },
  expiry: tx => { tx.header.expiry += 60; },
  'self-payment': tx => { tx.header.sender = payTo; },
  'self-sponsorship': tx => { tx.header.sender = SPONSOR; },
})) test('CLI sponsor rejects altered ' + name + ' before signing', async t => {
  const f = setup(t), { cli } = await f.requests();
  change(cli.paymentPayload.payload.signedTransaction);
  for (const path of ['/verify','/settle']) await assert.rejects(f.service(path, cli));
  assert.equal(f.state.signs, 0);
  assert.deepEqual(events(f), []);
});

test('quote, hold and browser expiry boundaries', async t => {
  const f = setup(t), { browser, cli } = await f.requests();
  const now = Date.now(), expiry = Math.floor(now / 1000) + 10, fields = { hold_expires_at: expiry * 1000 };
  checkTime(fields, expiry, false, now);
  assert.throws(() => checkTime(fields, expiry + 1, false, now));
  checkTime(fields, expiry + 15, true, now);
  assert.throws(() => checkTime(fields, expiry + 16, true, now));
  await assert.rejects(f.service('/prepare', { ...browser, resource: browser.resource + '/' }), /invalid_resource/);
  for (const owner of [payTo, SPONSOR]) {
    const alias = AccountAddress.toBase58(AccountAddress.getAlias(AccountAddress.fromBase58(owner), 7));
    for (const sender of [owner, alias]) {
      await assert.rejects(f.service('/prepare', { ...browser, sender }), /invalid_sender/);
      const changed = structuredClone(cli);
      changed.paymentPayload.payload.signedTransaction.header.sender = sender;
      await assert.rejects(f.service('/settle', changed), /invalid_sender/);
    }
  }
  await assert.rejects(f.service('/prepare', { ...browser, sender: 'invalid' }), /invalid_sender/);
  await assert.rejects(f.service('/verify', { ...cli, paymentRequirements: { ...cli.paymentRequirements, maxTimeoutSeconds: 3600 } }));
  cli.paymentPayload.resource.url += '/';
  await assert.rejects(f.service('/verify', cli));
  t.mock.timers.enable({ apis: ['Date'], now: browser.fields.hold_expires_at });
  await assert.rejects(f.service('/prepare', browser), /expired/);
});

test('sender threshold, available balance, pending nonce and sponsor floor gate admission', async t => {
  const f = setup(t), { browser, cli } = await f.requests();
  for (const [target, key, value, reason] of [[f.info, 'accountThreshold', 2, /invalid_sender/],
    [f.info.accountCredentials[0].value.contents.credentialPublicKeys, 'threshold', 2, /invalid_sender/],
    [f.info, 'accountAvailableBalance', CcdAmount.fromMicroCcd(1n), /insufficient_funds/],
    [f.state, 'allFinal', false, /sender_nonce_pending/], [f.state, 'balance', BigInt(f.config.balanceFloor) + 1n, /sponsor_balance_floor/]]) {
    const previous = target[key];
    target[key] = value;
    for (const [path, body] of [['/prepare', browser], ['/verify', cli], ['/settle', cli]]) await assert.rejects(f.service(path, body), reason);
    target[key] = previous;
  }
  assert.equal(f.state.signs, 0);
});

test('SDK energy, receipt, signature and browser JSON match, replay bypasses caps and balance', async t => {
  const f = setup(t, { overrides: { hourlyCount: 1 } }), { cli, browser } = await f.requests();
  for (let i = 0; i < 2; i++) assert.deepEqual(await f.service('/verify', cli), { isValid: true, payer });
  assert.deepEqual(events(f), []);
  const [a, b] = await Promise.all([f.service('/prepare', browser), f.service('/prepare', browser)]);
  assert.equal(JSON.stringify(a), JSON.stringify(b));
  assert.equal(f.state.signs, 1);
  await checkPreparedTransfer(a, { payer, terms: browser.paymentRequirements, resource: browser.resource, holdExpiresAt: browser.fields.hold_expires_at });
  const tx = Transaction.signableFromJSON(a.transaction);
  assert.equal(Transaction.toJSONString(tx), Transaction.toJSONString(toSignableSponsorTx(a.transaction)));
  assert.equal(Transaction.getEnergyCost(tx).value, 713n);
  assert.equal(Transaction.getEnergyCost(Transaction.signableFromJSON(cli.paymentPayload.payload.signedTransaction)).value, 712n);
  const { verifyAsync } = await import('@noble/ed25519');
  const { getPublicKeyAsync } = await import('@noble/ed25519');
  const { digest } = await import('../facilitator/prepare.mjs');
  assert.ok(await verifyAsync(tx.signatures.sponsor[0][0], digest(tx), await getPublicKeyAsync('22'.repeat(32))));
  const [event] = events(f);
  assert.equal(event.reserved_fee_micro_ccd, 1189);
  f.state.balance = 0n;
  assert.deepEqual(await f.service('/prepare', browser), a);
  assert.equal(events(f).length, 1);
});

test('both paths share one in-flight slot across account aliases and session IDs', async t => {
  const f = setup(t), { browser } = await f.requests();
  await f.service('/prepare', browser);
  const next = await f.requests('ab'.repeat(32));
  await assert.rejects(f.service('/settle', next.cli), /sender_in_flight/);
  const alias = Buffer.from(AccountAddress.toBuffer(AccountAddress.fromBase58(payer)));
  alias[31] ^= 1;
  next.browser.sender = AccountAddress.toBase58(AccountAddress.fromBuffer(alias));
  await assert.rejects(f.service('/prepare', next.browser), /sender_in_flight/);
  assert.equal(events(f).length, 1);
});

for (const [cap, value] of [['hourlyCount',1], ['dailyCount',1], ['hourlyFees',1500], ['dailyFees',1500]]) {
  test('atomic admission enforces rolling ' + cap, async t => {
    const f = setup(t, { overrides: { [cap]: value } }), { browser } = await f.requests();
    await f.service('/prepare', browser);
    const next = (await f.requests('ab'.repeat(32))).browser;
    next.sender = addressFor(7);
    await assert.rejects(f.service('/prepare', next), /rate_limited/);
    assert.equal(f.state.signs, 1);
  });
}

for (const landed of ['unused', 'settled', 'failed', 'other transaction']) {
  test('sweeper reconciles expired browser ticket as ' + landed, async t => {
    const f = setup(t), { browser, cli } = await f.requests();
    const prepared = await f.service('/prepare', browser);
    if (landed === 'settled' || landed === 'failed') await f.approve(prepared);
    if (landed === 'failed') f.state.reject = true;
    if (landed === 'other transaction') {
      const { sponsorSigner } = await import('../facilitator/prepare.mjs');
      const signed = sponsorSigner('22'.repeat(32))(Transaction.signableFromJSON(cli.paymentPayload.payload.signedTransaction));
      await f.chain.submitTransaction(Transaction.serializeBlockItem(Transaction.finalize(signed)));
    }
    const expiry = Number(prepared.transaction.header.expiry);
    t.mock.timers.enable({ apis: ['Date'], now: (expiry + 30) * 1000 });
    await f.recovery.sweep();
    assert.equal(events(f)[0].finished, null, 'wall clock cannot release a reservation');
    f.tip.blockSlotTime = new Date();
    await f.recovery.sweep();
    const spent = ['settled','failed'].includes(landed);
    assert.equal(f.store.db.prepare('SELECT status FROM prepared').get().status, spent ? landed : 'expired');
    assert.equal(events(f)[0].reserved_fee_micro_ccd, 0);
    assert.equal(events(f)[0].charged, spent ? 450 : 0);
    assert.equal(f.state.signs, 1);
  });
}

test('process death after commit before submission or HTTP response preserves exact authorization', async t => {
  const path = dbPath(t), f = setup(t, { path }), { cli } = await f.requests();
  const child = spawnSync(process.execPath, [fileURLToPath(new URL('./sponsor-fixture.mjs', import.meta.url)), '--crash-after-commit', path, JSON.stringify(f.config.hardwareProfile)],
    { input: JSON.stringify(cli), encoding: 'utf8', timeout: 8000 });
  assert.equal(child.status, 73, child.stderr);
  const [row] = f.store.pending().signed;
  const first = await f.service('/settle', cli);
  assert.equal(first.success, true);
  assert.equal(row.signed_bytes[0], 3, 'Concordium extended account transaction tag');
  assert.equal(first.transaction, sha256(row.signed_bytes).toString('hex'));
  assert.notEqual(first.transaction, row.tx_hash);
  assert.deepEqual(f.state.submissions, [Buffer.from(row.signed_bytes)]);
  f.state.balance = 0n;
  assert.deepEqual(await f.service('/settle', cli), first);
  assert.equal(f.state.signs, 0);
  assert.equal(f.state.charges.size, 1);
  assert.equal(events(f).length, 1);
});

test('restart during finality wait resubmits identical bytes and settles once', async t => {
  const path = dbPath(t), after = setup(t, { path }), { cli } = await after.requests();
  const child = spawnSync(process.execPath, [fileURLToPath(new URL('./sponsor-fixture.mjs', import.meta.url)), '--crash-mid-wait', path, JSON.stringify(after.config.hardwareProfile)],
    { input: JSON.stringify(cli), encoding: 'utf8', timeout: 8000 });
  assert.equal(child.status, 74, child.stderr);
  const first = readFileSync(path + '.submitted');
  await after.recovery.sweep();
  assert.deepEqual(after.state.submissions, [first]);
  assert.equal((await after.service('/settle', cli)).status, 'settled');
  assert.equal(after.state.signs, 0);
  assert.equal(after.state.charges.size, 1);
  assert.equal(events(after)[0].charged, 450);
});

test('private HTTP routes authenticate, cap streamed bodies and expose sanitized outcomes', async t => {
  const f = setup(t), server = sponsorHttpServer('test-only', f.service);
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const url = 'http://127.0.0.1:' + server.address().port;
  const headers = { authorization: 'Bearer test-only' };
  for (const path of ['/healthz','/prepare','/verify','/settle']) {
    const method = path === '/healthz' ? 'GET' : 'POST';
    for (const authorization of ['', 'Bearer wrong', 'Bearer  test-only', 'Bearer\ttest-only'])
      assert.equal((await fetch(url + path, { method, headers: { authorization } })).status, 401);
    assert.equal((await fetch(url + path, { method })).status, 401);
  }
  for (const token of [undefined, '', ' ', ' padded', 'line\nbreak', 'two words'])
    assert.throws(() => sponsorHttpServer(token, f.service), /TOKEN/);
  const duplicate = await new Promise((resolve, reject) => {
    request(url + '/healthz', { headers: { authorization: ['Bearer test-only', 'Bearer other'] } }, res => {
      res.resume(); resolve(res.statusCode);
    }).on('error', reject).end();
  });
  assert.equal(duplicate, 401);
  assert.equal((await fetch(url + '/unknown')).status, 404);
  assert.equal((await fetch(url + '/verify', { headers })).status, 404);
  assert.equal((await (await fetch(url + '/healthz', { headers })).json()).ready, true);
  for (const body of ['a'.repeat(32769), (async function* () { yield 'a'.repeat(32768); yield 'b'; })()])
    assert.equal((await fetch(url + '/prepare', { method: 'POST', headers, body, duplex: 'half' })).status, 413);
  const invalid = await fetch(url + '/verify', { method: 'POST', headers, body: '{}' });
  assert.deepEqual(await invalid.json(), { isValid: false, invalidReason: 'invalid_payment_requirements' });

  const log = t.mock.method(console, 'log', () => {});
  t.mock.method(f.chain, 'snapshot', async () => { throw Error('private diagnostic fixture'); });
  const unavailable = await fetch(url + '/healthz', { headers });
  assert.equal(unavailable.status, 503);
  assert.deepEqual(log.mock.calls.map(call => JSON.parse(call.arguments[0])), [
    { event: 'sponsor_refused', path: '/healthz', reason: 'sponsor_unavailable', status: 503 },
  ]);
  assert.equal(config({ SERVER_URL: url }).facilitatorUrl, FACILITATOR);
});

test('wallet check discovers the Worker rental sponsor with a missing fee schedule', async t => {
  const { checkWallet } = await import('../src/wallet-tools.mjs');
  const f = setup(t);
  f.info.accountAmount = f.info.accountAvailableBalance;
  const settings = config({ SERVER_URL: 'https://lab.test', TRUSTED_FEE_PAYER: SPONSOR });
  const result = await checkWallet(payer, settings, f.node, async url => {
    assert.equal(url.origin, 'https://lab.test');
    if (url.pathname === '/supported') return Response.json({ kinds: [{ x402Version: 2, scheme: 'exact',
      network: settings.network, extra: { feePayer: SPONSOR } }] });
    if (url.pathname === '/health') return Response.json({ status: 'ok' });
    assert.equal(url.pathname, '/fees');
    return new Response(null, { status: 404 });
  });
  assert.deepEqual(result.feePayers, [SPONSOR]);
  assert.deepEqual(result.fees, { available: false, httpStatus: 404 });
});

test('simultaneous settlement replays check admission once, confirmed failure charges the actual fee', async t => {
  const f = setup(t), { cli } = await f.requests();
  f.state.reject = true;
  const results = await Promise.all([f.service('/settle', cli), f.service('/settle', cli)]);
  assert.deepEqual(results[0], results[1]);
  assert.equal(results[0].status, 'failed');
  assert.equal(f.state.signs, 1);
  assert.equal(f.state.charges.size, 1);
  assert.equal(events(f)[0].charged, 450);
});

test('signed reservation expires only after finalized chain evidence and releases its fee', async t => {
  const f = setup(t), { cli } = await f.requests();
  f.state.finalize = false;
  const result = await f.service('/settle', cli);
  assert.equal(result.status, 'signed');
  const [{ expiry }] = f.store.pending().signed;
  f.tip.blockSlotTime = new Date((expiry + 1) * 1000);
  await f.recovery.sweep();
  const replay = await f.service('/settle', cli);
  assert.equal(replay.status, 'expired');
  assert.equal(replay.transaction, result.transaction);
  assert.equal(events(f)[0].reserved_fee_micro_ccd, 0);
  assert.equal(events(f)[0].charged, 0);
});

test('settlement replay accepts another valid single-key signature on the same digest', async t => {
  const f = setup(t), { cli } = await f.requests();
  const first = await f.service('/settle', cli);
  const sigs = cli.paymentPayload.payload.signedTransaction.signatures;
  const [original] = Object.values(sigs.sender);
  sigs.sender = { 1: original };
  await assert.rejects(f.service('/settle', cli), /invalid_exact_signature/);
  f.info.accountCredentials[1] = f.info.accountCredentials[0];
  assert.deepEqual(await f.service('/settle', cli), first);
  assert.equal(f.state.submissions.length, 1);
  assert.equal(f.state.signs, 1);
});

test('outstanding fee reduces spendable sponsor balance across senders until chain expiry', async t => {
  const f = setup(t), first = (await f.requests()).browser;
  f.state.balance = BigInt(f.config.balanceFloor) + 1500n;
  const prepared = await f.service('/prepare', first);
  const next = (await f.requests('23'.repeat(32))).browser;
  next.sender = addressFor(8);
  await assert.rejects(f.service('/prepare', next), /sponsor_balance_floor/);
  assert.equal((await f.service('/healthz')).ready, false);
  f.tip.blockSlotTime = new Date((Number(prepared.transaction.header.expiry) + 1) * 1000);
  await f.recovery.sweep();
  assert.equal(events(f)[0].reserved_fee_micro_ccd, 0);
  t.mock.timers.enable({ apis: ['Date'], now: f.tip.blockSlotTime.getTime() });
  const fresh = (await f.requests('24'.repeat(32))).browser;
  fresh.sender = next.sender;
  assert.equal((await f.service('/prepare', fresh)).transaction.header.sender, next.sender);
});

test('even a valid sender signature cannot raise the fixed transfer execution energy under MAX_ENERGY', async t => {
  const f = setup(t), { cli } = await f.requests();
  const json = cli.paymentPayload.payload.signedTransaction;
  json.header.executionEnergyAmount = 301;
  json.signatures.sender = {};
  const tx = Transaction.signableFromJSON(json);
  assert.ok(Transaction.getEnergyCost(tx).value < BigInt(f.config.maxEnergy));
  const signed = await Transaction.sign(tx, buildBasicAccountSigner('11'.repeat(32)));
  cli.paymentPayload.payload.signedTransaction = JSON.parse(Transaction.toJSONString(signed));
  for (const path of ['/verify', '/settle']) await assert.rejects(f.service(path, cli), /invalid_energy/);
  assert.equal(f.state.signs, 0);
});

test('fresh authorizations require the pinned hardware opening and the same opening cannot fund another hold', async t => {
  const f = setup(t), { browser, cli } = await f.requests();
  const other = (await f.requests('41'.repeat(32))).browser;
  for (const [route, body] of [['/prepare', browser], ['/verify', cli], ['/settle', cli]]) {
    for (const opening_attestation_hex of [undefined, other.opening_attestation_hex, '00'.repeat(442)])
      await assert.rejects(f.service(route, { ...body, opening_attestation_hex }), /invalid_opening/);
  }
  assert.deepEqual(events(f), []);
  const changed = { ...browser, fields: { ...browser.fields, hold_expires_at: Date.now() + 200000 } };
  changed.resource = quoteUrl(changed.fields, await hashJson(changed.fields));
  await assert.rejects(f.service('/prepare', changed), /invalid_exact_expired/);
  await f.service('/prepare', browser);
  const copied = { ...browser, fields: { ...browser.fields, session_id: other.fields.session_id }, sender: addressFor(6) };
  copied.resource = quoteUrl(copied.fields, await hashJson(copied.fields));
  await assert.rejects(f.service('/prepare', copied), /invalid_hold_proof/);
  copied.hold_mac = holdMac(copied.fields);
  await assert.rejects(f.service('/prepare', copied), /opening_already_used/);
  assert.equal(f.state.signs, 1);
});

test('a delayed admission cannot use a sender snapshot older than an intervening finalization', async t => {
  const f = setup(t), slow = (await f.requests()).browser, fast = (await f.requests('42'.repeat(32))).cli;
  const snapshotRead = Promise.withResolvers(), resume = Promise.withResolvers();
  const readSender = f.chain.sender.bind(f.chain);
  let first = true;
  f.chain.sender = async (...args) => {
    const [info, next] = await readSender(...args);
    if (first) {
      first = false;
      const answer = [{ ...info }, next];
      snapshotRead.resolve();
      await resume.promise;
      return answer;
    }
    return [info, next];
  };
  const preparing = f.service('/prepare', slow);
  await snapshotRead.promise;
  f.tip.blockHeight++;
  try { assert.equal((await f.service('/settle', fast)).success, true); }
  finally { resume.resolve(); }
  await assert.rejects(preparing, /sender_snapshot_stale/);
  assert.equal(f.state.signs, 1);
});

test('competing callers across the last hourly slot cannot both sign', async t => {
  const f = setup(t, { overrides: { hourlyCount: 1 } });
  const a = (await f.requests()).browser, b = (await f.requests('43'.repeat(32))).browser;
  b.sender = addressFor(7);
  const results = await Promise.allSettled([a, b].map(body => f.service('/prepare', body)));
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 1);
  assert.match(results.find(r => r.status === 'rejected').reason.message, /rate_limited/);
  assert.equal(f.state.signs, 1);
});

for (const message of ['duplicate', 'already submitted', 'transport unavailable']) {
  test('settle reconciles a lost submission acknowledgement: ' + message, async t => {
    const f = setup(t), { cli } = await f.requests();
    const submit = f.chain.submitTransaction.bind(f.chain);
    f.chain.submitTransaction = async bytes => {
      const [stored] = f.store.pending().signed;
      assert.deepEqual(bytes, stored.signed_bytes);
      await submit(bytes);
      throw Error(message);
    };
    assert.equal((await f.service('/settle', cli)).status, 'settled');
    assert.equal(f.state.submissions.length, 1);
    assert.equal(events(f)[0].charged, 450);
  });
}

test('prepared fee stays reserved until the finalized nonce-consuming block item can be identified', async t => {
  const f = setup(t), { browser } = await f.requests();
  const prepared = await f.service('/prepare', browser);
  const hash = await f.approve(prepared);
  f.tip.blockSlotTime = new Date((Number(prepared.transaction.header.expiry) + 2) * 1000);
  const [row] = f.store.pending().prepared;
  const { tx } = f.state.charges.get(hash);
  const blockItem = { accountTransactionV1: {
    header: { sender: { value: AccountAddress.toBuffer(tx.header.sender) }, sequenceNumber: { value: 2n } },
    signatures: { senderSignatures: { signatures: { 0: { signatures: { 0: {
      value: Buffer.from(tx.signatures.sender[0][0], 'hex') } } } } } } } };
  f.node.client.getBlockItems = () => ({ responses: [
    { blockItem: { rawBlockItem: Uint8Array.of(3, 255) } },
    { blockItem, hash: { value: Buffer.from(hash, 'hex') } },
  ] });
  await assert.rejects(f.recovery.step(row), /nonce-consuming/);
  assert.equal(events(f)[0].finished, null);
  blockItem.accountTransactionV1.header.sequenceNumber.value = 1n;
  await f.recovery.sweep();
  assert.equal(events(f)[0].charged, 450);
  assert.equal(f.store.db.prepare('SELECT reserved_fee_micro_ccd FROM prepared').get().reserved_fee_micro_ccd, 0);
});

test('private browser checkout enforces the hold deadline plus skew and the fixed execution energy', async t => {
  const f = setup(t), { browser } = await f.requests();
  const prepared = await f.service('/prepare', browser);
  const options = { payer, terms: browser.paymentRequirements, resource: browser.resource,
    holdExpiresAt: browser.fields.hold_expires_at - 60000 };
  await assert.rejects(checkPreparedTransfer(prepared, options), /expiry/);
  options.holdExpiresAt = browser.fields.hold_expires_at;
  prepared.transaction.header.executionEnergyAmount = 301;
  await assert.rejects(checkPreparedTransfer(prepared, options), /energy/);
});

test('fee caps include scheduled exchange rate increases within the signed lifetime', async t => {
  const f = setup(t, { overrides: { hourlyFees: 2000 } }), { cli, browser } = await f.requests();
  const expiry = BigInt(cli.paymentPayload.payload.signedTransaction.header.expiry) * 1000n;
  let effectiveTime = expiry;
  f.node.getBlockPendingUpdates = block => {
    assert.equal(block, f.tip.blockHash);
    return [{ effectiveTime: { value: effectiveTime }, effect: { updateType: 'microGtuPerEuro',
      update: { numerator: 10n, denominator: 1n } } }];
  };
  for (const [path, body] of [['/verify', cli], ['/settle', cli], ['/prepare', browser]])
    await assert.rejects(f.service(path, body), /rate_limited/);
  assert.deepEqual(events(f), []);
  effectiveTime += 60000n;
  assert.equal((await f.service('/settle', cli)).status, 'settled');
});

test('private HTTP service bounds work independently of the SQLite spending caps', async t => {
  const release = Promise.withResolvers(), full = Promise.withResolvers();
  let active = 0;
  const server = sponsorHttpServer('fixture', async () => {
    if (++active === 32) full.resolve();
    await release.promise;
    return { ok: true };
  });
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  assert.ok(server.headersTimeout <= server.requestTimeout && server.requestTimeout <= 15000);
  assert.ok(server.maxConnections > 0 && server.timeout > 0);
  const call = () => fetch('http://127.0.0.1:' + server.address().port + '/healthz', {
    headers: { authorization: 'Bearer fixture' } });
  const requests = Array.from({ length: 32 }, call);
  try {
    await full.promise;
    assert.equal((await call()).status, 503);
    assert.equal(active, 32);
  } finally { release.resolve(); await Promise.all(requests); }
  assert.equal((await call()).status, 200);
});

test('a private authorization requires the relay commitment for this exact hold, including either permitted scope', async t => {
  const f = setup(t), { cli, browser } = await f.requests();
  for (const [route, body] of [['/prepare', browser], ['/verify', cli], ['/settle', cli]])
    await assert.rejects(f.service(route, { ...body, hold_mac: undefined }), /invalid_hold_proof/);
  for (const change of [{ scope_mask: 1 }, { session_id: 'ef'.repeat(32) }, { job_id: 'dc'.repeat(32) },
    { hold_expires_at: browser.fields.hold_expires_at - 15000 }]) {
    const fields = { ...browser.fields, ...change };
    await assert.rejects(f.service('/prepare', { ...browser, fields, resource: quoteUrl(fields, await hashJson(fields)) }),
      /invalid_hold_proof/);
  }
  assert.deepEqual(events(f), []);
  const result = spawnSync('python3', ['-B', '-c',
    'import json, os, sys, lab_relay as r; f = json.load(sys.stdin); print(r.rental_hold_mac(f, f["opening_attestation_hash"], "cell-1", os.environ.pop("RENTAL_HOLD_KEY")))'],
    { cwd: fileURLToPath(new URL('../py/', import.meta.url)), encoding: 'utf8', timeout: 5000, input: JSON.stringify(browser.fields),
      env: { ...process.env, RENTAL_HOLD_KEY: testHoldKey, SERVER_URL: f.config.origin, PAY_TO: payTo, FEE_PAYER: SPONSOR,
        PRICE_MICRO_CCD: f.config.priceMicroCcd } });
  assert.equal(result.status, 0, result.stderr);
  assert.equal((await f.service('/prepare', { ...browser, hold_mac: result.stdout.trim() })).transaction.header.sender, payer);
});

test('Compose provisions a node-owned SQLite volume and keeps the Docker build context allowlisted', () => {
  const read = name => readFileSync(new URL('../facilitator/' + name, import.meta.url), 'utf8');
  const compose = read('compose.yml'), dockerfile = read('Dockerfile');
  assert.match(compose, /- sponsor-data:\/data\s/);
  assert.match(compose, /^volumes:\n  sponsor-data:/m);
  assert.doesNotMatch(compose, /^\s+(?:ports|privileged|network_mode):/m);
  assert.match(dockerfile, /install -d -m 0700 -o node -g node \/data/);
  assert.match(dockerfile, /^USER node$/m);
  const [deny, ...allowed] = read('Dockerfile.dockerignore').trim().split('\n');
  assert.equal(deny, '**');
  for (const input of allowed) {
    assert.match(input, /^!(?:package(?:-lock)?\.json|(?:src|facilitator|worker\/src)(?:\/browser)?\/[\w-]+\.(?:mjs|js)|data\/hardware-profile\.cell-1\.json)$/);
    assert.ok(readFileSync(new URL('../' + input.slice(1), import.meta.url)).length);
  }
});

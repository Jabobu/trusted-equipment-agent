import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { registerHooks } from 'node:module';
import { DatabaseSync } from 'node:sqlite';
import { copyFile, mkdir, mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import { AccountAddress, CcdAmount, DataBlob, TransactionExpiry, BlockHash, TransactionHash, SequenceNumber, buildBasicAccountSigner } from '@concordium/web-sdk';
import { CborMemo } from '@concordium/web-sdk/plt';
import { browserCheckout } from '../worker/src/browser/checkout.js';
import { HARDWARE_PROFILE_SHA256 } from '../worker/src/assets.mjs';
import { DASHBOARD_JS, CHECKOUT_JS, SESSION_TERMS_JS, ATTESTATION_JS } from '../worker/src/browser-assets.mjs';
import { toSignableSponsorTx } from '../worker/src/dashboard.mjs';
import { Transaction } from '@concordium/web-sdk/transactions';
import { createSyntheticV1Bundle, parsePlatformAttestationV1, parseReceiptV2 } from '../src/v1-receipts.mjs';
import { runSessionClient } from '../src/session-client.mjs';
import { purchaseTerms, recoveryId, signPurchase, signSessionPurchase } from '../src/payment.mjs';
import { verifyFinalizedSession } from '../src/chain.mjs';
import { NETWORK, SPONSOR, encode, sha256 } from '../src/config.mjs';
import { sponsorFixture, hardware, pin, pinHash, holdMac } from './sponsor-fixture.mjs';
import { sessionPurchaseTerms } from '../worker/src/browser/session-terms.js';
import { registry, rpc, cardFor, owner, payTo, payer } from './registry-fixture.mjs';

import { endorsedCard, profileFile } from '../src/hardware-profile.mjs';
const badge = 'JyP9W8fzBUqMm3agL4cpQ';
const testCard = JSON.parse(cardFor('https://lab.test'));
const registryId = NETWORK + ':12802.0';
testCard.capabilities.extensions = [{ uri: 'https://docs.concordium.com/a2a-extensions/concordium-badge/v1',
  params: { tokenAddress: NETWORK + '/cis-2:' + badge, owner: { account: NETWORK + ':' + owner },
    agentWallet: NETWORK + ':' + payTo, verify: 'Check the registry metadata hash.', contracts: { cis8004: registryId, cis8: NETWORK + ':12801.0' } } }];
testCard.registrations = [{ agentId: 1655, agentRegistry: registryId }];
const fixtureCard = await endorsedCard(testCard, pin);
const fixtureHash = sha256(fixtureCard).toString('hex');
const fixtureAssets = 'export const HARDWARE_PROFILE=' + JSON.stringify(pin) +
  ', HARDWARE_PROFILE_SHA256=' + JSON.stringify(pinHash) + ', AGENT_CARD_TEXT=' + JSON.stringify(fixtureCard) + ';';
const hook = registerHooks({ resolve(name, context, next) {
  if (name === './assets.mjs' && context.parentURL.endsWith('robot-booking.mjs')) return {
    shortCircuit: true, url: 'data:text/javascript,' + encodeURIComponent(fixtureAssets) };
  if (name === 'cloudflare:workers') return { shortCircuit: true,
    url: 'data:text/javascript,export class DurableObject { constructor(ctx, env) { this.ctx=ctx; this.env=env } }' };
  return next(name, context);
} });
const { PurchaseLedgerDO, RobotBookingDO, handleRequest } = await import('../worker/src/index.mjs');
hook.deregister();

const origin = 'https://lab.test';
const base = '/v1/robots/cell-1/';
const internal = '/internal/robots/cell-1/';
const secret = '01'.repeat(32);
const holder = { 'X-Session-Secret': secret };
const bearer = { Authorization: 'Bearer lab-token' };
const wallet = { accountAddress: AccountAddress.fromBase58(payer), signer: buildBasicAccountSigner('11'.repeat(32)) };

async function fizzlPrepare({ paymentRequirements: terms, resource, sender }) {
  const ticket = 'test-ticket-123456789';
  const receipt = { kind: 'x402-concordium-receipt', v: 1, network: terms.network, asset: terms.asset,
    amount: terms.amount, payTo: terms.payTo, resource, ticket };
  const memo = 'x402r:' + sha256(JSON.stringify(receipt)).toString('hex');
  const expiry = Math.floor(Date.now() / 1000) + 125; // Fizzl clock skew
  const tx = Transaction.transfer({ toAddress: AccountAddress.fromBase58(terms.payTo),
    amount: CcdAmount.fromMicroCcd(BigInt(terms.amount)) }, new DataBlob(CborMemo.toCBOR(CborMemo.fromString(memo))))
    .addMetadata({ sender: AccountAddress.fromBase58(sender), nonce: SequenceNumber.create(1),
      expiry: TransactionExpiry.fromEpochSeconds(expiry) }).addSponsor(AccountAddress.fromBase58(terms.extra.feePayer)).build();
  const signed = await Transaction.sponsor(tx, buildBasicAccountSigner('22'.repeat(32)));
  return { transaction: JSON.parse(Transaction.toJSONString(signed)), receipt, memo, expiry, ticket };
}

function setup(t, initializeDb) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  initializeDb?.(db);
  const ctx = { blockConcurrencyWhile: fn => fn(), storage: {
    sql: { exec(query, ...args) { const rows = db.prepare(query).all(...args); return { toArray: () => rows }; } },
    transactionSync(fn) {
      db.exec('BEGIN IMMEDIATE');
      try { const value = fn(); db.exec('COMMIT'); return value; }
      catch (error) { db.exec('ROLLBACK'); throw error; }
    },
  } };
  let book = new RobotBookingDO(ctx, {});
  const ledger = new PurchaseLedgerDO(ctx, {});
  const env = { BADGE_TOKEN_ADDRESS: badge, PURCHASE_LEDGER: { getByName: () => ledger }, ROBOT_BOOKING: { getByName: () => book }, FEE_PAYER: SPONSOR, PAY_TO: payTo, RELAY_TOKEN: 'lab-token' };
  let raw, hash, status, proxy;
  const controls = { verify: 0, settle: 0, prepares: 0 };
  const node = { getNextAccountNonce: () => ({ nonce: SequenceNumber.create(1) }), getBlockItemStatus: () => status,
    client: { getBlockItems: () => ({ responses: [{ hash: { value: Buffer.from(hash, 'hex') }, blockItem: { rawBlockItem: raw } }] }) } };
  const upstream = async (url, init) => {
    const path = new URL(url).pathname;
    assert.equal(init.redirect, 'manual');
    assert.equal(new Headers(init.headers).has('authorization'), false, 'external fetch received a private credential');
    if (controls.chainProxy && /^\/v[01]\//.test(path)) return controls.chainProxy(path);
    if (controls.redirect === path) return new Response(null, { status: 307 });
    if (path === '/prepare') {
      controls.prepares++;
      if (controls.rateLimited) return new Response('upstream details', { status: 429 });
      await controls.onPreparing?.();
      const data = JSON.parse(init.body);
      controls.prepared = await fizzlPrepare(data);
      controls.tamper?.(controls.prepared);
      return Response.json(controls.prepared);
    }
    if (path === '/verify') { controls.verify++; return Response.json({ isValid: true, payer }); }
    if (path === '/settle') {
      controls.settle++;
      await controls.barrier?.();
      const signed = Transaction.signableFromJSON(JSON.parse(init.body).paymentPayload.payload.signedTransaction);
      const sponsored = await Transaction.sponsor(signed, buildBasicAccountSigner('22'.repeat(32)));
      raw = Transaction.serializeBlockItem(Transaction.finalize(sponsored));
      hash = sha256(raw).toString('hex');
      status = { status: 'finalized', outcome: { blockHash: BlockHash.fromHexString('11'.repeat(32)), summary: {
        type: 'accountTransaction', transactionType: 'transferWithMemo', hash: TransactionHash.fromHexString(hash),
        sender: signed.header.sender, sponsor: { sponsor: signed.header.sponsor.account }, transfer: {
          to: signed.payload.toAddress, amount: signed.payload.amount }, memo: { memo: signed.payload.memo.toString() } } } };
      proxy = { status: 'finalized', outcome: 'success', sender: payer, to: payTo, amount: '10000',
        transactionHash: hash, sponsor: { sponsor: SPONSOR }, memo: signed.payload.memo.toString() };
      controls.historyEntry = { id: 1, transactionHash: hash, origin: { type: 'self' },
        details: { type: 'transferWithMemo', memo: proxy.memo } };
      if (controls.timeout) throw new Error('Lost settlement response');
      return Response.json({ success: true, network: NETWORK, payer, transaction: hash });
    }
    if (path === '/v0/health') return Response.json(controls.health ?? { healthy: true, lastFinalTime: new Date().toISOString() });
    if (path.startsWith('/v0/accNonce/')) return Response.json(controls.nonce);
    if (path.startsWith('/v1/accTransactions/')) return Response.json({ transactions: controls.history?.(new URL(url)) });
    assert.equal(path, '/v0/submissionStatus/' + hash);
    return Response.json({ ...proxy, ...controls.proxy });
  };
  const fetchWorker = (url, init) => handleRequest(new Request(url, init), env, { fetchImpl: upstream });
  const req = (path, method = 'GET', body, headers) => fetchWorker(origin + path, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const json = async (...args) => { const res = await req(...args); assert.equal(res.status, 200); return res.json(); };
  const poll = (ta_state = 'idle') => json(internal + 'poll', 'POST', { ta_state, controller_ready: true }, bearer);
  const bundles = new Map();
  const respondToAttest = async cmd => {
    const hold = book.transition('detail', cmd);
    const { scope_mask } = hold;
    const full = createSyntheticV1Bundle({ hardware, challenge: cmd.opening_challenge, leaseIdHex: cmd.job_id,
      scopeMask: scope_mask, includeMoveB: true, closed: true, includeAgreement: true });
    full.source = 'jetson_optee_live';
    bundles.set(cmd.job_id, full);
    const fields = sessionPurchaseTerms(origin, 'cell-1', cmd.session_id, cmd.job_id, scope_mask, hold.hold_expires_at,
      hold.accepts[0], { ...cmd, opening_attestation_hash: sha256(Buffer.from(full.platform_attestation_evidence_hex, 'hex')).toString('hex') });
    await json(internal + 'result', 'POST', { ...cmd, ta_state: 'idle', ...(cmd.require_hold_proof ? { hold_mac: holdMac(fields) } : {}),
      opening_attestation_hex: full.platform_attestation_evidence_hex }, bearer);
  };
  const autoAttest = async (url, init) => {
    const res = await fetchWorker(url, init);
    if (new URL(url).pathname !== base + 'sessions' || res.status !== 202) return res;
    await respondToAttest((await poll()).command);
    if (controls.showPending) return res;
    return fetchWorker(url, init);
  };
  const reserve = (scope_mask = 3, headers = holder) => autoAttest(origin + base + 'sessions', {
    method: 'POST', headers, body: JSON.stringify({ scope_mask, opening_challenge: sha256(headers['X-Session-Secret']).toString('hex') }) });
  const postPay = (q, signed) => req(base + 'sessions/' + q.session_id + '/pay', 'POST', undefined,
    { ...holder, 'payment-signature': encode(signed.payment), 'x-purchase-commitment': encode(signed.commitment) });
  const sign = (q, overrides = {}) => signSessionPurchase(wallet, SequenceNumber.create(1),
    { ...book.transition('detail', q).fields, ...overrides }, q.accepts[0], q.resource);
  const approve = async () => {
    const tx = Transaction.signableFromJSON(controls.prepared.transaction);
    const signed = await Transaction.sign(tx, wallet.signer);
    hash = sha256(Transaction.serializeBlockItem(Transaction.finalize(signed))).toString('hex');
    proxy = { status: 'finalized', outcome: 'success', transactionHash: hash, sender: payer, to: payTo,
      amount: '10000', sponsor: { sponsor: SPONSOR }, memo: tx.payload.memo.toString() };
    controls.history = () => [{ id: 1, transactionHash: hash, origin: { type: 'self' },
      details: { type: 'transferWithMemo', memo: proxy.memo } }];
    return hash;
  };
  return { approve, env, controls, node, req, json, fetchWorker: autoAttest, bundles, respondToAttest, poll, reserve, postPay, sign,
    restartBooking: () => { book = new RobotBookingDO(ctx, {}); }, corruptBlock: () => { raw[raw.length - 1] ^= 1; } };
}

test('SQLite exclusive holds, offline admission, adaptive polling and unpaid expiry', async t => {
  const s = setup(t);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  assert.equal((await s.reserve()).status, 503);
  assert.equal((await s.poll('active')).next_poll_ms, 5000);
  assert.equal((await s.reserve()).status, 503);
  await s.poll();
  assert.equal((await s.reserve(2)).status, 400);
  const res = await s.reserve();
  assert.equal(res.status, 402);
  const q = await res.json();
  assert.deepEqual(JSON.parse(Buffer.from(res.headers.get('payment-required'),'base64')), q);
  assert.equal(q.session_id, recoveryId(secret));
  assert.equal((await s.reserve(3, { 'X-Session-Secret': '02'.repeat(32) })).status, 409);
  assert.equal((await s.poll()).next_poll_ms, 2000);
  t.mock.timers.tick(120001);
  assert.equal((await s.json(base + 'status')).booking_state, 'AVAILABLE');
  assert.equal((await s.json(base + 'sessions/' + q.session_id)).booking_state, 'EXPIRED');
});

test('settling survives hold expiry and pending retries, finalized memo mismatch blocks dispatch', async t => {
  const s = setup(t);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  await s.poll();
  const q = await (await s.reserve()).json(), signed = await s.sign(q);
  const entered = Promise.withResolvers(), release = Promise.withResolvers();
  s.controls.barrier = () => { entered.resolve(); return release.promise; };
  const pay = s.postPay(q, signed);
  await entered.promise;
  t.mock.timers.tick(120001);
  const st = await s.json(base + 'status');
  assert.equal(st.active_session.payment_state, 'settling');
  assert.equal(st.rig_label, 'Offline · Session still held');
  assert.equal((await s.postPay(q, signed)).status, 409);
  s.controls.proxy = { memo: '00' };
  release.resolve();
  assert.equal((await pay).status, 202);
  assert.equal((await s.poll()).command, null);
  delete s.controls.proxy;
  assert.equal((await s.json(base + 'status')).booking_state, 'IN_USE');
  assert.equal((await s.postPay(q, signed)).status, 409);
  assert.equal(s.controls.settle, 1);
  assert.equal((await s.poll()).command.type, 'open_and_move');
});

test('wrong signed job or scope and wrong holder rejected before contacting facilitator', async t => {
  const s = setup(t);
  await s.poll();
  const q = await (await s.reserve()).json();
  for (const change of [{ job_id: 'aa'.repeat(32) }, { scope_mask: 1 }]) {
    const wrong = await s.sign(q, change);
    const valid = await s.sign(q);
    assert.equal((await s.postPay(q, wrong)).status, 402);
    assert.equal((await s.postPay(q, { ...wrong, commitment: valid.commitment })).status, 402);
  }
  for (const action of ['moves','pay','close']) assert.equal((await s.req(base + 'sessions/' + q.session_id + '/' + action,
    'POST', {}, { 'X-Session-Secret': '02'.repeat(32) })).status, 403);
  const valid = await s.sign(q);
  valid.commitment.tx_hash = '00'.repeat(32);
  assert.equal((await s.postPay(q, valid)).status, 402);
  assert.equal(s.controls.verify, 0);
  assert.equal(s.controls.settle, 0);
});

test('Worker serves the exact browser module bytes with revalidation', async t => {
  const s = setup(t);
  for (const [file, exported] of [['dashboard.js', DASHBOARD_JS], ['checkout.js', CHECKOUT_JS], ['session-terms.js', SESSION_TERMS_JS], ['attestation.js', ATTESTATION_JS]]) {
    const source = await readFile(new URL('../worker/src/browser/' + file, import.meta.url));
    assert.deepEqual(Buffer.from(exported), source);
    const response = await s.req('/' + file);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('content-type'), 'text/javascript; charset=utf-8');
    assert.equal(response.headers.get('cache-control'), 'no-cache');
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), source);
  }
  const html = await (await s.req('/')).text();
  assert.match(html, /<code>rent --scope 3<\/code>/);
  assert.match(html, /<select id="wallet-account-select">/);
  assert.doesNotMatch(html, /id="wallet-disconnect"/);
});

test('Worker serves the pinned hardware profile byte-for-byte and links it from both checkout paths', async t => {
  const s = setup(t);
  const filename = 'hardware-profile.cell-1.json';
  const response = await s.req('/' + filename);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('content-type'), 'application/json; charset=utf-8');
  assert.equal(response.headers.get('cache-control'), 'no-cache');
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), await readFile(profileFile));
  assert.equal((await s.req('/' + filename, 'POST')).status, 405);

  const page = await s.req('/');
  assert.equal(page.status, 200);
  const html = await page.text();
  const checkout = html.match(/<section id="browser-checkout"[^>]*>([\s\S]*?)<\/section>/)[1];
  const drawer = checkout.match(/<details>([\s\S]*?)<\/details>/)[1];
  const download = `<a href="/${filename}" download="${filename}">`;
  assert.ok(drawer.includes(`<summary>View pinned cell-1 hardware profile (${HARDWARE_PROFILE_SHA256.slice(0, 8)}…)</summary>`));
  assert.ok(drawer.includes(`<code>${HARDWARE_PROFILE_SHA256}</code>`));
  assert.ok(drawer.includes(download));
  const agentPanel = html.match(/<section id="agent-panel">([\s\S]*?)<\/section>/)[1];
  assert.ok(agentPanel.includes(download + 'cell-1 hardware profile</a>'));
});

test('relay credentials, bounded JPEG storage, public dashboard and immutable card', async t => {
  const s = setup(t);
  for (const headers of [{}, { Authorization: 'Bearer wrong' }]) {
    for (const path of ['poll','result','snapshot']) assert.equal((await s.req(internal + path,
      path === 'snapshot' ? 'PUT' : 'POST', {}, headers)).status, 403);
  }
  assert.equal((await s.req(base + 'snapshot.jpg')).status, 404);
  const upload = bytes => s.fetchWorker(origin + internal + 'snapshot', { method: 'PUT',
    headers: { ...bearer, 'content-type': 'image/jpeg' }, body: bytes });
  assert.equal((await upload(new Uint8Array(262145))).status, 413);
  const image = Uint8Array.from([255,216,255,217]);
  assert.equal((await upload(image)).status, 200);
  assert.deepEqual(new Uint8Array(await (await s.req(base + 'snapshot.jpg')).arrayBuffer()), image);
  const page = await (await s.req('/')).text();
  assert.match(page, /#1655/);
  assert.match(page, /Copy inspection prompt/);
  assert.match(page, /\/agent-guide\.md/);
  const inspect = page.match(/id="inspect-prompt">([^<]+)<\/pre>/)[1];
  assert.match(inspect, /read-only requests and spend 0 CCD/);
  assert.match(inspect, /receipt public key in that attestation to verify the closing receipt’s signature/);
  const rent = page.match(/id="rent-prompt">([^<]+)<\/pre>/)[1];
  assert.match(rent, /saved hardware profile/);
  assert.match(rent, /pay once, up to 0\.01 test CCD total/);
  assert.match(rent, /runs Move A\.[\s\S]*run Move B once in the same lease and close it/);
  const guideRes = await s.req('/agent-guide.md');
  assert.equal(guideRes.status, 200);
  assert.match(guideRes.headers.get('content-type'), /text\/markdown/);
  const guideText = await guideRes.text();
  assert.match(guideText, /#1655/);
  const example = guideText.match(/```sh\n([\s\S]+?)\n```/)[1].replace(/\\\n\s*/g, ' ');
  assert.match(example, /rent --scope 1[^\n]*--hardware-profile/);
  assert.match(example, /close --session[^\n]*--hardware-profile/);
  assert.doesNotMatch(example, /refuse-demo/);
  assert.match(guideText, /0\.01 test CCD/);
  assert.ok(!JSON.stringify(await s.json('/.well-known/agent-card.json')).includes('booking_state'));
});

test('legacy snapshot migrates in place and stale preview PUTs preserve checked bytes and stamp', async t => {
  const s = setup(t, db => db.exec(`CREATE TABLE snapshot (id INTEGER PRIMARY KEY, stamp INTEGER, jpeg BLOB);
    INSERT INTO snapshot VALUES (1, 123, X'FFD800FFD9')`));
  const status = () => s.json(base + 'status');
  const getImage = async stamp => new Uint8Array(await (await s.req(base + 'snapshot.jpg?t=' + stamp)).arrayBuffer());
  const legacy = Uint8Array.from([255,216,0,255,217]);
  assert.deepEqual(await getImage(123), legacy);
  assert.equal((await status()).snapshot_kind, 'checked');
  const upload = (bytes, headers) => s.fetchWorker(origin + internal + 'snapshot', { method: 'PUT',
    headers: { ...bearer, 'Content-Type': 'image/jpeg', ...headers }, body: bytes });
  const put = async (bytes, seq, kind) => {
    const res = await upload(bytes, { 'X-Snapshot-Seq': String(seq), 'X-Snapshot-Kind': kind });
    assert.equal(res.status, 200);
    return res.json();
  };
  for (const seq of ['', '-1', '1.2', '1e3', '0x10', '9007199254740992'])
    assert.equal((await upload(legacy, { 'X-Snapshot-Seq': seq })).status, 400);
  for (const kind of ['', 'other', 'Checked'])
    assert.equal((await upload(legacy, { 'X-Snapshot-Kind': kind })).status, 400);
  const newer = Uint8Array.from([255,216,1,255,217]);
  assert.deepEqual(await put(legacy, 7, 'preview'), { ok: true });
  assert.equal((await status()).snapshot_kind, 'preview');
  assert.deepEqual(await put(newer, 7, 'checked'), { ok: true });
  const checked = await status();
  for (const [seq, kind] of [[6,'preview'], [6,'checked'], [7,'preview']]) {
    assert.deepEqual(await put(legacy, seq, kind), { ok: true, ignored: true });
    assert.deepEqual(await status(), checked);
  }
  assert.equal(checked.snapshot_kind, 'checked');
  assert.deepEqual(await getImage(checked.snapshot_at), newer);
  assert.equal((await s.req(base + 'snapshot.jpg?t=123')).status, 404);
  assert.deepEqual(await put(legacy, 8, 'preview'), { ok: true });
  assert.deepEqual(await (await upload(newer)).json(), { ok: true });
  assert.equal((await status()).snapshot_kind, 'checked');
});

test('dashboard follows motion cadence and swaps only the newest loaded snapshot', async t => {
  const service = setup(t);
  const page = await service.req('/');
  assert.match(page.headers.get('content-security-policy'), /script-src 'self' 'wasm-unsafe-eval';/);
  assert.doesNotMatch(await page.text(), /<script(?:\s[^>]*)?>(?!<\/script>)/);
  const script = await (await service.req('/dashboard.js')).text();
  const elements = new Map(), images = [];
  const element = () => ({ append() {}, replaceChildren(child) { this.child = child; } });
  const document = {
    visibilityState: 'visible', addEventListener() {}, createElement: element,
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, element());
      return elements.get(id);
    },
  };
  let timer;
  const status = { booking_state: 'AVAILABLE', active_session: null, snapshot_at: 1000, snapshot_kind: 'checked', recent_sessions: [] };
  await runInNewContext(script, {
    document, Image: class { constructor() { images.push(this); } },
    fetch: async url => { assert.equal(url, base + 'status'); return Response.json(status); },
    clearTimeout() {}, setTimeout(poll, delay) { timer = { poll, delay }; },
  });
  assert.equal(timer.delay, 12000);
  const frame = document.getElementById('frame'), stamp = document.getElementById('stamp');
  assert.equal(frame.child, undefined);
  images[0].onload();
  assert.equal(frame.child, images[0]);
  assert.match(stamp.textContent, /^Checked frame · /);
  status.booking_state = 'IN_USE';
  status.active_session = { motion_state: 'executing' };
  status.snapshot_kind = 'preview';
  status.snapshot_at++;
  await timer.poll();
  assert.equal(timer.delay, 1000);
  assert.equal(frame.child, images[0]);
  assert.match(stamp.textContent, /^Checked frame · /);
  status.snapshot_at++;
  await timer.poll();
  images[1].onload(); // A newer request is pending when this slow response finishes.
  assert.equal(frame.child, images[1]);
  assert.match(stamp.textContent, /^Live preview · /);
  status.snapshot_at++;
  status.snapshot_kind = 'checked';
  await timer.poll();
  images[3].onload();
  images[2].onload();
  assert.equal(frame.child, images[3]);
  assert.equal(images[3].src, base + 'snapshot.jpg?t=' + status.snapshot_at);
  assert.match(stamp.textContent, /^Checked frame · /);
  status.snapshot_kind = 'preview';
  status.snapshot_at++;
  status.active_session.motion_state = 'waiting_for_buyer';
  await timer.poll();
  assert.equal(timer.delay, 3000);
  images[4].onload();
  assert.match(stamp.textContent, /^Live preview · /);
});

async function buyer(t, s) {
  const results = registry(origin, { card: fixtureCard, badge, tokenId: '1655' });
  const fetchImpl = async (url, init) => {
    const path = new URL(url).pathname;
    if (path === '/mcp') return Response.json(rpc(JSON.parse(init.body), results));
    if (path === '/.well-known/agent-card.json') return new Response(results.card);
    return s.fetchWorker(url, init);
  };
  return { fetchImpl, serverUrl: origin, mcpUrl: origin + '/mcp', payTo, badgeTokenAddress: badge,
    trustedFeePayer: SPONSOR, loadSigner: () => wallet, node: s.node, dataDir: await mkdtemp(join(tmpdir(), 'robot-buyer-')) };
}

test('tamper probe refuses before wallet access without reserving the rig', async t => {
  const s = setup(t);
  await s.poll();
  let loads = 0;
  const result = await runSessionClient('refuse-demo', { ...await buyer(t,s), tamperPayto: payer,
    loadSigner() { loads++; throw Error('wallet accessed'); } });
  assert.equal(result.status, 'REFUSED_BEFORE_SIGNING');
  assert.match(result.reason, /payTo/);
  assert.equal(loads, 0);
  assert.equal((await s.json(base + 'status')).booking_state, 'AVAILABLE');
  assert.equal((await s.poll()).command, null);
  assert.equal(s.controls.verify, 0);
});

test('buyer CLI signs, verifies exact finalized block item and receipt chain through A, B, close', async t => {
  const s = setup(t);
  await s.poll();
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  let full, lastCommand, commands = [];
  const options = { ...await buyer(t,s), sleep: async () => {
    const { command } = await s.poll(full ? 'active' : 'idle');
    assert.ok(command, 'expected pending command');
    assert.equal((await s.poll()).command.command_id, command.command_id);
    lastCommand = command;
    commands.push(command.type);
    full ??= s.bundles.get(command.job_id);
    const bundle = { ...full, source: 'jetson_optee_live', receipts: full.receipts.slice(0, command.move === 'A' ? 2 : 3) };
    if (command.type !== 'close') delete bundle.terminal_receipt;
    const result = { ...command, bundle, verdict: 'CONFORMANT', ta_state: 'active' };
    if (command.type === 'close') {
      assert.equal((await s.req(internal + 'result', 'POST', result, bearer)).status, 409);
      assert.equal((await s.json(base + 'status')).booking_state, 'CLOSING');
      result.ta_state = 'idle';
    }
    await s.json(internal + 'result', 'POST', result, bearer);
    await s.json(internal + 'result', 'POST', result, bearer);
  } };
  const a = await runSessionClient('rent', options);
  const journal = JSON.parse(await readFile(join(options.dataDir,'sessions',a.session_id + '.json')));
  assert.equal(journal.payment.payload.signedTransaction.payload.memo.slice(0,16), '004bd81858477845');
  assert.equal(lastCommand.fields.job_id, journal.job_id);
  assert.equal(a.evidence.receiptCount, 2);
  assert.equal(a.status, 'MOVE_VERIFIED_ANCHORED');
  assert.equal(a.verification_level, 'hardware_pinned_operator');
  t.mock.timers.tick(35001);
  const held = await s.json(base + 'status');
  assert.equal(held.booking_state,'IN_USE');
  assert.equal(held.active_session.motion_state,'waiting_for_buyer');
  assert.ok(!JSON.stringify(held).includes(journal.secret));
  assert.equal(held.rig_label,'Offline · Session still held');
  assert.equal((await s.reserve()).status, 409);
  const opts = { ...options, session: a.session_id, move: 'B', idempotencyKey: 'move-B' };
  assert.equal((await runSessionClient('move', opts)).evidence.receiptCount, 3);
  const moves = base + 'sessions/' + a.session_id + '/moves';
  const auth = { 'X-Session-Secret': journal.secret };
  for (const key of ['move-B','other-key']) {
    assert.equal((await s.json(moves, 'POST', { move: 'B', idempotency_key: key }, auth)).idempotentReplay, true);
  }
  assert.equal((await s.poll()).command, null);
  const att = parsePlatformAttestationV1(full.platform_attestation_evidence_hex);
  const anchors = { expectedDeviceId: att.device_id, expectedAttestationKeyId: att.attestation_key_id,
    expectedOpeningChallenge: att.challenge, expectedClientPubkey: full.client_pubkey,
    expectedAgreementHash: parseReceiptV2(full.receipts[0]).sensor_digest,
    expectedMeasurements: Object.fromEntries(['ta_shdr_measurement','ta_runtime_measurement','tee_runtime_measurement']
      .map(key => [key, att[key]])) };
  const closed = await runSessionClient('close', { ...opts, anchors, requireAnchors: true });
  assert.equal(closed.status, 'SESSION_VERIFIED_ANCHORED');
  assert.equal(closed.verification_level, 'buyer_anchored');
  assert.equal(closed.evidence.latestSequence, 3);
  assert.equal((await s.json(base + 'status')).controller_ready, false);
  assert.equal((await s.reserve(3, { 'X-Session-Secret': '07'.repeat(32) })).status, 503);
  assert.deepEqual(commands, ['open_and_move','move','close']);
  assert.equal((await s.json(base + 'status')).recent_sessions.length, 1);
  assert.equal((await s.poll()).next_poll_ms, 5000);
  s.corruptBlock();
  await assert.rejects(verifyFinalizedSession(journal, a.transaction, s.node));
});

test('scope, holder authorization and idle TTL apply after confirmed motion only', async t => {
  const s = setup(t);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  await s.poll();
  const q = await (await s.reserve(1)).json();
  const path = base + 'sessions/' + q.session_id + '/';
  const signed = await s.sign(q);
  assert.equal((await s.postPay(q, signed)).status, 200);
  t.mock.timers.tick(610000);
  const { command, booking_state } = await s.poll('active');
  assert.equal(booking_state, 'IN_USE');
  assert.equal(command.type, 'open_and_move');
  const full = s.bundles.get(q.job_id);
  const bundle = { ...full, receipts: full.receipts.slice(0, 2) };
  delete bundle.terminal_receipt;
  await s.json(internal + 'result', 'POST', { session_id: q.session_id, command_id: command.command_id,
    bundle, verdict: 'CONFORMANT', ta_state: 'active' }, bearer);
  const moveB = { move: 'B', idempotency_key: 'B' };
  assert.equal((await s.req(path + 'moves', 'POST', moveB, holder)).status, 403);
  assert.equal((await s.req(path + 'moves', 'POST', moveB)).status, 403);
  assert.equal((await s.req(path + 'close', 'POST')).status, 403);
  t.mock.timers.tick(610000);
  const close = await s.poll('idle');
  assert.equal(close.booking_state, 'CLOSING');
  assert.equal(close.command.type, 'close');
  assert.equal((await s.reserve()).status, 409);
});

for (const mode of ['CLI', 'browser']) test('Python relay verifies the v2 ' + mode + ' memo on both proxy endpoints', async t => {
  const s = setup(t);
  await s.poll();
  const q = await (await s.reserve()).json();
  let memo;
  if (mode === 'CLI') {
    const signed = await s.sign(q);
    assert.equal((await s.postPay(q, signed)).status, 200);
    memo = signed.payment.payload.signedTransaction.payload.memo;
  } else {
    const path = base + 'sessions/' + q.session_id;
    const prepared = await s.json(path + '/prepare', 'POST', { sender: payer }, holder);
    await s.json(path + '/submit', 'POST', { transaction: await s.approve() }, holder);
    memo = prepared.transaction.payload.memo;
  }
  const { command } = await s.poll();
  const localPython = fileURLToPath(new URL('../.venv/bin/python', import.meta.url));
  const python = spawnSync(process.env.V1_PYTHON || (existsSync(localPython) ? localPython : 'python3'), ['-B', '-c', `
import hashlib, json, sys
from unittest.mock import patch
import lab_relay as relay
import step1_proof_of_life as hw
cmd, wire, hw.HARDWARE_PROFILE = json.loads(sys.argv[1])
hw.PROFILE_HASH = hashlib.sha256(json.dumps(hw.HARDWARE_PROFILE, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
tx = cmd["transaction"]
status = dict(status="finalized", outcome="success", transactionHash=tx, sender=cmd["payer"],
              to=cmd["fields"]["pay_to"], amount="10000", sponsor={"sponsor": cmd["fields"]["fee_payer"]})
first_page = {"transactions": [{"id": i, "transactionHash": "other"} for i in range(101, 1, -1)]}
for responses in ([dict(status, memo=wire[4:])], [status, first_page, {"transactions": [{"transactionHash": tx, "details": {"type":"transferWithMemo", "memo": wire[4:]}}]}]):
    with patch.object(relay, "request_json", side_effect=responses):
        relay.verify_payment(cmd, "https://lab.test", "cell-1")
for response in [dict(status, memo=wire), dict(status, memo="00"), dict(status, memo=wire, status="committed"), dict(status, memo=wire, amount="1")]:
    with patch.object(relay, "request_json", return_value=response):
        try:
            relay.verify_payment(cmd, "https://lab.test", "cell-1")
        except ValueError:
            continue
        raise AssertionError("invalid transfer accepted")
for key in ("opening_challenge", "opening_attestation_hash", "hardware_profile_sha256", "v"):
    changed = dict(cmd, fields=dict(cmd["fields"], **{key: 1 if key == "v" else "00" * 32}))
    with patch.object(relay, "request_json", return_value=dict(status, memo=wire[4:])) as proxy:
        try:
            relay.verify_payment(changed, "https://lab.test", "cell-1")
        except ValueError:
            proxy.assert_not_called()
            continue
        raise AssertionError("invalid hardware commitment accepted")
`, JSON.stringify([command, memo, pin])], { cwd: fileURLToPath(new URL('../py/', import.meta.url)), timeout: 10000,
    env: { ...process.env, PAY_TO: payTo, FEE_PAYER: SPONSOR, PRICE_MICRO_CCD: '10000' }, encoding: 'utf8' });
  assert.equal(python.status, 0, python.stderr);
});

test('existing Worker report quote, SQLite purchase and authenticated recovery', async t => {
  const s = setup(t);
  Object.assign(s.env, { RENTAL_INTAKE: 'paused', RENTAL_FEE_PAYER: owner, RENTAL_SPONSOR_TOKEN: 'private-test',
    RENTAL_SPONSOR: { fetch() { throw Error('Report contacted rental sponsor'); } } });
  const [report] = await s.json('/v1/reports');
  assert.ok((await s.json('/health')).reportCount);
  const path = '/v1/reports/' + report.lease_id;
  const quote = await s.req(path);
  assert.equal(quote.status, 402);
  const { resource, accepts: [terms] } = await quote.json();
  const id = recoveryId(secret);
  const fields = purchaseTerms(origin, report.lease_id, report.latest_receipt_hash, terms, id);
  const signed = await signPurchase(wallet, SequenceNumber.create(1), fields, terms, resource);
  const auth = { 'payment-signature': encode(signed.payment),
    'x-purchase-commitment': encode(signed.commitment), 'x-purchase-session': secret };
  s.controls.proxy = { memo: '00' };
  assert.equal((await s.req(path, 'GET', undefined, auth)).status, 502);
  assert.equal((await s.req(path, 'GET', undefined, auth)).status, 409);
  const recovery = { 'x-purchase-id': id, 'x-purchase-session': secret };
  assert.equal((await s.req(path, 'GET', undefined, recovery)).status, 409);
  delete s.controls.proxy;
  const res = await s.req(path, 'GET', undefined, recovery);
  assert.equal(res.status, 200);
  const replay = await s.json(path, 'GET', undefined, { 'x-purchase-id': id, 'x-purchase-session': secret });
  assert.equal(replay.idempotentReplay, true);
  assert.deepEqual(replay.bundle, (await res.json()).bundle);
});

for (const outcome of ['settled', 'unused nonce', 'other transaction']) {
  test('lost settlement response reconciles independently via ' + outcome, async t => {
    const s = setup(t);
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    await s.poll();
    const q = await (await s.reserve()).json(), signed = await s.sign(q);
    s.controls.timeout = true;
    assert.equal((await s.postPay(q, signed)).status, 202);
    const hold = s.env.ROBOT_BOOKING.getByName().transition('settling');
    assert.deepEqual(hold.commitment, signed.commitment);
    assert.equal(hold.tx_nonce, '1');
    assert.equal(hold.tx_expiry, Number(signed.payment.payload.signedTransaction.header.expiry));
    assert.equal(hold.expected_memo, signed.payment.payload.signedTransaction.payload.memo);
    const status = () => s.json(base + 'status');
    t.mock.timers.tick(120001);
    assert.equal((await status()).active_session.payment_state, 'settling');
    t.mock.timers.tick(31000);
    s.controls.nonce = { allFinal: false, nonce: 2 };
    s.controls.history = () => [];
    assert.equal((await status()).booking_state, 'RESERVED');
    s.controls.nonce = { allFinal: true, nonce: 2 };
    assert.equal((await status()).booking_state, 'RESERVED', 'history index has not caught up');
    const entry = s.controls.historyEntry;
    if (outcome === 'settled') {
      const page = Array.from({ length: 100 }, (_, i) => ({ id: 101-i, details: {}, origin: { type: 'account' } }));
      s.controls.history = url => url.searchParams.get('from') === '2' ? [entry] : page;
      const poll = await s.poll();
      assert.equal(poll.booking_state, 'IN_USE');
      assert.equal(poll.command.transaction, entry.transactionHash);
      assert.equal((await s.poll()).command.command_id, poll.command.command_id);
    } else {
      if (outcome === 'unused nonce') s.controls.nonce.nonce = 1;
      else s.controls.history = () => [{ ...entry, details: { type: 'transferWithMemo', memo: '00' } }];
      await s.poll();
      const res = await s.reserve(3, { 'X-Session-Secret': '03'.repeat(32) });
      assert.equal(res.status, 402);
      const detail = await s.json(base + 'sessions/' + q.session_id);
      assert.equal(detail.booking_state, 'AVAILABLE');
      assert.equal(detail.payment_state, 'unused');
    }
    assert.equal(s.controls.settle, 1);
  });
}

test('manual redirects fail before payment and history response bodies are read', async t => {
  const s = setup(t);
  await s.poll();
  const q = await (await s.reserve()).json(), signed = await s.sign(q);
  s.controls.redirect = '/verify';
  assert.equal((await s.postPay(q, signed)).status, 502);
  assert.equal(s.controls.settle, 0);
  s.controls.redirect = '/settle';
  assert.equal((await s.postPay(q, signed)).status, 202);
  const { verifyFinalizedViaWalletProxy } = await import('../worker/src/worker-payment.mjs');
  const memo = signed.payment.payload.signedTransaction.payload.memo;
  const hash = 'ab'.repeat(32);
  const expected = { payer, payTo, feePayer: SPONSOR, amount: '10000', memo };
  const finalized = { transactionHash: hash, sender: payer, to: payTo, sponsor: { sponsor: SPONSOR },
    status: 'finalized', outcome: 'success', amount: '10000' };
  for (const redirectPath of ['/v0/submissionStatus/', '/v1/accTransactions/']) {
    await assert.rejects(verifyFinalizedViaWalletProxy(origin, hash, expected, async (url, init) => {
      assert.equal(init.redirect, 'manual');
      if (new URL(url).pathname.startsWith(redirectPath)) return { status: 307, get body() { assert.fail('read redirect'); } };
      return Response.json(finalized);
    }), /Unexpected wallet proxy redirect/);
  }
  for (const value of [memo, '00']) assert.equal(await verifyFinalizedViaWalletProxy(origin, hash, expected,
    () => Response.json({ ...finalized, memo: value })), false);
  assert.equal(await verifyFinalizedViaWalletProxy(origin, hash, { ...expected, memo: undefined },
    () => assert.fail('missing expected memo')), false);
});

test('stale rig blocks claim and repeated expired holds enter cooldown', async t => {
  const s = setup(t);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  await s.poll();
  const q = await (await s.reserve()).json(), signed = await s.sign(q);
  t.mock.timers.tick(35001);
  assert.equal((await s.postPay(q, signed)).status, 503);
  await s.poll('active');
  assert.equal((await s.postPay(q, signed)).status, 503);
  assert.equal(s.controls.settle, 0);
  t.mock.timers.tick(120001);
  await s.poll();
  assert.equal((await s.reserve(3, { 'X-Session-Secret': '02'.repeat(32) })).status, 402);
  t.mock.timers.tick(120001);
  await s.poll();
  const next = () => s.reserve(3, { 'X-Session-Secret': '03'.repeat(32) });
  assert.equal((await next()).status, 429);
  t.mock.timers.tick(300001);
  await s.poll();
  assert.equal((await next()).status, 402);
  s.env.PRICE_MICRO_CCD = '12345';
  assert.match(await (await s.req('/')).text(), /0\.012345 test CCD/);
});

test('buyer journals conclusive unused authorization and requires configured anchors before paying', async t => {
  const s = setup(t);
  await s.poll();
  const options = await buyer(t, s);
  await assert.rejects(runSessionClient('rent', { ...options, requireAnchors: true }), /anchors required/);
  assert.equal(s.controls.verify, 0);
  s.controls.timeout = true;
  s.node.getBlockInfo = () => ({ blockSlotTime: new Date(Date.now() + 600000) });
  s.node.getAccountInfo = () => ({ accountNonce: SequenceNumber.create(1) });
  const res = await runSessionClient('rent', options);
  assert.equal(res.status, 'PAYMENT_UNUSED');
  const journal = JSON.parse(await readFile(join(options.dataDir,'sessions',res.session_id + '.json')));
  assert.equal(journal.payment_state, 'unused');
  assert.deepEqual(await runSessionClient('rent', { ...options, session: res.session_id }), res);
  assert.equal(s.controls.settle, 1);
});

for (const browser of [false, true]) test('workerd session checkout with ' + (browser ? 'sponsor-first wallet' : 'CLI'), async t => {
  const s = setup(t);
  await s.poll();
  const quote = await (await s.reserve()).json(), signed = await s.sign(quote);
  const dir = await mkdtemp(join(tmpdir(), 'step2-workerd-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(join(dir, 'browser'));
  const manifest = JSON.parse(await readFile(new URL('../worker/upload-manifest.json', import.meta.url)));
  assert.equal(manifest.main_module, 'index.mjs');
  const names = manifest.modules.map(m => m.name);
  for (const entry of manifest.modules) {
    const src = new URL('../worker/' + manifest.source_root + '/' + entry.name, import.meta.url);
    const bytes = await readFile(src);
    assert.equal(bytes.length, entry.bytes);
    assert.equal(sha256(bytes).toString('hex'), entry.sha256);
    await copyFile(src, join(dir, entry.name));
  }
  await writeFile(join(dir, 'assets.mjs'), fixtureAssets + 'export const AGENT_GUIDE_TEMPLATE="", INITIAL_REPORTS=' +
    JSON.stringify([{ meta: { lease_id: quote.job_id, latest_receipt_hash: 'de'.repeat(32) } }]) + ';');
  await copyFile(new URL('./workerd-payment.mjs', import.meta.url), join(dir, 'entry.mjs'));
  const fields = s.env.ROBOT_BOOKING.getByName().transition('detail', quote).fields;
  const resource = origin + base + 'sessions/' + quote.session_id + '/quote/' + sha256(JSON.stringify(fields)).toString('hex');
  const prepared = await fizzlPrepare({ paymentRequirements: quote.accepts[0], sender: payer, resource });
  const bundle = s.bundles.get(quote.job_id);
  await writeFile(join(dir, 'fixture.json'), JSON.stringify({ browser, quote, signed, fields, secret, prepared, bundle,
    hold_mac: holdMac(fields) }));
  const { compatibility_date, vpc_services, observability } = JSON.parse(await readFile(new URL('../worker/wrangler.jsonc', import.meta.url)));
  assert.equal(vpc_services.find(binding => binding.binding === 'RENTAL_SPONSOR').service_id, '01a241bc-4d55-7e42-9573-9d349e06cd5a');
  assert.equal(observability.logs.invocation_logs, false);
  assert.equal(observability.traces.enabled, false);
  const modules = ['entry.mjs', ...names].map(name => `(name="${name}", esModule=embed "${name}")`);
  await writeFile(join(dir, 'config.capnp'), `using W = import "/workerd/workerd.capnp";
    const config :W.Config = (services=[(name="lab",worker=(
      compatibilityDate="${compatibility_date}", globalOutbound="lab",
      modules=[${modules.join(',')},(name="fixture",json=embed "fixture.json")],
      durableObjectNamespaces=[(className="RobotBookingDO",uniqueKey="booking",enableSql=true)],
      durableObjectStorage=(localDisk="data"), bindings=[(name="RENTAL_SPONSOR", service="lab"),(name="ROBOT_BOOKING", durableObjectNamespace=(className="RobotBookingDO"))])),
      (name="data",disk=(path=".",writable=true))]);`);
  const bin = fileURLToPath(new URL('../node_modules/.bin/workerd', import.meta.url));
  const run = spawnSync(bin, ['test', 'config.capnp'], { cwd: dir, encoding: 'utf8', timeout: 20000 });
  assert.equal(run.status, 0, run.stderr + run.stdout);
});

test('relay recovery, pending dispatch, evidence binding and bounded SSH reads', () => {
  const localPython = fileURLToPath(new URL('../.venv/bin/python', import.meta.url));
  const python = process.env.V1_PYTHON || (existsSync(localPython) ? localPython : 'python3');
  const run = spawnSync(python, ['-B', fileURLToPath(new URL('./relay_recovery.py', import.meta.url))],
    { encoding: 'utf8', timeout: 15000 });
  assert.equal(run.status, 0, run.stderr || String(run.error));
});

async function browserHold(t) {
  const s = setup(t);
  await s.poll();
  const quote = await (await s.reserve()).json();
  const path = base + 'sessions/' + quote.session_id;
  const post = (action, body = {}, headers = holder) => s.req(path + '/' + action, 'POST', body, headers);
  const prepare = (sender = payer) => post('prepare', { sender });
  return { ...s, quote, path, post, prepare };
}

for (const recover of [false, true]) test('sponsor-first session, SDK parity, moves and close ' +
  (recover ? 'after refresh without a hash' : 'with a submitted hash'), async t => {
  const s = await browserHold(t);
  const res = await s.prepare();
  assert.equal(res.status, 200);
  const prepared = await res.json();
  const tx = prepared.transaction;
  const adapted = toSignableSponsorTx(tx);
  assert.ok(Transaction.isSignable(adapted));
  assert.deepEqual(Transaction.toJSON(adapted), Transaction.toJSON(Transaction.signableFromJSON(tx)));
  assert.equal(Transaction.toJSONString(adapted), Transaction.toJSONString(Transaction.signableFromJSON(tx)));
  assert.deepEqual(Buffer.from(adapted.payload.memo.data), Buffer.from(tx.payload.memo.slice(4), 'hex'));
  assert.equal(prepared.expected_memo, tx.payload.memo);
  assert.match(tx.payload.memo, /^004cd81858487846[0-9a-f]{140}$/);
  assert.deepEqual(await (await s.prepare()).json(), prepared);
  assert.equal(s.controls.prepares, 1);
  assert.equal((await s.prepare(payTo)).status, 409);
  const terms_hash = sha256(JSON.stringify(prepared.fields)).toString('hex');
  assert.equal(prepared.quote_resource, origin + s.path + '/quote/' + terms_hash);
  const { session_id, job_id, scope_mask, hold_expires_at, fields, accepts } = prepared;
  assert.deepEqual(await s.json(s.path + '/quote/' + terms_hash), { v: 2, session_id, job_id, scope_mask, hold_expires_at, fields, accepts, terms_hash, attestation_state: 'verified',
    opening_challenge: fields.opening_challenge, opening_attestation_hex: s.quote.opening_attestation_hex,
    opening_attestation_hash: fields.opening_attestation_hash, hardware_profile_sha256: pinHash });
  assert.equal((await s.req(s.path + '/quote/' + 'ff'.repeat(32))).status, 404);
  const publicData = await s.json(s.path);
  for (const key of ['prepare_ticket', 'prepare_resource', 'prepare_receipt', 'prepared_transaction', 'expected_memo'])
    assert.equal(key in publicData, false);
  assert.equal((await s.post('submit', { transaction: 'wrong' })).status, 400);
  assert.equal((await s.post('submit')).status, 202);
  const transaction = await s.approve();
  s.controls.proxy = { memo: '00' };
  const submission = recover ? {} : { transaction };
  assert.equal((await s.post('submit', submission)).status, 202);
  delete s.controls.proxy;
  const settled = await (await s.post('submit', submission)).json();
  assert.equal(settled.booking_state, 'IN_USE');
  assert.equal(settled.transaction, transaction);
  assert.equal((await s.prepare()).status, 409);
  assert.deepEqual(await (await s.post('submit')).json(), settled);
  const full = s.bundles.get(job_id);
  for (const type of ['open_and_move', 'move', 'close']) {
    if (type === 'move') assert.equal((await s.post('moves', { move: 'B', idempotency_key: 'run-b' })).status, 200);
    if (type === 'close') assert.equal((await s.post('close')).status, 200);
    const { command } = await s.poll();
    assert.equal(command.type, type);
    if (type === 'open_and_move') {
      assert.equal(command.payment_mode, 'sponsor_first');
      assert.equal(command.prepare_ticket, prepared.ticket);
      assert.equal((await s.poll()).command.command_id, command.command_id);
    }
    const bundle = { ...full, receipts: full.receipts.slice(0, command.move === 'A' ? 2 : 3) };
    if (type !== 'close') delete bundle.terminal_receipt;
    await s.json(internal + 'result', 'POST', { ...command, bundle, verdict: 'CONFORMANT', ta_state: type === 'close' ? 'idle' : 'active' }, bearer);
  }
  const end = await s.json(s.path);
  assert.equal(end.booking_state, 'AVAILABLE');
  assert.deepEqual(end.moves.map(m => m.move), ['A', 'B']);
  assert.equal(s.controls.prepares, 1);
  assert.equal(s.controls.settle, 0);
});

test('prepare refuses tampering before claim, checks admission and authenticates both actions', async t => {
  const s = await browserHold(t);
  for (const action of ['prepare', 'submit']) assert.equal((await s.post(action, {}, {})).status, 403);
  assert.equal((await s.post('submit')).status, 409);
  assert.equal((await s.prepare('invalid')).status, 400);
  await s.poll('active');
  assert.equal((await s.prepare()).status, 503);
  assert.equal(s.controls.prepares, 0);
  await s.poll();
  for (const tamper of [
    p => { p.transaction.payload.toAddress = payer; }, p => { p.transaction.payload.memo = '00'; },
    p => { p.transaction.payload.amount = '1'; }, p => { p.transaction.header.sponsor.account = payer; },
    p => { p.transaction.header.sender = payTo; }, p => { delete p.transaction.signatures.sponsor; },
    p => { p.transaction.signatures.sponsor = { 0: { 0: 'bad' } }; },
    p => { p.transaction.signatures.sender = p.transaction.signatures.sponsor; },
    p => { p.transaction.header.nonce = 0; }, p => { p.transaction.header.nonce = '9007199254740992'; },
    p => { p.transaction.header.expiry = p.expiry = 1; }, p => { p.transaction.header.expiry = p.expiry += 16; },
    p => { p.ticket = 'short'; }, p => { p.receipt.resource = 'another session'; }, p => { p.memo = 'wrong'; },
  ]) {
    s.controls.tamper = tamper;
    assert.equal((await s.prepare()).status, 502);
    assert.equal((await s.json(s.path)).payment_state, 'unpaid');
  }
  s.controls.tamper = null;
  const alias = AccountAddress.toBase58(AccountAddress.getAlias(AccountAddress.fromBase58(payTo), 1));
  assert.equal((await s.prepare(alias)).status, 402);
  assert.equal((await s.prepare()).status, 200);
});

for (const late of [false, true]) test('cancelled browser approval ' + (late ? 'later finalizes' : 'proves unused'), async t => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const s = await browserHold(t);
  const prepared = await (await s.prepare()).json();
  s.controls.history = () => [];
  s.controls.nonce = { allFinal: true, nonce: 1 };
  t.mock.timers.tick(120001);
  assert.equal((await s.prepare()).status, 409);
  if (late) await s.approve();
  t.mock.timers.tick(6000);
  if (late) {
    assert.equal((await s.poll()).command.type, 'open_and_move');
    assert.equal((await s.json(s.path)).booking_state, 'IN_USE');
  } else {
    assert.equal((await s.prepare()).status, 409);
    assert.equal((await s.post('submit')).status, 202);
    t.mock.timers.tick(30001);
    s.controls.nonce.allFinal = false;
    assert.equal((await s.post('submit')).status, 202);
    s.controls.nonce.allFinal = true;
    const unused = { session_id: s.quote.session_id, payment_state: 'unused' };
    assert.deepEqual(await (await s.post('submit')).json(), unused);
    assert.equal((await s.prepare()).status, 409);
    assert.equal((await s.json(base + 'status')).booking_state, 'AVAILABLE');
  }
  assert.equal(s.controls.prepares, 1);
});

function browserPage(t, s) {
  const key = 'cell1_browser_sessions_v1', storage = new Map(), elements = new Map(), calls = [];
  const registryData = { badge_valid: true, issues: [], token_id: 1655, network: 'testnet', token_address: badge,
    card_sha256: fixtureHash, on_chain: { metadata_hash_hex: fixtureHash,
    status: 'Active', owner_account: owner, agent_wallet: payTo, agent_uri: origin + '/.well-known/agent-card.json' } };
  const controls = { chain: NETWORK.slice(4), registryData, calls };
  const listeners = new Map();
  const globals = { Option: class { constructor(text, value) { Object.assign(this, { text, value }); } },
    window: { concordium: { on: (event, handler) => listeners.set(event, handler),
    requestAccounts: async () => [payer], getSelectedChain: async () => controls.chain,
    sendSponsoredTransaction: (...args) => controls.send(...args) } }, location: new URL(origin),
    localStorage: { getItem: key => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value),
      removeItem: key => storage.delete(key) },
    setInterval(fn, ms) { assert.equal(ms, 3000); controls.tick = fn; },
    async fetch(path, options) {
      calls.push({ path, ...options });
      controls.beforeFetch?.(path);
      if (path === 'https://agent-registry-mcp.concordium.com/v1/check-badge/' + badge) return Response.json(registryData);
      if (path === '/.well-known/agent-card.json') return new Response(fixtureCard);
      const res = await s.fetchWorker(origin + path, options);
      controls.afterFetch?.(path);
      if (controls.quoteChange && path.includes('/quote/')) return Response.json({ ...await res.json(), ...controls.quoteChange });
      if (controls.tamper && path.endsWith('/prepare')) {
        const data = await res.json();
        controls.tamper(data);
        return Response.json(data);
      }
      return res;
    },
  };
  for (const [name, value] of Object.entries(globals)) {
    const original = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { configurable: true, value });
    t.after(() => original ? Object.defineProperty(globalThis, name, original) : delete globalThis[name]);
  }
  const el = id => {
    if (!elements.has(id)) elements.set(id, { value: id === 'rent-scope' ? '3' : '',
      replaceChildren(...children) { this.children = children; } });
    return elements.get(id);
  };
  const panel = { rigAvailable: true, dataset: { badge, price: '10000', payTo, feePayer: SPONSOR },
    querySelector: selector => el(selector.slice(1)), addEventListener() {} };
  const records = () => JSON.parse(storage.get(key) ?? '{}');
  return { controls, el, panel, records, emit: (event, value) => listeners.get(event)(value),
    saved: () => Object.values(records())[0] ?? null,
    load: () => { elements.clear(); return browserCheckout(panel); }, click: id => el(id).onclick() };
}

test('provider and sponsor cannot reserve, then a buyer added to the allowlist can pay', async t => {
  const s = setup(t);
  await s.poll();
  const page = browserPage(t, s);
  const { el, click } = page;
  let granted = [payTo];
  window.concordium.requestAccounts = () => granted;
  window.concordium.getMostRecentlySelectedAccount = () => granted[0];
  await page.load();
  const alias = address => AccountAddress.toBase58(AccountAddress.getAlias(AccountAddress.fromBase58(address), 7));
  for (const forbidden of [payTo, SPONSOR, alias(payTo), alias(SPONSOR)]) {
    granted = [forbidden];
    await click('wallet-connect');
    assert.equal(el('wallet-account').textContent, forbidden);
    assert.equal(el('wallet-account-help').hidden, false);
    assert.equal(el('wallet-account-picker').hidden, true);
    assert.equal(el('wallet-connect').textContent, 'Check selected account');
    assert.equal(el('browser-rent').disabled, true);
    await click('browser-rent');
    assert.equal(page.controls.calls.length, 0);
    assert.equal(page.saved(), null);
  }
  granted = [payTo, SPONSOR, owner, payer];
  await click('wallet-connect');
  const select = el('wallet-account-select');
  assert.equal(el('wallet-account-picker').hidden, false);
  assert.deepEqual(select.children.map(option => option.value), granted);
  assert.equal(select.value, owner);
  assert.equal(el('wallet-account-help').hidden, true);
  assert.equal(el('browser-rent').disabled, false);
  const choose = address => { select.value = address; select.onchange({ target: select }); };
  choose(payTo);
  await click('browser-rent');
  assert.equal(page.controls.calls.length, 0);
  choose(payer);
  page.controls.send = sender => {
    assert.equal(sender, payer);
    return s.approve();
  };
  await click('browser-rent');
  assert.equal(page.saved().payer, payer);
  assert.match(page.saved().tx_hash, /^[0-9a-f]{64}$/);
});

test('wallet events refresh the prioritized account without prompting and remove revoked payers', async t => {
  const page = browserPage(t, setup(t));
  const { el, emit } = page;
  let recent = payTo, prompts = 0;
  window.concordium.requestAccounts = () => { prompts++; return [payTo]; };
  window.concordium.getMostRecentlySelectedAccount = () => recent;
  await page.load();
  await page.click('wallet-connect');
  const select = el('wallet-account-select');
  for (const payload of [undefined, payer]) {
    recent = payer;
    await emit('accountChanged', payload);
    assert.equal(select.value, payer);
    assert.equal(el('browser-rent').disabled, false);
    recent = payTo;
    await emit('accountChanged', payTo);
    assert.equal(select.value, payTo);
    assert.equal(el('browser-rent').disabled, true);
  }
  // The selected account can already have changed again by the time a notification is delivered.
  await emit('accountChanged', payer);
  assert.equal(select.value, payTo);
  recent = [payTo, payer];
  await emit('accountChanged');
  assert.equal(select.value, payer);
  recent = payer;
  await emit('accountDisconnected', payTo);
  assert.equal(el('wallet-account-picker').hidden, true);
  assert.equal(el('wallet-account').textContent, payer);
  assert.equal(el('browser-rent').disabled, false);
  recent = undefined;
  await emit('accountDisconnected');
  assert.equal(el('wallet-account').textContent, '');
  assert.equal(el('browser-rent').disabled, true);
  assert.equal(prompts, 1);
  assert.deepEqual(page.controls.calls, []);
});

test('an empty wallet allowlist and a cancelled connection leave checkout disabled', async t => {
  const page = browserPage(t, setup(t));
  const wallet = window.concordium;
  let legacyCalls = 0;
  wallet.connect = () => { legacyCalls++; return payTo; };
  wallet.requestAccounts = () => [];
  wallet.getMostRecentlySelectedAccount = () => undefined;
  await page.load();
  await page.click('wallet-connect');
  assert.equal(page.el('wallet-account-help').hidden, false);
  assert.equal(page.el('browser-rent').disabled, true);
  wallet.requestAccounts = () => { throw Error('Connection rejected'); };
  await page.click('wallet-connect');
  assert.equal(page.el('checkout-message').textContent, 'Connection rejected');
  assert.equal(page.el('browser-rent').disabled, true);
  assert.equal(legacyCalls, 0);
  assert.deepEqual(page.controls.calls, []);
});

test('legacy connect rechecks the account and a delayed change cannot undo a chain change', async t => {
  const page = browserPage(t, setup(t));
  const wallet = window.concordium;
  let result = payTo;
  delete wallet.requestAccounts;
  wallet.connect = () => result;
  await page.load();
  await page.click('wallet-connect');
  assert.equal(page.el('browser-rent').disabled, true);
  result = payer;
  await page.click('wallet-connect');
  assert.equal(page.el('wallet-account').textContent, payer);
  assert.equal(page.el('browser-rent').disabled, false);
  result = [payTo, payer];
  await page.click('wallet-connect');
  assert.equal(page.el('wallet-account-select').value, payer);
  const pending = Promise.withResolvers();
  wallet.getMostRecentlySelectedAccount = () => pending.promise;
  const changed = page.emit('accountChanged', payer);
  assert.equal(page.el('browser-rent').disabled, true);
  await page.emit('chainChanged');
  pending.resolve(payer);
  await changed;
  assert.equal(page.el('browser-rent').disabled, true);
  assert.deepEqual(page.controls.calls, []);
});

test('dashboard connects without reserving, retries cancellation and restores the session after wallet submission', async t => {
  const s = setup(t);
  await s.poll();
  const page = browserPage(t, s);
  const { controls, el, click, saved } = page;
  await page.load();
  assert.equal(el('browser-rent').disabled, true);
  controls.chain = 'mainnet';
  await click('wallet-connect');
  assert.equal(el('browser-rent').disabled, true);
  controls.chain = NETWORK.slice(4);
  await click('wallet-connect');
  assert.equal(el('wallet-account').textContent, payer);
  assert.equal(el('browser-rent').disabled, false);
  assert.equal(controls.calls.length, 0);

  const { registryData } = controls;
  for (const [obj, key, value] of [[registryData, 'issues', ['invalid']], [registryData, 'badge_valid', false],
    [registryData.on_chain, 'status', 'Inactive'], [registryData.on_chain, 'agent_wallet', payer],
    [registryData.on_chain, 'agent_uri', 'https://other.test']]) {
    const original = obj[key];
    obj[key] = value;
    await click('browser-rent');
    obj[key] = original;
  }
  assert.ok(controls.calls.every(c => c.path.includes('check-badge')));
  let firstTx, approvals = 0;
  controls.send = async (account, tx) => {
    approvals++;
    assert.equal(account, payer);
    assert.equal(saved().tx_hash, null);
    assert.equal(recoveryId(saved().secret), saved().session_id);
    if (!firstTx) {
      firstTx = Transaction.toJSONString(tx);
      throw Error('User rejected signature');
    }
    assert.equal(Transaction.toJSONString(tx), firstTx);
    await s.approve();
    throw Error('Connection lost'); // Wallet broadcast succeeded, but no hash reached the page.
  };
  await click('browser-rent');
  assert.match(el('checkout-message').textContent, /Wallet did not confirm submission .*Checking on-chain status automatically/);
  assert.equal(el('retry-wallet').hidden, false);
  assert.equal(el('browser-rent').disabled, true);
  await click('retry-wallet');
  assert.equal(approvals, 2);
  assert.equal(s.controls.prepares, 1);

  await page.load();
  assert.ok(controls.calls.at(-1).path.endsWith('/submit'));
  assert.equal(controls.calls.at(-1).body, '{}');
  assert.equal(el('end-session').disabled, false);
  assert.equal(el('run-b').disabled, true);
  const { command } = await s.poll();
  const full = s.bundles.get(command.job_id);
  const finish = async (cmd, length, close = false) => {
    const bundle = { ...full, receipts: full.receipts.slice(0, length) };
    if (!close) delete bundle.terminal_receipt;
    await s.json(internal + 'result', 'POST', { ...cmd, bundle, verdict: 'CONFORMANT', ta_state: close ? 'idle' : 'active' }, bearer);
  };
  await finish(command, 2);
  await controls.tick();
  assert.equal(el('run-b').disabled, false);
  await click('run-b');
  assert.equal(el('run-b').disabled, true);
  await finish((await s.poll()).command, 3);
  await controls.tick();
  assert.equal(el('run-b').disabled, true);
  await click('end-session');
  assert.match(el('checkout-message').textContent, /Ending session/);
  await finish((await s.poll()).command, 3, true);
  await controls.tick();
  assert.equal(saved(), null);
});

test('dashboard validates a prepared transfer before marking it prepared or opening the wallet', async t => {
  const s = setup(t);
  await s.poll();
  const page = browserPage(t, s);
  await page.load();
  await page.click('wallet-connect');
  page.controls.tamper = data => { data.transaction.payload.toAddress = payer; };
  let approvals = 0;
  page.controls.send = () => { approvals++; };
  await page.click('browser-rent');
  assert.equal(s.controls.prepares, 1);
  assert.equal(approvals, 0);
  assert.equal(page.saved().prepared, false);
  assert.equal(page.saved().reserved, true);
  assert.match(page.el('checkout-message').textContent, /does not match the quote/);
});

test('dashboard persists the returned wallet hash and submits it on reload', async t => {
  const s = setup(t);
  await s.poll();
  const page = browserPage(t, s);
  await page.load();
  await page.click('wallet-connect');
  page.el('rent-scope').value = '1';
  page.controls.send = () => s.approve();
  await page.click('browser-rent');
  const saved = page.saved();
  assert.match(saved.tx_hash, /^[0-9a-f]{64}$/);
  assert.equal(saved.scope_mask, 1);
  page.controls.calls.length = 0;
  page.controls.send = () => assert.fail('A submitted transfer must never reopen the wallet');
  await page.load();
  assert.ok(page.controls.calls.some(call => call.path.includes('/check-badge/')));
  assert.ok(page.controls.calls.some(call => call.path === '/.well-known/agent-card.json'));
  assert.ok(page.controls.calls.some(call => call.path.includes('/quote/')));
  assert.ok(!page.controls.calls.some(call => call.path.endsWith('/prepare')));
  assert.deepEqual(JSON.parse(page.controls.calls.at(-1).body), { transaction: saved.tx_hash });
  assert.equal(page.el('end-session').disabled, false);
  assert.equal(page.el('run-b').disabled, true);
});

test('wallet capabilities and case-insensitive testnet selection are checked before reserving', async t => {
  const s = setup(t);
  await s.poll();
  const page = browserPage(t, s);
  await page.load();
  const wallet = window.concordium;
  const getChain = wallet.getSelectedChain;
  delete wallet.getSelectedChain;
  await page.click('wallet-connect');
  assert.equal(page.el('checkout-message').textContent, 'Upgrade Concordium Wallet for Web to v2.8+ to verify Concordium testnet.');
  wallet.getSelectedChain = getChain;
  page.controls.chain = NETWORK.slice(4).toUpperCase();
  await page.click('wallet-connect');
  assert.equal(page.el('wallet-account').textContent, payer);
  delete wallet.sendSponsoredTransaction;
  await page.click('browser-rent');
  assert.equal(page.el('checkout-message').textContent, 'Upgrade Concordium Wallet for Web to v2.8+ for sponsored transactions.');
  assert.equal(page.controls.calls.length, 0);
  assert.equal(page.saved(), null);
});

for (const interrupt of ['reservation response', 'prepare request', 'expired hold']) {
  test('reload recovers a checkout interrupted at ' + interrupt, async t => {
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    const s = setup(t);
    await s.poll();
    const page = browserPage(t, s);
    await page.load();
    await page.click('wallet-connect');
    let beforeReserve;
    page.controls.beforeFetch = path => {
      if (path === base + 'sessions') beforeReserve = page.saved();
      if (path.endsWith('/prepare')) throw Error('Page closed');
    };
    page.controls.afterFetch = path => {
      if (interrupt === 'reservation response' && path === base + 'sessions') throw Error('Response lost');
    };
    await page.click('browser-rent');
    const { session_id, secret } = page.saved();
    assert.deepEqual(beforeReserve, { session_id, secret, payer, opening_challenge: page.saved().opening_challenge, card_sha256: fixtureHash, scope_mask: 3, reserved: false,
      prepared: false, tx_hash: null, expiry: null, created_at: Date.now() });
    assert.equal(recoveryId(secret), session_id);
    assert.equal(page.saved().reserved, interrupt !== 'reservation response');
    delete page.controls.beforeFetch;
    delete page.controls.afterFetch;
    if (interrupt === 'expired hold') t.mock.timers.tick(120001);
    await page.load();
    assert.equal(page.controls.calls.at(-1).path, base + 'sessions/' + session_id);
    if (interrupt === 'expired hold') {
      assert.deepEqual(page.records(), {});
      assert.equal(page.el('retry-wallet').hidden, true);
      return;
    }
    assert.equal(page.el('retry-wallet').textContent, 'Continue checkout');
    assert.equal(page.el('retry-wallet').hidden, false);
    page.controls.send = () => s.approve();
    await page.click('retry-wallet');
    assert.match(page.saved().tx_hash, /^[0-9a-f]{64}$/);
    assert.equal(page.saved().prepared, true);
    assert.equal(page.controls.calls.filter(call => call.path === base + 'sessions').length, interrupt === 'reservation response' ? 2 : 1);
  });
}

test('prepare checks rig health again at claim and issues one ticket across overlapping requests', async t => {
  const s = await browserHold(t);
  const entered = Promise.withResolvers(), release = Promise.withResolvers();
  s.controls.onPreparing = () => { entered.resolve(); return release.promise; };
  const pending = s.prepare();
  await entered.promise;
  s.restartBooking();
  for (const key of ['preparing_token', 'preparing_until', 'preparing_sender'])
    assert.equal(key in await s.json(s.path), false);
  assert.equal((await s.prepare()).status, 409);
  assert.equal(s.controls.prepares, 1);
  await s.poll('active');
  release.resolve();
  assert.equal((await pending).status, 503);
  assert.equal((await s.json(s.path)).payment_state, 'unpaid');
  await s.poll();
  const prepared = await (await s.prepare()).json();
  assert.deepEqual(await (await s.prepare()).json(), prepared);
  assert.equal(s.controls.prepares, 2);
});

test('a stale prepare can neither claim nor release a replacement SQLite lease', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const s = await browserHold(t);
  const entered = Promise.withResolvers(), release = Promise.withResolvers();
  s.controls.onPreparing = () => { entered.resolve(); return release.promise; };
  const oldRequest = s.prepare();
  await entered.promise;
  t.mock.timers.tick(35001);
  await s.poll();
  const book = s.env.ROBOT_BOOKING.getByName();
  const lease = book.transition('prepare_check', { session_id: s.quote.session_id, sender: payer });
  assert.equal(lease.preparing_until, Date.now() + 35000);
  assert.equal(lease.preparing_sender, payer);
  release.resolve();
  assert.equal((await oldRequest).status, 409);
  assert.equal((await s.prepare()).status, 409);
  assert.equal((await s.json(s.path)).payment_state, 'unpaid');
  book.transition('prepare_release', lease);
  assert.equal((await s.prepare()).status, 200);
});

test('facilitator throttling and multi-signature preparation release the lease before claim', async t => {
  const s = await browserHold(t);
  s.controls.rateLimited = true;
  const limited = await s.prepare();
  assert.equal(limited.status, 429);
  assert.match((await limited.json()).error, /rate limit/);
  s.controls.rateLimited = false;
  s.controls.tamper = data => { data.transaction.header.numSignatures = 2; };
  const multisig = await s.prepare();
  assert.equal(multisig.status, 502);
  assert.equal((await multisig.json()).error, 'Browser wallet sponsored checkout currently supports single-signature accounts only.');
  assert.equal((await s.json(s.path)).payment_state, 'unpaid');
  s.controls.tamper = null;
  assert.equal((await s.prepare()).status, 200);
});

test('an unused nonce cannot release the hold until the healthy proxy finalizes past expiry', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const s = await browserHold(t);
  const { expiry } = await (await s.prepare()).json();
  s.controls.nonce = { allFinal: true, nonce: 1 };
  s.controls.history = () => [];
  t.mock.timers.tick(200000);
  const iso = seconds => new Date(seconds * 1000).toISOString();
  const state = async () => (await s.json(s.path)).payment_state;
  s.controls.redirect = '/v0/health';
  assert.equal(await state(), 'settling');
  delete s.controls.redirect;
  for (const health of [{ healthy: false, lastFinalTime: iso(expiry + 10) }, { healthy: true, lastFinalTime: 'invalid' },
    { healthy: true, lastFinalTime: iso(expiry - 1) }, { healthy: true, lastFinalTime: iso(expiry + 0.999) }]) {
    s.controls.health = health;
    assert.equal(await state(), 'settling');
  }
  s.controls.health = { healthy: true, lastFinalTime: iso(expiry + 1) };
  assert.equal(await state(), 'unused');
});

test('cutoff proof needs a newer history entry or more than sixty seconds of finalized chain time', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const s = await browserHold(t);
  const { expiry } = await (await s.prepare()).json();
  t.mock.timers.tick(200000);
  const entries = [{ id: 2, blockTime: expiry }, { id: 1, blockTime: expiry - 1000 }];
  s.controls.history = () => entries;
  const state = async seconds => {
    s.controls.health = { healthy: true, lastFinalTime: new Date(seconds * 1000).toISOString() };
    return (await s.json(s.path)).payment_state;
  };
  assert.equal(await state(expiry + 60), 'settling');
  entries[0].blockTime = expiry + 0.5;
  assert.equal(await state(expiry), 'settling');
  assert.equal(await state(expiry + 1), 'unused');
});

for (const outcome of ['cutoff', 'full history', 'unresolved', 'matching memo']) {
  test('five-page reconciliation resumes from SQLite for ' + outcome, async t => {
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    const s = await browserHold(t);
    const { expiry } = await (await s.prepare()).json();
    const cutoff = Math.floor(s.quote.hold_expires_at / 1000) - 120 - 300;
    const rows = Array.from({ length: 620 }, (_, i) => ({ id: 620 - i, origin: { type: 'account' } }));
    const expected = outcome === 'matching memo' && await s.approve();
    if (expected) {
      rows[550] = { ...s.controls.history()[0], id: rows[550].id };
      // The submission status omits the memo. The matching row on page six supplies it.
      s.controls.proxy = { memo: undefined };
    }
    if (outcome === 'full history') {
      for (const i of [5, 520]) Object.assign(rows[i], { origin: { type: 'self' }, transactionHash: 'aa'.repeat(32) });
      s.controls.nonce = { allFinal: true, nonce: 3 };
    } else {
      rows.forEach((row, i) => { row.blockTime = i < 550 ? cutoff + (550 - i) / 2 : cutoff - 0.5; });
      if (expected) rows[550].blockTime = cutoff;
      if (outcome === 'unresolved') Object.assign(rows[5], { origin: { type: 'self' }, details: { type: 'transferWithMemo' } });
      s.controls.nonce = { allFinal: false, nonce: 10 };
    }
    const cursors = [];
    s.controls.history = url => {
      const from = url.searchParams.get('from');
      cursors.push(from);
      return rows.filter(row => from === null || row.id < Number(from)).slice(0, 100);
    };
    t.mock.timers.tick(200000);
    s.controls.health = { healthy: true, lastFinalTime: new Date((expiry + 61) * 1000).toISOString() };
    const status = await s.json(base + 'status');
    assert.equal(status.active_session.payment_state, 'settling');
    assert.equal('reconcile_cursor' in status.active_session, false);
    assert.equal('reconcile_progress' in status.active_session, false);
    assert.deepEqual(cursors, [null, '521', '421', '321', '221']);
    s.restartBooking();
    const detail = await s.json(s.path);
    assert.deepEqual(cursors.slice(5), outcome === 'full history' ? ['121', '21'] : ['121']);
    if (expected) assert.equal(detail.transaction, expected);
    else if (outcome === 'unresolved') {
      assert.equal(detail.payment_state, 'settling');
      await s.json(s.path);
      assert.equal(cursors[6], null, 'retry unresolved evidence from the head');
    } else {
      assert.equal(detail.payment_state, 'unused');
      assert.equal(detail.booking_state, 'AVAILABLE');
    }
  });
}

test('dashboard keeps a cancelled hold until the proxy proves it unused', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const s = setup(t);
  await s.poll();
  const page = browserPage(t, s);
  await page.load();
  await page.click('wallet-connect');
  page.controls.send = () => { throw Error('User cancelled'); };
  await page.click('browser-rent');
  s.controls.history = () => [];
  s.controls.nonce = { allFinal: true, nonce: 1 };
  t.mock.timers.tick(126000);
  await page.controls.tick();
  assert.ok(page.saved());
  assert.equal(page.el('retry-wallet').hidden, true);
  const other = { ...page.saved(), session_id: recoveryId('fe'.repeat(32)), secret: 'fe'.repeat(32), created_at: Date.now() };
  localStorage.setItem('cell1_browser_sessions_v1', JSON.stringify({ ...page.records(), [other.session_id]: other }));
  t.mock.timers.tick(30000);
  await page.controls.tick();
  assert.deepEqual(page.records(), { [other.session_id]: other });
  assert.match(page.el('checkout-message').textContent, /expired unused/);
});

for (const outcome of ['verified','wrong hardware','expired','wrong nonce']) {
  test('one pre-payment command per hold, with both payment paths gated: ' + outcome, async t => {
    const s = setup(t);
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    await s.poll();
    const challenge = '45'.repeat(32);
    const reserve = (nonce = challenge, scope_mask = 3) =>
      s.req(base + 'sessions', 'POST', { scope_mask, opening_challenge: nonce }, holder);
    for (const nonce of [null, '', 'AA'.repeat(32), 'a'.repeat(63), {}, 23])
      assert.equal((await reserve(nonce)).status, 400);
    assert.equal((await s.req(base + 'sessions', 'POST', {}, holder)).status, 400);
    const res = await reserve();
    assert.equal(res.status, 202);
    assert.equal(res.headers.get('payment-required'), null);
    const hold = await res.json(), path = base + 'sessions/' + hold.session_id;
    const cmd = (await s.poll()).command;
    assert.deepEqual(cmd, { command_id: cmd.command_id, type: 'attest', job_id: hold.job_id,
      session_id: hold.session_id, opening_challenge: challenge, hardware_profile_sha256: pinHash });
    assert.equal((await reserve('01'.repeat(32))).status, 409);
    assert.equal((await reserve(challenge, 1)).status, 409);
    s.restartBooking();
    assert.deepEqual(await (await reserve()).json(), hold);
    assert.deepEqual((await s.poll()).command, cmd);
    const blocked = async () => {
      for (const action of ['pay','prepare'])
        assert.equal((await s.req(path + '/' + action, 'POST', { sender: payer }, holder)).status, 409);
      assert.equal(s.controls.verify + s.controls.prepares + s.controls.settle, 0);
    };
    await blocked();
    const options = { hardware, challenge };
    if (outcome === 'wrong hardware') delete options.hardware;
    if (outcome === 'wrong nonce') options.challenge = '12'.repeat(32);
    const evidence = createSyntheticV1Bundle(options).platform_attestation_evidence_hex;
    const result = { ...cmd, ta_state: 'idle', opening_attestation_hex: evidence };
    const submit = body => s.req(internal + 'result', 'POST', body, bearer);
    assert.equal((await submit({ ...result, command_id: 'wrong' })).status, 409);
    if (outcome === 'expired') t.mock.timers.tick(120001);
    const ack = await (await submit(result)).json();
    assert.equal(ack.attestation_state, outcome === 'verified' ? 'verified' : 'failed');
    assert.deepEqual(await (await submit(result)).json(), ack);
    const detail = await s.json(path);
    assert.equal(detail.attestation_attempts, 1);
    assert.equal((await s.poll()).command, null);
    if (outcome === 'verified') {
      const quote = await (await reserve()).json();
      assert.equal(quote.v, 2);
      assert.equal(quote.opening_attestation_hash, sha256(Buffer.from(evidence, 'hex')).toString('hex'));
      assert.deepEqual(quote, await (await reserve()).json());
      assert.equal(detail.attested_receipt_public_key, pin.receipt_public_key);
      t.mock.timers.tick(120001);
    } else {
      assert.equal(detail.booking_state, 'EXPIRED');
      assert.ok(detail.attestation_error);
      assert.equal(detail.fields, undefined);
    }
    assert.equal((await reserve()).status, 410);
    await blocked();
  });
}

test('buyer refuses a different independent hardware profile before reserving or loading a wallet', async t => {
  const s = setup(t);
  const options = await buyer(t, s);
  const result = await runSessionClient('rent', { ...options, hardwareProfileFile: profileFile,
    loadSigner() { assert.fail('Wallet should not load'); } });
  assert.deepEqual(result, { status: 'REFUSED_BEFORE_SIGNING', reason: 'Buyer hardware profile mismatch' });
  assert.equal((await s.json(base + 'status')).booking_state, 'AVAILABLE');
});

test('independent buyer journals the verified quote before signing and audits restart receipt continuity', async t => {
  const s = setup(t);
  await s.poll();
  const options = await buyer(t, s), profilePath = join(options.dataDir, 'pin.json');
  await writeFile(profilePath, JSON.stringify(pin));
  let id;
  const result = await runSessionClient('rent', { ...options, hardwareProfileFile: profilePath, onJournal: key => { id = key; },
    loadSigner: async () => {
      const record = JSON.parse(await readFile(join(options.dataDir, 'sessions', id + '.json')));
      assert.equal(record.hardware_profile_sha256, pinHash);
      assert.equal(record.attested_receipt_public_key, pin.receipt_public_key);
      assert.equal(record.payment, undefined);
      assert.deepEqual(record.hardware_profile, pin);
      return wallet;
    },
    sleep: async () => {
      const { command } = await s.poll();
      const dispatch = createSyntheticV1Bundle({ leaseIdHex: command.job_id, hardware, includeAgreement: true });
      const bundle = { ...dispatch, source: 'jetson_optee_live', prepayment_attestation_hex: command.opening_attestation_hex,
        prepayment_challenge_hex: command.fields.opening_challenge };
      await s.json(internal + 'result', 'POST', { ...command, verdict: 'CONFORMANT', ta_state: 'active', bundle }, bearer);
    } });
  assert.equal(result.verification_level, 'hardware_pinned_buyer');
  const record = JSON.parse(await readFile(join(options.dataDir, 'sessions', id + '.json')));
  const detail = await s.json(base + 'sessions/' + id);
  const { verifySessionEvidence } = await import('../src/session-client.mjs');
  for (const changes of [{ prepayment_attestation_hex: undefined }, { prepayment_challenge_hex: '00'.repeat(32) },
    { receipt_public_key: '00'.repeat(64) }, { platform_attestation_evidence_hex: createSyntheticV1Bundle().platform_attestation_evidence_hex }])
    await assert.rejects(verifySessionEvidence(record, { ...detail, bundle: { ...detail.bundle, ...changes } }));
});

test('restored browser checkout revalidates card bytes, evidence and the immutable quote before preparing or prompting', async t => {
  const s = setup(t);
  await s.poll();
  const page = browserPage(t, s);
  let prompts = 0;
  page.controls.send = () => { prompts++; throw Error('Cancelled'); };
  await page.load();
  await page.click('wallet-connect');
  await page.click('browser-rent');
  assert.equal(prompts, 1);
  await page.load();
  await page.click('wallet-connect');
  const { registryData } = page.controls;
  for (const key of ['card_sha256', 'metadata_hash_hex']) {
    const source = key === 'card_sha256' ? registryData : registryData.on_chain;
    source[key] = 'ff'.repeat(32);
    await page.click('retry-wallet');
    assert.match(page.el('checkout-message').textContent, /Agent Card SHA-256/);
    source[key] = fixtureHash;
  }
  for (const change of [{ opening_attestation_hash: 'ff'.repeat(32) }, { opening_attestation_hex: '00'.repeat(442) },
    { opening_challenge: '00'.repeat(32) }, { hardware_profile_sha256: 'ff'.repeat(32) }, { terms_hash: 'ff'.repeat(32) }]) {
    page.controls.quoteChange = change;
    await page.click('retry-wallet');
    assert.equal(prompts, 1);
  }
  assert.equal(page.controls.calls.filter(call => call.path.endsWith('/prepare')).length, 1);
});

for (const client of ['CLI','browser']) test(client + ' retries pending attestation with the original nonce', async t => {
  const s = setup(t);
  s.controls.showPending = true;
  await s.poll();
  const requests = [];
  if (client === 'CLI') {
    const options = await buyer(t, s);
    await assert.rejects(runSessionClient('rent', { ...options, sleep: async () => {},
      loadSigner() { throw Error('reached signer'); }, fetchImpl(url, init) {
        if (new URL(url).pathname === base + 'sessions') requests.push(JSON.parse(init.body));
        return options.fetchImpl(url, init);
      } }), /reached signer/);
  } else {
    const page = browserPage(t, s);
    page.controls.send = () => { throw Error('Cancelled'); };
    await page.load();
    await page.click('wallet-connect');
    await page.click('browser-rent');
    assert.equal(page.saved().prepared, true);
    requests.push(...page.controls.calls.filter(c => c.path === base + 'sessions').map(c => JSON.parse(c.body)));
  }
  assert.equal(requests.length, 2);
  assert.deepEqual(requests[0], requests[1]);
  assert.match(requests[0].opening_challenge, /^[0-9a-f]{64}$/);
});

test('buyer rejects altered quote evidence before signing even when the header agrees with the body', async t => {
  const s = setup(t);
  await s.poll();
  const options = await buyer(t, s);
  const result = await runSessionClient('rent', { ...options, async fetchImpl(url, init) {
    const res = await options.fetchImpl(url, init);
    if (res.status !== 402) return res;
    const q = { ...await res.json(), opening_attestation_hash: '00'.repeat(32) };
    return Response.json(q, { status: 402, headers: { 'payment-required': encode(q) } });
  }, loadSigner() { assert.fail('Wallet should not load'); } });
  assert.equal(result.status, 'REFUSED_BEFORE_SIGNING');
  assert.match(result.reason, /attestation hash mismatch/);
  assert.equal(s.controls.verify, 0);
});

test('a consumed nonce survives failure and restart, and failed holds count toward cooldown', async t => {
  const s = setup(t);
  await s.poll();
  const reserve = (n, h) => s.req(base + 'sessions', 'POST', { opening_challenge: n.repeat(32) },
    { 'X-Session-Secret': h.repeat(32) });
  const failAttempt = async () => {
    const cmd = (await s.poll()).command;
    const evidence = createSyntheticV1Bundle({ hardware, challenge: cmd.opening_challenge }).platform_attestation_evidence_hex;
    const result = { ...cmd, ta_state: 'idle', opening_attestation_hex: evidence };
    const ack = await s.json(internal + 'result', 'POST', { ...result, attestation_error: 'failed' }, bearer);
    assert.equal(ack.attestation_state, 'failed');
    assert.deepEqual(await s.json(internal + 'result', 'POST', result, bearer), ack);
  };
  assert.equal((await reserve('11', '33')).status, 202);
  await failAttempt();
  s.restartBooking();
  assert.equal((await reserve('11', '44')).status, 409);
  assert.equal((await s.poll()).command, null);
  assert.equal((await reserve('22', '44')).status, 202);
  await failAttempt();
  assert.equal((await reserve('55', '66')).status, 429);
});

for (const action of ['pay', 'prepare']) test(action + ' rejects corrupt persisted evidence before facilitator access', async t => {
  let db;
  const s = setup(t, sql => { db = sql; });
  await s.poll();
  const q = await (await s.reserve()).json();
  const signed = await s.sign(q);
  const original = db.prepare('SELECT data FROM sessions WHERE id=?').get(q.session_id).data;
  for (const edit of [
    row => { delete row.opening_attestation_hex; },
    row => { row.opening_attestation_hex = '00'.repeat(442); },
    row => { row.opening_attestation_hash = '11'.repeat(32); },
    row => { row.fields.opening_challenge = '11'.repeat(32); },
    row => { row.attested_receipt_public_key = '11'.repeat(64); },
  ]) {
    const changed = JSON.parse(original);
    edit(changed);
    db.prepare('UPDATE sessions SET active=1, data=? WHERE id=?').run(JSON.stringify(changed), q.session_id);
    const hash = sha256(JSON.stringify(q.fields)).toString('hex');
    if (changed.attested_receipt_public_key === pin.receipt_public_key)
      assert.equal((await s.req(base + 'sessions/' + q.session_id + '/quote/' + hash)).status, 404);
    const response = action === 'pay' ? await s.postPay(q, signed) :
      await s.req(base + 'sessions/' + q.session_id + '/prepare', 'POST', { sender: payer }, holder);
    assert.equal(response.status, 409);
    assert.equal((await s.json(base + 'status')).booking_state, 'AVAILABLE');
  }
  assert.equal(s.controls.verify + s.controls.prepares + s.controls.settle, 0);
});

test('an in-flight prepare must still own the exact opening and an unexpired hold when it claims', async t => {
  for (const problem of ['changed evidence', 'exact expiry']) await t.test(problem, async t => {
    let db;
    const s = setup(t, sql => { db = sql; });
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    await s.poll();
    const q = await (await s.reserve()).json();
    s.controls.onPreparing = () => {
      if (problem === 'exact expiry') t.mock.timers.tick(q.hold_expires_at - Date.now());
      else db.prepare("UPDATE sessions SET data=json_set(data,'$.opening_attestation_hex','00') WHERE id=?").run(q.session_id);
    };
    assert.equal((await s.req(base + 'sessions/' + q.session_id + '/prepare', 'POST', { sender: payer }, holder)).status, 409);
    assert.equal((await s.json(base + 'sessions/' + q.session_id)).payment_state, 'unpaid');
  });
});

test('archived v1 rows expose a readable detail and immutable quote without internal state', async t => {
  let db;
  const s = setup(t, sql => { db = sql; });
  const { sessionPurchaseTermsV1, checkSessionAuthorization } = await import('../src/payment.mjs');
  await s.poll();
  const q = await (await s.reserve()).json();
  const fields = sessionPurchaseTermsV1(origin, 'cell-1', q.session_id, q.job_id, 3, q.hold_expires_at, q.accepts[0]);
  const old = { ...q, fields, booking_state: 'RESERVED', payment_state: 'unpaid', secret: 'private',
    preparing_token: 'private', command: { command_id: 'private' } };
  for (const k of ['v', 'attestation_state', 'opening_challenge', 'opening_attestation_hash', 'opening_attestation_hex',
    'hardware_profile_sha256']) delete old[k];
  db.prepare('UPDATE sessions SET data=? WHERE id=?').run(JSON.stringify(old), q.session_id);
  s.restartBooking();
  const path = base + 'sessions/' + q.session_id;
  const detail = await s.json(path);
  assert.deepEqual(detail.moves, []);
  assert.deepEqual((await s.json(base + 'status')).active_session, detail);
  const quote = await s.json(path + '/quote/' + sha256(JSON.stringify(fields)).toString('hex'));
  assert.equal(quote.v, 1);
  assert.deepEqual(quote.fields, fields);
  for (const obj of [quote, detail]) for (const key of ['secret', 'command', 'preparing_token'])
    assert.equal(Object.hasOwn(obj, key), false);
  const signed = await signPurchase(wallet, SequenceNumber.create(1), fields, q.accepts[0], q.resource);
  assert.ok(checkSessionAuthorization(signed.payment, signed.commitment, fields));
  assert.throws(() => signSessionPurchase(wallet, SequenceNumber.create(1), fields, q.accepts[0], q.resource));
  assert.equal((await s.postPay(q, signed)).status, 409);
});

test('the Worker accepts only the paid receipt key and verified co-signatures on relay completion', async t => {
  const s = await browserHold(t);
  await s.prepare();
  await s.post('submit', { transaction: await s.approve() });
  const { command } = await s.poll();
  const full = s.bundles.get(command.job_id);
  const bundle = { ...full, receipts: full.receipts.slice(0, 2) };
  delete bundle.terminal_receipt;
  const post = b => s.req(internal + 'result', 'POST', { ...command, ta_state: 'active', verdict: 'CONFORMANT', bundle: b }, bearer);
  for (const invalid of [
    { ...bundle, platform_attestation_evidence_hex: createSyntheticV1Bundle({ hardware }).platform_attestation_evidence_hex },
    { ...bundle, receipts: [bundle.receipts[0], bundle.receipts[1].slice(0, 540) + '00'.repeat(64)] },
    { ...bundle, receipts: [bundle.receipts[0], bundle.receipts[1].slice(0, 412) + '00'.repeat(128)] },
    { ...bundle, prc_agreement: '00'.repeat(216) }, { ...bundle, receipt_public_key: '00'.repeat(64) },
  ]) assert.equal((await post(invalid)).status, 409);
  assert.equal((await s.poll()).command.command_id, command.command_id);
  assert.equal((await post(bundle)).status, 200);
});

test('resumed wallet approval pins the exact sponsored transaction and rechecks the registry after prepare', async t => {
  const s = setup(t);
  await s.poll();
  const page = browserPage(t, s);
  let prompts = 0;
  page.controls.send = () => { prompts++; throw Error('cancelled'); };
  await page.load();
  await page.click('wallet-connect');
  await page.click('browser-rent');
  assert.equal(prompts, 1);
  await page.load();
  await page.click('wallet-connect');
  page.controls.tamper = p => { p.transaction.header.nonce = Number(p.transaction.header.nonce) + 1; };
  await page.click('retry-wallet');
  assert.match(page.el('checkout-message').textContent, /Prepared transaction changed/);
  page.controls.tamper = p => { p.attestation_state = 'pending'; };
  await page.click('retry-wallet');
  assert.match(page.el('checkout-message').textContent, /evidence changed/);
  delete page.controls.tamper;
  page.controls.afterFetch = path => {
    if (path.endsWith('/prepare')) page.controls.registryData.on_chain.metadata_hash_hex = '00'.repeat(32);
  };
  await page.click('retry-wallet');
  assert.match(page.el('checkout-message').textContent, /SHA-256 mismatch/);
  assert.equal(prompts, 1);
});

test('expired signed journals reconcile unused without resubmitting payment', async t => {
  const s = setup(t);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  await s.poll();
  const options = await buyer(t, s);
  let id;
  await assert.rejects(runSessionClient('rent', { ...options, onJournal: value => { id = value; },
    fetchImpl: (url, init) => {
      if (new URL(url).pathname.endsWith('/pay')) throw Error('offline');
      return options.fetchImpl(url, init);
    } }), /offline/);
  t.mock.timers.tick(120001);
  s.node.getBlockInfo = () => ({ blockSlotTime: new Date() });
  s.node.getAccountInfo = () => ({ accountNonce: SequenceNumber.create(1) });
  const result = await runSessionClient('rent', { ...options, session: id });
  assert.equal(result.status, 'PAYMENT_UNUSED');
  assert.equal(s.controls.verify + s.controls.settle, 0);
});

test('conflicting deliveries of the same attestation command leave an unpaid reservation terminal', async t => {
  const s = setup(t);
  await s.poll();
  const q = await s.req(base + 'sessions', 'POST', { opening_challenge: '77'.repeat(32) }, holder);
  const { session_id } = await q.json();
  const { command } = await s.poll();
  const evidence = createSyntheticV1Bundle({ hardware, challenge: command.opening_challenge }).platform_attestation_evidence_hex;
  const submit = hex => s.req(internal + 'result', 'POST', { ...command, ta_state: 'idle', opening_attestation_hex: hex }, bearer);
  await Promise.all([submit(evidence), submit('00'.repeat(442))]);
  assert.equal((await (await submit(evidence)).json()).attestation_state, 'failed');
  const path = base + 'sessions/' + session_id;
  assert.equal((await s.json(path)).booking_state, 'EXPIRED');
  assert.equal((await s.req(path + '/prepare', 'POST', { sender: payer }, holder)).status, 409);
  assert.equal(s.controls.prepares, 0);
});

test('overlapping pay and prepare can claim the same verified hold only once', async t => {
  const s = await browserHold(t);
  const entered = Promise.withResolvers(), release = Promise.withResolvers();
  s.controls.onPreparing = () => { entered.resolve(); return release.promise; };
  const preparing = s.prepare();
  await entered.promise;
  const payment = await s.postPay(s.quote, await s.sign(s.quote));
  release.resolve();
  assert.equal(payment.status, 200);
  assert.equal((await preparing).status, 409);
  assert.equal(s.controls.settle, 1);
  const { command } = await s.poll();
  assert.equal(command.type, 'open_and_move');
  assert.equal(command.prepare_ticket, undefined);
  assert.equal((await s.poll()).command.command_id, command.command_id);
});

test('a malformed buyer device anchor refuses before signer access', async t => {
  const s = setup(t);
  await s.poll();
  const result = await runSessionClient('rent', { ...await buyer(t, s),
    anchors: { expectedDeviceId: pin.device_id + 'zz' }, loadSigner() { assert.fail('wallet accessed'); } });
  assert.equal(result.status, 'REFUSED_BEFORE_SIGNING');
  assert.equal(s.controls.verify, 0);
});

test('the published A2A transport returns a read-only discovery message for the advertised endpoint', async t => {
  const s = setup(t);
  const card = await s.json('/.well-known/agent-card.json');
  const path = new URL(card.url).pathname;
  assert.equal(card.preferredTransport, 'JSONRPC');
  assert.equal(card.protocolVersion, '0.3.0');
  const message = { kind: 'message', role: 'user', messageId: 'request', parts: [{ kind: 'text', text: 'How do I rent?' }] };
  const call = (method, params) => s.json(path, 'POST', { jsonrpc: '2.0', id: 3, method, params });
  const reply = await call('message/send', { message, configuration: { acceptedOutputModes: ['application/json'] } });
  assert.equal(reply.id, 3);
  assert.equal(reply.result.kind, 'message');
  assert.equal(reply.result.role, 'agent');
  assert.equal(reply.result.parts[0].data.status, origin + base + 'status');
  assert.equal((await call('message/send', {})).error.code, -32602);
  assert.equal((await call('message/send', { message, configuration: { acceptedOutputModes: ['image/jpeg'] } })).error.code, -32005);
  assert.equal((await call('tasks/get', { id: 'missing' })).error.code, -32001);
  assert.equal((await call('missing', {})).error.code, -32601);
  assert.equal((await s.json(base + 'status')).booking_state, 'AVAILABLE');
});

for (const interruption of ['facilitator commit', 'browser facilitator commit', 'CLI buyer response', 'browser buyer response']) {
  test('self-hosted sponsor recovers one payment and Move A after lost ' + interruption, async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ccd-rental-recovery-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const db = join(dir, 'sponsor.sqlite');
    const reopen = () => sponsorFixture({ path: db, origin });
    let sponsor = reopen();
    t.after(() => sponsor.store.close());
    const s = setup(t), browser = interruption.startsWith('browser');
    let lostRequest, finalizedVisible = false;
    s.env.RENTAL_SPONSOR_TOKEN = 'private-fixture';
    s.env.RENTAL_SPONSOR = { async fetch(url, init) {
      assert.equal(init.headers.authorization, 'Bearer private-fixture');
      const path = new URL(url).pathname, body = JSON.parse(init.body);
      if (interruption === 'facilitator commit' && path === '/settle' && !lostRequest) {
        const child = spawnSync(process.execPath, [fileURLToPath(new URL('./sponsor-fixture.mjs', import.meta.url)),
          '--crash-after-commit', db, JSON.stringify(pin)], { input: init.body, encoding: 'utf8', timeout: 8000 });
        assert.equal(child.status, 73, child.stderr);
        lostRequest = body;
        throw Error('Facilitator connection lost');
      }
      const response = await sponsor.service(path, body);
      if (interruption === 'browser facilitator commit' && path === '/prepare' && !lostRequest) {
        lostRequest = response;
        sponsor.store.close();
        sponsor = reopen();
        throw Error('Lost prepared response');
      }
      return Response.json(response);
    } };
    s.controls.chainProxy = path => {
      const entries = Array.from(sponsor.state.charges, ([transactionHash, { tx }]) => ({ transactionHash,
        memo: tx.payload.memo.toString(), sender: AccountAddress.toBase58(tx.header.sender),
        to: AccountAddress.toBase58(tx.payload.toAddress), amount: String(tx.payload.amount.microCcdAmount),
        sponsor: { sponsor: AccountAddress.toBase58(tx.header.sponsor) } }));
      if (path.startsWith('/v1/accTransactions/')) return Response.json({ transactions: finalizedVisible ?
        entries.map(e => ({ ...e, id: 1, origin: { type: 'self' }, details: { type: 'transferWithMemo', memo: e.memo } })) : [] });
      const entry = entries.find(e => path === '/v0/submissionStatus/' + e.transactionHash);
      return Response.json(entry && finalizedVisible ? { ...entry, status: 'finalized', outcome: 'success' } : { status: 'received' });
    };
    await s.poll();
    const q = await (await s.reserve(1)).json(), path = base + 'sessions/' + q.session_id;
    const loseResponse = async request => {
      const res = await request;
      assert.ok([200, 202].includes(res.status));
      await res.body.cancel();
      throw Error('Worker response lost in transit');
    };
    if (browser) {
      const prepare = () => s.req(path + '/prepare', 'POST', { sender: payer }, holder);
      if (interruption === 'browser facilitator commit') assert.ok((await prepare()).status >= 500);
      else await assert.rejects(loseResponse(prepare()), /lost in transit/);
      const prepared = await (await prepare()).json();
      assert.equal(prepared.ticket, sponsor.store.pending().prepared[0].ticket);
      if (lostRequest) {
        assert.deepEqual(prepared.transaction, lostRequest.transaction);
        assert.equal(prepared.ticket, lostRequest.ticket);
        assert.equal(sponsor.state.signs, 0);
      }
      await sponsor.approve(prepared);
      await assert.rejects(loseResponse(s.req(path + '/submit', 'POST', {}, holder)), /lost in transit/);
    } else {
      const signed = await s.sign(q);
      await assert.rejects(loseResponse(s.postPay(q, signed)), /lost in transit/);
      if (lostRequest) {
        const [row] = sponsor.store.pending().signed;
        assert.ok(row);
        assert.equal((await sponsor.service('/settle', lostRequest)).transaction, row.transaction_hash);
        assert.deepEqual(sponsor.state.submissions, [Buffer.from(row.signed_bytes)]);
      }
    }
    assert.equal(s.env.ROBOT_BOOKING.getByName().transition('settling').payment_state, 'settling');
    s.restartBooking();
    finalizedVisible = true;
    const retry = () => browser ? s.json(path + '/submit', 'POST', {}, holder) : s.json(path);
    const paid = await retry();
    assert.equal(paid.payment_state, 'settled');
    assert.equal((await retry()).transaction, paid.transaction);
    const { command } = await s.poll();
    assert.equal(command.type, 'open_and_move');
    assert.equal((await s.poll()).command.command_id, command.command_id);
    const bundle = { ...s.bundles.get(q.job_id), receipts: s.bundles.get(q.job_id).receipts.slice(0, 2) };
    delete bundle.terminal_receipt;
    await s.json(internal + 'result', 'POST', { ...command, bundle, verdict: 'CONFORMANT', ta_state: 'active' }, bearer);
    assert.deepEqual((await retry()).moves.map(m => m.move), ['A']);
    assert.equal((await s.poll('active')).command, null);
    assert.equal(sponsor.state.charges.size, 1);
    assert.equal(sponsor.store.db.prepare('SELECT count(*) AS total FROM budget_events').get().total, 1);
  });
}

test('a rental buyer discovers the sponsor at its effective server URL while reports keep their facilitator', async t => {
  const s = setup(t);
  await s.poll();
  const options = await buyer(t, s);
  const lookups = [];
  await assert.rejects(runSessionClient('rent', { ...options, trustedFeePayer: undefined,
    loadSigner: () => { throw Error('discovery completed'); }, fetchImpl: (url, init) => {
    if (new URL(url).pathname === '/supported') lookups.push(new URL(url).origin);
    return options.fetchImpl(url, init);
  } }), /discovery completed/);
  assert.deepEqual(lookups, [origin]);
});

test('private sponsor exceptions and arbitrary response text do not escape through Worker logs or errors', async t => {
  const s = setup(t);
  await s.poll();
  const q = await (await s.reserve()).json(), signed = await s.sign(q);
  const secret = 'fixture_sensitive_value';
  const logs = [];
  t.mock.method(console, 'error', (...args) => logs.push(args.join(' ')));
  t.mock.method(console, 'log', (...args) => logs.push(args.join(' ')));
  s.env.RENTAL_SPONSOR_TOKEN = secret;
  for (const fetch of [
    () => { throw Error(secret); },
    () => new Response(secret),
    () => Response.json({ invalidReason: secret, error: secret }, { status: 400 }),
  ]) {
    s.env.RENTAL_SPONSOR = { fetch };
    for (const run of [() => s.postPay(q, signed),
      () => s.req(base + 'sessions/' + q.session_id + '/prepare', 'POST', { sender: payer }, holder)]) {
      const response = await run();
      assert.ok(response.status >= 400);
      assert.ok(!(await response.text()).includes(secret));
    }
  }
  assert.ok(!logs.join(' ').includes(secret));
  assert.equal(s.controls.verify + s.controls.settle + s.controls.prepares, 0);
});

test('private sponsor admission refusals release the checkout claim while an ambiguous response retains it', async t => {
  const s = setup(t);
  await s.poll();
  const q = await (await s.reserve()).json(), signed = await s.sign(q);
  s.env.RENTAL_SPONSOR_TOKEN = 'fixture';
  let reason = 'sender_in_flight';
  s.env.RENTAL_SPONSOR = { fetch: url => new URL(url).pathname === '/verify' ?
    Response.json({ isValid: true, payer }) : Response.json({ success: false, errorReason: reason }, { status: 503 }) };
  assert.equal((await s.postPay(q, signed)).status, 402);
  const book = s.env.ROBOT_BOOKING.getByName();
  assert.equal(book.transition('detail', q).payment_state, 'unpaid');
  reason = 'sponsor_unavailable';
  assert.equal((await s.postPay(q, signed)).status, 202);
  assert.equal(book.transition('detail', q).payment_state, 'settling');
});

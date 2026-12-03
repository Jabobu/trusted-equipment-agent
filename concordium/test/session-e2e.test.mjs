import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { registerHooks } from 'node:module';
import { DatabaseSync } from 'node:sqlite';
import { copyFile, mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import { AccountAddress, BlockHash, TransactionHash, SequenceNumber, buildBasicAccountSigner } from '@concordium/web-sdk';
import { Transaction } from '@concordium/web-sdk/transactions';
import { createSyntheticV1Bundle, parsePlatformAttestationV1, parseReceiptV2 } from '../src/v1-receipts.mjs';
import { runSessionClient } from '../src/session-client.mjs';
import { purchaseTerms, recoveryId, signPurchase, signSessionPurchase } from '../src/payment.mjs';
import { verifyFinalizedSession } from '../src/chain.mjs';
import { NETWORK, SPONSOR, encode, sha256 } from '../src/config.mjs';
import { registry, rpc, badge, payTo, payer } from './registry-fixture.mjs';

const hook = registerHooks({ resolve(name, context, next) {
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
  const book = new RobotBookingDO(ctx, {});
  const ledger = new PurchaseLedgerDO(ctx, {});
  const env = { BADGE_TOKEN_ADDRESS: badge, PURCHASE_LEDGER: { getByName: () => ledger }, ROBOT_BOOKING: { getByName: () => book }, FEE_PAYER: SPONSOR, PAY_TO: payTo, RELAY_TOKEN: 'lab-token' };
  let raw, hash, status, proxy;
  const controls = { verify: 0, settle: 0 };
  const node = { getNextAccountNonce: () => ({ nonce: SequenceNumber.create(1) }), getBlockItemStatus: () => status,
    client: { getBlockItems: () => ({ responses: [{ hash: { value: Buffer.from(hash, 'hex') }, blockItem: { rawBlockItem: raw } }] }) } };
  const upstream = async (url, init) => {
    const path = new URL(url).pathname;
    assert.equal(init.redirect, 'manual');
    if (controls.redirect === path) return new Response(null, { status: 307 });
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
  const reserve = (scope_mask = 3, headers = holder) => req(base + 'sessions', 'POST', { scope_mask }, headers);
  const postPay = (q, signed) => req(base + 'sessions/' + q.session_id + '/pay', 'POST', undefined,
    { ...holder, 'payment-signature': encode(signed.payment), 'x-purchase-commitment': encode(signed.commitment) });
  const sign = (q, overrides = {}) => signSessionPurchase(wallet, SequenceNumber.create(1),
    { ...book.transition('detail', q).fields, ...overrides }, q.accepts[0], q.resource);
  return { env, controls, node, req, json, fetchWorker, poll, reserve, postPay, sign, corruptBlock: () => { raw[raw.length - 1] ^= 1; } };
}

test('SQLite exclusive holds, offline admission, adaptive polling and unpaid expiry', async t => {
  const s = setup(t);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  assert.equal((await s.reserve()).status, 503);
  assert.equal((await s.poll('active')).next_poll_ms, 12000);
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
  assert.equal((await s.postPay(q, signed)).status, 202);
  s.controls.proxy = { memo: '00' };
  release.resolve();
  assert.equal((await pay).status, 202);
  assert.equal((await s.poll()).command, null);
  delete s.controls.proxy;
  assert.equal((await s.json(base + 'status')).booking_state, 'IN_USE');
  assert.equal((await s.postPay(q, signed)).status, 200);
  assert.equal((await s.postPay(q, signed)).status, 200);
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
  assert.match(await (await s.req('/')).text(), /#1655/);
  assert.match(await (await s.req('/')).text(), /Copy inspection prompt/);
  assert.match(await (await s.req('/')).text(), /\/agent-guide\.md/);
  const guideRes = await s.req('/agent-guide.md');
  assert.equal(guideRes.status, 200);
  assert.match(guideRes.headers.get('content-type'), /text\/markdown/);
  const guideText = await guideRes.text();
  assert.match(guideText, /#1655/);
  assert.match(guideText, /rent --scope 1/);
  assert.match(guideText, /close --session/);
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
  const html = await (await setup(t).req('/')).text();
  const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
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
  const results = registry(origin);
  const fetchImpl = async (url, init) => {
    const path = new URL(url).pathname;
    if (path === '/mcp') return Response.json(rpc(JSON.parse(init.body), results));
    if (path === '/.well-known/agent-card.json') return new Response(results.card);
    return s.fetchWorker(url, init);
  };
  return { fetchImpl, serverUrl: origin, mcpUrl: origin + '/mcp', payTo, badgeTokenAddress: badge,
    trustedFeePayer: SPONSOR, loadSigner: () => wallet, node: s.node, dataDir: await mkdtemp(join(tmpdir(), 'robot-buyer-')) };
}

test('tamper probe refuses before wallet access with no reservation or payment', async t => {
  const s = setup(t);
  let loads = 0;
  const result = await runSessionClient('refuse-demo', { ...await buyer(t,s), tamperPayto: payer,
    loadSigner() { loads++; throw Error('wallet accessed'); } });
  assert.equal(result.status, 'REFUSED_BEFORE_SIGNING');
  assert.match(result.reason, /payTo/);
  assert.equal(loads, 0);
  assert.equal((await s.json(base + 'status')).booking_state, 'AVAILABLE');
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
    full ??= createSyntheticV1Bundle({ leaseIdHex: command.job_id, includeMoveB: true, closed: true, includeAgreement: true });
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
  assert.equal(a.status, 'MOVE_VERIFIED_SELF_CONSISTENT');
  assert.equal(a.hardware_anchored, false);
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
  assert.equal((await s.poll()).next_poll_ms, 12000);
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
  const bundle = createSyntheticV1Bundle({ leaseIdHex: q.job_id, scopeMask: 1 });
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

test('Python relay verifies the SDK memo from either proxy endpoint before hardware access', async t => {
  const s = setup(t);
  await s.poll();
  const q = await (await s.reserve()).json();
  const signed = await s.sign(q);
  assert.equal((await s.postPay(q, signed)).status, 200);
  const { command } = await s.poll();
  const python = spawnSync('python3', ['-B', '-c', `
import json, sys
from unittest.mock import patch
import lab_relay as relay
cmd, wire = json.loads(sys.argv[1])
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
`, JSON.stringify([command, signed.payment.payload.signedTransaction.payload.memo])], { cwd: fileURLToPath(new URL('../py/', import.meta.url)), timeout: 10000,
    env: { ...process.env, PAY_TO: payTo, FEE_PAYER: SPONSOR, PRICE_MICRO_CCD: '10000' }, encoding: 'utf8' });
  assert.equal(python.status, 0, python.stderr);
});

test('existing Worker report quote, SQLite purchase and authenticated recovery', async t => {
  const s = setup(t);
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

test('workerd handles a signed session payment through facilitator and proxy history routes', async t => {
  const s = setup(t);
  await s.poll();
  const quote = await (await s.reserve()).json(), signed = await s.sign(quote);
  const dir = await mkdtemp(join(tmpdir(), 'step2-workerd-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const names = ['robot-booking.mjs','session-payment.mjs','worker-payment.mjs'];
  for (const name of names) await copyFile(new URL('../worker/src/' + name, import.meta.url), join(dir, name));
  await copyFile(new URL('./workerd-payment.mjs', import.meta.url), join(dir, 'entry.mjs'));
  await writeFile(join(dir, 'fixture.json'), JSON.stringify({ quote, signed, fields: s.env.ROBOT_BOOKING.getByName()
    .transition('detail', quote).fields, secret }));
  const { compatibility_date } = JSON.parse(await readFile(new URL('../worker/wrangler.jsonc', import.meta.url)));
  const modules = ['entry.mjs', ...names].map(name => `(name="${name}", esModule=embed "${name}")`);
  await writeFile(join(dir, 'config.capnp'), `using W = import "/workerd/workerd.capnp";
    const config :W.Config = (services=[(name="lab",worker=(
      compatibilityDate="${compatibility_date}", globalOutbound="lab",
      modules=[${modules.join(',')},(name="fixture",json=embed "fixture.json")],
      durableObjectNamespaces=[(className="RobotBookingDO",uniqueKey="booking",enableSql=true)],
      durableObjectStorage=(localDisk="data"), bindings=[(name="ROBOT_BOOKING", durableObjectNamespace=(className="RobotBookingDO"))])),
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

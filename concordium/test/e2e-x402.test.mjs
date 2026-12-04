import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { AccountAddress, buildBasicAccountSigner, SequenceNumber, TransactionHash, BlockHash } from '@concordium/web-sdk';
import { reconcileAuthorization, verifyFinalized } from '../src/chain.mjs';
import { AccountTransactionV1, Transaction } from '@concordium/web-sdk/transactions';
import { createReportServer } from '../src/report-server.mjs';
import { runCustomerFlow } from '../src/customer-agent.mjs';
import { createSyntheticV1Bundle } from '../src/v1-receipts.mjs';
import { decode, encode, NETWORK, SPONSOR, sha256 } from '../src/config.mjs';
import { PurchaseStore } from '../src/purchase-store.mjs';
import { badge, owner, payer, payTo, registry, rpc } from './registry-fixture.mjs';

async function listen(server, t) {
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
  return 'http://127.0.0.1:' + server.address().port;
}
const tx = 'ab'.repeat(32);
async function setup(t, serverOptions = {}, settlement = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'ccd-e2e-'));
  const cardFile = join(dir, 'card.json');
  const walletKey = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' });
  const pubkey = Buffer.from(walletKey.x, 'base64url').toString('hex');
  const credentialPublicKeys = { threshold: 1, keys: { 0: { schemeId: 'Ed25519', verifyKey: pubkey } } };
  const accountAddress = AccountAddress.fromBase58(payer);
  const accountInfo = { accountAddress, accountThreshold: 1, accountCredentials: {
    0: { value: { contents: { credentialPublicKeys } } } } };
  const signer = buildBasicAccountSigner(Buffer.from(walletKey.d, 'base64url').toString('hex'));
  const calls = { loaded: 0, signed: 0, verify: 0, settle: 0 };
  let nonce = 0, results, last;
  let finalHash, status, items;
  const node = {
    getNextAccountNonce: async () => ({ nonce: SequenceNumber.create(++nonce) }),
    getAccountInfo: async () => accountInfo,
    getBlockItemStatus: async () => status,
    client: { getBlockItems: () => ({ responses: items }) },
  };
  const reconcile = async () => ({ status: 'pending' });
  const chainVerifier = (entry, hash) => verifyFinalized(entry, hash, node);
  const upstream = await listen(createServer(async (req, res) => {
    try {
      let body = '';
      for await (const chunk of req) body += chunk;
      const input = body ? JSON.parse(body) : null;
      let output;
      if (req.url === '/mcp') output = rpc(input, results);
      else if (req.url === '/supported') output = { kinds: [{ scheme: 'exact', x402Version: 2, network: NETWORK, extra: { feePayer: SPONSOR } }] };
      else if (req.url === '/verify') {
        calls.verify++;
        last = input.paymentPayload;
        const signed = Transaction.signableFromJSON(last.payload.signedTransaction);
        const valid = await Transaction.verifySignature(signed, signed.signatures.sender, accountInfo);
        output = { isValid: valid, payer };
      } else if (req.url === '/settle') {
        calls.settle++;
        const signed = Transaction.signableFromJSON(input.paymentPayload.payload.signedTransaction);
        const sponsored = await Transaction.sponsor(signed, buildBasicAccountSigner('22'.repeat(32)));
        const raw = Transaction.serializeBlockItem(Transaction.finalize(sponsored));
        finalHash = sha256(raw).toString('hex');
        items = [{ hash: { value: Buffer.from(finalHash, 'hex') }, blockItem: { rawBlockItem: raw } }];
        status = { status: 'finalized', outcome: { blockHash: BlockHash.fromHexString('11'.repeat(32)), summary: {
          type: 'accountTransaction', transactionType: 'transferWithMemo', hash: TransactionHash.fromHexString(finalHash),
          sender: signed.header.sender, sponsor: { sponsor: signed.header.sponsor.account }, transfer: {
            to: signed.payload.toAddress, amount: signed.payload.amount }, memo: { memo: signed.payload.memo.toString() } } } };
        output = { success: true, transaction: finalHash, network: NETWORK, payer, ...settlement };
      } else throw new Error();
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify(output));
    } catch { res.writeHead(500).end(); }
  }), t);
  const bundles = [createSyntheticV1Bundle(), createSyntheticV1Bundle()];
  const opts = { node, reconcile, chainVerifier, bundles, cardFile, dataDir: dir, payTo, feePayer: SPONSOR, price: '25000',
    badgeTokenAddress: badge, facilitatorUrl: upstream, ...serverOptions };
  const serverUrl = await listen(await createReportServer(opts), t);
  results = registry(serverUrl);
  await writeFile(cardFile, results.card);
  const url = serverUrl + '/v1/reports/' + bundles[0].lease_id;
  const customer = { node, reconcile, chainVerifier, facilitatorUrl: upstream, leaseId: bundles[0].lease_id, serverUrl, dataDir: dir, mcpUrl: upstream + '/mcp',
    badgeTokenAddress: badge, loadSigner: () => {
      calls.loaded++;
      return { accountAddress, signer: { getSignatureCount: () => 1n, sign: digest => {
        calls.signed++;
        return signer.sign(digest);
      } } };
    } };
  async function journal() {
    const folder = join(dir, 'customer');
    for (const name of await readdir(folder)) {
      if (!name.endsWith('.json')) continue;
      const value = JSON.parse(await readFile(join(folder, name)));
      if (value.session) return value;
    }
  }
  return { journal, finalHash: () => finalHash, status: () => status, items: () => items, bundles, dir, customer, calls, url, opts, payment: () => last, results };
}
test('real sponsored SDK signing, settlement, durable idempotency and replay binding', async t => {
  const s = await setup(t);
  const result = await runCustomerFlow({ ...s.customer, verifyIdempotency: true });
  assert.equal(result.status, 'PAID_VERIFIED');
  assert.equal(result.idempotencyVerified, true);
  assert.equal(result.evidence.receiptCount, 2);
  const tx = s.finalHash();
  assert.equal(result.transaction, tx);
  assert.deepEqual(s.calls, { loaded: 1, signed: 1, verify: 1, settle: 1 });
  const original = structuredClone(s.payment());
  assert.equal(JSON.parse(await readFile(join(s.dir, 'customer', tx + '.json'))).transaction, tx);
  const ledger = JSON.parse(await readFile(join(s.dir, 'purchases.json')));
  assert.deepEqual(ledger.purchases[result.purchaseId].bundle, s.bundles[0]);
  assert.equal(ledger.transactions[tx], result.purchaseId);
  // Recovery uses the original journal and never reopens the signer.
  const concurrent = await Promise.all([runCustomerFlow(s.customer), runCustomerFlow(s.customer)]);
  assert.ok(concurrent.every(r => r.purchaseId === result.purchaseId));
  assert.equal(s.calls.settle, 1);
  assert.equal(s.calls.signed, 1);
  const { session } = await s.journal();
  const restarted = await listen(await createReportServer({ ...s.opts, price: '80000', bundles: [] }), t);
  const path = restarted + '/v1/reports/' + s.bundles[0].lease_id;
  for (const [uri, headers] of [[path, { 'X-Purchase-Id': result.purchaseId }], [path + '?tx=' + tx, {}]]) {
    assert.equal((await fetch(uri, { headers })).status, 403);
    const recovered = await (await fetch(uri, { headers: { ...headers, 'X-Purchase-Session': session } })).json();
    assert.deepEqual(recovered.bundle, s.bundles[0]);
    assert.equal(recovered.idempotentReplay, true);
  }
  const other = s.customer.serverUrl + '/v1/reports/' + s.bundles[1].lease_id;
  const quote = decode((await fetch(other)).headers.get('payment-required'));
  // Even an envelope rewritten to name the other valid report cannot reuse the authorization.
  const replay = await fetch(other, { headers: { 'PAYMENT-SIGNATURE': encode({ ...original, resource: quote.resource }) } });
  assert.equal(replay.status, 402);
  assert.equal((await fetch(other + '?tx=' + tx)).status, 404);
  assert.equal(s.calls.settle, 1);
});
test('tampered payTo refuses before wallet, nonce or facilitator access', async t => {
  const s = await setup(t, { tamperPayTo: owner });
  const result = await runCustomerFlow(s.customer);
  assert.equal(result.status, 'REFUSED_BEFORE_SIGNING');
  assert.match(result.reason, /payTo/);
  const cli = fileURLToPath(new URL('../src/customer-agent.mjs', import.meta.url));
  // A nonexistent wallet file makes accidental credential access observable.
  await assert.rejects(promisify(execFile)(process.execPath, [cli, '--server-url', s.customer.serverUrl,
    '--lease-id', s.customer.leaseId, '--badge', badge],
    { env: { MCP_URL: s.customer.mcpUrl, WALLET_EXPORT: join(s.dir, 'missing.export') } }),
  error => error.code === 1 && error.stdout.includes('REFUSED_BEFORE_SIGNING') && error.stderr === '');
  assert.deepEqual(s.calls, { loaded: 0, signed: 0, verify: 0, settle: 0 });
});
test('badge-only verifies local evidence without a facilitator and spend cap refuses', async t => {
  const s = await setup(t, { facilitatorUrl: 'http://127.0.0.1:1' });
  const result = await runCustomerFlow({ ...s.customer, mode: 'badge-only', bundle: s.bundles[0] });
  assert.equal(result.status, 'BADGE_VERIFIED');
  assert.equal(result.evidence.valid, true);
  assert.equal((await runCustomerFlow({ ...s.customer, maxMicroCcd: '1' })).status, 'REFUSED_BEFORE_SIGNING');
  assert.deepEqual(s.calls, { loaded: 0, signed: 0, verify: 0, settle: 0 });
  assert.equal((await (await fetch(s.customer.serverUrl + '/health')).json()).reportCount, 2);
  const list = await (await fetch(s.customer.serverUrl + '/v1/reports')).json();
  assert.equal(list[0].lease_id, s.customer.leaseId);
  assert.equal(list[0].receipts, undefined);
  assert.equal((await fetch(s.url.slice(0, -1))).status, 400);
});
test('inconsistent settlement retains the candidate and reconciles on retry', async t => {
  const s = await setup(t, {}, { network: 'wrong' });
  await assert.rejects(runCustomerFlow(s.customer), /502/);
  const pending = Object.values((await new PurchaseStore(s.dir).read()).purchases)[0];
  assert.equal(pending.status, 'pending');
  assert.equal(pending.candidateTxHash, s.finalHash());
  assert.equal((await runCustomerFlow(s.customer)).status, 'PAID_VERIFIED');
  assert.equal(s.calls.signed, 1);
  assert.equal(s.calls.settle, 1);
  assert.equal((await fetch(s.url + '?tx=' + tx)).status, 404);
});
test('different report versions cannot share signatures or settlement transactions', async () => {
  const store = new PurchaseStore(await mkdtemp(join(tmpdir(), 'ccd-ledger-')));
  const input = { payer, purchaseId: '01'.repeat(32), leaseId: '11'.repeat(32), receiptHash: '22'.repeat(32), fingerprint: '33'.repeat(32),
    verify: async () => payer, settle: async () => tx, bundle: {}, terms: {}, badge };
  await store.purchase(input);
  await assert.rejects(store.purchase({ ...input, receiptHash: '44'.repeat(32) }), /another report/);
  await assert.rejects(store.purchase({ ...input, receiptHash: '44'.repeat(32), purchaseId: '02'.repeat(32), fingerprint: '55'.repeat(32) }), /transaction already/);
});

test('malformed, misquoted and unverifiable payments never reach settlement', async t => {
  const s = await setup(t);
  const challenge = decode((await fetch(s.url)).headers.get('payment-required'));
  const accepted = challenge.accepts[0];
  const payload = { signedTransaction: { header: { sender: payer }, signatures: { sender: { 0: { 0: '00'.repeat(64) } } } } };
  const envelope = { x402Version: 2, accepted, payload, resource: challenge.resource };
  const send = header => fetch(s.url, { headers: { 'PAYMENT-SIGNATURE': header } });
  assert.equal((await send('%%%')).status, 402);
  for (const [field, value] of [['scheme', 'another'], ['network', 'other'], ['amount', '1'], ['asset', 'EURR'],
    ['payTo', owner], ['maxTimeoutSeconds', 600], ['extra', { feePayer: owner }]]) {
    assert.equal((await send(encode({ ...envelope, accepted: { ...accepted, [field]: value } }))).status, 402);
  }
  assert.equal(s.calls.verify, 0);
  // Invalid transactions are rejected locally.
  assert.equal((await send(encode(envelope))).status, 402);
  assert.equal(s.calls.settle, 0);
});

test('untrusted sponsor is refused before wallet access, and even a trusted self alias cannot sign', async t => {
  const s = await setup(t, { feePayer: owner });
  assert.equal((await runCustomerFlow(s.customer)).status, 'REFUSED_BEFORE_SIGNING');
  assert.equal(s.calls.loaded, 0);
  const alias = AccountAddress.toBase58(AccountAddress.getAlias(AccountAddress.fromBase58(payer), 17));
  const a = await setup(t, { feePayer: alias });
  assert.equal((await runCustomerFlow({ ...a.customer, trustedFeePayer: alias })).status, 'REFUSED_BEFORE_SIGNING');
  assert.equal(a.calls.signed, 0);
  assert.equal(a.calls.verify, 0);
});

test('first presentation binds report, receipt hash, digest and sender signature before reservation', async t => {
  const s = await setup(t);
  let attempts = 0;
  const intercept = async (url, init) => {
    if (!init.headers?.['PAYMENT-SIGNATURE']) return fetch(url, init);
    const headers = init.headers;
    const payment = decode(headers['PAYMENT-SIGNATURE']);
    const commitment = decode(headers['X-Purchase-Commitment']);
    const original = await s.journal();
    assert.equal(original.status, 'pending');
    assert.equal(original.txHash, commitment.tx_hash);
    const other = decode((await fetch(s.url.replace(s.customer.leaseId, s.bundles[1].lease_id))).headers.get('payment-required'));
    for (const [resource, fields, badSignature] of [
      [other.resource, { lease_id: s.bundles[1].lease_id, receipt_hash: new URL(other.resource.url).searchParams.get('receipt') }],
      [payment.resource, { receipt_hash: 'ff'.repeat(32) }],
      [payment.resource, { tx_hash: 'ff'.repeat(32) }],
      [payment.resource, {}, true],
    ]) {
      const copy = structuredClone(payment);
      copy.resource = resource;
      if (badSignature) copy.payload.signedTransaction.signatures.sender[0][0] = '00'.repeat(64);
      const rejected = await fetch(resource.url, { headers: { ...headers, 'PAYMENT-SIGNATURE': encode(copy),
        'X-Purchase-Commitment': encode({ ...commitment, ...fields }) } });
      assert.equal(rejected.status, 402);
      attempts++;
    }
    assert.equal(s.calls.verify + s.calls.settle, 0);
    assert.deepEqual((await new PurchaseStore(s.dir).read()).purchases, {});
    return fetch(url, init);
  };
  assert.equal((await runCustomerFlow({ ...s.customer, fetchImpl: intercept })).status, 'PAID_VERIFIED');
  assert.equal(attempts, 4);
});

test('two independent first buyers for one payer and report reach settlement once', async t => {
  const s = await setup(t);
  const otherDir = await mkdtemp(join(tmpdir(), 'ccd-buyer-'));
  const results = await Promise.allSettled([s.customer, { ...s.customer, dataDir: otherDir }].map(runCustomerFlow));
  assert.equal(results.filter(r => r.value?.status === 'PAID_VERIFIED').length, 1);
  assert.match(results.find(r => r.status === 'rejected').reason.message, /409/);
  assert.equal(s.calls.verify, 1);
  assert.equal(s.calls.settle, 1);
});

test('definite refusal frees reservation and retry reuses the journaled signature', async t => {
  const refusal = { success: false, transaction: '', errorReason: 'seller_not_sponsored' };
  const s = await setup(t, {}, refusal);
  await assert.rejects(runCustomerFlow(s.customer), /402.*seller_not_sponsored/);
  assert.deepEqual((await new PurchaseStore(s.dir).read()).purchases, {});
  for (const key of Object.keys(refusal)) delete refusal[key];
  assert.equal((await runCustomerFlow(s.customer)).status, 'PAID_VERIFIED');
  assert.equal(s.calls.signed, 1);
});

test('unrelated hash or changed finalized event cannot produce PAID_VERIFIED', async t => {
  const s = await setup(t);
  assert.equal((await runCustomerFlow(s.customer)).status, 'PAID_VERIFIED');
  const journal = await s.journal(), hash = s.finalHash();
  const node = s.customer.node, status = s.status(), summary = status.outcome.summary;
  for (const change of [{ transactionType: 'failed' }, { hash: TransactionHash.fromHexString(tx) },
    { sender: AccountAddress.fromBase58(owner) }, { sponsor: { sponsor: AccountAddress.fromBase58(owner) } },
    { transfer: { ...summary.transfer, to: AccountAddress.fromBase58(owner) } },
    { transfer: { ...summary.transfer, amount: { microCcdAmount: 1n } } }, { memo: { memo: '00' } }]) {
    await assert.rejects(verifyFinalized(journal, hash, { ...node, getBlockItemStatus: async () =>
      ({ ...status, outcome: { ...status.outcome, summary: { ...summary, ...change } } }) }));
  }
  // GetBlockItems on testnet returns protobuf signature maps for V1 transfers.
  const raw = s.items()[0].blockItem.rawBlockItem;
  const { signatures } = AccountTransactionV1.deserialize(Uint8Array.from(raw.subarray(1)).buffer);
  const sponsorSig = { value: Buffer.from(signatures.sponsor[0][0], 'hex') };
  const protoItem = { hash: s.items()[0].hash, blockItem: { accountTransactionV1: { signatures: {
    sponsorSignatures: { signatures: { 0: { signatures: { 0: sponsorSig } } } } } } } };
  const protoNode = { ...node, client: { getBlockItems: () => ({ responses: [protoItem] }) } };
  assert.equal(await verifyFinalized(journal, hash, protoNode), true);
  sponsorSig.value[0] ^= 1;
  await assert.rejects(verifyFinalized(journal, hash, protoNode));
  const altered = structuredClone(journal);
  altered.txHash = tx;
  await assert.rejects(verifyFinalized(altered, hash, node), /digest/);
  const wire = s.items()[0].blockItem.rawBlockItem;
  wire[5] ^= 1;
  // The journaled signature must match the block hash even with a valid-looking summary.
  const bogus = sha256(wire).toString('hex');
  s.items()[0].hash.value = Buffer.from(bogus, 'hex');
  summary.hash = TransactionHash.fromHexString(bogus);
  await assert.rejects(verifyFinalized(journal, bogus, node));
  assert.equal((await runCustomerFlow(s.customer)).status, 'SETTLEMENT_UNVERIFIED');
  assert.equal(s.calls.signed, 1);
});

test('process exit releases the ledger lock and reservations do not lock unrelated purchases', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ccd-lock-'));
  const store = new PurchaseStore(dir);
  const moduleUrl = new URL('../src/purchase-store.mjs', import.meta.url);
  await promisify(execFile)(process.execPath, ['--input-type=module', '-e',
    'import {withFileLock} from ' + JSON.stringify(moduleUrl.href) + '; await withFileLock(process.argv[1], () => process.exit(0));', store.path]);
  let resume, entered;
  const waiting = new Promise(resolve => { resume = resolve; });
  const reserved = new Promise(resolve => { entered = resolve; });
  const input = { payer, purchaseId: '01'.repeat(32), leaseId: '02'.repeat(32), receiptHash: '03'.repeat(32),
    fingerprint: '04'.repeat(32), verify: async () => {}, settle: async () => tx };
  const first = store.purchase({ ...input, verify: async () => { entered(); await waiting; } });
  await reserved;
  try {
    const result = await store.purchase({ ...input, purchaseId: '05'.repeat(32), leaseId: '06'.repeat(32),
      fingerprint: '07'.repeat(32), settle: async () => '08'.repeat(32) });
    assert.equal(result.record.status, 'settled');
  } finally { resume(); await first; }
});
test('invalid card file is never served and receipt annotations cannot enter the ledger', async t => {
  const s = await setup(t);
  await writeFile(s.opts.cardFile, JSON.stringify({ value: { accountKeys: 'private-marker' } }));
  const response = await fetch(s.customer.serverUrl + '/.well-known/agent-card.json');
  assert.equal(response.status, 500);
  assert.equal((await response.text()).includes('private-marker'), false);
  const bundle = structuredClone(s.bundles[0]);
  bundle.receipts[0] = { raw: bundle.receipts[0], privateAnnotation: 'private-marker' };
  await assert.rejects(createReportServer({ ...s.opts, bundles: [bundle] }), /public receipt hex/);
});
test('interrupted delivery recovers from the buyer journal with one signature and one settlement', async t => {
  const s = await setup(t);
  await assert.rejects(runCustomerFlow({ ...s.customer, fetchImpl: async (url, init) => {
    const response = await fetch(url, init);
    if (init.headers?.['PAYMENT-SIGNATURE']) {
      assert.equal(response.status, 200);
      await response.body.cancel();
      throw new Error('Connection lost');
    }
    return response;
  } }), /Connection lost/);
  assert.equal((await s.journal()).status, 'pending');
  const result = await runCustomerFlow({ ...s.customer, receiptHash: (await s.journal()).receiptHash });
  assert.equal(result.status, 'PAID_VERIFIED');
  assert.equal(s.calls.signed, 1);
  assert.equal(s.calls.settle, 1);
  assert.deepEqual(JSON.parse(await readFile(join(s.dir, 'customer', result.transaction + '.json'))).bundle, s.bundles[0]);
});

test('finalized history reconciles a missing hash and releases only a provably unused authorization', async t => {
  const s = await setup(t);
  await runCustomerFlow(s.customer);
  const journal = await s.journal();
  const block = s.status().outcome.blockHash;
  const history = { ...s.customer.node, getBlockInfo: async () => ({
    blockHash: block, blockHeight: 7n, blockSlotTime: new Date(Date.now() + 300000) }),
    getAccountInfo: async () => ({ accountNonce: SequenceNumber.create(2) }),
    findEarliestFinalized: async predicate => predicate({ hash: block }) };
  assert.deepEqual(await reconcileAuthorization(journal, history), { status: 'settled', transaction: s.finalHash() });
  history.client = { getBlockItems: () => ({ responses: [] }) };
  await assert.rejects(reconcileAuthorization(journal, history), /unavailable/);
  history.getAccountInfo = async () => ({ accountNonce: SequenceNumber.create(1) });
  assert.deepEqual(await reconcileAuthorization(journal, history), { status: 'unused' });
  history.getBlockInfo = async () => ({ blockHash: block, blockSlotTime: new Date() });
  assert.deepEqual(await reconcileAuthorization(journal, history), { status: 'pending' });
});

test('pre-commitment buyer summaries recover via a one-use payer proof without another spend', async t => {
  const s = await setup(t);
  const quote = decode((await fetch(s.url)).headers.get('payment-required'));
  const receiptHash = new URL(quote.resource.url).searchParams.get('receipt');
  const purchaseId = 'old-ledger-id';
  const record = { leaseId: s.customer.leaseId, receiptHash, payer, transactionHash: tx, purchaseId,
    status: 'settled', bundle: s.bundles[0], terms: quote.accepts[0], badge };
  const store = new PurchaseStore(s.dir);
  await store.change(state => { state.purchases[purchaseId] = record; state.transactions[tx] = purchaseId; });
  const { atomicWrite } = await import('../src/purchase-store.mjs');
  await atomicWrite(join(s.dir, 'customer', tx + '.json'), JSON.stringify({ leaseId: record.leaseId, receiptHash,
    status: 'PAID_VERIFIED', purchaseId, transaction: tx, payer, provider: { registeredOrigin: s.customer.serverUrl, authorizedWallet: payTo } }));
  let proofHeaders;
  const result = await runCustomerFlow({ ...s.customer, fetchImpl: async (url, init) => {
    if (init.headers?.['X-Purchase-Proof']) proofHeaders = init.headers;
    assert.equal(init.headers?.['PAYMENT-SIGNATURE'], undefined);
    return fetch(url, init);
  } });
  assert.equal(result.status, 'SETTLEMENT_UNVERIFIED');
  assert.equal(result.evidence.valid, true);
  assert.equal((await fetch(s.url, { headers: proofHeaders })).status, 403);
  assert.equal(s.calls.verify + s.calls.settle, 0);
});

test('the standalone A2A discovery endpoint links its report index without initiating payment', async t => {
  const s = await setup(t);
  const request = { jsonrpc: '2.0', id: 1, method: 'message/send', params: {
    message: { kind: 'message', role: 'user', messageId: 'request', parts: [{ kind: 'text', text: 'Reports?' }] } } };
  const reply = await fetch(s.customer.serverUrl + '/a2a', { method: 'POST', body: JSON.stringify(request) });
  const rpc = await reply.json();
  assert.deepEqual(rpc.result.parts[0].data, { reports: s.customer.serverUrl + '/v1/reports' });
  assert.equal(s.calls.verify + s.calls.settle, 0);
});

import { createServer } from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { AccountAddress } from '@concordium/web-sdk';
import { Transaction } from '@concordium/web-sdk/transactions';
import { main, NETWORK } from '../src/config.mjs';
import { checkRawKey, nodeClient, parseWalletKey } from '../src/wallet-tools.mjs';
import { hardwareProfileHash } from '../worker/src/browser/attestation.js';
import { validSponsorToken } from '../worker/src/worker-payment.mjs';
import { checkOpening, checkResource, checkTime, cliTransaction, energyCost, policyConfig, Refusal, requirePolicy,
  senderAccount, validateQuote } from './policy.mjs';
import { browserTransfer, digest, prepareResponse, sponsorSigner, verifySender } from './prepare.mjs';
import { blockHash, Recovery, SponsorChain } from './recover.mjs';
import { SponsorStore } from './store.mjs';

function reserveFee(energy, snapshot, expiry) {
  let { euroPerEnergy: euro, microGTUPerEuro: ccd } = snapshot.rates;
  const higher = (a, b) => a.numerator * b.denominator >= b.numerator * a.denominator ? a : b;
  for (const { effectiveTime, type, rate } of snapshot.pendingRates) {
    if (effectiveTime > BigInt(expiry) * 1000n) continue;
    if (type === 'euroPerEnergy') euro = higher(euro, rate);
    else ccd = higher(ccd, rate);
  }
  const numerator = energy * euro.numerator * ccd.numerator, denominator = euro.denominator * ccd.denominator;
  if (numerator <= 0n || denominator <= 0n) throw Error('Invalid energy exchange rates');
  return (numerator + denominator - 1n) / denominator;
}

export function sponsorService({ config, store, chain, signSponsor, recovery = new Recovery(store, chain), waitMs = 60000 }) {
  async function waitForStored(row, tx, signal) {
    // The same digest may carry another valid single-key signature. Always submit
    // the original bytes, even if a buyer retries from a different credential.
    if (row.sender_signature !== JSON.stringify(tx.signatures.sender))
      await verifySender(tx, await chain.node.getAccountInfo(tx.header.sender));
    const deadline = Date.now() + waitMs;
    while (row.status === 'signed' && !signal?.aborted) {
      try { await recovery.step(row); } catch { /* durable sweeper retries ambiguous outcomes */ }
      row = store.settlement(row.session_id, row.tx_hash);
      if (row.status !== 'signed' || Date.now() >= deadline) break;
      await sleep(Math.min(1000, deadline - Date.now()), undefined, { signal });
    }
    return { success: row.status === 'settled', status: row.status, network: NETWORK,
      payer: row.sender, transaction: row.transaction_hash };
  }
  return async (path, body, signal) => {
    if (path === '/healthz') {
      const snapshot = await chain.snapshot();
      const { balance, height } = snapshot;
      return { ok: true, network: NETWORK, sponsor: config.sponsorAddress, balance_micro_ccd: String(balance),
        ready: store.available(balance, height) >= BigInt(config.balanceFloor) +
          reserveFee(BigInt(config.maxEnergy), snapshot, Math.floor(Date.now() / 1000) + 120) };
    }
    const browser = path === '/prepare', verify = path === '/verify';
    const terms = validateQuote(body, config), id = body.fields.session_id;
    let tx, txHash, draft;
    if (browser) await checkResource(body);
    else {
      tx = await cliTransaction(body, terms, config);
      txHash = digest(tx).toString('hex');
    }
    const sender = browser ? body.sender : AccountAddress.toBase58(tx.header.sender);
    const account = senderAccount(sender, config);
    const lookup = () => browser ? store.prepared(id, sender, body.resource) : store.settlement(id, txHash);
    const replay = verify ? null : lookup();
    if (replay) return browser ? replay : waitForStored(replay, tx, signal);
    const now = Date.now();
    requirePolicy(body.fields.hold_expires_at > now && body.fields.hold_expires_at <= now + (browser ? 135000 : 120000),
      'invalid_exact_expired');
    if (!browser) checkTime(body.fields, Number(tx.header.expiry.expiryEpochSeconds), false, now);
    await checkOpening(body, config);
    const snapshot = await chain.snapshot();
    const [info, next] = await chain.sender(account, snapshot);
    // A concurrent copy can finish while these gRPC reads are outstanding.
    const concurrent = !verify && lookup();
    if (concurrent) return browser ? concurrent : waitForStored(concurrent, tx, signal);
    requirePolicy(info.accountThreshold === 1 && Object.values(info.accountCredentials)
      .some(c => c.value.contents.credentialPublicKeys.threshold === 1), 'invalid_sender');
    requirePolicy(next.allFinal && info.accountNonce.value === next.nonce.value, 'sender_nonce_pending');
    requirePolicy(info.accountAvailableBalance.microCcdAmount >= BigInt(terms.amount), 'insufficient_funds');
    if (browser) {
      draft = await browserTransfer(body, terms, next.nonce, config);
      tx = draft.tx;
    } else {
      requirePolicy(tx.header.nonce.value === next.nonce.value, 'invalid_nonce');
      await verifySender(tx, info);
    }
    const expiry = Number(tx.header.expiry.expiryEpochSeconds), nonce = String(next.nonce.value);
    const fee = reserveFee(energyCost(tx, config), snapshot, expiry);
    requirePolicy(expiry * 1000 > snapshot.tip.blockSlotTime.getTime(), 'invalid_exact_expired');
    if (verify) {
      checkTime(body.fields, expiry, false);
      store.checkAdmission(id, sender, body.fields.opening_challenge, snapshot, config, fee, Date.now());
      return { isValid: true, payer: sender };
    }
    const stored = store.atomic(() => {
      const existing = lookup();
      if (existing) return existing;
      signal?.throwIfAborted();
      checkTime(body.fields, expiry, browser);
      store.reserve(id, sender, body.fields.opening_challenge, snapshot, config, fee, Date.now());
      if (browser) {
        const response = prepareResponse(draft, signSponsor);
        store.savePrepared(id, sender, nonce, expiry, body.resource, fee, response);
        return response;
      }
      const bytes = Transaction.serializeBlockItem(Transaction.finalize(signSponsor(tx)));
      store.saveSigned(id, sender, nonce, expiry, txHash, tx.signatures.sender, bytes, blockHash(bytes));
      return lookup();
    });
    return browser ? stored : waitForStored(stored, tx, signal);
  };
}

const tokenDigest = token => createHash('sha256').update(token).digest();
async function readBody(req) {
  const limit = 32 * 1024;
  requirePolicy(!(Number(req.headers['content-length']) > limit), 'body_too_large', 413);
  let size = 0;
  const chunks = [];
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    requirePolicy(size <= limit, 'body_too_large', 413);
    chunks.push(chunk);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw new Refusal('invalid_payload'); }
}

export function sponsorHttpServer(token, service) {
  if (!validSponsorToken(token)) throw Error('Missing or invalid RENTAL_SPONSOR_TOKEN');
  const expected = tokenDigest('Bearer ' + token);
  let active = 0;
  const server = createServer({ requestTimeout: 15000, headersTimeout: 10000, connectionsCheckingInterval: 1000,
    keepAliveTimeout: 5000, maxHeaderSize: 8192 }, async (req, res) => {
    const { url: path, method } = req;
    const send = (status, body) => {
      if (res.destroyed || res.writableEnded) return;
      if (!req.complete) res.setHeader('connection', 'close');
      res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    const controller = new AbortController();
    const timer = setTimeout(() => { controller.abort(); send(504, { error: 'request_timeout' }); }, 70000);
    res.once('close', () => controller.abort());
    let admitted = false;
    try {
      if (!(method === 'GET' && path === '/healthz' || method === 'POST' && ['/verify','/settle','/prepare'].includes(path)))
        return send(404, { error: 'not_found' });
      const authorization = req.headersDistinct.authorization;
      if (!timingSafeEqual(expected, tokenDigest(authorization?.length === 1 ? authorization[0] : ''))) {
        console.log(JSON.stringify({ event: 'sponsor_unauthorized', path }));
        return send(401, { error: 'unauthorized' });
      }
      if (active >= 32) return send(503, { error: 'sponsor_busy' });
      active++;
      admitted = true;
      if (path === '/healthz' && (req.headers['transfer-encoding'] || Number(req.headers['content-length']) > 0))
        await readBody(req);
      const body = method === 'POST' ? await readBody(req) : {};
      const result = await service(path, body, controller.signal);
      send(result.status === 'signed' ? 202 : 200, result);
    } catch (e) {
      const refused = e instanceof Refusal, reason = refused ? e.message : 'sponsor_unavailable';
      const status = refused ? e.status : 503;
      console.log(JSON.stringify({ event: 'sponsor_refused', path, reason, status }));
      if (path === '/verify' && status !== 413) send(refused && status === 400 ? 200 : status, { isValid: false, invalidReason: reason });
      else if (path === '/settle') send(status, { success: false, errorReason: reason, network: NETWORK });
      else send(status, { error: reason });
    } finally {
      clearTimeout(timer);
      if (admitted) active--;
    }
  });
  server.maxConnections = 128;
  server.setTimeout(75000);
  return server;
}

main(import.meta.url, async () => {
  process.umask(0o077);
  const env = process.env;
  const profile = JSON.parse(await readFile(new URL('../data/hardware-profile.cell-1.json', import.meta.url)));
  const config = policyConfig(env, await hardwareProfileHash(profile), profile);
  const wallet = env.SPONSOR_EXPORT ? parseWalletKey(await readFile(env.SPONSOR_EXPORT)) :
    { owner: config.sponsorAddress, key: env.SPONSOR_PRIVATE_KEY };
  requirePolicy(wallet.owner === config.sponsorAddress, 'sponsor_export_address_mismatch');
  const node = nodeClient(), chain = new SponsorChain(node, config.sponsorAddress);
  checkRawKey(await node.getAccountInfo(chain.sponsor), wallet.key);
  const store = new SponsorStore(env.SPONSOR_DB || '/data/sponsor.sqlite');
  const recovery = new Recovery(store, chain);
  const server = sponsorHttpServer(env.RENTAL_SPONSOR_TOKEN,
    sponsorService({ config, store, chain, recovery, signSponsor: sponsorSigner(wallet.key) }));
  server.listen(Number(env.PORT || 8080), env.HOST || '0.0.0.0');
  const sweep = () => recovery.sweep().catch(() => console.error('Rental sponsor recovery unavailable'));
  void sweep();
  setInterval(sweep, 5000).unref();
});

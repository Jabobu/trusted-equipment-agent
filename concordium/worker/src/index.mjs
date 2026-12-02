import { DurableObject } from 'cloudflare:workers';
import { AGENT_CARD_TEXT, INITIAL_REPORTS } from './assets.mjs';

const NETWORK = 'ccd:4221332d34e1694168c2a0c0b3fd0f27';
const MAX_JSON_BYTES = 1024 * 1024;
const DEFINITE_REFUSALS = new Set([
  'invalid_payload', 'invalid_payment_requirements', 'unsupported_scheme', 'invalid_network',
  'invalid_exact_recipient_mismatch', 'invalid_exact_asset_mismatch', 'invalid_exact_amount_mismatch',
  'invalid_exact_expired', 'invalid_exact_signature', 'insufficient_funds', 'seller_not_sponsored',
  'seller_identity_not_verified', 'seller_fee_credit_needed', 'fee_credit_not_read',
  'facilitator_daily_limit', 'buyer_daily_limit',
]);

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function hexToBytes(hex) {
  if (typeof hex !== 'string' || !/^[0-9a-f]+$/i.test(hex) || hex.length % 2 !== 0) {
    throw new HttpError('Invalid hex string', 400);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function sha256Hex(data) {
  const bytes = typeof data === 'string' ? encoder.encode(data) : data;
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

async function timingSafeEqualHex(a, b) {
  const ab = encoder.encode(String(a));
  const bb = encoder.encode(String(b));
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest('SHA-256', ab),
    crypto.subtle.digest('SHA-256', bb),
  ]);
  const ua = new Uint8Array(ha);
  const ub = new Uint8Array(hb);
  if (typeof crypto.subtle.timingSafeEqual === 'function') {
    return crypto.subtle.timingSafeEqual(ua, ub) && ab.length === bb.length;
  }
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < ua.length; i++) diff |= ua[i] ^ ub[i];
  return diff === 0;
}

function encodeBase64Json(value) {
  const bytes = encoder.encode(JSON.stringify(value));
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function decodeBase64Json(headerValue) {
  if (typeof headerValue !== 'string' || headerValue.length === 0 || headerValue.length > 131072) {
    throw new HttpError('Invalid base64 header', 402);
  }
  let bin;
  try { bin = atob(headerValue.trim()); } catch { throw new HttpError('Malformed base64 header', 402); }
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  try { return JSON.parse(decoder.decode(bytes)); } catch { throw new HttpError('Malformed JSON payload', 402); }
}

function isHashHex(value) {
  return typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value);
}

function isConcordiumAddress(value) {
  return typeof value === 'string' && /^[1-9A-HJ-NP-Za-km-z]{50}$/.test(value);
}

function safeReason(value) {
  return typeof value === 'string' && /^[a-z_]{1,64}$/.test(value) ? value : 'unknown';
}

function explorerUrl(txHash) {
  return 'https://ccdexplorer.io/testnet/transaction/' + txHash.toLowerCase();
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

async function readBoundedJson(response, maxBytes = MAX_JSON_BYTES) {
  if (!response.body) {
    const text = await response.text();
    if (encoder.encode(text).byteLength > maxBytes) throw new HttpError('Upstream response too large', 502);
    return JSON.parse(text);
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new HttpError('Upstream response too large', 502);
    }
    chunks.push(value);
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(decoder.decode(combined));
}

function jsonResponse(status, value, extraHeaders = {}) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      ...extraHeaders,
    },
  });
}

class HttpError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

export function buildPurchaseTerms(origin, leaseId, receiptHash, terms, purchaseId) {
  return {
    v: 1,
    network: NETWORK,
    origin,
    lease_id: leaseId.toLowerCase(),
    receipt_hash: receiptHash.toLowerCase(),
    amount: terms.amount,
    asset: terms.asset,
    pay_to: terms.payTo,
    fee_payer: terms.extra.feePayer,
    purchase_id: purchaseId.toLowerCase(),
  };
}

export async function expectedMemoHex(fields) {
  const digest = await sha256Hex(JSON.stringify(fields));
  const text = 'x402:' + digest; // 69 ASCII bytes
  // DataBlob length (0x004b = 75) + CBOR tag 24 (d818) + bstr len 71 (5847) + tstr len 69 (7845) + UTF-8 text
  return '004bd81858477845' + bytesToHex(encoder.encode(text));
}

async function recoveryIdFromSession(sessionHeader) {
  if (!isHashHex(sessionHeader)) throw new HttpError('Buyer session required', 403);
  return sha256Hex(hexToBytes(sessionHeader.toLowerCase()));
}

async function verifySession(sessionHeader, expectedPurchaseId) {
  const actual = await recoveryIdFromSession(sessionHeader);
  if (!(await timingSafeEqualHex(actual, expectedPurchaseId.toLowerCase()))) {
    throw new HttpError('Buyer session required', 403);
  }
}

async function verifySignedPurchaseRequest(payment, commitment, origin, leaseId, receiptHash, terms, resourceUrl) {
  if (!payment || typeof payment !== 'object' || payment.x402Version !== 2) {
    throw new HttpError('Invalid x402 version', 402);
  }
  if (canonicalJson(payment.accepted) !== canonicalJson(terms) || payment.resource?.url !== resourceUrl) {
    throw new HttpError('Quote mismatch', 402);
  }
  if (!commitment || typeof commitment !== 'object' || !isHashHex(commitment.purchase_id) || !isHashHex(commitment.tx_hash)) {
    throw new HttpError('Invalid purchase commitment', 402);
  }
  const fields = buildPurchaseTerms(origin, leaseId, receiptHash, terms, commitment.purchase_id);
  const expectedCommitment = { ...fields, tx_hash: commitment.tx_hash.toLowerCase() };
  if (canonicalJson(commitment) !== canonicalJson(expectedCommitment)) {
    throw new HttpError('Purchase commitment mismatch', 402);
  }
  const tx = payment.payload?.signedTransaction;
  if (!tx || typeof tx !== 'object' || tx.version !== 1) {
    throw new HttpError('Expected V1 sponsored transaction', 402);
  }
  const sender = tx.header?.sender;
  const sponsor = tx.header?.sponsor;
  const payload = tx.payload;
  if (!isConcordiumAddress(sender) || !sponsor || sponsor.account !== terms.extra.feePayer || Number(sponsor.numSignatures) !== 1) {
    throw new HttpError('Invalid sponsor header', 402);
  }
  if (sender === sponsor.account || sender === terms.payTo) {
    throw new HttpError('Sender cannot match sponsor or recipient', 402);
  }
  if (tx.signatures?.sponsor && Object.keys(tx.signatures.sponsor).length > 0) {
    throw new HttpError('Sponsor signature slot must be empty', 402);
  }
  if (!tx.signatures?.sender || Object.keys(tx.signatures.sender).length === 0) {
    throw new HttpError('Missing sender signature', 402);
  }
  if (!payload || payload.type !== 'transferWithMemo' || payload.toAddress !== terms.payTo || String(payload.amount) !== terms.amount) {
    throw new HttpError('Transfer payload mismatch', 402);
  }
  const wantMemo = await expectedMemoHex(fields);
  if (typeof payload.memo !== 'string' || payload.memo.toLowerCase() !== wantMemo) {
    throw new HttpError('Transfer memo does not match purchase commitment', 402);
  }
  return { payer: sender, fields };
}

async function verifyFinalizedViaWalletProxy(walletProxyUrl, txHash, { payer, payTo, amount, feePayer }, fetchImpl) {
  const url = new URL('/v0/submissionStatus/' + txHash.toLowerCase(), walletProxyUrl);
  const res = await fetchImpl(url.href, {
    method: 'GET',
    redirect: 'manual',
    signal: AbortSignal.timeout(15000),
  });
  if (res.status >= 300 && res.status < 400) return false;
  if (!res.ok) return false;
  const status = await readBoundedJson(res, 262144);
  return status?.status === 'finalized' &&
    status?.outcome === 'success' &&
    status?.transactionHash?.toLowerCase() === txHash.toLowerCase() &&
    status?.sender === payer &&
    status?.to === payTo &&
    String(status?.amount) === String(amount) &&
    status?.sponsor?.sponsor === feePayer;
}

function deliverRecord(record, replay) {
  const settlement = {
    success: true,
    transaction: record.transactionHash,
    payer: record.payer,
    network: record.terms.network,
  };
  const concordium_payment = {
    ...settlement,
    purchaseId: record.purchaseId,
    receiptHash: record.receiptHash,
    payTo: record.terms.payTo,
    amount: record.terms.amount,
    asset: record.terms.asset,
    ccdExplorerUrl: explorerUrl(record.transactionHash),
  };
  return jsonResponse(200, {
    idempotentReplay: replay,
    bundle: record.bundle,
    concordium_payment,
    concordium_agent: { badgeTokenAddress: record.badge },
  }, { 'PAYMENT-RESPONSE': encodeBase64Json(settlement) });
}

export class PurchaseLedgerDO extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS purchases (
          purchase_id TEXT PRIMARY KEY,
          lease_id TEXT NOT NULL,
          receipt_hash TEXT NOT NULL,
          payer TEXT NOT NULL,
          fingerprint TEXT NOT NULL UNIQUE,
          tx_hash TEXT NOT NULL,
          status TEXT NOT NULL,
          transaction_hash TEXT UNIQUE,
          candidate_tx_hash TEXT,
          payment_json TEXT NOT NULL,
          commitment_json TEXT NOT NULL,
          bundle_json TEXT NOT NULL,
          terms_json TEXT NOT NULL,
          badge TEXT NOT NULL,
          created_at TEXT NOT NULL,
          UNIQUE(lease_id, receipt_hash, payer)
        )
      `);
    });
  }

  _hydrate(row) {
    if (!row) return null;
    return {
      purchaseId: row.purchase_id,
      leaseId: row.lease_id,
      receiptHash: row.receipt_hash,
      payer: row.payer,
      fingerprint: row.fingerprint,
      txHash: row.tx_hash,
      status: row.status,
      transactionHash: row.transaction_hash ?? null,
      candidateTxHash: row.candidate_tx_hash ?? null,
      payment: JSON.parse(row.payment_json),
      commitment: JSON.parse(row.commitment_json),
      bundle: JSON.parse(row.bundle_json),
      terms: JSON.parse(row.terms_json),
      badge: row.badge,
      createdAt: row.created_at,
    };
  }

  async lookup({ purchaseId, transactionHash, fingerprint } = {}) {
    let rows = [];
    if (purchaseId) {
      rows = this.ctx.storage.sql.exec(
        'SELECT * FROM purchases WHERE purchase_id = ?',
        purchaseId.toLowerCase(),
      ).toArray();
    } else if (transactionHash) {
      rows = this.ctx.storage.sql.exec(
        'SELECT * FROM purchases WHERE transaction_hash = ? OR candidate_tx_hash = ?',
        transactionHash.toLowerCase(),
        transactionHash.toLowerCase(),
      ).toArray();
    } else if (fingerprint) {
      rows = this.ctx.storage.sql.exec(
        'SELECT * FROM purchases WHERE fingerprint = ?',
        fingerprint.toLowerCase(),
      ).toArray();
    }
    return this._hydrate(rows[0]);
  }

  async reserve(entry) {
    const byFp = this.ctx.storage.sql.exec(
      'SELECT * FROM purchases WHERE fingerprint = ?',
      entry.fingerprint,
    ).toArray()[0];
    if (byFp) return { action: 'existing', record: this._hydrate(byFp) };

    const byTuple = this.ctx.storage.sql.exec(
      'SELECT * FROM purchases WHERE lease_id = ? AND receipt_hash = ? AND payer = ?',
      entry.leaseId,
      entry.receiptHash,
      entry.payer,
    ).toArray()[0];
    if (byTuple) {
      return {
        action: 'conflict',
        status: 409,
        error: byTuple.status === 'settled'
          ? 'Report version already purchased by payer; recover with purchase session'
          : 'Purchase already pending for this report version',
      };
    }

    const byId = this.ctx.storage.sql.exec(
      'SELECT * FROM purchases WHERE purchase_id = ?',
      entry.purchaseId,
    ).toArray()[0];
    if (byId) return { action: 'conflict', status: 409, error: 'Duplicate purchase ID' };

    const createdAt = new Date().toISOString();
    this.ctx.storage.sql.exec(
      `INSERT INTO purchases (
        purchase_id, lease_id, receipt_hash, payer, fingerprint, tx_hash, status,
        payment_json, commitment_json, bundle_json, terms_json, badge, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)`,
      entry.purchaseId,
      entry.leaseId,
      entry.receiptHash,
      entry.payer,
      entry.fingerprint,
      entry.txHash,
      JSON.stringify(entry.payment),
      JSON.stringify(entry.commitment),
      JSON.stringify(entry.bundle),
      JSON.stringify(entry.terms),
      entry.badge,
      createdAt,
    );
    return {
      action: 'reserved',
      record: { ...entry, status: 'pending', transactionHash: null, candidateTxHash: null, createdAt },
    };
  }

  async markSettled(purchaseId, transactionHash) {
    this.ctx.storage.sql.exec(
      'UPDATE purchases SET status = ?, transaction_hash = ?, candidate_tx_hash = ? WHERE purchase_id = ?',
      'settled',
      transactionHash.toLowerCase(),
      transactionHash.toLowerCase(),
      purchaseId.toLowerCase(),
    );
    return this.lookup({ purchaseId });
  }

  async recordCandidate(purchaseId, candidateTxHash) {
    if (candidateTxHash && isHashHex(candidateTxHash)) {
      this.ctx.storage.sql.exec(
        'UPDATE purchases SET candidate_tx_hash = ? WHERE purchase_id = ? AND status = ?',
        candidateTxHash.toLowerCase(),
        purchaseId.toLowerCase(),
        'pending',
      );
    }
    return this.lookup({ purchaseId });
  }

  async release(purchaseId) {
    this.ctx.storage.sql.exec(
      'DELETE FROM purchases WHERE purchase_id = ? AND status = ?',
      purchaseId.toLowerCase(),
      'pending',
    );
    return { released: true };
  }
}

function buildReportsMap() {
  const map = new Map();
  for (const item of INITIAL_REPORTS) {
    map.set(item.meta.lease_id.toLowerCase(), item);
  }
  return map;
}

export async function handleRequest(request, env, { fetchImpl = fetch } = {}) {
  const url = new URL(request.url);
  const origin = url.origin;
  const payTo = env.PAY_TO;
  const feePayer = env.FEE_PAYER;
  const facilitatorUrl = env.FACILITATOR_URL || 'https://ccd-facilitator.fizzl.eu';
  const walletProxyUrl = env.WALLET_PROXY_URL || 'https://wallet-proxy.testnet.concordium.com';
  const badgeTokenAddress = env.BADGE_TOKEN_ADDRESS;
  const priceMicroCcd = String(env.PRICE_MICRO_CCD || '10000');
  const reports = buildReportsMap();

  try {
    if (request.method !== 'GET') return jsonResponse(405, { error: 'GET required' });

    if (url.pathname === '/health') {
      return jsonResponse(200, {
        status: 'ok',
        runtime: 'cloudflare-workers',
        network: NETWORK,
        badgeTokenAddress,
        payTo,
        facilitatorUrl,
        reportCount: reports.size,
      });
    }

    if (url.pathname === '/.well-known/agent-card.json') {
      const cardSha = await sha256Hex(AGENT_CARD_TEXT);
      return new Response(AGENT_CARD_TEXT, {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'x-card-sha256': cardSha,
          'cache-control': 'public, max-age=60',
        },
      });
    }

    if (url.pathname === '/v1/reports') {
      return jsonResponse(200, [...reports.values()].map(r => ({
        ...r.meta,
        price_micro_ccd: priceMicroCcd,
      })));
    }

    if (!url.pathname.startsWith('/v1/reports/')) {
      return jsonResponse(404, { error: 'Unknown endpoint' });
    }

    const rawLeaseId = url.pathname.slice('/v1/reports/'.length);
    if (!isHashHex(rawLeaseId)) return jsonResponse(400, { error: 'Expected 32-byte hex' });
    const leaseId = rawLeaseId.toLowerCase();

    const stub = env.PURCHASE_LEDGER.getByName(leaseId);
    const signature = request.headers.get('payment-signature');
    const purchaseIdHeader = request.headers.get('x-purchase-id');
    const txHeader = request.headers.get('x-purchase-tx') ?? url.searchParams.get('tx');
    const sessionHeader = request.headers.get('x-purchase-session');

    // Authenticated recovery path (resolved before current report version)
    if (purchaseIdHeader || txHeader) {
      if (signature) throw new HttpError('Use one recovery method per request', 400);
      const saved = await stub.lookup({ purchaseId: purchaseIdHeader, transactionHash: txHeader });
      if (!saved || (url.searchParams.has('receipt') && saved.receiptHash !== url.searchParams.get('receipt')?.toLowerCase())) {
        return jsonResponse(404, { error: 'Purchase not found for report version' });
      }
      await verifySession(sessionHeader, saved.purchaseId);
      if (saved.status === 'settled') return deliverRecord(saved, true);
      const candidate = txHeader || saved.candidateTxHash;
      if (candidate && isHashHex(candidate)) {
        const verified = await verifyFinalizedViaWalletProxy(walletProxyUrl, candidate, {
          payer: saved.payer,
          payTo: saved.terms.payTo,
          amount: saved.terms.amount,
          feePayer: saved.terms.extra.feePayer,
        }, fetchImpl).catch(() => false);
        if (verified) {
          const settled = await stub.markSettled(saved.purchaseId, candidate);
          return deliverRecord(settled, true);
        }
      }
      throw new HttpError('Payment pending chain confirmation', 409);
    }

    // Tamper simulation query for live refusal demonstration (unpaid 402 quote only)
    const tamperPayTo = url.searchParams.get('tamper_payto');
    if (tamperPayTo !== null) {
      if (signature) throw new HttpError('Tampered demo quote cannot be settled', 402);
      if (!isConcordiumAddress(tamperPayTo)) throw new HttpError('Invalid tamper_payto address', 400);
      const report = reports.get(leaseId);
      if (!report) return jsonResponse(404, { error: 'Unknown lease' });
      const receiptHash = report.meta.latest_receipt_hash;
      const resource = {
        url: origin + '/v1/reports/' + leaseId + '?receipt=' + receiptHash,
        description: 'Verifiable Execution Report Bundle',
        mimeType: 'application/json',
      };
      const tamperedTerms = {
        scheme: 'exact',
        network: NETWORK,
        amount: priceMicroCcd,
        asset: 'CCD',
        payTo: tamperPayTo,
        maxTimeoutSeconds: 120,
        extra: { feePayer },
      };
      const challenge = { x402Version: 2, error: 'Payment required', resource, accepts: [tamperedTerms] };
      console.log(JSON.stringify({ event: 'demo_tampered_402', leaseId, tamperPayTo }));
      return jsonResponse(402, challenge, { 'PAYMENT-REQUIRED': encodeBase64Json(challenge) });
    }

    const report = reports.get(leaseId);
    if (!report) return jsonResponse(404, { error: 'Unknown lease' });
    const receiptHash = report.meta.latest_receipt_hash;

    const terms = {
      scheme: 'exact',
      network: NETWORK,
      amount: priceMicroCcd,
      asset: 'CCD',
      payTo,
      maxTimeoutSeconds: 120,
      extra: { feePayer },
    };
    const resource = {
      url: origin + '/v1/reports/' + leaseId + '?receipt=' + receiptHash,
      description: 'Verifiable Execution Report Bundle',
      mimeType: 'application/json',
    };

    if (!signature) {
      if (url.searchParams.has('receipt') && url.searchParams.get('receipt')?.toLowerCase() !== receiptHash) {
        throw new HttpError('Report version changed', 409);
      }
      const challenge = { x402Version: 2, error: 'Payment required', resource, accepts: [terms] };
      return jsonResponse(402, challenge, { 'PAYMENT-REQUIRED': encodeBase64Json(challenge) });
    }

    const payment = decodeBase64Json(signature);
    const commitment = decodeBase64Json(request.headers.get('x-purchase-commitment'));
    const fingerprint = await sha256Hex(canonicalJson(payment));

    // Check existing purchase by payment fingerprint first
    const existingByFp = await stub.lookup({ fingerprint });
    if (existingByFp) {
      await verifySession(sessionHeader, existingByFp.purchaseId);
      if (canonicalJson(existingByFp.commitment) !== canonicalJson(commitment) ||
          canonicalJson(existingByFp.payment) !== canonicalJson(payment) ||
          (url.searchParams.has('receipt') && existingByFp.receiptHash !== url.searchParams.get('receipt')?.toLowerCase())) {
        throw new HttpError('Authorization differs from saved purchase', 409);
      }
      if (existingByFp.status === 'settled') return deliverRecord(existingByFp, true);
      if (existingByFp.candidateTxHash) {
        const verified = await verifyFinalizedViaWalletProxy(walletProxyUrl, existingByFp.candidateTxHash, {
          payer: existingByFp.payer,
          payTo: existingByFp.terms.payTo,
          amount: existingByFp.terms.amount,
          feePayer: existingByFp.terms.extra.feePayer,
        }, fetchImpl).catch(() => false);
        if (verified) {
          const settled = await stub.markSettled(existingByFp.purchaseId, existingByFp.candidateTxHash);
          return deliverRecord(settled, true);
        }
      }
      throw new HttpError('Payment pending chain confirmation', 409);
    }

    if (url.searchParams.has('receipt') && url.searchParams.get('receipt')?.toLowerCase() !== receiptHash) {
      throw new HttpError('Report version changed', 409);
    }

    const { payer } = await verifySignedPurchaseRequest(
      payment, commitment, origin, leaseId, receiptHash, terms, resource.url,
    );
    await verifySession(sessionHeader, commitment.purchase_id);

    // Step 1: Verify with facilitator BEFORE reserving/settling
    const verifyRes = await fetchImpl(new URL('/verify', facilitatorUrl).href, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/json' },
      signal: AbortSignal.timeout(45000),
      body: JSON.stringify({ x402Version: 2, paymentPayload: payment, paymentRequirements: terms }),
    }).catch(err => {
      console.error(JSON.stringify({ event: 'x402_verify_fetch_error', message: String(err?.message ?? err) }));
      throw new HttpError('Facilitator unavailable at /verify', 502);
    });
    if (verifyRes.status >= 300 && verifyRes.status < 400) {
      throw new HttpError('Unexpected redirect from facilitator at /verify', 502);
    }
    const verifyBody = await readBoundedJson(verifyRes).catch(() => {
      throw new HttpError('Invalid facilitator response at /verify', 502);
    });
    if (!verifyRes.ok || verifyBody?.isValid !== true || verifyBody.payer !== payer) {
      const reason = safeReason(verifyBody?.invalidReason ?? verifyBody?.error);
      console.log(JSON.stringify({ event: 'x402_verify_rejected', leaseId, payer, reason }));
      throw new HttpError('Payment verification failed: ' + reason, 402);
    }

    // Step 2: Short atomic reservation in Durable Object (released before /settle network I/O)
    const reservation = await stub.reserve({
      purchaseId: commitment.purchase_id.toLowerCase(),
      leaseId,
      receiptHash,
      payer,
      fingerprint,
      txHash: commitment.tx_hash.toLowerCase(),
      payment,
      commitment,
      bundle: report.bundle,
      terms,
      badge: badgeTokenAddress,
    });
    if (reservation.action === 'conflict') {
      throw new HttpError(reservation.error, reservation.status);
    }
    if (reservation.action === 'existing') {
      const rec = reservation.record;
      await verifySession(sessionHeader, rec.purchaseId);
      if (rec.status === 'settled') return deliverRecord(rec, true);
      throw new HttpError('Payment pending chain confirmation', 409);
    }

    // Step 3: Settle via facilitator (no lock held across network I/O)
    let settleRes;
    try {
      settleRes = await fetchImpl(new URL('/settle', facilitatorUrl).href, {
        method: 'POST',
        redirect: 'manual',
        headers: { 'content-type': 'application/json' },
        signal: AbortSignal.timeout(75000),
        body: JSON.stringify({ x402Version: 2, paymentPayload: payment, paymentRequirements: terms }),
      });
    } catch (err) {
      console.log(JSON.stringify({ event: 'x402_settle_timeout', leaseId, purchaseId: commitment.purchase_id, message: String(err?.message ?? err) }));
      throw new HttpError('Facilitator unavailable at /settle', 502);
    }
    if (settleRes.status >= 300 && settleRes.status < 400) {
      throw new HttpError('Unexpected redirect from facilitator at /settle', 502);
    }

    const settleBody = await readBoundedJson(settleRes).catch(() => null);
    const candidate = isHashHex(settleBody?.transaction) ? settleBody.transaction.toLowerCase() : null;

    if (settleRes.ok && settleBody?.success === true && settleBody.network === NETWORK &&
        settleBody.payer === payer && candidate) {
      const confirmed = await verifyFinalizedViaWalletProxy(walletProxyUrl, candidate, {
        payer, payTo, amount: terms.amount, feePayer,
      }, fetchImpl).catch(() => false);
      if (!confirmed) {
        await stub.recordCandidate(commitment.purchase_id, candidate);
        console.log(JSON.stringify({ event: 'x402_settle_pending_chain', leaseId, purchaseId: commitment.purchase_id, candidate }));
        throw new HttpError('Settlement requires chain confirmation', 502);
      }
      const settled = await stub.markSettled(commitment.purchase_id, candidate);
      console.log(JSON.stringify({ event: 'x402_settled', leaseId, purchaseId: commitment.purchase_id, transaction: candidate, payer }));
      return deliverRecord(settled, false);
    }

    const reason = safeReason(settleBody?.errorReason ?? settleBody?.error);
    const definite = (settleRes.status === 429 && reason === 'rate_limited') ||
      (settleBody?.success === false && !candidate && DEFINITE_REFUSALS.has(reason));
    if (definite) {
      await stub.release(commitment.purchase_id);
      console.log(JSON.stringify({ event: 'x402_settle_refused', leaseId, purchaseId: commitment.purchase_id, reason }));
      throw new HttpError('Settlement failed: ' + reason, 402);
    }
    if (candidate) await stub.recordCandidate(commitment.purchase_id, candidate);
    console.log(JSON.stringify({ event: 'x402_settle_uncertain', leaseId, purchaseId: commitment.purchase_id, reason }));
    throw new HttpError('Settlement failed: ' + reason, 502);
  } catch (error) {
    const status = error?.status ?? 500;
    if (status === 500) {
      console.error(JSON.stringify({ event: 'internal_error', path: url.pathname, message: String(error?.message ?? error) }));
    }
    return jsonResponse(status, { error: status === 500 ? 'Report service unavailable' : error.message });
  }
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};

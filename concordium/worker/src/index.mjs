import { DurableObject } from 'cloudflare:workers';
import { AGENT_CARD_TEXT, HARDWARE_PROFILE, INITIAL_REPORTS } from './assets.mjs';
import { DASHBOARD_JS, ATTESTATION_JS, CHECKOUT_JS, SESSION_TERMS_JS } from './browser-assets.mjs';

import { NETWORK, DEFINITE_REFUSALS, sha256Hex, encodeBase64Json, decodeBase64Json, isHashHex,
  isConcordiumAddress, safeReason, explorerUrl, canonicalJson, readBoundedJson, jsonResponse,
  HttpError, buildPurchaseTerms, expectedMemoHex, verifySession, verifySignedPurchaseRequest, verifyFinalizedViaWalletProxy } from './worker-payment.mjs';
export { buildPurchaseTerms, expectedMemoHex } from './worker-payment.mjs';
import { handleRobotRoutes, rentalFeePayer } from './robot-booking.mjs';
export { RobotBookingDO } from './robot-booking.mjs';
import { discoveryMessage } from './a2a-discovery.mjs';
import { dashboard } from './dashboard.mjs';
import { agentGuide } from './agent-guide.mjs';

async function verifyReportPayment(base, transaction, record, fetchImpl) {
  const { origin } = record.commitment;
  const { leaseId, receiptHash, purchaseId, terms, payer } = record;
  const fields = buildPurchaseTerms(origin, leaseId, receiptHash, terms, purchaseId);
  const memo = await expectedMemoHex(fields);
  return verifyFinalizedViaWalletProxy(base, transaction, {
    payer, payTo: terms.payTo, amount: terms.amount, feePayer: terms.extra.feePayer, memo,
  }, fetchImpl).catch(() => false);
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

const browserScripts = new Map([['/checkout.js', CHECKOUT_JS], ['/dashboard.js', DASHBOARD_JS],
  ['/attestation.js', ATTESTATION_JS], ['/session-terms.js', SESSION_TERMS_JS]]);

export async function handleRequest(request, env, { fetchImpl = fetch } = {}) {
  const url = new URL(request.url);
  const origin = url.origin;
  const payTo = env.PAY_TO;
  const feePayer = env.FEE_PAYER;
  const facilitatorUrl = env.FACILITATOR_URL || 'https://ccd-facilitator.fizzl.eu';
  const walletProxyUrl = env.WALLET_PROXY_URL || 'https://wallet-proxy.testnet.concordium.com';
  const badgeTokenAddress = env.BADGE_TOKEN_ADDRESS;
  const priceMicroCcd = String(env.PRICE_MICRO_CCD || '10000');

  try {
    if (url.pathname === '/a2a' && request.method === 'POST') return await discoveryMessage(request, origin, { bookings: true });
    const script = browserScripts.get(url.pathname);
    if (request.method === 'GET' && script !== undefined) {
      return new Response(script, { headers: { 'content-type': 'text/javascript; charset=utf-8',
        'cache-control': 'no-cache', 'x-content-type-options': 'nosniff' } });
    }
    if (url.pathname === '/' && request.method === 'GET') return dashboard(priceMicroCcd, origin, badgeTokenAddress, payTo, rentalFeePayer(env));
    if (url.pathname === '/agent-guide.md' && request.method === 'GET') {
      return agentGuide(origin, priceMicroCcd, payTo, rentalFeePayer(env), badgeTokenAddress, !!env.RENTAL_SPONSOR);
    }
    if (/^\/(?:v1|internal)\/robots\//.test(url.pathname)) return await handleRobotRoutes(request, env, { fetchImpl });
    if (request.method !== 'GET') return jsonResponse(405, { error: 'GET required' });

    if (url.pathname === '/hardware-profile.cell-1.json') {
      return new Response(JSON.stringify(HARDWARE_PROFILE, null, 2) + '\n', {
        headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-cache' },
      });
    }
    if (url.pathname === '/supported') return jsonResponse(200, { kinds: [{ x402Version: 2, scheme: 'exact',
      network: NETWORK, extra: { feePayer: rentalFeePayer(env) } }] });
    const reports = buildReportsMap();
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
        const verified = await verifyReportPayment(walletProxyUrl, candidate, saved, fetchImpl);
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
        const verified = await verifyReportPayment(walletProxyUrl, existingByFp.candidateTxHash, existingByFp, fetchImpl);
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
      const confirmed = await verifyReportPayment(walletProxyUrl, candidate, reservation.record, fetchImpl);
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

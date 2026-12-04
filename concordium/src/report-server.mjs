import { discoveryMessage } from '../worker/src/a2a-discovery.mjs';
import { createServer } from 'node:http';
import { AccountAddress } from '@concordium/web-sdk';
import { Transaction } from '@concordium/web-sdk/transactions';
import { checkAuthorization, purchaseTerms, recoveryId } from './payment.mjs';
import { legacyChallenges } from './legacy-recovery.mjs';
import { reconcileAuthorization, verifyFinalized } from './chain.mjs';
import { nodeClient } from './wallet-tools.mjs';
import { CARD_LIMIT, REPORT_LIMIT, fileBytes, responseJson, validateCard } from './limits.mjs';
import { isDeepStrictEqual } from 'node:util';
import { address, amount, args, check, config, decode, encode, explorer, hashHex, httpUrl, main, NETWORK, sha256 } from './config.mjs';
import { PurchaseError, PurchaseStore, signatureHash } from './purchase-store.mjs';
import { verifyExecutionReportBundle } from './v1-receipts.mjs';

const safeReason = value => typeof value === 'string' && /^[a-z_]{1,64}$/.test(value) ? value : 'unknown';
const definiteRefusals = new Set(['invalid_payload', 'invalid_payment_requirements', 'unsupported_scheme', 'invalid_network',
  'invalid_exact_recipient_mismatch', 'invalid_exact_asset_mismatch', 'invalid_exact_amount_mismatch', 'invalid_exact_expired',
  'invalid_exact_signature', 'insufficient_funds', 'seller_not_sponsored', 'seller_identity_not_verified',
  'seller_fee_credit_needed', 'fee_credit_not_read', 'facilitator_daily_limit', 'buyer_daily_limit']);

function json(res, status, value, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers });
  res.end(JSON.stringify(value));
}
function deliver(res, record, replay) {
  const { transactionHash: transaction, payer, purchaseId, terms, receiptHash } = record;
  const settlement = { success: true, transaction, payer, network: terms.network };
  const concordium_payment = { ...settlement, purchaseId, receiptHash, payTo: terms.payTo,
    amount: terms.amount, asset: terms.asset, ccdExplorerUrl: explorer(transaction) };
  json(res, 200, { idempotentReplay: replay, bundle: record.bundle, concordium_payment,
    concordium_agent: { badgeTokenAddress: record.badge } }, { 'PAYMENT-RESPONSE': encode(settlement) });
}
export async function createReportServer(options = {}) {
  const c = { ...config(), ...options };
  const store = new PurchaseStore(c.dataDir);
  const node = c.node ?? nodeClient();
  const payTo = address(c.tamperPayTo ?? c.payTo);
  const terms = { scheme: 'exact', network: NETWORK, amount: amount(c.price), asset: 'CCD', payTo,
    maxTimeoutSeconds: 120, extra: { feePayer: address(c.feePayer) } };
  const facilitator = httpUrl(c.facilitatorUrl);
  const fetchImpl = c.fetchImpl ?? fetch;
  const reports = new Map();
  const inputs = c.bundles ?? JSON.parse(await fileBytes(c.bundleFile, REPORT_LIMIT));
  function publicReport(input) {
    // Copy only the public report schema, never arbitrary fields from a V1 export.
    const { source, lease_id, platform_attestation_evidence_hex, client_pubkey, receipts } = input;
    const verified = verifyExecutionReportBundle(input);
    check(verified.valid, 'Invalid report: ' + verified.errors.join(', '));
    const cleanHex = hex => Buffer.from(hex, 'hex').toString('hex');
    const bundle = { source, lease_id: verified.leaseId, platform_attestation_evidence_hex: cleanHex(platform_attestation_evidence_hex),
      client_pubkey: cleanHex(client_pubkey), receipts: receipts.map(cleanHex) };
    if (input.terminal_receipt) bundle.terminal_receipt = cleanHex(input.terminal_receipt);
    if (source === 'synthetic_v1_fixture' && [1, 2, 3].includes(input.scope_mask)) bundle.scope_mask = input.scope_mask;
    return { verified, bundle };
  }
  for (const input of Array.isArray(inputs) ? inputs : [inputs]) {
    const { verified, bundle } = publicReport(input);
    check(!reports.has(verified.leaseId), 'Duplicate lease report');
    reports.set(verified.leaseId, { bundle, meta: { lease_id: verified.leaseId, claimed_source: verified.claimed_source, verification_level: verified.verification_level,
      latest_sequence: verified.latestSequence, latest_receipt_hash: verified.latestReceiptHash, price_micro_ccd: terms.amount } });
  }

  async function upstream(path, paymentPayload) {
    try {
      const response = await fetchImpl(new URL(path, facilitator), { method: 'POST', redirect: 'error',
        headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(75000),
        body: JSON.stringify({ x402Version: 2, paymentPayload, paymentRequirements: terms }) });
      return { ok: response.ok, status: response.status, result: await responseJson(response) };
    } catch { throw new PurchaseError('Facilitator unavailable at ' + path, 502); }
  }
  function requireSession(req, id) {
    try { check(recoveryId(req.headers['x-purchase-session']) === id, 'Invalid session'); }
    catch { throw new PurchaseError('Buyer session required', 403); }
  }
  async function recover(saved, tx) {
    if (saved.status === 'settled') return saved;
    // An interrupted /settle may have a hash even when its response is inconsistent.
    const candidate = tx || saved.candidateTxHash;
    if (candidate) {
      let verified;
      try { verified = await (c.chainVerifier ?? verifyFinalized)(saved, candidate, node); } catch { /* Search by nonce below. */ }
      if (verified === true) return store.finish(saved, { transaction: candidate });
    }
    const outcome = await (c.reconcile ?? reconcileAuthorization)(saved, node);
    if (outcome.status === 'settled') return store.finish(saved, { transaction: outcome.transaction });
    if (outcome.status === 'unused') {
      await store.finish(saved, { release: true });
      throw new PurchaseError('Authorization unused', 410);
    }
    throw new PurchaseError('Payment pending chain confirmation', 409);
  }
  const legacyProof = legacyChallenges();
  return createServer(async (req, res) => {
    try {
      const origin = httpUrl(c.serverUrl || ('http://127.0.0.1:' + req.socket.localPort)).origin;
      const url = new URL(req.url, origin);
      if (url.pathname === '/a2a' && req.method === 'POST') {
        const rpc = await discoveryMessage(new Request(url, { method: 'POST', body: req, duplex: 'half' }), origin, { bookings: false });
        return json(res, rpc.status, await rpc.json());
      }
      if (req.method !== 'GET') return json(res, 405, { error: 'GET required' });
      if (url.pathname === '/health') return json(res, 200, { status: 'ok', network: NETWORK,
        badgeTokenAddress: c.badgeTokenAddress, payTo, facilitatorUrl: facilitator.href, reportCount: reports.size });
      if (url.pathname === '/.well-known/agent-card.json') {
        const card = c.cardBytes ?? await fileBytes(c.cardFile, CARD_LIMIT);
        validateCard(card);
        res.writeHead(200, { 'Content-Type': 'application/json', 'X-Card-Sha256': sha256(card).toString('hex') });
        return res.end(card);
      }
      if (url.pathname === '/v1/reports') return json(res, 200, [...reports.values()].map(r => r.meta));
      if (!url.pathname.startsWith('/v1/reports/')) return json(res, 404, { error: 'Unknown endpoint' });
      const leaseId = hashHex(url.pathname.slice('/v1/reports/'.length));
      const signature = req.headers['payment-signature'];
      const purchaseId = req.headers['x-purchase-id'];
      const tx = req.headers['x-purchase-tx'] ?? url.searchParams.get('tx');
      if (purchaseId || tx) {
        if (signature) throw new PurchaseError('Use one recovery method per request');
        const saved = await store.lookup(leaseId, { purchaseId, transactionHash: tx });
        if (!saved || (url.searchParams.has('receipt') && saved.receiptHash !== url.searchParams.get('receipt')))
          return json(res, 404, { error: 'Purchase not found for report version' });
        if (!saved.commitment) {
          if (saved.status !== 'settled') throw new PurchaseError('Legacy settlement lacks a bound authorization');
          let challenge;
          try { challenge = await legacyProof(origin, saved, req.headers['x-purchase-proof'], node); }
          catch { throw new PurchaseError('Invalid buyer recovery proof', 403); }
          if (challenge) return json(res, 401, challenge);
          return deliver(res, { ...saved, bundle: publicReport(saved.bundle).bundle }, true);
        }
        requireSession(req, saved.purchaseId);
        return deliver(res, await recover(saved, tx), true);
      }
      let payment, commitment, fingerprint;
      if (signature) {
        try {
          payment = decode(signature);
          fingerprint = signatureHash(payment);
          commitment = decode(req.headers['x-purchase-commitment']);
        } catch { throw new PurchaseError('Invalid payment or purchase commitment', 402); }
        const saved = await store.lookup(leaseId, { fingerprint });
        if (saved) {
          requireSession(req, saved.purchaseId);
          if (saved.commitment?.origin !== origin || !isDeepStrictEqual(saved.commitment, commitment) ||
            !isDeepStrictEqual(payment, saved.payment) ||
            (url.searchParams.has('receipt') && saved.receiptHash !== url.searchParams.get('receipt')))
            throw new PurchaseError('Authorization differs from saved purchase');
          return deliver(res, await recover(saved), true);
        }
      }
      const report = reports.get(leaseId);
      if (!report) return json(res, 404, { error: 'Unknown lease' });
      const receiptHash = report.meta.latest_receipt_hash;
      if (url.searchParams.has('receipt') && url.searchParams.get('receipt') !== receiptHash)
        throw new PurchaseError('Report version changed');
      const resource = { url: origin + '/v1/reports/' + leaseId + '?receipt=' + receiptHash,
        description: 'Verifiable Execution Report Bundle', mimeType: 'application/json' };
      if (!signature) {
        const challenge = { x402Version: 2, error: 'Payment required', resource, accepts: [terms] };
        return json(res, 402, challenge, { 'PAYMENT-REQUIRED': encode(challenge) });
      }
      let signed;
      try {
        check(payment.x402Version === 2 && isDeepStrictEqual(payment.accepted, terms) &&
          payment.resource?.url === resource.url, 'Quote mismatch');
        signed = checkAuthorization(payment, commitment,
          purchaseTerms(origin, leaseId, receiptHash, terms, commitment.purchase_id));
      } catch { throw new PurchaseError('Invalid payment or purchase commitment', 402); }
      requireSession(req, commitment.purchase_id);
      const info = await node.getAccountInfo(signed.header.sender);
      let valid = false;
      try {
        valid = AccountAddress.isAlias(info.accountAddress, signed.header.sender) &&
          await Transaction.verifySignature(signed, signed.signatures.sender, info);
      } catch { /* SDK rejects malformed or unknown signing credentials. */ }
      if (!valid) throw new PurchaseError('Invalid sender signature', 402);
      const payer = AccountAddress.toBase58(signed.header.sender);
      const { record, replay } = await store.purchase({ leaseId, receiptHash, fingerprint, payer,
        purchaseId: commitment.purchase_id, txHash: commitment.tx_hash, payment, commitment,
        bundle: report.bundle, terms, badge: c.badgeTokenAddress,
        verify: async () => {
          const { ok, result } = await upstream('/verify', payment);
          if (!ok || result?.isValid !== true || result.payer !== payer)
            throw new PurchaseError('Payment verification failed: ' + safeReason(result?.invalidReason), 402);
        },
        settle: async (payer, record) => {
          const { ok, status, result } = await upstream('/settle', payment);
          const candidate = typeof result?.transaction === 'string' && /^[a-f0-9]{64}$/i.test(result.transaction)
            ? result.transaction.toLowerCase() : undefined;
          if (ok && result?.success === true && result.network === NETWORK && result.payer === payer && candidate) {
            let verified;
            try { verified = await (c.chainVerifier ?? verifyFinalized)(record, candidate, node); }
            catch { /* The chain or the facilitator response may be temporarily inconsistent. */ }
            if (verified === true) return candidate;
            const error = new PurchaseError('Settlement requires chain confirmation', 502);
            error.transactionHash = candidate;
            throw error;
          }
          const reason = safeReason(result?.errorReason ?? result?.error);
          const error = new PurchaseError('Settlement failed: ' + reason, 502);
          error.transactionHash = candidate;
          error.definite = (status === 429 && reason === 'rate_limited') ||
            (result?.success === false && (result.transaction === '' || result.transaction == null) && definiteRefusals.has(reason));
          if (error.definite) error.status = 402;
          throw error;
        } });
      deliver(res, record, replay);
    } catch (error) {
      const status = error.status ?? (error.message === 'Expected 32-byte hex' ? 400 : 500);
      json(res, status, { error: status === 500 ? 'Report service unavailable' : error.message });
    }
  });
}
main(import.meta.url, async () => {
  const { values } = args(['port', 'host', 'bundle', 'tamper-payto']);
  const c = config();
  const server = await createReportServer({ ...c, bundleFile: values.bundle ?? c.bundleFile, tamperPayTo: values['tamper-payto'] });
  server.listen(Number(values.port ?? process.env.PORT ?? 8080), values.host ?? '127.0.0.1',
    () => console.log('Report server listening on port ' + server.address().port));
});

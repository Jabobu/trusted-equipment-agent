import { readFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { AccountAddress } from '@concordium/web-sdk';
import { legacySummary, recoverLegacy } from './legacy-recovery.mjs';
import { purchaseTerms, recoveryId, signPurchase } from './payment.mjs';
import { reconcileAuthorization, verifyFinalized } from './chain.mjs';
import { CARD_LIMIT, REPORT_LIMIT, fileBytes, responseJson } from './limits.mjs';
import { decodePaymentResponseHeader } from '@x402/fetch';
import { address, amount, args, check, config, decode, encode, explorer, hashHex, httpUrl, main, NETWORK, sha256 } from './config.mjs';
import { verifyProviderTrust } from './mcp-client.mjs';
import { atomicWrite, withFileLock } from './purchase-store.mjs';
import { verifyExecutionReportBundle } from './v1-receipts.mjs';
import { loadSigner, nodeClient, trustedSponsors } from './wallet-tools.mjs';

const refusal = reason => ({ status: 'REFUSED_BEFORE_SIGNING', reason });
export async function runCustomerFlow(options = {}) {
  const c = { ...config(), ...options };
  const fetchImpl = c.fetchImpl ?? fetch;
  const mode = c.mode ?? 'x402';
  check(['badge-only', 'x402'].includes(mode), 'Unknown customer mode');
  const origin = httpUrl(c.serverUrl).origin;
  const leaseId = hashHex(c.leaseId);
  const url = new URL('/v1/reports/' + leaseId, origin);
  const get = (target, headers) => fetchImpl(target, { headers, redirect: 'error', signal: AbortSignal.timeout(95000) });
  const anchors = c.anchorsFile ? JSON.parse(await fileBytes(c.anchorsFile, CARD_LIMIT)) : c.anchors ?? c;
  const journalPath = hash => join(c.dataDir, 'customer', sha256(JSON.stringify([origin, leaseId, hash])).toString('hex') + '.json');
  async function readJournal(path) {
    try { return JSON.parse(await readFile(path, 'utf8')); }
    catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  }
  let entry = c.receiptHash && mode === 'x402' ? await readJournal(journalPath(hashHex(c.receiptHash))) : null;
  let legacy = !entry && c.receiptHash && mode === 'x402'
    ? await legacySummary(c.dataDir, origin, leaseId, hashHex(c.receiptHash)) : null;
  let terms, receiptHash, resource;
  if (entry && entry.status !== 'unused') {
    ({ terms, receiptHash } = entry);
  } else if (legacy) {
    receiptHash = legacy.receiptHash;
    terms = { payTo: legacy.provider.authorizedWallet };
  } else {
    const probe = await get(url);
    check(probe.status === 402, 'Expected 402 challenge, received ' + probe.status);
    const challenge = decode(probe.headers.get('payment-required'));
    await probe.body?.cancel();

    try {
      check(challenge.x402Version === 2 && challenge.accepts?.length === 1, 'Unsupported payment challenge');
      terms = challenge.accepts[0];
      check(terms.network === NETWORK && terms.scheme === 'exact' && terms.asset === 'CCD' &&
        terms.maxTimeoutSeconds === 120, 'Unsupported payment terms');
      address(terms.extra?.feePayer);
      amount(terms.amount);
      resource = challenge.resource;
      const resourceUrl = httpUrl(resource.url);
      check(resourceUrl.origin === origin && resourceUrl.pathname === url.pathname, 'Challenge resource mismatch');
      receiptHash = hashHex(resourceUrl.searchParams.get('receipt'));
      if (c.receiptHash) check(receiptHash === hashHex(c.receiptHash), 'Requested version has no buyer journal');
    } catch (error) { return refusal(error.message); }
    entry = await readJournal(journalPath(receiptHash));
    if (entry && entry.status !== 'unused' && mode === 'x402') terms = entry.terms;
    if (!entry && mode === 'x402') legacy = await legacySummary(c.dataDir, origin, leaseId, receiptHash);
  }

  const trust = await verifyProviderTrust({ ...c, expectedOrigin: origin, quotedPayTo: terms.payTo, fetchImpl });
  if (!trust.trusted) return refusal(trust.reason);
  const provider = { badge: trust.badge, tokenId: trust.tokenId, authorizedWallet: trust.authorizedWallet,
    registeredOrigin: trust.registeredOrigin, cardSha256: trust.cardSha256 };
  if (mode === 'badge-only') {
    if (!(c.bundle || c.bundleFile)) return { status: 'BADGE_VERIFIED', provider, receiptHash, evidenceStatus: 'bundle_unavailable' };
    const bundle = c.bundle ?? JSON.parse(await fileBytes(c.bundleFile, REPORT_LIMIT));
    const evidence = verifyExecutionReportBundle(bundle, anchors);
    check(evidence.valid && evidence.leaseId === leaseId && evidence.latestReceiptHash === receiptHash,
      'Local evidence failed report verification');
    return { status: 'BADGE_VERIFIED', provider, evidence };
  }
  if (legacy) {
    const body = await recoverLegacy(get, url, legacy, c.loadSigner ?? loadSigner);
    const evidence = verifyExecutionReportBundle(body.bundle, anchors);
    check(evidence.valid && evidence.leaseId === leaseId && evidence.latestReceiptHash === receiptHash &&
      body.concordium_payment?.transaction === legacy.transaction && body.concordium_payment.purchaseId === legacy.purchaseId,
      'Legacy purchase record mismatch');
    await atomicWrite(join(c.dataDir, 'customer', 'legacy-' + legacy.transaction + '.json'), JSON.stringify(body));
    return { status: 'SETTLEMENT_UNVERIFIED', reason: 'Original payment predates signed report commitments',
      purchaseId: legacy.purchaseId, transaction: legacy.transaction, evidence, provider };
  }
  const path = journalPath(receiptHash);
  let newPurchase = false;
  if (!entry || entry.status === 'unused') {
    const cap = c.maxMicroCcd === '0' ? 0n : BigInt(amount(c.maxMicroCcd));
    if (BigInt(terms.amount) > cap) return refusal('Spend cap exceeded');
    try {
      const sponsors = c.trustedFeePayer ? [address(c.trustedFeePayer)] : await trustedSponsors(c.facilitatorUrl, fetchImpl);
      check(sponsors.includes(terms.extra.feePayer), 'Untrusted fee payer');
    } catch (error) { return refusal(error.message); }
    const wallet = await (c.loadSigner ?? loadSigner)();
    if (AccountAddress.isAlias(wallet.accountAddress, AccountAddress.fromBase58(terms.extra.feePayer)))
      return refusal('Buyer cannot sponsor its own payment');
    const { nonce } = await (c.node ?? nodeClient()).getNextAccountNonce(wallet.accountAddress);
    entry = await withFileLock(path, async () => {
      const existing = await readJournal(path);
      if (existing && existing.status !== 'unused') return existing;
      const session = randomBytes(32).toString('hex');
      const purchaseId = recoveryId(session);
      const fields = purchaseTerms(origin, leaseId, receiptHash, terms, purchaseId);
      const { payment, commitment } = await signPurchase(wallet, nonce, fields, terms, resource);
      const pending = { status: 'pending', leaseId, receiptHash, purchaseId, session, payment, commitment,
        terms, txHash: commitment.tx_hash, payer: AccountAddress.toBase58(wallet.accountAddress) };
      await atomicWrite(path, JSON.stringify(pending));
      newPurchase = true;
      return pending;
    });
  }
  terms = entry.terms;
  const { payer, session, purchaseId } = entry;
  const recover = extra => get(url, { 'X-Purchase-Id': purchaseId, 'X-Purchase-Session': session, ...extra });
  let response = newPurchase ? null : await recover();
  if (!response || response.status === 404) {
    await response?.body?.cancel();
    response = await get(entry.payment.resource.url, { 'PAYMENT-SIGNATURE': encode(entry.payment),
      'X-Purchase-Commitment': encode(entry.commitment), 'X-Purchase-Session': session });
  }
  if (!response.ok) {
    const problem = await responseJson(response);
    if (!newPurchase && [402, 404, 409, 410].includes(response.status)) {
      // A provider refusal alone cannot make a previously disclosed signature safe to replace.
      const outcome = await (c.reconcile ?? reconcileAuthorization)(entry, c.node);
      if (outcome.status === 'unused') {
        await withFileLock(path, async () => {
          const current = await readJournal(path);
          if (current.purchaseId === purchaseId && current.status === 'pending')
            await atomicWrite(path, JSON.stringify({ ...current, status: 'unused' }));
        });
      } else if (outcome.status === 'settled') response = await recover({ 'X-Purchase-Tx': outcome.transaction });
    }
    check(response.ok, 'Paid request returned HTTP ' + response.status + ' ' + String(problem.error ?? '').slice(0, 160));
  }
  const settlement = decodePaymentResponseHeader(response.headers.get('payment-response') ?? '');
  const body = await responseJson(response, REPORT_LIMIT);
  const record = body.concordium_payment;
  const tx = hashHex(settlement.transaction);
  check(settlement.success === true && settlement.payer === payer && settlement.network === NETWORK &&
    tx === record.transaction && record.payer === payer && record.network === NETWORK && record.receiptHash === receiptHash &&
    record.purchaseId === purchaseId && record.payTo === terms.payTo && record.amount === terms.amount && record.asset === terms.asset &&
    body.concordium_agent?.badgeTokenAddress === trust.badge, 'Inconsistent payment receipt');
  let confirmed = false;
  try { confirmed = await (c.chainVerifier ?? verifyFinalized)(entry, tx, c.node); } catch { /* Unavailable or mismatched chain proof. */ }
  if (confirmed !== true) return { status: 'SETTLEMENT_UNVERIFIED', purchaseId, transaction: tx, provider };
  const evidence = verifyExecutionReportBundle(body.bundle, anchors);
  const valid = evidence.valid && evidence.leaseId === leaseId && evidence.latestReceiptHash === receiptHash;
  const result = { status: valid ? 'PAID_VERIFIED' : 'PAID_EVIDENCE_INVALID', leaseId, receiptHash,
    transaction: tx, purchaseId: record.purchaseId, amountMicroCcd: terms.amount, payer,
    ccdExplorerUrl: explorer(tx), provider, evidence };
  if (valid) {
    const receipt = { ...result, bundle: body.bundle, concordium_payment: record };
    await atomicWrite(join(c.dataDir, 'customer', tx + '.json'), JSON.stringify(receipt));
    await atomicWrite(path, JSON.stringify({ ...entry, transaction: tx, status: 'verified' }));
  }
  if (valid && c.verifyIdempotency) {
    const retry = await recover({ 'X-Purchase-Tx': tx });
    check(retry.ok, 'Could not recover persisted purchase');
    const replay = await responseJson(retry, REPORT_LIMIT);
    check(replay.idempotentReplay === true && isDeepStrictEqual(replay.concordium_payment, record) &&
      isDeepStrictEqual(replay.bundle, body.bundle), 'Purchase replay differs');
    result.idempotencyVerified = true;
  }
  return result;
}
main(import.meta.url, async () => {
  const { values } = args(['server-url', 'lease-id', 'badge', 'mode', 'max-micro-ccd', 'bundle', 'trusted-fee-payer', 'anchors', 'receipt-hash'], ['verify-idempotency']);
  const c = config();
  const result = await runCustomerFlow({ ...c, serverUrl: values['server-url'] ?? c.serverUrl,
    leaseId: values['lease-id'] ?? process.env.LEASE_ID, badgeTokenAddress: values.badge ?? c.badgeTokenAddress,
    receiptHash: values['receipt-hash'], trustedFeePayer: values['trusted-fee-payer'] ?? c.trustedFeePayer,
    anchorsFile: values.anchors ?? process.env.BUYER_ANCHORS_FILE, mode: values.mode ?? 'x402', maxMicroCcd: values['max-micro-ccd'] ?? c.maxMicroCcd,
    bundleFile: values.bundle ?? c.bundleFile, verifyIdempotency: values['verify-idempotency'] });
  console.log(result.status + '  ' + (result.ccdExplorerUrl ?? result.reason ?? result.provider.registeredOrigin));
  console.log(JSON.stringify(result, null, 2));
  if (!['BADGE_VERIFIED', 'PAID_VERIFIED'].includes(result.status)) process.exitCode = 1;
});

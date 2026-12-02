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
  if (!commitment || typeof commitment !== 'object' || !isHashHex(commitment.purchase_id) || !isHashHex(commitment.tx_hash)) {
    throw new HttpError('Invalid purchase commitment', 402);
  }
  const fields = buildPurchaseTerms(origin, leaseId, receiptHash, terms, commitment.purchase_id);
  return verifySignedFields(payment, commitment, fields, terms, resourceUrl);
}

export async function verifySignedFields(payment, commitment, fields, terms, resourceUrl) {
  if (!isHashHex(commitment?.tx_hash)) throw new HttpError('Invalid authorization hash', 402);
  if (!payment || typeof payment !== 'object' || payment.x402Version !== 2) {
    throw new HttpError('Invalid x402 version', 402);
  }
  if (canonicalJson(payment.accepted) !== canonicalJson(terms) || payment.resource?.url !== resourceUrl) {
    throw new HttpError('Quote mismatch', 402);
  }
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

async function proxyJson(url, fetchImpl) {
  const res = await fetchImpl(url.href, { redirect: 'manual', signal: AbortSignal.timeout(15000) });
  if (res.status >= 300 && res.status < 400) throw new HttpError('Unexpected wallet proxy redirect', 502);
  if (!res.ok) throw new HttpError('Wallet proxy unavailable', 502);
  return readBoundedJson(res);
}

async function* accountHistory(base, payer, fetchImpl) {
  const url = new URL('/v1/accTransactions/' + encodeURIComponent(payer), base);
  url.search = 'limit=100&order=d';
  let previous;
  for (;;) {
    const { transactions } = await proxyJson(url, fetchImpl);
    if (!Array.isArray(transactions)) throw new Error('Invalid account history');
    for (const tx of transactions) {
      if (!Number.isSafeInteger(tx.id) || (previous !== undefined && tx.id >= previous))
        throw new Error('Invalid history cursor');
      previous = tx.id;
      yield tx;
    }
    if (transactions.length < 100) return;
    url.searchParams.set('from', previous);
  }
}

export function matchesProxyMemo(value, expected) {
  return typeof value === 'string' && typeof expected === 'string' &&
    /^004b[0-9a-f]{150}$/.test(expected) && value.toLowerCase() === expected.slice(4);
}

async function verifyFinalizedViaWalletProxy(base, txHash, { payer, payTo, amount, feePayer, memo }, fetchImpl) {
  if (!/^004b[0-9a-f]{150}$/.test(memo) || !isHashHex(txHash)) return false;
  const url = new URL('/v0/submissionStatus/' + txHash.toLowerCase(), base);
  const status = await proxyJson(url, fetchImpl);
  if (status?.status !== 'finalized' || status.outcome !== 'success' ||
      status.transactionHash?.toLowerCase() !== txHash.toLowerCase() || status.sender !== payer ||
      status.to !== payTo || String(status.amount) !== String(amount) || status.sponsor?.sponsor !== feePayer) return false;
  if (Object.hasOwn(status, 'memo')) return matchesProxyMemo(status.memo, memo);
  for await (const tx of accountHistory(base, payer, fetchImpl)) {
    if (tx.transactionHash === txHash) return tx.details?.type === 'transferWithMemo' && matchesProxyMemo(tx.details.memo, memo);
  }
  return false;
}

export async function reconcileProxyPayment(base, s, fetchImpl) {
  const terms = s.accepts[0];
  const expected = { payer: s.payer, payTo: terms.payTo, amount: terms.amount, feePayer: terms.extra.feePayer,
    memo: s.expected_memo ?? await expectedMemoHex(s.fields) };
  const verify = hash => verifyFinalizedViaWalletProxy(base, hash, expected, fetchImpl);
  const candidate = s.candidate_tx_hash ?? s.candidate;
  if (candidate && await verify(candidate).catch(() => false)) return { transaction: candidate };
  const expiry = s.tx_expiry ?? s.hold_expires_at / 1000;
  if (Date.now() / 1000 <= expiry + 30) return;
  const nonce = await proxyJson(new URL('/v0/accNonce/' + encodeURIComponent(s.payer), base), fetchImpl).catch(() => null);
  const finalNonce = s.tx_nonce != null && nonce?.allFinal === true && Number.isSafeInteger(nonce.nonce) && nonce.nonce >= 1;
  if (finalNonce && BigInt(nonce.nonce) <= BigInt(s.tx_nonce)) return { unused: true };

  // History has no sender nonce. Account for every consumed nonce before
  // interpreting absence of the memo (the history index can lag the node).
  let outgoing = 0;
  let unresolved = false;
  for await (const tx of accountHistory(base, s.payer, fetchImpl)) {
    if (tx.origin?.type === 'self' && isHashHex(tx.transactionHash)) outgoing++;
    if (tx.origin?.type !== 'self' || tx.details?.type !== 'transferWithMemo') continue;
    const d = tx.details;
    if (d.outcome === 'reject' || (d.transferSource && d.transferSource !== s.payer) ||
        (d.transferDestination && d.transferDestination !== terms.payTo) ||
        (d.transferAmount != null && String(d.transferAmount) !== terms.amount) ||
        (tx.sponsor && tx.sponsor.sponsor !== expected.feePayer)) continue;
    if (typeof d.memo !== 'string') { unresolved = true; continue; }
    if (!matchesProxyMemo(d.memo, expected.memo)) continue;
    if (await verify(tx.transactionHash)) return { transaction: tx.transactionHash };
    unresolved = true;
  }
  if (finalNonce && !unresolved && outgoing === nonce.nonce - 1) return { unused: true };
}

export { NETWORK, DEFINITE_REFUSALS, hexToBytes, bytesToHex, sha256Hex, timingSafeEqualHex, encodeBase64Json,
  decodeBase64Json, isHashHex, isConcordiumAddress, safeReason, explorerUrl, canonicalJson, readBoundedJson,
  jsonResponse, HttpError, recoveryIdFromSession, verifySession, verifySignedPurchaseRequest,
  verifyFinalizedViaWalletProxy };

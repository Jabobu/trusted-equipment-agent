// Field order is part of the signed memo.
export function sessionPurchaseTermsV1(origin, robotId, sessionId, jobId, scopeMask, holdExpiresAt, terms) {
  return { v: 1, kind: 'robot_session', network: 'ccd:4221332d34e1694168c2a0c0b3fd0f27',
    origin, robot_id: robotId, session_id: sessionId, job_id: jobId, scope_mask: scopeMask,
    hold_expires_at: holdExpiresAt, amount: terms.amount, asset: terms.asset,
    pay_to: terms.payTo, fee_payer: terms.extra.feePayer };
}

export function sessionPurchaseTerms(origin, robotId, sessionId, jobId, scopeMask, holdExpiresAt, terms, evidence) {
  const { opening_challenge, opening_attestation_hash, hardware_profile_sha256 } = evidence;
  for (const value of [opening_challenge, opening_attestation_hash, hardware_profile_sha256])
    if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) throw Error('Invalid opening evidence commitment');
  const { amount, asset, pay_to, fee_payer, ...session } =
    sessionPurchaseTermsV1(origin, robotId, sessionId, jobId, scopeMask, holdExpiresAt, terms);
  return { ...session, v: 2, opening_challenge, opening_attestation_hash, hardware_profile_sha256, amount, asset, pay_to, fee_payer };
}

export function buildSponsorReceipt(terms, resource, ticket) {
  return { kind: 'x402-concordium-receipt', v: 1, network: terms.network, asset: terms.asset,
    amount: terms.amount, payTo: terms.payTo, resource, ticket };
}

export const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
export async function digest(bytes) {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
}
const utf8 = text => new TextEncoder().encode(text);
export const hashJson = value => digest(utf8(JSON.stringify(value)));
export const quoteUrl = (fields, hash) =>
  fields.origin + '/v1/robots/' + fields.robot_id + '/sessions/' + fields.session_id + '/quote/' + hash;

const encodeMemo = text => '004cd81858487846' + hex(utf8(text));
export const receiptMemoText = async receipt => 'x402r:' + await hashJson(receipt);
export async function expectedSponsorMemoHex(receipt) {
  return encodeMemo(await receiptMemoText(receipt));
}

const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const integer = value => (typeof value === 'number' || typeof value === 'string') &&
  /^\d+$/.test(String(value)) && Number.isSafeInteger(Number(value));
const keyIndex = key => /^(0|[1-9]\d{0,2})$/.test(key) && Number(key) < 256;

// The header specifies exactly one Ed25519 signature, indexed by credential and key.
function singleSignature(map) {
  if (!record(map) || Object.keys(map).length !== 1) return false;
  const [[credential, keys]] = Object.entries(map);
  if (!keyIndex(credential) || !record(keys) || Object.keys(keys).length !== 1) return false;
  const [[key, signature]] = Object.entries(keys);
  return keyIndex(key) && typeof signature === 'string' && /^[a-f0-9]{128}$/i.test(signature);
}

export function encodedAccount(address) {
  if (typeof address !== 'string' || address.length !== 50) throw Error('Invalid account');
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let value = 0n;
  for (const char of address) {
    const digit = alphabet.indexOf(char);
    if (digit < 0) throw Error('Invalid base58 account');
    value = value * 58n + BigInt(digit);
  }
  const encoded = value.toString(16).padStart(74, '0');
  if (encoded.length !== 74 || !encoded.startsWith('01')) throw Error('Invalid account version');
  return encoded;
}

// Concordium aliases share the first 29 address bytes after the version byte.
export const accountIdentity = address => encodedAccount(address).slice(2, 60);

export async function checkPreparedTransfer(prepared, { payer, terms, resource, holdExpiresAt = Infinity }) {
  const { transaction: tx, ticket } = prepared;
  const h = tx?.header, p = tx?.payload, signatures = tx?.signatures;
  if (typeof ticket !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(ticket))
    throw Error('Invalid prepare ticket');
  if (tx?.version !== 1 || h?.sender !== payer || [terms.payTo, terms.extra.feePayer].some(a => accountIdentity(a) === accountIdentity(payer)) ||
      h.sponsor?.account !== terms.extra.feePayer || !integer(h.sponsor.numSignatures) || Number(h.sponsor.numSignatures) !== 1 ||
      !singleSignature(signatures?.sponsor) || (signatures.sender !== undefined &&
      (!record(signatures.sender) || Object.keys(signatures.sender).length !== 0)))
    throw Error('Invalid prepared transaction header or signatures');
  const expiry = Number(h.expiry), now = Date.now();
  if (!integer(h.numSignatures ?? 1) || Number(h.numSignatures ?? 1) !== 1)
    throw Error('Browser wallet sponsored checkout currently supports single-signature accounts only.');
  if (!integer(h.nonce) || Number(h.nonce) < 1 || !integer(h.expiry) || expiry * 1000 <= now ||
      expiry > Math.min(Math.floor(now / 1000) + terms.maxTimeoutSeconds, Math.floor(holdExpiresAt / 1000)) + 15 ||
      holdExpiresAt <= now ||
      !integer(h.executionEnergyAmount) || Number(h.executionEnergyAmount) !== 300)
    throw Error('Invalid prepared transaction nonce, expiry or energy');
  const receipt = buildSponsorReceipt(terms, resource, ticket);
  const memo = await receiptMemoText(receipt);
  const expected_memo = encodeMemo(memo);
  if (p?.type !== 'transferWithMemo' || p.toAddress !== terms.payTo || String(p.amount) !== String(terms.amount) ||
      typeof p.memo !== 'string' || p.memo.toLowerCase() !== expected_memo)
    throw Error('Prepared transfer does not match the quote');
  if ((prepared.memo !== undefined && prepared.memo !== memo) ||
      (prepared.receipt !== undefined && JSON.stringify(prepared.receipt) !== JSON.stringify(receipt)))
    throw Error('Prepared receipt does not match the quote');
  return { receipt, memo, expected_memo };
}

export function toSignableSponsorTx(tx) {
  const { header: h, payload: p } = tx;
  const address = a => ({ address: a, toJSON: () => a, toString: () => a });
  const integerValue = (name, n) => ({ [name]: BigInt(n), toJSON: () => BigInt(n) });
  return { version: 1, signatures: tx.signatures, header: {
    sender: address(h.sender), nonce: integerValue('value', h.nonce),
    expiry: { expiryEpochSeconds: BigInt(h.expiry), toJSON: () => Number(h.expiry) },
    executionEnergyAmount: integerValue('value', h.executionEnergyAmount), numSignatures: BigInt(h.numSignatures ?? 1),
    sponsor: { account: address(h.sponsor.account), numSignatures: BigInt(h.sponsor.numSignatures ?? 1) },
  }, payload: { type: 22, toAddress: address(p.toAddress),
    amount: { microCcdAmount: BigInt(p.amount), toJSON: () => String(p.amount) },
    memo: { data: Uint8Array.from(p.memo.slice(4).match(/../g), byte => parseInt(byte, 16)), toJSON: () => p.memo },
  } };
}

import { isDeepStrictEqual } from 'node:util';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { AccountAddress } from '@concordium/web-sdk';
import { Transaction } from '@concordium/web-sdk/transactions';
import { address, amount, httpUrl, NETWORK } from '../src/config.mjs';
import { expectedMemoHex } from '../worker/src/worker-payment.mjs';
import { hashJson, quoteUrl, sessionPurchaseTerms } from '../worker/src/browser/session-terms.js';
import { verifyPlatformAttestationV1 } from '../worker/src/browser/attestation.js';

export class Refusal extends Error {
  constructor(code, status = 400) { super(code); this.status = status; }
}
export function requirePolicy(condition, reason = 'invalid_payload', status = 400) {
  if (!condition) throw new Refusal(reason, status);
}

function limit(env, key, fallback) {
  const value = env[key] ?? String(fallback);
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value)) || Number(value) < 1)
    throw Error('Invalid ' + key);
  return Number(value);
}

export function policyConfig(env, profileHash, hardwareProfile) {
  const origin = httpUrl(env.SERVER_URL).origin;
  const payTo = address(env.PAY_TO), sponsorAddress = address(env.RENTAL_FEE_PAYER);
  const holdKey = env.RENTAL_HOLD_KEY;
  if (typeof holdKey !== 'string' || !/^[0-9a-f]{64}$/i.test(holdKey) ||
      holdKey.toLowerCase() === env.RENTAL_SPONSOR_TOKEN?.toLowerCase()) throw Error('Expected a separate 32-byte RENTAL_HOLD_KEY');
  requirePolicy(!AccountAddress.isAlias(AccountAddress.fromBase58(payTo), AccountAddress.fromBase58(sponsorAddress)),
    'Sponsor and recipient must be separate accounts');
  if (env.HARDWARE_PROFILE_SHA256 && env.HARDWARE_PROFILE_SHA256 !== profileHash)
    throw Error('Hardware profile pin differs from the bundled profile');
  return { origin, payTo, sponsorAddress, profileHash, hardwareProfile, holdKey: Buffer.from(holdKey, 'hex'),
    priceMicroCcd: amount(env.PRICE_MICRO_CCD || '10000'),
    maxEnergy: limit(env, 'MAX_ENERGY', 1000), balanceFloor: limit(env, 'BALANCE_FLOOR_MICRO_CCD', 1000000),
    hourlyCount: limit(env, 'HOURLY_PAYMENT_CAP', 60), dailyCount: limit(env, 'DAILY_PAYMENT_CAP', 240),
    hourlyFees: limit(env, 'HOURLY_FEE_CAP_MICRO_CCD', 100000000), dailyFees: limit(env, 'DAILY_FEE_CAP_MICRO_CCD', 500000000) };
}

export function validateQuote(body, config) {
  const f = body?.fields;
  const terms = { scheme: 'exact', network: NETWORK, asset: 'CCD', amount: config.priceMicroCcd,
    payTo: config.payTo, maxTimeoutSeconds: 120, extra: { feePayer: config.sponsorAddress } };
  requirePolicy(isDeepStrictEqual(body?.paymentRequirements, terms), 'invalid_payment_requirements');
  requirePolicy(f && ['session_id','job_id','opening_challenge','opening_attestation_hash','hardware_profile_sha256']
    .every(k => typeof f[k] === 'string' && /^[0-9a-f]{64}$/.test(f[k])));
  requirePolicy(Number.isSafeInteger(f.hold_expires_at) && [1, 3].includes(f.scope_mask) &&
    f.hardware_profile_sha256 === config.profileHash);
  const expected = sessionPurchaseTerms(config.origin, 'cell-1', f.session_id, f.job_id, f.scope_mask,
    f.hold_expires_at, terms, f);
  // Strict field order is part of the memo and immutable resource URL.
  requirePolicy(JSON.stringify(f) === JSON.stringify(expected));
  return terms;
}

export function expiryLimit(fields, now = Date.now()) {
  return Math.min(Math.floor(now / 1000) + 120, Math.floor(fields.hold_expires_at / 1000));
}
export function checkTime(fields, expiry, browser, now = Date.now()) {
  requirePolicy(fields.hold_expires_at > now && expiry * 1000 > now &&
    expiry <= expiryLimit(fields, now) + (browser ? 15 : 0), 'invalid_exact_expired');
}
export function senderAccount(sender, config) {
  let account;
  try { account = AccountAddress.fromBase58(sender); } catch { throw new Refusal('invalid_sender'); }
  requirePolicy(![config.payTo, config.sponsorAddress].some(a => AccountAddress.isAlias(account, AccountAddress.fromBase58(a))),
    'invalid_sender');
  return account;
}

export async function checkResource(body) {
  requirePolicy(body.resource === quoteUrl(body.fields, await hashJson(body.fields)), 'invalid_resource');
}
export async function checkOpening(body, config) {
  const tag = createHmac('sha256', config.holdKey).update('concordium-rental-hold-v1\0')
    .update(JSON.stringify(body.fields)).digest();
  requirePolicy(typeof body.hold_mac === 'string' && /^[0-9a-f]{64}$/.test(body.hold_mac) &&
    timingSafeEqual(tag, Buffer.from(body.hold_mac, 'hex')), 'invalid_hold_proof');
  try {
    const att = await verifyPlatformAttestationV1(body.opening_attestation_hex, {
      expectedChallengeHex: body.fields.opening_challenge, hardwareProfile: config.hardwareProfile });
    requirePolicy(config.hardwareProfile && att.opening_attestation_hash === body.fields.opening_attestation_hash);
  } catch { throw new Refusal('invalid_opening'); }
}
export function energyCost(tx, config) {
  const energy = Transaction.getEnergyCost(tx).value;
  requirePolicy(energy > 0n && energy <= BigInt(config.maxEnergy), 'invalid_energy');
  return energy;
}
export async function cliTransaction(body, terms, config) {
  const payment = body.paymentPayload, f = body.fields;
  requirePolicy(body.x402Version === 2 && payment?.x402Version === 2 && isDeepStrictEqual(payment.accepted, terms) &&
    payment.resource?.url === config.origin + '/v1/robots/cell-1/sessions/' + f.session_id + '/pay');
  const json = payment.payload?.signedTransaction, h = json?.header, p = json?.payload;
  requirePolicy(json?.version === 1 && p?.type === 'transferWithMemo' && p.toAddress === terms.payTo &&
    String(p.amount) === terms.amount && p.memo === await expectedMemoHex(f));
  const uint = n => (typeof n === 'number' || typeof n === 'string') && /^\d+$/.test(String(n)) && Number.isSafeInteger(Number(n));
  requirePolicy(h?.sponsor?.account === config.sponsorAddress && uint(h.numSignatures) && Number(h.numSignatures) === 1 &&
    uint(h.sponsor.numSignatures) && Number(h.sponsor.numSignatures) === 1 && uint(h.nonce) && Number(h.nonce) > 0 &&
    uint(h.expiry));
  requirePolicy(uint(h.executionEnergyAmount) && Number(h.executionEnergyAmount) === 300, 'invalid_energy');
  senderAccount(h.sender, config);
  const oneIndex = map => map && typeof map === 'object' && !Array.isArray(map) && Object.keys(map).length === 1 &&
    /^(0|[1-9]\d{0,2})$/.test(Object.keys(map)[0]) && Number(Object.keys(map)[0]) < 256;
  const sig = json.signatures?.sender;
  const keys = oneIndex(sig) && Object.values(sig)[0];
  const signature = oneIndex(keys) && Object.values(keys)[0];
  const sponsorSlot = json.signatures?.sponsor;
  requirePolicy(typeof signature === 'string' && /^[0-9a-f]{128}$/i.test(signature) &&
    (sponsorSlot === undefined || sponsorSlot !== null && typeof sponsorSlot === 'object' &&
      !Array.isArray(sponsorSlot) && Object.keys(sponsorSlot).length === 0), 'invalid_exact_signature');
  let tx;
  try { tx = Transaction.signableFromJSON(json); } catch { throw new Refusal('invalid_payload'); }
  energyCost(tx, config);
  return tx;
}

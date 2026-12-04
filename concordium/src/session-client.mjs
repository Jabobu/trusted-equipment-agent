import { randomBytes, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { AccountAddress } from '@concordium/web-sdk';
import { address, amount, args, check, config, decode, encode, hashHex, httpUrl, main, NETWORK } from './config.mjs';
import { sessionPurchaseTerms, recoveryId, signSessionPurchase } from './payment.mjs';
import { reconcileAuthorization, verifyFinalizedSession } from './chain.mjs';
import { verifyProviderTrust } from './mcp-client.mjs';
import { loadSigner, nodeClient, trustedSponsors } from './wallet-tools.mjs';
import { atomicWrite } from './purchase-store.mjs';
import { parseReceiptV2, verifyExecutionReportBundle, verifySessionAgreement } from './v1-receipts.mjs';
import { fileBytes, responseJson, CARD_LIMIT } from './limits.mjs';

import { checkCardIdentity, extractCardHardwareProfile, hardwareProfileHash, measurements, verifyOpeningQuote, verifyPlatformAttestationV1 } from '../worker/src/browser/attestation.js';

function anchorHex(value) {
  if (value instanceof Uint8Array && value.length === 32) return Buffer.from(value).toString('hex');
  return hashHex(value);
}

export async function verifySessionEvidence(record, detail, anchors = {}) {
  const b = detail.bundle;
  check([1, 2].includes(record.v) && (!record.commitment || record.commitment.v === record.v), 'Unknown or inconsistent session version');
  let bundleAnchors = anchors;
  if (record.v === 2) {
    check(await hardwareProfileHash(record.hardware_profile) === record.hardware_profile_sha256, 'Journal hardware profile mismatch');
    bundleAnchors = { ...anchors, hardwareProfile: record.hardware_profile };
    const options = { hardwareProfile: record.hardware_profile };
    const pre = await verifyPlatformAttestationV1(record.opening_attestation_hex, { ...options, expectedChallengeHex: record.opening_challenge });
    check(pre.opening_attestation_hash === record.opening_attestation_hash && pre.receipt_public_key === record.attested_receipt_public_key,
      'Journal opening attestation mismatch');
    const dispatch = await verifyPlatformAttestationV1(b.platform_attestation_evidence_hex, options);
    check(dispatch.receipt_public_key === pre.receipt_public_key && (b.receipt_public_key === undefined ||
      b.receipt_public_key === pre.receipt_public_key), 'Receipt key changed at dispatch');
    if (b.platform_attestation_evidence_hex !== record.opening_attestation_hex) {
      check(b.prepayment_attestation_hex === record.opening_attestation_hex && b.prepayment_challenge_hex === record.opening_challenge &&
        dispatch.challenge !== pre.challenge, 'Missing pre-payment evidence for restart');
      if (anchors.expectedOpeningChallenge !== undefined) {
        check(anchorHex(anchors.expectedOpeningChallenge) === pre.challenge, 'Buyer opening challenge mismatch');
        bundleAnchors = { ...bundleAnchors, expectedOpeningChallenge: dispatch.challenge };
      }
    }
  }
  const result = verifyExecutionReportBundle(b, bundleAnchors);
  check(result.valid && result.leaseId === record.job_id && detail.session_id === record.session_id &&
    detail.scope_mask === record.scope_mask, 'Invalid session evidence: ' + result.errors.join(', '));
  check(b.source === 'jetson_optee_live' && verifySessionAgreement(b, record.job_id, record.scope_mask),
    'Lease agreement signature, scope or job mismatch');
  if (record.v === 2) {
    check(b.receipts.length <= (record.scope_mask === 3 ? 3 : 2) && b.receipts.slice(1).every(raw => {
      const receipt = parseReceiptV2(raw);
      return receipt.policy_verdict === 0 && !receipt.post_fk_ok && receipt.sensor_digest.some(Boolean) &&
        receipt.command_digest.some(Boolean);
    }), 'Invalid motion receipt or scope');
    if (record.bundle) check(b.platform_attestation_evidence_hex === record.bundle.platform_attestation_evidence_hex &&
      (!record.bundle.terminal_receipt || b.terminal_receipt === record.bundle.terminal_receipt), 'Previously verified evidence changed');
  }
  check(!record.bundle || record.bundle.receipts.every((r, i) => b.receipts[i] === r), 'Previously verified receipt changed');
  if (record.v === 2 && result.verification_level !== 'buyer_anchored')
    result.verification_level = record.buyer_profile_pinned ? 'hardware_pinned_buyer' : 'hardware_pinned_operator';
  return result;
}

export async function runSessionClient(command, options = {}) {
  const c = { ...config(), ...options };
  const origin = httpUrl(c.serverUrl).origin;
  const robot = c.robot ?? 'cell-1';
  check(/^[\w-]{1,64}$/.test(robot), 'Invalid robot ID');
  const base = origin + '/v1/robots/' + robot;
  const fetchImpl = c.fetchImpl ?? fetch;
  const request = (url, method = 'GET', body, headers) => fetchImpl(url, {
    method, redirect: 'error', headers: { 'content-type': 'application/json', ...headers },
    body: body && JSON.stringify(body), signal: AbortSignal.timeout(100000) });
  async function read(res) {
    const value = await responseJson(res);
    check(res.ok, value.error ?? 'Session HTTP ' + res.status);
    return value;
  }
  const path = id => join(c.dataDir, 'sessions', hashHex(id) + '.json');
  if (command === 'status') return read(await request(base + '/status'));
  check(['rent','refuse-demo','move','close'].includes(command), 'Unknown session command');
  const anchorsFile = c.anchorsFile ?? process.env.BUYER_ANCHORS_FILE;
  const anchors = anchorsFile ? JSON.parse(await fileBytes(anchorsFile, CARD_LIMIT)) : c.anchors;
  const requireAnchors = c.requireAnchors || !!anchorsFile;
  if (requireAnchors) {
    const required = ['expectedDeviceId', 'expectedAttestationKeyId', 'expectedOpeningChallenge',
      'expectedClientPubkey', 'expectedAgreementHash'];
    check(required.every(key => anchors?.[key]) && ['ta_shdr_measurement', 'ta_runtime_measurement',
      'tee_runtime_measurement'].every(key => anchors.expectedMeasurements?.[key]), 'Complete buyer anchors required');
  }
  const pause = c.sleep ?? sleep;
  const deadline = Date.now() + (c.timeoutMs ?? 600000);
  const profilePath = c.hardwareProfileFile ?? process.env.BUYER_HARDWARE_PROFILE_FILE;
  let buyerPin;
  try { if (profilePath) buyerPin = await hardwareProfileHash(JSON.parse(await fileBytes(profilePath, CARD_LIMIT))); }
  catch (error) { return { status: 'REFUSED_BEFORE_SIGNING', reason: error.message }; }
  let record;
  if (c.session) {
    record = JSON.parse(await fileBytes(path(c.session), CARD_LIMIT));
    check(record.origin === origin && record.robot_id === robot && record.session_id === recoveryId(record.secret) &&
      record.session_id === hashHex(c.session), 'Session journal target mismatch');
    if (buyerPin && record.hardware_profile_sha256 !== buyerPin)
      return { status: 'REFUSED_BEFORE_SIGNING', reason: 'Buyer hardware profile mismatch' };
  }
  if (!record || !record.payment) {
    check(['rent','refuse-demo'].includes(command), 'Supply --session <id>');
    const secret = record?.secret ?? randomBytes(32).toString('hex');
    const session_id = recoveryId(secret);
    const scope_mask = Number(record?.scope_mask ?? c.scope ?? 3);
    check([1,3].includes(scope_mask), 'Scope must be 1 or 3');
    const payTo = c.payTo ?? (await read(await request(origin + '/health'))).payTo;
    const trust = await verifyProviderTrust({ ...c, expectedOrigin: origin, quotedPayTo: payTo, fetchImpl });
    if (!trust.trusted) return { status: 'REFUSED_BEFORE_SIGNING', reason: trust.reason };
    let hardware;
    try {
      check(trust.tokenId === '1655', 'Expected registry badge #1655');
      checkCardIdentity(trust.card, { origin, badge: trust.badge, tokenId: trust.tokenId,
        owner: trust.ownerAccount, wallet: trust.authorizedWallet });
      hardware = await extractCardHardwareProfile(trust.card);
      check(!buyerPin || hardware.hardware_profile_sha256 === buyerPin, 'Buyer hardware profile mismatch');
    } catch (error) { return { status: 'REFUSED_BEFORE_SIGNING', reason: error.message }; }
    const opening_challenge = record?.opening_challenge ?? randomBytes(32).toString('hex');
    const probe = new URL(base + '/sessions');
    if (command === 'refuse-demo') probe.searchParams.set('tamper_payto', address(c.tamperPayto));
    let res, pending = false;
    do {
      res = await request(probe, 'POST', { scope_mask, opening_challenge }, { 'X-Session-Secret': secret });
      pending ||= res.status === 202;
      if (Date.now() >= deadline || (res.status !== 202 &&
          (pending || command !== 'rent' || !c.wait || ![409,429,503].includes(res.status)))) break;
      await res.body?.cancel();
      await pause(2000);
    } while (true);
    if (res.status !== 402) return { status: 'REFUSED_BEFORE_SIGNING', reason: (await responseJson(res)).error ?? 'Expected verified quote' };
    let q, terms, fields, att;
    try {
      q = decode(res.headers.get('payment-required'));
      check(JSON.stringify(q) === JSON.stringify(await responseJson(res)), 'Payment challenge differs from body');
      terms = q.accepts?.[0];
      check(address(terms?.payTo) === trust.authorizedWallet, 'Quoted payTo differs from registered wallet');
      check(command !== 'refuse-demo' && !q.demo_only, 'Demo quote cannot be signed');
      att = await verifyOpeningQuote(q, opening_challenge, hardware);
      fields = sessionPurchaseTerms(origin, robot, session_id, q.job_id, scope_mask, q.hold_expires_at, terms, q);
      check(q.v === 2 && JSON.stringify(fields) === JSON.stringify(q.fields), 'Quoted payment fields mismatch');
      if (record) {
        const prior = sessionPurchaseTerms(origin, robot, session_id, record.job_id, scope_mask, record.hold_expires_at, record.terms, record);
        check(record.card_sha256 === trust.cardSha256 && record.opening_attestation_hex === q.opening_attestation_hex &&
          JSON.stringify(prior) === JSON.stringify(fields), 'Journal differs from current quote');
      }
      const expected = { device_id: anchors?.expectedDeviceId, attestation_key_id: anchors?.expectedAttestationKeyId,
        challenge: anchors?.expectedOpeningChallenge,
        ...Object.fromEntries(measurements.map(key => [key, anchors?.expectedMeasurements?.[key]])) };
      for (const [key, value] of Object.entries(expected))
        if (value !== undefined) check(anchorHex(value) === att[key], 'Buyer opening anchor mismatch');
      check(q.x402Version === 2 && q.accepts.length === 1 && terms.network === NETWORK &&
        terms.asset === 'CCD' && terms.scheme === 'exact' && terms.maxTimeoutSeconds === 120, 'Unsupported payment terms');
      check(q.robot_id === robot && q.session_id === session_id && q.scope_mask === scope_mask &&
        hashHex(q.job_id) === q.job_id && q.resource.url === base + '/sessions/' + session_id + '/pay' &&
        Number.isSafeInteger(q.hold_expires_at) && q.hold_expires_at > Date.now(), 'Session quote mismatch');
      check(BigInt(amount(terms.amount)) <= BigInt(c.maxMicroCcd === '0' ? '0' : amount(c.maxMicroCcd)), 'Spend cap exceeded');
      const sponsors = c.trustedFeePayer ? [address(c.trustedFeePayer)] :
        await trustedSponsors(options.facilitatorUrl ?? c.rentalFacilitatorUrl ?? origin, fetchImpl);
      check(sponsors.includes(address(terms.extra.feePayer)), 'Untrusted fee payer');
    } catch (error) { return { status: 'REFUSED_BEFORE_SIGNING', reason: error.message }; }
    record = { ...fields, terms, secret, hardware_profile: hardware.profile, card_sha256: trust.cardSha256,
      buyer_profile_pinned: !!buyerPin || !!record?.buyer_profile_pinned, opening_attestation_hex: q.opening_attestation_hex,
      attested_receipt_public_key: att.receipt_public_key };
    await atomicWrite(path(session_id), JSON.stringify(record));
    c.onJournal?.(session_id);
    const wallet = await (c.loadSigner ?? loadSigner)();
    if (AccountAddress.isAlias(wallet.accountAddress, AccountAddress.fromBase58(terms.payTo)))
      return { status: 'REFUSED_BEFORE_SIGNING', reason: 'Buyer cannot pay its own account' };
    if (AccountAddress.isAlias(wallet.accountAddress, AccountAddress.fromBase58(terms.extra.feePayer)))
      return { status: 'REFUSED_BEFORE_SIGNING', reason: 'Buyer cannot sponsor its own payment' };
    const { nonce } = await (c.node ?? nodeClient()).getNextAccountNonce(wallet.accountAddress);
    check(Date.now() < record.hold_expires_at, 'Hold expired before signing');
    const signed = await signSessionPurchase(wallet, nonce, fields, terms, q.resource);
    record = { ...record, ...signed, payer: AccountAddress.toBase58(wallet.accountAddress), txHash: signed.commitment.tx_hash };
    await atomicWrite(path(session_id), JSON.stringify(record));
  }
  const url = base + '/sessions/' + record.session_id;
  const headers = { 'X-Session-Secret': record.secret };
  const unused = async () => {
    record.payment_state = 'unused';
    await atomicWrite(path(record.session_id), JSON.stringify(record));
    return { status: 'PAYMENT_UNUSED', payment_state: 'unused', session_id: record.session_id };
  };
  if (record.payment_state === 'unused') return unused();
  if (command === 'rent') {
    let response;
    let paid;
    for (;;) {
      const state = await read(await request(url));
      if (['settled', 'unused'].includes(state.payment_state)) { paid = state; break; }
      if (state.payment_state === 'unpaid' && state.booking_state !== 'EXPIRED') {
        response = await request(url + '/pay', 'POST', undefined, { ...headers,
          'PAYMENT-SIGNATURE': encode(record.payment), 'X-Purchase-Commitment': encode(record.commitment) });
        if (response.status !== 202 && response.status !== 409) { paid = await read(response); break; }
        await response.body?.cancel();
        if (response.status === 409) {
          const latest = await read(await request(url));
          if (latest.payment_state === 'unpaid' && latest.booking_state !== 'EXPIRED')
            throw Error('Payment refused for this hold');
        }
      }
      const outcome = await reconcileAuthorization(record, c.node).catch(() => null);
      if (outcome?.status === 'unused') return unused();
      if (outcome?.status === 'settled') {
        const reconciled = await read(await request(url + '/submit', 'POST', { transaction: outcome.transaction }, headers));
        if (reconciled.payment_state === 'settled') { paid = reconciled; break; }
      }
      check(Date.now() < deadline, 'Settlement pending for ' + record.session_id);
      await pause(2000);
    }
    if (paid.payment_state === 'unused') {
      const outcome = await reconcileAuthorization(record, c.node);
      check(outcome.status === 'unused', 'Worker release differs from buyer chain reconciliation');
      return unused();
    }
    check(await verifyFinalizedSession(record, paid.transaction, c.node), 'Payment verification failed');
    record.transaction = paid.transaction;
    await atomicWrite(path(record.session_id), JSON.stringify(record));
  } else if (command === 'move') {
    check(record.transaction, 'Resume rent to verify payment first');
    const queued = await read(await request(url + '/moves', 'POST',
      { move: c.move ?? 'B', idempotency_key: c.idempotencyKey ?? randomUUID() }, headers));
    check(queued.move.move === (c.move ?? 'B'), 'Idempotency key belongs to a different move');
  } else if (command === 'close') await read(await request(url + '/close', 'POST', undefined, headers));
  else throw new Error('refuse-demo requires a new probe');
  const move = command === 'rent' ? 'A' : (c.move ?? 'B');
  for (;;) {
    const detail = await read(await request(url));
    const done = command === 'close' ? detail.booking_state === 'AVAILABLE' && detail.bundle?.terminal_receipt :
      detail.moves.some(m => m.move === move && m.state === 'completed');
    if (done) {
      const evidence = await verifySessionEvidence(record, detail, anchors);
      const hardware_anchored = evidence.verification_level !== 'self_consistent_only';
      check(!requireAnchors || evidence.verification_level === 'buyer_anchored', 'Complete buyer anchors required');
      check(evidence.receiptCount >= (move === 'B' && command !== 'close' ? 3 : 2), 'Missing confirmed receipt');
      await atomicWrite(path(record.session_id), JSON.stringify({ ...record, bundle: detail.bundle }));
      const verdict = command === 'close' ? 'SESSION_VERIFIED' : 'MOVE_VERIFIED';
      return { status: verdict + (hardware_anchored ? '_ANCHORED' : '_SELF_CONSISTENT'),
        verification_level: evidence.verification_level, hardware_anchored, session_id: record.session_id,
        transaction: record.transaction, evidence, next: command === 'close' ? undefined :
          (record.scope_mask === 3 && move === 'A' ? ['move --session ' + record.session_id + ' --move B'] : [])
          .concat('close --session ' + record.session_id) };
    }
    check(Date.now() < deadline, 'Timed out waiting for ' + record.session_id);
    await pause(2000);
  }
}

main(import.meta.url, async () => {
  const { values, positionals } = args(['session','scope','move','idempotency-key','tamper-payto','hardware-profile','server-url','robot'], ['wait','require-anchors']);
  const result = await runSessionClient(positionals[0], { ...values, serverUrl: values['server-url'] ?? config().serverUrl,
    hardwareProfileFile: values['hardware-profile'], idempotencyKey: values['idempotency-key'], tamperPayto: values['tamper-payto'], requireAnchors: values['require-anchors'],
    onJournal: id => console.error('Session journal saved. Resume with rent --session ' + id) });
  console.log(JSON.stringify(result, null, 2));
  if (result.status === 'REFUSED_BEFORE_SIGNING' && positionals[0] !== 'refuse-demo') process.exitCode = 1;
});

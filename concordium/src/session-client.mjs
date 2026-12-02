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
import { verifyExecutionReportBundle, verifySessionAgreement } from './v1-receipts.mjs';
import { fileBytes, responseJson, CARD_LIMIT } from './limits.mjs';

export function verifySessionEvidence(record, detail, anchors = {}) {
  const b = detail.bundle;
  const result = verifyExecutionReportBundle(b, anchors);
  check(result.valid && result.leaseId === record.job_id && detail.session_id === record.session_id &&
    detail.scope_mask === record.scope_mask, 'Invalid session evidence: ' + result.errors.join(', '));
  check(b.source === 'jetson_optee_live' && verifySessionAgreement(b, record.job_id, record.scope_mask),
    'Lease agreement signature, scope or job mismatch');
  check(!record.bundle || record.bundle.receipts.every((r, i) => b.receipts[i] === r), 'Previously verified receipt changed');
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
  let record;
  if (c.session) {
    record = JSON.parse(await fileBytes(path(c.session), CARD_LIMIT));
    check(record.origin === origin && record.robot_id === robot && record.session_id === recoveryId(record.secret) &&
      record.session_id === hashHex(c.session), 'Session journal target mismatch');
  } else {
    check(['rent','refuse-demo'].includes(command), 'Supply --session <id>');
    const secret = randomBytes(32).toString('hex');
    const session_id = recoveryId(secret);
    const scope_mask = Number(c.scope ?? 3);
    check([1,3].includes(scope_mask), 'Scope must be 1 or 3');
    const payTo = c.payTo ?? (await read(await request(origin + '/health'))).payTo;
    const trust = await verifyProviderTrust({ ...c, expectedOrigin: origin, quotedPayTo: payTo, fetchImpl });
    if (!trust.trusted) return { status: 'REFUSED_BEFORE_SIGNING', reason: trust.reason };
    const probe = new URL(base + '/sessions');
    if (command === 'refuse-demo') probe.searchParams.set('tamper_payto', address(c.tamperPayto));
    let res;
    do {
      res = await request(probe, 'POST', { scope_mask }, { 'X-Session-Secret': secret });
      if (command !== 'rent' || !c.wait || ![409,429,503].includes(res.status) || Date.now() >= deadline) break;
      await res.body?.cancel();
      await pause(2000);
    } while (true);
    if (res.status !== 402) throw new Error((await responseJson(res)).error ?? 'Expected payment challenge');
    const q = decode(res.headers.get('payment-required'));
    await res.body?.cancel();
    const terms = q.accepts?.[0];
    try {
      check(q.x402Version === 2 && q.accepts.length === 1 && terms.network === NETWORK &&
        terms.asset === 'CCD' && terms.scheme === 'exact' && terms.maxTimeoutSeconds === 120, 'Unsupported payment terms');
      check(address(terms.payTo) === trust.authorizedWallet, 'Quoted payTo differs from registered wallet');
      check(q.robot_id === robot && q.session_id === session_id && q.scope_mask === scope_mask &&
        hashHex(q.job_id) === q.job_id && q.resource.url === base + '/sessions/' + session_id + '/pay' &&
        Number.isSafeInteger(q.hold_expires_at) && q.hold_expires_at > Date.now(), 'Session quote mismatch');
      check(BigInt(amount(terms.amount)) <= BigInt(c.maxMicroCcd === '0' ? '0' : amount(c.maxMicroCcd)), 'Spend cap exceeded');
      const sponsors = c.trustedFeePayer ? [address(c.trustedFeePayer)] : await trustedSponsors(c.facilitatorUrl, fetchImpl);
      check(sponsors.includes(address(terms.extra.feePayer)), 'Untrusted fee payer');
    } catch (error) { return { status: 'REFUSED_BEFORE_SIGNING', reason: error.message }; }
    check(command === 'rent', 'Demo payTo matched the authorized recipient');
    const wallet = await (c.loadSigner ?? loadSigner)();
    if (AccountAddress.isAlias(wallet.accountAddress, AccountAddress.fromBase58(terms.extra.feePayer)))
      return { status: 'REFUSED_BEFORE_SIGNING', reason: 'Buyer cannot sponsor its own payment' };
    const { nonce } = await (c.node ?? nodeClient()).getNextAccountNonce(wallet.accountAddress);
    const fields = sessionPurchaseTerms(origin, robot, session_id, q.job_id, scope_mask, q.hold_expires_at, terms);
    const signed = await signSessionPurchase(wallet, nonce, fields, terms, q.resource);
    record = { ...fields, terms, secret, ...signed, payer: AccountAddress.toBase58(wallet.accountAddress), txHash: signed.commitment.tx_hash };
    await atomicWrite(path(session_id), JSON.stringify(record));
    c.onJournal?.(session_id);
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
    let recovered;
    do {
      response = await request(url + '/pay', 'POST', undefined, { ...headers,
        'PAYMENT-SIGNATURE': encode(record.payment), 'X-Purchase-Commitment': encode(record.commitment),
        ...(recovered && { 'X-Purchase-Tx': recovered }) });
      if (response.status !== 202) break;
      await response.body?.cancel();
      if (!recovered) {
        const outcome = await reconcileAuthorization(record, c.node).catch(() => null);
        if (outcome?.status === 'unused') return unused();
        if (outcome?.status === 'settled') recovered = outcome.transaction;
      }
      check(Date.now() < deadline, 'Settlement pending for ' + record.session_id);
      await pause(2000);
    } while (true);
    const paid = await read(response);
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
      const evidence = verifySessionEvidence(record, detail, anchors);
      const hardware_anchored = evidence.verification_level === 'buyer_anchored';
      check(!requireAnchors || hardware_anchored, 'Complete buyer anchors required');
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
  const { values, positionals } = args(['session','scope','move','idempotency-key','tamper-payto','server-url','robot'], ['wait','require-anchors']);
  const result = await runSessionClient(positionals[0], { ...values, serverUrl: values['server-url'] ?? config().serverUrl,
    idempotencyKey: values['idempotency-key'], tamperPayto: values['tamper-payto'], requireAnchors: values['require-anchors'],
    onJournal: id => console.error('Session journal saved. Resume with rent --session ' + id) });
  console.log(JSON.stringify(result, null, 2));
  if (result.status === 'REFUSED_BEFORE_SIGNING' && positionals[0] !== 'refuse-demo') process.exitCode = 1;
});

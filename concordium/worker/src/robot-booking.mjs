import { HARDWARE_PROFILE, HARDWARE_PROFILE_SHA256 } from './assets.mjs';
import { verifyOpeningQuote, verifyPlatformAttestationV1, verifyRelayBundle } from './browser/attestation.js';
import { DurableObject } from 'cloudflare:workers';
import { sessionPurchaseTerms, sessionPurchaseTermsV1, accountHex, checkSessionDigest, validatePreparedTransaction } from './session-payment.mjs';
import { accountIdentity, quoteUrl, receiptMemoText } from './browser/session-terms.js';
import { NETWORK, DEFINITE_REFUSALS, HttpError, hexToBytes, bytesToHex, sha256Hex, timingSafeEqualHex,
  verifySession, recoveryIdFromSession, encodeBase64Json, decodeBase64Json, isHashHex,
  jsonResponse, readBoundedJson, verifySignedFields, expectedMemoHex, validSponsorToken,
  reconcileProxyPayment, verifyFinalizedViaWalletProxy, explorerUrl } from './worker-payment.mjs';

export const rentalFeePayer = env => env.RENTAL_FEE_PAYER || env.FEE_PAYER || '4nkWEqH5534jL4LkSQAuL6zZdZugaU171DXqVvWB7uHbecuYS6';

export function rentalSponsor(env, fetchImpl) {
  return async (path, body, session) => {
    const binding = env.RENTAL_SPONSOR;
    const headers = { 'content-type': 'application/json' };
    if (binding) {
      if (!validSponsorToken(env.RENTAL_SPONSOR_TOKEN)) throw new HttpError('Rental sponsor authentication unavailable', 502);
      headers.authorization = 'Bearer ' + env.RENTAL_SPONSOR_TOKEN;
    }
    const base = binding ? 'http://ccd-sponsor:8080' : env.FACILITATOR_URL || 'https://ccd-facilitator.fizzl.eu';
    const init = { method: 'POST', redirect: 'manual', headers, body: JSON.stringify(binding ?
      { ...body, fields: session.fields, opening_attestation_hex: session.opening_attestation_hex,
        hold_mac: session.hold_mac } : body),
      signal: AbortSignal.timeout(path === '/prepare' ? 30000 : 75000) };
    if (!binding) return fetchImpl(new URL(path, base), init);
    try { return await binding.fetch(new URL(path, base).href, init); }
    catch { throw new HttpError('Rental sponsor unavailable', 502); }
  };
}

const IDLE_TTL = 10 * 60_000;
const MAX_SNAPSHOT = 256 * 1024;
const privateRefusals = new Set(['invalid_energy', 'invalid_nonce', 'invalid_sender', 'invalid_opening', 'invalid_hold_proof',
  'sender_in_flight', 'sender_snapshot_stale', 'opening_already_used', 'sender_nonce_pending', 'sponsor_balance_floor']);
const fail = (error, status = 409) => ({ error, status });
const select = (value, keys) => Object.fromEntries(keys.filter(k => Object.hasOwn(value, k)).map(k => [k, value[k]]));
function publicSession(s) {
  const session = select(s, ['x402Version', 'robot_id', 'session_id', 'job_id', 'scope_mask', 'hold_expires_at',
    'resource', 'accepts', 'fields', 'booking_state', 'payment_state', 'motion_state', 'attestation_attempts',
    'attestation_error', 'attested_receipt_public_key', 'payer', 'transaction', 'payment_mode', 'explorer_url',
    'attestation_hash', 'receipt_hashes', 'terminal_receipt_hash', 'last_activity']);
  if (s.bundle) session.bundle = select(s.bundle, ['source', 'lease_id', 'scope_mask', 'receipts', 'terminal_receipt',
    'prc_agreement', 'client_pubkey', 'receipt_public_key', 'platform_attestation_evidence_hex',
    'prepayment_attestation_hex', 'prepayment_challenge_hex']);
  return { ...session, ...opening(s), moves: (s.moves ?? []).map(m => select(m, ['move', 'op', 'state', 'verdict', 'receipt_hash'])) };
}

function opening(s) {
  const { opening_challenge, opening_attestation_hash, opening_attestation_hex, hardware_profile_sha256, attestation_state } = s;
  return { opening_challenge, opening_attestation_hash, opening_attestation_hex, hardware_profile_sha256, attestation_state };
}

// Carry the verified snapshot across facilitator I/O and compare it inside the claim transaction.
function paymentSnapshot(s) {
  return JSON.stringify([opening(s), s.attested_receipt_public_key, s.fields, s.accepts, s.resource]);
}

function failAttestation(s, error) {
  Object.assign(s, { booking_state: 'EXPIRED', attestation_state: 'failed', attestation_error: error, command: null });
}

function clearPrepareLease(s) {
  delete s.preparing_token;
  delete s.preparing_until;
  delete s.preparing_sender;
}

function queue(s, type, move, key) {
  const command_id = crypto.randomUUID();
  s.command = { command_id, type, move, session_id: s.session_id, job_id: s.job_id,
    scope_mask: s.scope_mask, fields: s.fields, transaction: s.transaction, payer: s.payer };
  if (type === 'open_and_move') s.command.opening_attestation_hex = s.opening_attestation_hex;
  if (s.payment_mode === 'sponsor_first' && type === 'open_and_move')
    Object.assign(s.command, { payment_mode: s.payment_mode, prepare_ticket: s.prepare_ticket });
  if (type === 'close') {
    s.booking_state = 'CLOSING';
  } else {
    s.motion_state = 'executing';
    s.moves.push({ move, op: move === 'A' ? 0 : 1, idempotency_key: key, command_id, state: 'queued' });
  }
}

export class RobotBookingDO extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec('CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, active INTEGER, data TEXT NOT NULL)');
    this.sql.exec('CREATE UNIQUE INDEX IF NOT EXISTS single_active ON sessions(active) WHERE active = 1');
    this.sql.exec("CREATE INDEX IF NOT EXISTS session_challenges ON sessions(json_extract(data,'$.opening_challenge'))");
    this.sql.exec('CREATE TABLE IF NOT EXISTS rig (id INTEGER PRIMARY KEY, heartbeat INTEGER, ready INTEGER, ta TEXT)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS move_keys (session_id TEXT, key TEXT, move TEXT, PRIMARY KEY(session_id,key))');
    ctx.storage.transactionSync(() => {
      this.sql.exec("CREATE TABLE IF NOT EXISTS snapshot (id INTEGER PRIMARY KEY, stamp INTEGER, jpeg BLOB, seq INTEGER DEFAULT 0, kind TEXT DEFAULT 'checked')");
      const columns = this.sql.exec('PRAGMA table_info(snapshot)').toArray().map(column => column.name);
      if (!columns.includes('seq')) this.sql.exec('ALTER TABLE snapshot ADD COLUMN seq INTEGER DEFAULT 0');
      if (!columns.includes('kind')) this.sql.exec("ALTER TABLE snapshot ADD COLUMN kind TEXT DEFAULT 'checked'");
    });
  }

  save(s) {
    const active = Number(!['AVAILABLE','EXPIRED'].includes(s.booking_state));
    this.sql.exec('INSERT INTO sessions VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET active=excluded.active,data=excluded.data',
      s.session_id, active, JSON.stringify(s));
  }

  getQuote(id) {
    const row = this.sql.exec('SELECT data FROM sessions WHERE id=?', id).toArray()[0];
    if (!row) return fail('Unknown session', 404);
    const s = JSON.parse(row.data);
    const unknown = () => fail('Unknown quote', 404);
    if (![1, 2].includes(s.fields?.v) || s.accepts?.length !== 1 ||
        (s.fields.v === 2 && s.attestation_state !== 'verified')) return unknown();
    const { session_id, job_id, scope_mask, hold_expires_at } = s;
    try {
      const offered = s.accepts[0];
      const terms = select(offered, ['scheme', 'network', 'asset', 'amount', 'payTo', 'maxTimeoutSeconds']);
      terms.extra = select(offered.extra, ['feePayer']);
      const build = s.fields.v === 1 ? sessionPurchaseTermsV1 : sessionPurchaseTerms;
      const fields = build(s.fields.origin, s.robot_id, session_id, job_id, scope_mask, hold_expires_at, terms, s);
      if (JSON.stringify(fields) !== JSON.stringify(s.fields)) return unknown();
      return { v: fields.v, session_id, job_id, scope_mask, hold_expires_at, fields, accepts: [terms], ...opening(s) };
    } catch { return unknown(); }
  }

  async attestResult(data) {
    const result = { session_id: data.session_id, command_id: data.command_id };
    // Journal the first reply before crypto yields. After eviction an identical reply can resume verification.
    const reply = JSON.stringify([data.ta_state, data.attestation_error !== undefined,
      data.opening_attestation_hex, data.opening_attestation_hash, ...(data.hold_mac === undefined ? [] : [data.hold_mac])]);
    const hold = this.transition('attest_check', { ...result, reply });
    if (!hold.opening_challenge) return hold;
    try {
      if (data.attestation_error !== undefined) throw Error('Relay reported an attestation failure');
      if (data.ta_state !== 'idle') throw Error('TA must be idle');
      if (hold.require_hold_proof && !isHashHex(data.hold_mac)) throw Error('Missing relay hold commitment');
      const att = await verifyPlatformAttestationV1(data.opening_attestation_hex, {
        expectedChallengeHex: hold.opening_challenge, hardwareProfile: HARDWARE_PROFILE });
      if (data.opening_attestation_hash !== undefined && data.opening_attestation_hash !== att.opening_attestation_hash)
        throw Error('Attestation hash mismatch');
      Object.assign(result, { evidence: data.opening_attestation_hex, hash: att.opening_attestation_hash,
        receiptKey: att.receipt_public_key, hold_mac: data.hold_mac });
    } catch (error) { result.error = error.message || 'Invalid opening attestation'; }
    // Crypto yields. Recheck command ownership and expiry in the same write transaction.
    return this.transition('attested', result);
  }

  // Each invocation is synchronous, including expiry, state checks and command creation.
  transition(action, input = {}) {
    return this.ctx.storage.transactionSync(() => this.applyAction(action, input));
  }

  applyAction(action, input) {
    const now = Date.now();
    const row = this.sql.exec('SELECT data FROM sessions WHERE active=1').toArray()[0];
    let current = row && JSON.parse(row.data);
    if (current?.payment_state === 'unpaid' && now >= current.hold_expires_at) {
      if (current.attestation_state === 'pending') {
        failAttestation(current, 'Attestation hold expired');
      } else current.booking_state = 'EXPIRED';
      this.save(current);
      current = null;
    }
    if (current?.booking_state === 'IN_USE' && current.motion_state === 'waiting_for_buyer' &&
        now - current.last_activity >= IDLE_TTL) {
      queue(current, 'close');
      this.save(current);
    }
    const id = input.session_id;
    if (action === 'poll') this.sql.exec('INSERT OR REPLACE INTO rig VALUES (1, ?, ?, ?)',
      now, Number(input.controller_ready === true), input.ta_state);
    const rig = this.sql.exec('SELECT * FROM rig WHERE id=1').toArray()[0];
    const online = !!rig?.ready && now - rig.heartbeat <= 35000;
    const booking_state = current?.booking_state ?? 'AVAILABLE';
    if (action === 'settling') return current?.payment_state === 'settling' ? current : null;
    if (action === 'status') {
      const snapshot = this.sql.exec('SELECT stamp, kind FROM snapshot WHERE id=1').toArray()[0];
      const recent = this.sql.exec("SELECT data FROM sessions WHERE active=0 AND json_extract(data,'$.booking_state')='AVAILABLE' AND json_extract(data,'$.payment_state')='settled' ORDER BY rowid DESC LIMIT 8");
      return { booking_state, rig_online: online, ta_state: rig?.ta ?? 'unknown', last_heartbeat_at: rig?.heartbeat ?? null,
        controller_ready: !!rig?.ready, rig_label: online ? 'Online' : current ? 'Offline · Session still held' : 'Offline',
        active_session: current ? publicSession(current) : null,
        snapshot_at: snapshot?.stamp ?? null, snapshot_kind: snapshot?.kind ?? null,
        recent_sessions: recent.toArray().map(r => {
          const { session_id, job_id, scope_mask, transaction, motion_state, attestation_hash, terminal_receipt_hash } = JSON.parse(r.data);
          return { session_id, job_id, scope_mask, transaction, motion_state, attestation_hash, terminal_receipt_hash };
        }) };
    }
    if (action === 'poll') return { ok: true, booking_state, next_poll_ms: current ? 2000 : 5000, command: current?.command ?? null };
    const found = id && this.sql.exec('SELECT data FROM sessions WHERE id=?', id).toArray()[0];
    const s = found && JSON.parse(found.data);
    if (action === 'reserve') {
      if (s) {
        if (s.scope_mask !== input.scope_mask || s.opening_challenge !== input.opening_challenge)
          return fail('Reservation parameters changed');
        if (s.booking_state === 'EXPIRED') return fail(s.attestation_error ?? 'Hold expired', 410);
        if (s.booking_state !== 'RESERVED' || s.payment_state !== 'unpaid' ||
            !['pending', 'verified'].includes(s.attestation_state)) return fail('Session already claimed');
        return publicSession(s);
      }
      if (input.intakePaused) return fail('Rental intake is paused for maintenance', 503);
      if (input.sponsorUnavailable) return fail('Rental sponsor authentication unavailable', 503);
      if (current) return fail('Session already reserved');
      if (!online || rig.ta !== 'idle') return fail('Rig unavailable', 503);
      const [{ count }] = this.sql.exec(
        "SELECT count(*) AS count FROM sessions WHERE active=0 AND json_extract(data,'$.booking_state')='EXPIRED' AND json_extract(data,'$.hold_expires_at')>?",
        now - 300000).toArray();
      if (count >= 2) return fail('Cooldown after repeated unpaid holds', 429);
      if (this.sql.exec("SELECT 1 FROM sessions WHERE json_extract(data,'$.opening_challenge')=? LIMIT 1",
        input.opening_challenge).toArray().length) return fail('Opening challenge already used');
      const command = { type: 'attest', command_id: crypto.randomUUID(), session_id: id, job_id: input.job_id,
        opening_challenge: input.opening_challenge, hardware_profile_sha256: HARDWARE_PROFILE_SHA256 };
      if (input.require_hold_proof) Object.assign(command, { require_hold_proof: true,
        scope_mask: input.scope_mask, hold_expires_at: input.hold_expires_at });
      const held = { ...input, booking_state: 'RESERVED', payment_state: 'unpaid', motion_state: 'idle', moves: [],
        hardware_profile_sha256: HARDWARE_PROFILE_SHA256, attestation_state: 'pending', attestation_attempts: 1, attestation_command_id: command.command_id, command };
      this.save(held);
      return publicSession(held);
    }
    if (!s) return fail('Unknown session', 404);
    if (action === 'detail') return publicSession(s);
    if (action === 'attest_check' || action === 'attested') {
      if (!s.attestation_command_id || s.attestation_command_id !== input.command_id) return fail('Attestation command mismatch');
      if (action === 'attest_check' && s.attestation_reply !== undefined && s.attestation_reply !== input.reply &&
          s.booking_state === 'RESERVED' && s.payment_state === 'unpaid') {
        failAttestation(s, 'Conflicting relay attestation results');
        this.save(s);
      }
      if (s.attestation_state !== 'pending') return { ok: true, attestation_state: s.attestation_state };
      if (s.booking_state !== 'RESERVED' || s.payment_state !== 'unpaid' || s.command?.type !== 'attest' ||
          s.command.command_id !== input.command_id) return fail('Attestation hold changed');
      if (action === 'attest_check') {
        if (s.attestation_reply === undefined) {
          s.attestation_reply = input.reply;
          this.save(s);
        }
        return { opening_challenge: s.opening_challenge, require_hold_proof: s.require_hold_proof };
      }
      if (input.error) failAttestation(s, input.error);
      else {
        Object.assign(s, { attestation_state: 'verified', opening_attestation_hex: input.evidence,
          opening_attestation_hash: input.hash, attested_receipt_public_key: input.receiptKey, hold_mac: input.hold_mac, command: null });
        s.fields = sessionPurchaseTerms(new URL(s.resource.url).origin, s.robot_id, id, s.job_id, s.scope_mask,
          s.hold_expires_at, s.accepts[0], s);
      }
      this.save(s);
      return { ok: true, attestation_state: s.attestation_state };
    }
    if (['payment', 'prepare_check', 'claim'].includes(action)) {
      const retry = action === 'prepare_check' && s.payment_mode === 'sponsor_first' && s.payment_state === 'settling';
      if (s.booking_state !== 'RESERVED' || !Number.isSafeInteger(s.hold_expires_at) || now >= s.hold_expires_at || (s.payment_state !== 'unpaid' && !retry) ||
          s.attestation_state !== 'verified' || (action === 'claim' && s.fields?.v !== 2))
        return fail('Payment requires a verified, unexpired unpaid reservation');
    }
    if (action === 'invalid_opening') {
      if (s.booking_state === 'RESERVED' && s.payment_state === 'unpaid') {
        failAttestation(s, 'Stored opening evidence is invalid');
        this.save(s);
      }
      return { ok: true };
    }
    if (action === 'prepare_check') {
      if (s.payment_state === 'settling' && (s.payment_mode !== 'sponsor_first' ||
          s.payer !== input.sender || s.tx_expiry * 1000 <= now)) return fail('Session already settling');
      if (s.payment_state !== 'unpaid') return s;
      if (s.preparing_until > now) return fail('Preparation in progress');
      if (!online || rig.ta !== 'idle') return fail('Rig unavailable', 503);
      Object.assign(s, { preparing_token: crypto.randomUUID(), preparing_until: now + 35000, preparing_sender: input.sender });
      this.save(s);
      return s;
    }
    if (action === 'prepare_release') {
      if (s.preparing_token === input.preparing_token) {
        clearPrepareLease(s);
        this.save(s);
      }
      return { ok: true };
    }
    if (action === 'claim') {
      if (input.verified_snapshot !== paymentSnapshot(s)) return fail('Opening evidence changed during payment');
      delete input.verified_snapshot;
      if (!online || rig.ta !== 'idle') return fail('Rig unavailable', 503);
      if (input.payment_mode === 'sponsor_first' && (!s.preparing_token || s.preparing_token !== input.preparing_token ||
          s.preparing_sender !== input.payer || !(s.preparing_until > now))) return fail('Preparation lease expired or changed');
      const skew = input.payment_mode === 'sponsor_first' ? 15 : 0;
      if (Number(input.tx_expiry) * 1000 <= now || Number(input.tx_expiry) > Math.floor(now / 1000) + s.accepts[0].maxTimeoutSeconds + skew)
        return fail('Invalid transaction expiry', 402);
      Object.assign(s, input, { payment_state: 'settling', candidate_tx_hash: null });
      clearPrepareLease(s);
      delete s.reconcile_cursor;
      delete s.reconcile_progress;
    } else if (['candidate','refused','finalize','unused','restore_claim','reconcile_cursor'].includes(action)) {
      if (s.payment_state === 'settled' && action === 'finalize') return publicSession(s);
      if (s.payment_mode === 'sponsor_first' && s.fingerprint === input.fingerprint && ['settled', 'unused'].includes(s.payment_state) &&
          ['candidate', 'finalize', 'unused'].includes(action)) return publicSession(s);
      if (s.payment_state !== 'settling' || s.fingerprint !== input.fingerprint) return fail('Settlement changed');
      if (action === 'reconcile_cursor') {
        if (s.reconcile_cursor !== input.previous || (s.candidate_tx_hash ?? s.candidate) !== input.candidate)
          return fail('Settlement changed');
        if (input.cursor != null) {
          s.reconcile_cursor = input.cursor;
          s.reconcile_progress = input.progress;
        } else {
          delete s.reconcile_cursor;
          delete s.reconcile_progress;
        }
      }
      if (action === 'restore_claim' && s.tx_nonce == null) Object.assign(s, input);
      if (action === 'candidate' && (s.payment_mode !== 'sponsor_first' || !(s.candidate_tx_hash ?? s.candidate)))
        s.candidate_tx_hash = input.transaction;
      if (action === 'refused') {
        s.payment_state = 'unpaid';
        delete s.candidate;
        delete s.candidate_tx_hash;
      }
      if (action === 'unused') {
        if ((s.candidate_tx_hash ?? s.candidate) !== input.candidate) return fail('Settlement changed');
        Object.assign(s, { payment_state: 'unused', booking_state: 'AVAILABLE' });
      }
      if (action === 'finalize') {
        Object.assign(s, { payment_state: 'settled', transaction: input.transaction, explorer_url: explorerUrl(input.transaction),
          booking_state: 'IN_USE' });
        queue(s, 'open_and_move', 'A', null);
      }
    } else if (action === 'submit_check') {
      return s;
    } else if (action === 'payment') {
      return { ...publicSession(s), hold_mac: s.hold_mac, candidate: s.candidate_tx_hash ?? s.candidate,
        fingerprint: s.fingerprint, tx_nonce: s.tx_nonce };
    } else if (action === 'move') {
      const prior = this.sql.exec('SELECT move FROM move_keys WHERE session_id=? AND key=?', id, input.key).toArray()[0];
      const existing = s.moves.find(m => m.move === (prior?.move ?? input.move));
      if (existing) {
        if (!prior) this.sql.exec('INSERT INTO move_keys VALUES (?, ?, ?)', id, input.key, existing.move);
        return { idempotentReplay: true, move: existing };
      }
      if (s.booking_state !== 'IN_USE' || s.command) return fail('Session is busy');
      if (input.move === 'B' && !(s.scope_mask & 2)) return fail('Outside session scope', 403);
      this.sql.exec('INSERT INTO move_keys VALUES (?, ?, ?)', id, input.key, input.move);
      queue(s, 'move', input.move, input.key);
      this.save(s);
      return { idempotentReplay: false, move: s.moves.at(-1) };
    } else if (action === 'close') {
      if (['AVAILABLE','CLOSING'].includes(s.booking_state)) return publicSession(s);
      if (s.booking_state !== 'IN_USE') return fail('Session is busy');
      if (s.command) s.booking_state = 'CLOSING';
      else queue(s, 'close');
    } else if (action === 'result') {
      if (s.last_result && s.last_result === input.command_id) return { ok: true };
      if (!s.command || s.command.type === 'attest' || s.command.command_id !== input.command_id) return fail('Command mismatch');
      if (input.bundle?.lease_id !== s.job_id || (s.bundle && !s.bundle.receipts.every((r,i) => input.bundle.receipts[i] === r))) {
        return fail('Evidence differs from session');
      }
      if (s.bundle && s.bundle.platform_attestation_evidence_hex !== input.bundle.platform_attestation_evidence_hex)
        return fail('Dispatch attestation changed');
      if (s.command.type === 'close') {
        if (input.bundle.receipts.length !== s.bundle?.receipts.length || input.ta_state !== 'idle' || !input.bundle?.terminal_receipt) return fail('Close requires terminal receipt and idle TA');
        s.booking_state = 'AVAILABLE';
        s.motion_state = 'idle';
        this.sql.exec("UPDATE rig SET ta='idle',ready=0 WHERE id=1");
      } else {
        if (input.ta_state !== 'active' || input.bundle.terminal_receipt || input.bundle?.receipts?.length !== (s.command.move === 'A' ? 2 : 3) ||
            input.verdict !== 'CONFORMANT') return fail('Missing confirmed move evidence');
        Object.assign(s.moves.at(-1), { state: 'completed', verdict: input.verdict, receipt_hash: input.receipt_hash });
        s.motion_state = 'waiting_for_buyer';
      }
      Object.assign(s, { bundle: input.bundle, attestation_hash: input.attestation_hash,
        receipt_hashes: input.receipt_hashes, terminal_receipt_hash: input.terminal_receipt_hash,
        last_result: input.command_id, last_activity: now, command: null });
      if (s.booking_state === 'CLOSING') queue(s, 'close');
    } else return fail('Unknown action', 404);
    this.save(s);
    if (action === 'result') return { ok: true };
    return action === 'claim' ? { claimed: true } : publicSession(s);
  }

  putSnapshot(jpeg, { seq = 0, kind = 'checked' } = {}) {
    const updated = this.sql.exec(`INSERT INTO snapshot (id, stamp, jpeg, seq, kind) VALUES (1, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET stamp=max(snapshot.stamp+1, excluded.stamp),
        jpeg=excluded.jpeg, seq=excluded.seq, kind=excluded.kind
      WHERE excluded.seq=0 OR excluded.seq>snapshot.seq OR
        (excluded.seq=snapshot.seq AND (snapshot.kind!='checked' OR excluded.kind!='preview'))
      RETURNING stamp`, Date.now(), jpeg, seq, kind).toArray();
    return updated.length ? { ok: true } : { ok: true, ignored: true };
  }
  getSnapshot() { return this.sql.exec('SELECT * FROM snapshot').toArray()[0] ?? null; }
}

function checked(result) {
  if (result.error) throw new HttpError(result.error, result.status);
  return result;
}

async function checkPayableOpening(s, run) {
  try {
    const att = await verifyOpeningQuote(s, s.opening_challenge, { profile: HARDWARE_PROFILE,
      hardware_profile_sha256: HARDWARE_PROFILE_SHA256 });
    const fields = sessionPurchaseTerms(new URL(s.resource.url).origin, s.robot_id, s.session_id, s.job_id,
      s.scope_mask, s.hold_expires_at, s.accepts[0], s);
    if (JSON.stringify(fields) !== JSON.stringify(s.fields) || att.receipt_public_key !== s.attested_receipt_public_key)
      throw Error('Stored commitment mismatch');
  } catch {
    await run('invalid_opening');
    throw new HttpError('Stored opening evidence is invalid', 409);
  }
  if (Date.now() >= s.hold_expires_at) throw new HttpError('Hold expired', 409);
}

async function pay(request, env, stub, session_id, fetchImpl) {
  const run = async (action, data) => checked(await stub.transition(action, { session_id, ...data }));
  const s = await run('payment');
  await checkPayableOpening(s, run);
  if (s.accepts[0].payTo !== env.PAY_TO) throw new HttpError('Demo quote cannot be paid', 409);
  const payment = decodeBase64Json(request.headers.get('payment-signature'));
  const commitment = decodeBase64Json(request.headers.get('x-purchase-commitment'));
  const terms = s.accepts[0];
  const { payer } = await verifySignedFields(payment, commitment, s.fields, terms, s.resource.url);
  await checkSessionDigest(payment.payload.signedTransaction, commitment.tx_hash);
  const fingerprint = commitment.tx_hash;
  const { nonce, expiry } = payment.payload.signedTransaction.header;
  const authorization = { payer, fingerprint, commitment, tx_nonce: String(nonce), tx_expiry: Number(expiry),
    expected_memo: await expectedMemoHex(s.fields) };
  const pending = () => jsonResponse(202, { payment_state: 'settling', session_id });
  const facilitator = async path => {
    const res = await rentalSponsor(env, fetchImpl)(path, { x402Version: 2, paymentPayload: payment, paymentRequirements: terms }, s);
    if (res.status >= 300 && res.status < 400) throw new HttpError('Unexpected facilitator redirect', 502);
    const result = await readBoundedJson(res, 32768).catch(() => null);
    if (!result || typeof result !== 'object') throw new HttpError('Invalid facilitator response', 502);
    return { ok: res.ok, status: res.status, body: result };
  };
  const verify = await facilitator('/verify');
  if (!verify.ok || verify.body.isValid !== true || verify.body.payer !== payer) {
    const reason = verify.body.invalidReason;
    const detail = DEFINITE_REFUSALS.has(reason) ? ' (' + reason + ')' : '';
    const status = verify.status >= 500 || verify.status === 401 || verify.status === 403 ? 502 :
      verify.status === 429 ? 429 : 402;
    throw new HttpError('Payment verification failed' + detail, status);
  }
  if (!(await run('claim', { ...authorization, verified_snapshot: paymentSnapshot(s) })).claimed) return pending();
  const settle = await facilitator('/settle').catch(() => null);
  if (!settle) return pending();
  const transaction = settle.body.transaction;
  if (!settle.ok || settle.body.success !== true || settle.body.network !== NETWORK ||
      settle.body.payer !== payer || !isHashHex(transaction)) {
    const reason = settle.body.errorReason;
    const refused = DEFINITE_REFUSALS.has(reason) || (env.RENTAL_SPONSOR && privateRefusals.has(reason));
    if (!transaction && ((settle.body.success === false && refused) || (settle.status === 429 && reason === 'rate_limited'))) {
      await run('refused', { fingerprint });
      throw new HttpError('Settlement refused', 402);
    }
    if (isHashHex(transaction)) await run('candidate', { fingerprint, transaction });
    return pending();
  }
  await run('candidate', { fingerprint, transaction });
  const verified = await verifyFinalizedViaWalletProxy(env.WALLET_PROXY_URL || 'https://wallet-proxy.testnet.concordium.com',
    transaction, { payer, payTo: terms.payTo, feePayer: terms.extra.feePayer, amount: terms.amount,
      memo: authorization.expected_memo }, fetchImpl).catch(() => false);
  if (!verified) return pending();
  console.log(JSON.stringify({ event: 'robot_session_paid', session_id, transaction }));
  return jsonResponse(200, await run('finalize', { fingerprint, transaction }));
}

const unusedSession = session_id => jsonResponse(200, { session_id, payment_state: 'unused' });

async function preparedResponse(s) {
  const { session_id, job_id, scope_mask, hold_expires_at, fields, accepts } = s;
  return jsonResponse(200, { v: fields.v, session_id, job_id, scope_mask, hold_expires_at, fields, accepts, ...opening(s),
    quote_resource: s.prepare_resource, ticket: s.prepare_ticket, expiry: s.tx_expiry,
    memo: await receiptMemoText(s.prepare_receipt), expected_memo: s.expected_memo,
    receipt: s.prepare_receipt, transaction: s.prepared_transaction });
}

async function prepare(request, env, run, session_id, fetchImpl) {
  const { sender } = await readInput(request);
  await accountHex(sender);
  const s = await run('prepare_check', { sender });
  try {
    await checkPayableOpening(s, run);
    const terms = s.accepts[0], resource = quoteUrl(s.fields, await sha256Hex(JSON.stringify(s.fields)));
    if (terms.payTo !== env.PAY_TO) throw new HttpError('Demo quote cannot be paid', 409);
    if (s.payment_state === 'settling') {
      const current = await run('prepare_check', { sender });
      if (current.payment_state !== 'settling' || current.fingerprint !== s.fingerprint)
        throw new HttpError('Preparation changed', 409);
      return preparedResponse(current);
    }
    if (sender === terms.payTo || sender === terms.extra.feePayer)
      throw new HttpError('Buyer account cannot be the provider or sponsor wallet.', 400);
    if ([terms.payTo, terms.extra.feePayer].some(a => accountIdentity(a) === accountIdentity(sender)))
      throw new HttpError('Sender cannot match sponsor or recipient', 402);
    const res = await rentalSponsor(env, fetchImpl)('/prepare', { paymentRequirements: terms, sender, resource }, s);
    if (res.status === 429) throw new HttpError('Sponsor preparation rate limit reached. Please try again later.', 429);
    if (res.status !== 200) {
      const errBody = await readBoundedJson(res, 8192).catch(() => null);
      const code = errBody?.error;
      if (code === 'insufficient_funds') throw new HttpError('Insufficient test CCD balance in selected wallet.', 400);
      if (code === 'invalid_sender') throw new HttpError('Selected account was not found on Concordium testnet.', 400);
      if (res.status === 400) throw new HttpError('Facilitator rejected payment preparation.', 400);
      throw new HttpError('Facilitator preparation failed', 502);
    }
    const prepared = await readBoundedJson(res, 32768).catch(() => { throw new HttpError('Invalid facilitator response', 502); });
    const { receipt, expected_memo } = await validatePreparedTransaction(prepared, { payer: sender, terms, resource,
      holdExpiresAt: env.RENTAL_SPONSOR ? s.hold_expires_at : undefined });
    const { ticket, transaction: tx } = prepared;
    const claim = { preparing_token: s.preparing_token, payment_mode: 'sponsor_first', payer: sender, fingerprint: await sha256Hex('sponsor_first:' + ticket),
      tx_nonce: String(tx.header.nonce), tx_expiry: Number(tx.header.expiry), expected_memo,
      prepare_ticket: ticket, prepare_resource: resource, prepared_transaction: tx, prepare_receipt: receipt };
    if (!(await run('claim', { ...claim, verified_snapshot: paymentSnapshot(s) })).claimed) throw new HttpError('Session already claimed', 409);
    return preparedResponse({ ...s, ...claim });
  } catch (error) {
    if (s.preparing_token) await run('prepare_release', { preparing_token: s.preparing_token });
    throw error;
  }
}

async function reconcile(stub, env, hold, fetchImpl) {
  const outcome = await reconcileProxyPayment(env.WALLET_PROXY_URL || 'https://wallet-proxy.testnet.concordium.com',
    hold, fetchImpl).catch(() => null);
  if (!outcome) return;
  const claim = { session_id: hold.session_id, fingerprint: hold.fingerprint, candidate: hold.candidate_tx_hash ?? hold.candidate };
  if ('cursor' in outcome) await stub.transition('reconcile_cursor', { ...claim, previous: hold.reconcile_cursor, ...outcome });
  else await stub.transition(outcome.unused ? 'unused' : 'finalize', { ...claim, transaction: outcome.transaction });
}

async function submit(request, env, stub, session_id, fetchImpl) {
  const { transaction } = await readInput(request);
  if (transaction !== undefined && !isHashHex(transaction)) throw new HttpError('Invalid transaction hash');
  const read = async () => checked(await stub.transition('submit_check', { session_id }));
  let s = await read();
  if (s.payment_state === 'settling') {
    if (transaction && !(s.candidate_tx_hash ?? s.candidate)) {
      checked(await stub.transition('candidate', { session_id, fingerprint: s.fingerprint, transaction: transaction.toLowerCase() }));
      s = await read();
    }
    if (s.payment_state === 'settling') {
      await reconcile(stub, env, s, fetchImpl);
      s = await read();
    }
    if (s.payment_state === 'settling') return jsonResponse(202, { payment_state: 'settling', session_id,
      candidate_tx_hash: s.candidate_tx_hash ?? s.candidate ?? null });
  }
  if (s.payment_state === 'unused') return unusedSession(session_id);
  if (s.payment_state === 'settled') return jsonResponse(200, publicSession(s));
  throw new HttpError('Session has no pending payment', 409);
}

async function readInput(request) {
  try {
    const data = request.body ? await readBoundedJson(request, 32768) : {};
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error();
    return data;
  }
  catch { throw new HttpError('Invalid or oversized JSON', 400); }
}

async function snapshotBytes(request) {
  if (request.headers.get('content-type') !== 'image/jpeg') throw new HttpError('Expected image/jpeg', 415);
  let size = 0;
  const bytes = new Uint8Array(MAX_SNAPSHOT);
  const reader = request.body?.getReader();
  if (!reader) throw new HttpError('Empty JPEG');
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    if (size + value.length > bytes.length) { await reader.cancel(); throw new HttpError('Snapshot too large', 413); }
    bytes.set(value, size);
    size += value.length;
  }
  if (bytes[0] !== 255 || bytes[1] !== 216 || bytes[size-2] !== 255 || bytes[size-1] !== 217) throw new HttpError('Invalid JPEG');
  return bytes.slice(0, size).buffer;
}

export async function handleRobotRoutes(request, env, { fetchImpl = fetch } = {}) {
  const url = new URL(request.url);
  const match = /^\/(internal|v1)\/robots\/([\w-]{1,64})\/(.+)$/.exec(url.pathname);
  if (!match) throw new HttpError('Unknown robot route', 404);
  const [, prefix, robot_id, path] = match;
  if (robot_id !== HARDWARE_PROFILE.robot_id) throw new HttpError('Unknown robot', 404);
  const stub = env.ROBOT_BOOKING.getByName(robot_id);
  const run = async (action, data) => {
    if (['status', 'detail', 'poll', 'reserve'].includes(action)) {
      const hold = await stub.transition('settling');
      if (hold) await reconcile(stub, env, hold, fetchImpl);
    }
    return checked(await stub.transition(action, data));
  };
  if (prefix === 'internal') {
    if (!env.RELAY_TOKEN || !await timingSafeEqualHex(request.headers.get('authorization'), 'Bearer ' + env.RELAY_TOKEN))
      throw new HttpError('Relay authentication required', 403);
    if (path === 'snapshot' && request.method === 'PUT') {
      const rawSeq = request.headers.get('X-Snapshot-Seq') ?? '0';
      const seq = Number(rawSeq);
      const kind = request.headers.get('X-Snapshot-Kind') ?? 'checked';
      if (!/^\d+$/.test(rawSeq) || !Number.isSafeInteger(seq)) throw new HttpError('Invalid snapshot sequence', 400);
      if (kind !== 'preview' && kind !== 'checked') throw new HttpError('Invalid snapshot kind', 400);
      return jsonResponse(200, await stub.putSnapshot(await snapshotBytes(request), { seq, kind }));
    }
    if (request.method === 'POST' && ['poll','result'].includes(path)) {
      const data = await readInput(request);
      if (path === 'result' && data.type === 'attest')
        return jsonResponse(200, checked(await stub.attestResult(data)));
      if (!['idle','active','unknown'].includes(data.ta_state)) throw new HttpError('Invalid TA state');
      if (path === 'result') {
        const b = data.bundle;
        if (!isHashHex(data.session_id) || !b || !/^[a-f0-9]{884}$/.test(b.platform_attestation_evidence_hex) ||
            !Array.isArray(b.receipts) || !b.receipts.length || b.receipts.length > 3 ||
            ![...b.receipts, ...(b.terminal_receipt ? [b.terminal_receipt] : [])].every(r => /^[a-f0-9]{668}$/.test(r))) throw new HttpError('Invalid evidence');
        const session = checked(await stub.transition('detail', { session_id: data.session_id }));
        if (session.fields?.v === 2) {
          try { await verifyRelayBundle(b, session, HARDWARE_PROFILE); }
          catch { throw new HttpError('Invalid paid session receipt evidence', 409); }
        }
        const hash = hex => sha256Hex(hexToBytes(hex));
        data.receipt_hashes = await Promise.all(b.receipts.map(hash));
        data.receipt_hash = data.receipt_hashes.at(-1);
        data.terminal_receipt_hash = b.terminal_receipt ? await hash(b.terminal_receipt) : null;
        data.attestation_hash = await hash(b.platform_attestation_evidence_hex);
      }
      return jsonResponse(200, await run(path, data));
    }
  } else {
    if (request.method === 'GET' && path === 'status') return jsonResponse(200, await run('status'));
    if (request.method === 'GET' && path === 'snapshot.jpg') {
      const image = await stub.getSnapshot();
      if (!image) throw new HttpError('No snapshot', 404);
      if (url.searchParams.has('t') && url.searchParams.get('t') !== String(image.stamp))
        throw new HttpError('Snapshot superseded', 404);
      return new Response(image.jpeg, { headers: { 'content-type': 'image/jpeg', 'cache-control': 'no-store',
        'last-modified': new Date(image.stamp).toUTCString() } });
    }
    const secret = request.headers.get('x-session-secret');
    if (path === 'sessions' && request.method === 'POST') {
      const session_id = await recoveryIdFromSession(secret);
      const { scope_mask = 3, opening_challenge } = await readInput(request);
      if (typeof opening_challenge !== 'string' || !/^[0-9a-f]{64}$/.test(opening_challenge))
        throw new HttpError('Invalid opening_challenge', 400);
      if (![1,3].includes(scope_mask)) throw new HttpError('Invalid scope');
      const tampered = url.searchParams.get('tamper_payto');
      if (tampered !== null) await accountHex(tampered);
      const terms = { scheme: 'exact', network: NETWORK, asset: 'CCD', amount: String(env.PRICE_MICRO_CCD || 10000),
        payTo: tampered ?? env.PAY_TO, maxTimeoutSeconds: 120, extra: { feePayer: rentalFeePayer(env) } };
      const job_id = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
      const hold_expires_at = Date.now() + 120000;
      const resource = { url: url.origin + url.pathname + '/' + session_id + '/pay', description: 'Exclusive robot session', mimeType: 'application/json' };
      if (tampered !== null) {
        const probe = { demo_only: true, x402Version: 2, robot_id, session_id, scope_mask, resource, accepts: [terms] };
        return jsonResponse(402, probe, { 'PAYMENT-REQUIRED': encodeBase64Json(probe) });
      }
      const held = await run('reserve', { x402Version: 2, robot_id, session_id, job_id, scope_mask,
        hold_expires_at, resource, accepts: [terms], opening_challenge,
        ...(env.RENTAL_SPONSOR ? { require_hold_proof: true } : {}),
        ...(env.RENTAL_INTAKE === 'paused' ? { intakePaused: true } : {}),
        ...(env.RENTAL_SPONSOR && !validSponsorToken(env.RENTAL_SPONSOR_TOKEN) ? { sponsorUnavailable: true } : {}) });
      const quote = { session_id, job_id: held.job_id, scope_mask, hold_expires_at: held.hold_expires_at,
        booking_state: held.booking_state, ...opening(held) };
      if (held.attestation_state === 'pending') return jsonResponse(202, quote);
      Object.assign(quote, { v: 2, x402Version: 2, robot_id, fields: held.fields, accepts: held.accepts, resource: held.resource });
      return jsonResponse(402, quote, { 'PAYMENT-REQUIRED': encodeBase64Json(quote) });
    }
    const quote = /^sessions\/([a-f0-9]{64})\/quote\/([a-f0-9]{64})$/.exec(path);
    if (quote && request.method === 'GET') {
      const data = checked(await stub.getQuote(quote[1]));
      const terms_hash = await sha256Hex(JSON.stringify(data.fields));
      if (quote[2] !== terms_hash || data.fields.origin !== url.origin) throw new HttpError('Unknown quote', 404);
      if (data.v === 2 && (typeof data.opening_attestation_hex !== 'string' ||
          !/^[a-f0-9]{884}$/.test(data.opening_attestation_hex) ||
          await sha256Hex(hexToBytes(data.opening_attestation_hex)) !== data.fields.opening_attestation_hash))
        throw new HttpError('Unknown quote', 404);
      return jsonResponse(200, { ...data, terms_hash });
    }
    const session = /^sessions\/([a-f0-9]{64})(?:\/(pay|prepare|submit|moves|close))?$/.exec(path);
    if (session) {
      const [, session_id, action] = session;
      if (!action && request.method === 'GET') return jsonResponse(200, await run('detail', { session_id }));
      if (action && request.method === 'POST') {
        await verifySession(secret, session_id);
        const sessionAction = (name, data) => run(name, { session_id, ...data });
        if (action === 'prepare') return prepare(request, env, sessionAction, session_id, fetchImpl);
        if (action === 'submit') return submit(request, env, stub, session_id, fetchImpl);
        if (action === 'pay') return pay(request, env, stub, session_id, fetchImpl);
        if (action === 'close') return jsonResponse(200, await run('close', { session_id }));
        const { move, idempotency_key: key } = await readInput(request);
        if (!['A','B'].includes(move) || typeof key !== 'string' || !key.length || key.length > 128) throw new HttpError('Invalid move request');
        return jsonResponse(200, await run('move', { session_id, move, key }));
      }
    }
  }
  throw new HttpError('Unknown robot route', 404);
}

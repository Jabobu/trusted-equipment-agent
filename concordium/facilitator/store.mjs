import { DatabaseSync } from 'node:sqlite';
import { accountIdentity } from '../worker/src/browser/session-terms.js';
import { requirePolicy } from './policy.mjs';

export class SponsorStore {
  constructor(path) {
    this.db = new DatabaseSync(path);
    this.db.exec(`
      PRAGMA busy_timeout=5000;
      PRAGMA journal_mode=WAL;
      PRAGMA synchronous=FULL;
      PRAGMA foreign_keys=ON;
      CREATE TABLE IF NOT EXISTS budget_events (
        session_id TEXT PRIMARY KEY, identity TEXT NOT NULL, created INTEGER NOT NULL,
        admitted_height INTEGER NOT NULL, reserved_fee_micro_ccd INTEGER NOT NULL, charged INTEGER NOT NULL DEFAULT 0,
        finished INTEGER, block_height INTEGER
      );
      CREATE UNIQUE INDEX IF NOT EXISTS inflight ON budget_events(identity) WHERE finished IS NULL;
      CREATE TABLE IF NOT EXISTS opening_challenges (
        challenge TEXT PRIMARY KEY, session_id TEXT UNIQUE NOT NULL REFERENCES budget_events
      );
      CREATE TABLE IF NOT EXISTS prepared (
        session_id TEXT PRIMARY KEY REFERENCES budget_events, sender TEXT NOT NULL, nonce TEXT NOT NULL,
        expiry INTEGER NOT NULL, resource TEXT NOT NULL, ticket TEXT UNIQUE NOT NULL,
        receipt TEXT NOT NULL, memo TEXT NOT NULL, transaction_json TEXT NOT NULL,
        reserved_fee_micro_ccd INTEGER NOT NULL, status TEXT NOT NULL, transaction_hash TEXT
      );
      CREATE TABLE IF NOT EXISTS settlements (
        session_id TEXT PRIMARY KEY REFERENCES budget_events, sender TEXT NOT NULL, nonce TEXT NOT NULL,
        expiry INTEGER NOT NULL, tx_hash TEXT UNIQUE NOT NULL, signed_bytes BLOB NOT NULL,
        sender_signature TEXT NOT NULL, transaction_hash TEXT NOT NULL, status TEXT NOT NULL
      );
    `);
  }
  atomic(fn) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }
  settlement(id, digest) {
    const row = this.db.prepare('SELECT s.*, b.admitted_height FROM settlements s JOIN budget_events b USING(session_id) WHERE session_id=?').get(id);
    if (row) requirePolicy(row.tx_hash === digest, 'session_conflict', 409);
    return row;
  }
  prepared(id, sender, resource) {
    const row = this.db.prepare('SELECT * FROM prepared WHERE session_id=?').get(id);
    if (!row) return;
    requirePolicy(row.sender === sender && row.resource === resource, 'session_conflict', 409);
    return { ticket: row.ticket, transaction: JSON.parse(row.transaction_json), receipt: JSON.parse(row.receipt), memo: row.memo };
  }
  available(balance, height) {
    // Include fees finalized after the balance snapshot, including overlapping admissions.
    const { outstanding } = this.db.prepare(`SELECT COALESCE(SUM(CASE WHEN finished IS NULL
      THEN reserved_fee_micro_ccd ELSE charged END),0) AS outstanding FROM budget_events
      WHERE finished IS NULL OR block_height>?`).get(height);
    return balance - BigInt(outstanding);
  }
  checkAdmission(id, sender, challenge, snapshot, config, fee, now) {
    const identity = accountIdentity(sender);
    requirePolicy(!this.db.prepare('SELECT 1 FROM budget_events WHERE session_id=?').get(id), 'session_conflict', 409);
    requirePolicy(!this.db.prepare('SELECT 1 FROM budget_events WHERE identity=? AND finished IS NULL').get(identity), 'sender_in_flight', 409);
    requirePolicy(!this.db.prepare('SELECT 1 FROM budget_events WHERE identity=? AND block_height>?')
      .get(identity, snapshot.height), 'sender_snapshot_stale', 409);
    requirePolicy(!this.db.prepare('SELECT 1 FROM opening_challenges WHERE challenge=?').get(challenge),
      'opening_already_used', 409);
    requirePolicy(this.available(snapshot.balance, snapshot.height) >= BigInt(config.balanceFloor) + fee, 'sponsor_balance_floor', 503);
    for (const [window, countCap, feeCap] of [[3600000, config.hourlyCount, config.hourlyFees], [86400000, config.dailyCount, config.dailyFees]]) {
      const cutoff = now - window;
      const totals = this.db.prepare(`SELECT count(CASE WHEN created>? THEN 1 END) AS n,
        coalesce(sum(CASE WHEN finished IS NULL THEN reserved_fee_micro_ccd WHEN finished>? THEN charged ELSE 0 END),0) AS fees
        FROM budget_events WHERE finished IS NULL OR finished>? OR created>?`).get(cutoff, cutoff, cutoff, cutoff);
      requirePolicy(totals.n < countCap && BigInt(totals.fees) + fee <= BigInt(feeCap), 'rate_limited', 429);
    }
    return identity;
  }
  reserve(id, sender, challenge, snapshot, config, fee, now) {
    const identity = this.checkAdmission(id, sender, challenge, snapshot, config, fee, now);
    this.db.prepare('INSERT INTO budget_events(session_id,identity,created,admitted_height,reserved_fee_micro_ccd) VALUES(?,?,?,?,?)')
      .run(id, identity, now, snapshot.height, fee);
    this.db.prepare('INSERT INTO opening_challenges VALUES(?,?)').run(challenge, id);
  }
  savePrepared(id, sender, nonce, expiry, resource, fee, { ticket, transaction, receipt, memo }) {
    this.db.prepare(`INSERT INTO prepared(session_id,sender,nonce,expiry,resource,ticket,receipt,memo,transaction_json,
      reserved_fee_micro_ccd,status) VALUES (?,?,?,?,?,?,?,?,?,?,'prepared')`)
      .run(id, sender, nonce, expiry, resource, ticket, JSON.stringify(receipt), memo, JSON.stringify(transaction), fee);
  }
  saveSigned(id, sender, nonce, expiry, digest, signature, bytes, hash) {
    this.db.prepare(`INSERT INTO settlements VALUES(?,?,?,?,?,?,?,?,'signed')`)
      .run(id, sender, nonce, expiry, digest, bytes, JSON.stringify(signature), hash);
  }
  pending() {
    return { signed: this.db.prepare("SELECT s.*, b.admitted_height FROM settlements s JOIN budget_events b USING(session_id) WHERE status='signed'").all(),
      prepared: this.db.prepare("SELECT p.*, b.admitted_height FROM prepared p JOIN budget_events b USING(session_id) WHERE status='prepared'").all() };
  }
  finish(kind, row, { status, transaction = null, cost, height }) {
    const query = kind === 'signed' ? 'UPDATE settlements SET status=? WHERE session_id=? AND status=\'signed\'' :
      "UPDATE prepared SET status=?, transaction_hash=?, reserved_fee_micro_ccd=0 WHERE session_id=? AND status='prepared'";
    this.atomic(() => {
      const args = kind === 'signed' ? [status, row.session_id] : [status, transaction, row.session_id];
      if (this.db.prepare(query).run(...args).changes)
        this.db.prepare('UPDATE budget_events SET reserved_fee_micro_ccd=0,charged=?,finished=?,block_height=? WHERE session_id=?')
          .run(cost, Date.now(), height, row.session_id);
    });
  }
  close() { this.db.close(); }
}

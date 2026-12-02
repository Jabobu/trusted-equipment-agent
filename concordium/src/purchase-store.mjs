import { randomUUID } from 'node:crypto';
import { mkdir, open, readFile, rename, unlink } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { spawn } from 'node:child_process';
import { AccountAddress } from '@concordium/web-sdk';
import { once } from 'node:events';
import { check, hashHex, sha256 } from './config.mjs';

export async function atomicWrite(path, bytes) {
  const dir = dirname(path);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const tmp = path + '.' + randomUUID() + '.tmp';
  const file = await open(tmp, 'wx', 0o600);
  try {
    try {
      await file.writeFile(bytes);
      await file.sync();
    } finally { await file.close(); }
    await rename(tmp, path);
    const directory = await open(dir, 'r');
    try { await directory.sync(); } finally { await directory.close(); }
  } finally { await unlink(tmp).catch(e => { if (e.code !== 'ENOENT') throw e; }); }
}

export class PurchaseError extends Error {
  constructor(message, status = 409) { super(message); this.status = status; }
}

// Fingerprint the sender signature map, independent of envelope formatting or resource fields.
export function signatureHash(payment) {
  const signatures = payment?.payload?.signedTransaction?.signatures?.sender;
  const entries = [];
  for (const [credential, keys] of Object.entries(signatures ?? {}).sort()) {
    for (const [key, signature] of Object.entries(keys ?? {}).sort()) {
      check(/^(0|[1-9]\d*)$/.test(credential) && /^(0|[1-9]\d*)$/.test(key) &&
        typeof signature === 'string' && /^[a-f\d]{128}$/i.test(signature), 'Invalid sender signature');
      entries.push([credential, key, signature.toLowerCase()]);
    }
  }
  check(entries.length, 'Missing sender signature');
  return sha256(JSON.stringify(entries)).toString('hex');
}
// The open file description owns this advisory lock. The kernel releases it
// on the last close, including process death. Never unlink the lock inode.
export async function withFileLock(path, action) {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const file = await open(path + '.flock', 'a', 0o600);
  try {
    const child = spawn('flock', ['-x', '-w', '10', '3'], { stdio: ['ignore', 'ignore', 'ignore', file.fd] });
    const [code] = await once(child, 'exit');
    if (code !== 0) throw new PurchaseError('Purchase ledger busy', 503);
    return await action();
  } finally { await file.close(); }
}
export class PurchaseStore {
  constructor(dataDir) {
    this.dir = dataDir;
    this.path = join(dataDir, 'purchases.json');
  }
  async read() {
    try {
      const state = JSON.parse(await readFile(this.path, 'utf8'));
      check(state.version === 1 && state.purchases && state.transactions && state.signatures && state.tuples,
        'Invalid purchase ledger');
      return state;
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      return { version: 1, purchases: {}, transactions: {}, signatures: {}, tuples: {} };
    }
  }
  async lookup(leaseId, { purchaseId, transactionHash, fingerprint }) {
    const state = await this.read();
    const tx = transactionHash && hashHex(transactionHash);
    const id = purchaseId || state.signatures[fingerprint] || state.transactions[tx] ||
      (tx && Object.values(state.purchases).find(r => r.candidateTxHash === tx)?.purchaseId);
    const record = Object.hasOwn(state.purchases, id) && state.purchases[id];
    if (!record || record.leaseId !== leaseId) return null;
    // A buyer may supply a previously unknown candidate for its pending purchase.
    if (tx && record.transactionHash !== tx && record.candidateTxHash !== tx &&
      !(purchaseId && record.status === 'pending')) return null;
    return record;
  }
  async change(action) {
    return withFileLock(this.path, async () => {
      const state = await this.read();
      const result = action(state);
      await atomicWrite(this.path, JSON.stringify(state));
      return result;
    });
  }
  async finish(record, { transaction, release, candidateTxHash }) {
    return this.change(state => {
      const saved = state.purchases[record.purchaseId];
      if (saved?.status === 'settled' && saved.transactionHash === transaction) return saved;
      if (saved?.status !== 'pending' || saved.reservation !== record.reservation)
        throw new PurchaseError('Reservation changed');
      if (release) {
        delete state.purchases[saved.purchaseId];
        delete state.tuples[saved.tuple];
        delete state.signatures[saved.fingerprint];
      } else if (transaction) {
        const tx = hashHex(transaction);
        if (state.transactions[tx]) throw new PurchaseError('Settlement transaction already assigned');
        state.transactions[tx] = saved.purchaseId;
        Object.assign(saved, { status: 'settled', transactionHash: tx });
        delete saved.candidateTxHash;
      } else if (candidateTxHash) saved.candidateTxHash = hashHex(candidateTxHash);
      return saved;
    });
  }
  async purchase({ verify, settle, ...entry }) {
    const { leaseId, receiptHash, payer, purchaseId, fingerprint } = entry;
    const basePayer = AccountAddress.toBase58(AccountAddress.getAlias(AccountAddress.fromBase58(payer), 0));
    const tuple = JSON.stringify([leaseId, receiptHash, basePayer]);
    const { record, replay } = await this.change(state => {
      const existing = state.signatures[fingerprint] ?? state.tuples[tuple] ??
        state.tuples[JSON.stringify([leaseId, receiptHash, payer])] ?? state.purchases[purchaseId]?.purchaseId;
      if (existing) {
        const saved = state.purchases[existing];
        if (saved.leaseId !== leaseId || saved.receiptHash !== receiptHash)
          throw new PurchaseError('Signature already bound to another report');
        if (existing !== purchaseId || saved.fingerprint !== fingerprint || saved.status !== 'settled')
          throw new PurchaseError('Purchase already reserved');
        return { record: saved, replay: true };
      }
      const saved = { ...entry, tuple, reservation: randomUUID(), status: 'pending', createdAt: new Date().toISOString() };
      state.purchases[purchaseId] = saved;
      state.signatures[fingerprint] = state.tuples[tuple] = purchaseId;
      return { record: saved, replay: false };
    });
    if (replay) return { record, replay };
    try { await verify(); }
    catch (error) { await this.finish(record, { release: true }); throw error; }
    let transaction;
    try { transaction = await settle(payer, record); }
    catch (error) {
      await this.finish(record, { release: error.definite === true, candidateTxHash: error.transactionHash });
      throw error;
    }
    try { return { record: await this.finish(record, { transaction }), replay: false }; }
    catch (error) {
      await this.finish(record, { candidateTxHash: transaction });
      throw error;
    }
  }
}

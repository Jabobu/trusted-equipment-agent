// Before memo commitments, buyer receipts stored the transaction and purchase ID,
// but no session secret or copy of the authorization. Recover them without a new spend.
import { randomBytes } from 'node:crypto';
import { readdir, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { AccountAddress, signMessage, verifyMessageSignature } from '@concordium/web-sdk';
import { check, decode, encode, NETWORK } from './config.mjs';
import { CARD_LIMIT, fileBytes, REPORT_LIMIT, responseJson } from './limits.mjs';

function message(origin, purchaseId, leaseId, receiptHash, transaction, nonce) {
  return JSON.stringify(['concordium-report-recovery-v1', NETWORK, origin, purchaseId, leaseId, receiptHash, transaction, nonce]);
}
export function legacyChallenges() {
  const challenges = new Map();
  return async (origin, record, proof, node) => {
    const id = record.purchaseId;
    const previous = challenges.get(id);
    const now = Date.now();
    if (!proof) {
      for (const [key, item] of challenges) if (item.expires <= now) challenges.delete(key);
      if (!challenges.has(id)) challenges.set(id, { nonce: randomBytes(32).toString('hex'), expires: now + 60000 });
      return { nonce: challenges.get(id).nonce };
    }
    check(previous && previous.expires > now, 'Recovery challenge expired');
    const account = AccountAddress.fromBase58(record.payer);
    const info = await node.getAccountInfo(account);
    const text = message(origin, id, record.leaseId, record.receiptHash, record.transactionHash, previous.nonce);
    check(AccountAddress.isAlias(info.accountAddress, account) &&
      await verifyMessageSignature(text, decode(proof), { ...info, accountAddress: account }) &&
      challenges.get(id) === previous && previous.expires > Date.now(), 'Invalid recovery proof');
    challenges.delete(id);
    return null;
  };
}

export async function legacySummary(dataDir, origin, leaseId, receiptHash) {
  const dir = join(dataDir, 'customer');
  let files;
  try { files = await readdir(dir); } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  for (const file of files) {
    if (!/^[a-f0-9]{64}\.json$/.test(file)) continue;
    const path = join(dir, file);
    // Old summary files have fixed-size public fields. Current archived bundles can be much larger.
    if ((await stat(path)).size > CARD_LIMIT) continue;
    const summary = JSON.parse(await fileBytes(path, CARD_LIMIT));
    if (!summary.bundle && file === summary.transaction + '.json' && summary.provider?.registeredOrigin === origin &&
      summary.leaseId === leaseId && summary.receiptHash === receiptHash) return summary;
  }
  return null;
}
export async function recoverLegacy(get, url, summary, loadWallet) {
  const headers = { 'X-Purchase-Id': summary.purchaseId, 'X-Purchase-Tx': summary.transaction };
  const challenge = await get(url, headers);
  check(challenge.status === 401, 'Legacy purchase recovery unavailable');
  const { nonce } = await responseJson(challenge);
  check(typeof nonce === 'string' && /^[a-f0-9]{64}$/.test(nonce), 'Invalid recovery challenge');
  const wallet = await loadWallet();
  const account = AccountAddress.fromBase58(summary.payer);
  check(AccountAddress.isAlias(wallet.accountAddress, account), 'Recovery requires the original buyer');
  const text = message(url.origin, summary.purchaseId, summary.leaseId, summary.receiptHash, summary.transaction, nonce);
  const proof = await signMessage(account, text, wallet.signer);
  const response = await get(url, { ...headers, 'X-Purchase-Proof': encode(proof) });
  check(response.ok, 'Legacy purchase recovery failed');
  return responseJson(response, REPORT_LIMIT);
}

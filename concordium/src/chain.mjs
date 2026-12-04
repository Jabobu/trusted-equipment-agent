import { AccountAddress, BlockItemKind, TransactionHash, isSuccessTransaction } from '@concordium/web-sdk';
import { getBlockHashInput } from '@concordium/web-sdk/grpc';
import { AccountTransactionV0, AccountTransactionV1, Transaction } from '@concordium/web-sdk/transactions';
import { authorizationHash, checkSessionAuthorization, purchaseMemo, purchaseTerms, sessionPurchaseTerms, sessionPurchaseTermsV1 } from './payment.mjs';
import { check, hashHex, sha256 } from './config.mjs';
import { nodeClient } from './wallet-tools.mjs';

const hex = value => Buffer.from(value).toString('hex');
const account = AccountAddress.toBase58;
const txHex = TransactionHash.toHexString;

// SDK 12.1 exposes the typed status summary, but only its generated gRPC client
// exposes GetBlockItems. Add the finalized sponsor signature to the buyer's
// exact transaction and independently reconstruct the node's block-item hash.
async function* blockItems(node, blockHash) {
  const call = node.client.getBlockItems(getBlockHashInput(blockHash), { timeout: 15000 });
  for await (const item of call.responses) yield item;
}
function sponsorSignature(item) {
  const raw = item.blockItem.rawBlockItem;
  if (raw) {
    if (raw[0] !== BlockItemKind.AccountTransactionV1Kind) return null;
    return AccountTransactionV1.deserialize(Uint8Array.from(raw.subarray(1)).buffer).signatures.sponsor;
  }
  const map = item.blockItem.accountTransactionV1?.signatures?.sponsorSignatures?.signatures;
  if (!map) return null;
  return Object.fromEntries(Object.entries(map).map(([cred, keys]) => [cred,
    Object.fromEntries(Object.entries(keys.signatures).map(([index, sig]) => [index, hex(sig.value)]))]));
}
function matchesAuthorization(item, signed) {
  const raw = item.blockItem.rawBlockItem;
  if (raw && !sha256(raw).equals(item.hash.value)) return false;
  const sponsor = sponsorSignature(item);
  if (!sponsor) return false;
  const finalized = Transaction.finalize(signed);
  finalized.signatures = { sender: signed.signatures.sender, sponsor };
  // Concordium hashes the entire block item, including the 0x03 V1 tag.
  return sha256(Transaction.serializeBlockItem(finalized)).equals(item.hash.value);
}
function consumedNonce(item, sender, nonce) {
  const raw = item.blockItem.rawBlockItem;
  if (raw) {
    const version = raw[0] === BlockItemKind.AccountTransactionV1Kind ? AccountTransactionV1 :
      raw[0] === BlockItemKind.AccountTransactionKind ? AccountTransactionV0 : null;
    if (!version) return false;
    const { header } = version.deserialize(Uint8Array.from(raw.subarray(1)).buffer);
    return AccountAddress.isAlias(header.sender, sender) && header.nonce.value === nonce.value;
  }
  const header = (item.blockItem.accountTransactionV1 ?? item.blockItem.accountTransaction)?.header;
  return header && AccountAddress.isAlias(AccountAddress.fromBuffer(header.sender.value), sender) &&
    BigInt(header.sequenceNumber.value) === nonce.value;
}
export async function verifyFinalized(record, transaction, node = nodeClient()) {
  const fields = purchaseTerms(record.commitment.origin, record.leaseId, record.receiptHash, record.terms, record.purchaseId);
  return verifyFinalizedFields(record, transaction, node, fields);
}

export function verifyFinalizedSession(record, transaction, node = nodeClient()) {
  const { origin, robot_id, session_id, job_id, scope_mask, hold_expires_at } = record;
  check(record.v === 1 || record.v === 2, 'Unknown robot session version');
  const build = record.v === 1 ? sessionPurchaseTermsV1 : sessionPurchaseTerms;
  const fields = build(origin, robot_id, session_id, job_id, scope_mask, hold_expires_at, record.terms, record);
  checkSessionAuthorization(record.payment, record.commitment, fields);
  return verifyFinalizedFields(record, transaction, node, fields);
}

async function verifyFinalizedFields(record, transaction, node, fields) {
  const hash = hashHex(transaction);
  const signed = Transaction.signableFromJSON(record.payment.payload.signedTransaction);
  check(authorizationHash(signed) === record.txHash, 'Authorization digest mismatch');
  const status = await node.getBlockItemStatus(TransactionHash.fromHexString(hash));
  const s = status?.outcome?.summary;
  check(status?.status === 'finalized' && s?.type === 'accountTransaction' && isSuccessTransaction(s) &&
    s.transactionType === 'transferWithMemo' && txHex(s.hash) === hash && account(s.sender) === record.payer &&
    account(s.sponsor.sponsor) === fields.fee_payer && account(s.transfer.to) === fields.pay_to &&
    s.transfer.amount.microCcdAmount.toString() === fields.amount && s.memo.memo === hex(purchaseMemo(fields).data),
    'Finalized payment mismatch');
  for await (const item of blockItems(node, status.outcome.blockHash)) {
    if (hex(item.hash.value) === hash && matchesAuthorization(item, signed)) return true;
  }
  throw new Error('Finalized block item differs from buyer authorization');
}

// Search the finalized block where the payer consumed this nonce. The outcome
// is conclusive only on a trusted node with the corresponding historical state.
export async function reconcileAuthorization(record, node = nodeClient()) {
  const signed = Transaction.signableFromJSON(record.payment.payload.signedTransaction);
  const { sender, nonce, expiry } = signed.header;
  const tip = await node.getBlockInfo();
  const info = await node.getAccountInfo(sender, tip.blockHash);
  if (info.accountNonce.value <= nonce.value) {
    return { status: BigInt(tip.blockSlotTime.getTime()) / 1000n > expiry.expiryEpochSeconds ? 'unused' : 'pending' };
  }
  const block = await node.findEarliestFinalized(async ({ hash }) => {
    try { return (await node.getAccountInfo(sender, hash)).accountNonce.value > nonce.value ? hash : undefined; }
    catch (error) { if (error.code === 'NOT_FOUND' || error.code === 5) return undefined; throw error; }
  }, 0n, tip.blockHeight);
  check(block, 'Payer nonce history unavailable');
  for await (const item of blockItems(node, block)) {
    if (!consumedNonce(item, sender, nonce)) continue;
    if (!matchesAuthorization(item, signed)) return { status: 'unused' };
    const transaction = hex(item.hash.value);
    const status = await node.getBlockItemStatus(TransactionHash.fromHexString(transaction));
    if (status.status === 'finalized' && status.outcome.summary && !isSuccessTransaction(status.outcome.summary))
      return { status: 'unused' };
    const verify = record.kind === 'robot_session' ? verifyFinalizedSession : verifyFinalized;
    await verify(record, transaction, node);
    return { status: 'settled', transaction };
  }
  throw new Error('Finalized nonce-consuming block item unavailable');
}

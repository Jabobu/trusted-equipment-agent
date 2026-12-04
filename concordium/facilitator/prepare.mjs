import { createPrivateKey, randomBytes, sign } from 'node:crypto';
import { AccountAddress, CcdAmount, DataBlob, TransactionExpiry } from '@concordium/web-sdk';
import { CborMemo } from '@concordium/web-sdk/plt';
import { AccountTransactionV1, Transaction } from '@concordium/web-sdk/transactions';
import { buildSponsorReceipt, receiptMemoText } from '../worker/src/browser/session-terms.js';
import { energyCost, expiryLimit, Refusal, requirePolicy } from './policy.mjs';

export const digest = tx => Buffer.from(AccountTransactionV1.signDigest(Transaction.preFinalized(tx)));
export function sponsorSigner(seed) {
  requirePolicy(typeof seed === 'string' && /^[a-f0-9]{64}$/i.test(seed), 'invalid_signing_key');
  const key = createPrivateKey({ key: Buffer.from('302e020100300506032b657004220420' + seed, 'hex'), format: 'der', type: 'pkcs8' });
  // Synchronous Ed25519 lets SQLite hold the admission transaction through signing and commit.
  return tx => Transaction.addSponsorSignature(tx, { 0: { 0: sign(null, digest(tx), key).toString('hex') } });
}

export async function verifySender(tx, info) {
  let valid;
  try { valid = await AccountTransactionV1.verifySignature(Transaction.preFinalized(tx), tx.signatures.sender, info); }
  catch { throw new Refusal('invalid_exact_signature'); }
  requirePolicy(valid, 'invalid_exact_signature');
}

export async function browserTransfer(body, terms, nonce, config) {
  const ticket = randomBytes(24).toString('base64url');
  const receipt = buildSponsorReceipt(terms, body.resource, ticket);
  const memo = await receiptMemoText(receipt);
  const tx = Transaction.transfer({ toAddress: AccountAddress.fromBase58(config.payTo),
    amount: CcdAmount.fromMicroCcd(BigInt(config.priceMicroCcd)) }, new DataBlob(CborMemo.toCBOR(CborMemo.fromString(memo))))
    .addMetadata({ sender: AccountAddress.fromBase58(body.sender), nonce,
      expiry: TransactionExpiry.fromEpochSeconds(expiryLimit(body.fields)) })
    .addSponsor(AccountAddress.fromBase58(config.sponsorAddress)).build();
  energyCost(tx, config);
  return { tx, ticket, receipt, memo };
}

export function prepareResponse(draft, signSponsor) {
  const { tx, ticket, receipt, memo } = draft;
  return { ticket, transaction: JSON.parse(Transaction.toJSONString(signSponsor(tx))), receipt, memo };
}

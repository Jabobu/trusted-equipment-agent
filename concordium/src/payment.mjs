import { isDeepStrictEqual } from 'node:util';
import { AccountAddress, AccountTransactionType, CcdAmount, DataBlob, TransactionExpiry } from '@concordium/web-sdk';
import { CborMemo } from '@concordium/web-sdk/plt';
import { AccountTransactionV1, Transaction } from '@concordium/web-sdk/transactions';
import { check, hashHex, NETWORK, sha256 } from './config.mjs';

export const recoveryId = secret => sha256(Buffer.from(hashHex(secret), 'hex')).toString('hex');

// Fixed key order and JSON UTF-8 encoding are part of the purchase protocol.
export function purchaseTerms(origin, leaseId, receiptHash, terms, purchaseId) {
  return { v: 1, network: NETWORK, origin, lease_id: leaseId, receipt_hash: receiptHash, amount: terms.amount,
    asset: terms.asset, pay_to: terms.payTo, fee_payer: terms.extra.feePayer, purchase_id: hashHex(purchaseId) };
}
export function purchaseMemo(fields) {
  const text = 'x402:' + sha256(JSON.stringify(fields)).toString('hex');
  return new DataBlob(CborMemo.toCBOR(CborMemo.fromString(text)));
}
export const authorizationHash = tx => Buffer.from(AccountTransactionV1.signDigest(Transaction.preFinalized(tx))).toString('hex');

export async function signPurchase(wallet, nonce, fields, terms, resource, holdExpiry = Infinity) {
  const tx = Transaction.transfer({ toAddress: AccountAddress.fromBase58(fields.pay_to),
    amount: CcdAmount.fromMicroCcd(BigInt(fields.amount)) }, purchaseMemo(fields))
    .addMetadata({ sender: wallet.accountAddress, nonce,
      expiry: TransactionExpiry.fromEpochSeconds(Math.min(holdExpiry, Math.floor(Date.now() / 1000) + terms.maxTimeoutSeconds - 5)) })
    .addSponsor(AccountAddress.fromBase58(fields.fee_payer)).build();
  const signed = await Transaction.sign(tx, wallet.signer);
  const signedTransaction = JSON.parse(JSON.stringify(Transaction.toJSON(signed), (_, value) =>
    typeof value === 'bigint' ? (value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : value.toString()) : value));
  return { payment: { x402Version: 2, accepted: terms, resource, payload: { signedTransaction } },
    commitment: { ...fields, tx_hash: authorizationHash(signed) } };
}
export function checkAuthorization(payment, commitment, fields) {
  const signed = Transaction.signableFromJSON(payment.payload.signedTransaction);
  check(signed.version === 1 && signed.header.sponsor?.numSignatures === 1n &&
    !Object.keys(signed.signatures.sponsor ?? {}).length && signed.payload.type === AccountTransactionType.TransferWithMemo,
    'Expected sender-authorized sponsored memo transfer');
  check(isDeepStrictEqual(commitment, { ...fields, tx_hash: authorizationHash(signed) }) &&
    AccountAddress.toBase58(signed.header.sponsor.account) === fields.fee_payer &&
    !AccountAddress.isAlias(signed.header.sender, signed.header.sponsor.account) &&
    AccountAddress.toBase58(signed.payload.toAddress) === fields.pay_to &&
    signed.payload.amount.microCcdAmount.toString() === fields.amount &&
    signed.payload.memo.data.equals(purchaseMemo(fields).data), 'Purchase commitment mismatch');
  return signed;
}

export { sessionPurchaseTermsV1, sessionPurchaseTerms } from '../worker/src/session-payment.mjs';
function requireSessionFields(fields) {
  const pins = ['opening_challenge', 'opening_attestation_hash', 'hardware_profile_sha256'];
  const versioned = (fields.v === 1 && pins.every(k => !Object.hasOwn(fields, k))) ||
    (fields.v === 2 && pins.every(k => hashHex(fields[k]) === fields[k]));
  check(fields.kind === 'robot_session' && versioned && fields.network === NETWORK &&
    hashHex(fields.session_id) === fields.session_id && hashHex(fields.job_id) === fields.job_id &&
    [1, 3].includes(fields.scope_mask) && Number.isSafeInteger(fields.hold_expires_at),
    'Invalid robot session commitment');
}

export function signSessionPurchase(wallet, nonce, fields, terms, resource) {
  check(fields.v === 2, 'New session payments require v2 opening evidence');
  requireSessionFields(fields);
  return signPurchase(wallet, nonce, fields, terms, resource, Math.floor(fields.hold_expires_at / 1000));
}

export function checkSessionAuthorization(payment, commitment, fields) {
  requireSessionFields(fields);
  return checkAuthorization(payment, commitment, fields);
}

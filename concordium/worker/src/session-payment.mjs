import { HttpError, hexToBytes, sha256Hex } from './worker-payment.mjs';

import { checkPreparedTransfer, encodedAccount } from './browser/session-terms.js';
export { sessionPurchaseTermsV1, sessionPurchaseTerms, buildSponsorReceipt, expectedSponsorMemoHex } from './browser/session-terms.js';

export async function validatePreparedTransaction(prepared, { payer, terms, resource, holdExpiresAt }) {
  const [sender, recipient, sponsor] = await Promise.all([payer, terms.payTo, terms.extra.feePayer].map(accountHex));
  if ([recipient, sponsor].some(address => address.slice(0, 58) === sender.slice(0, 58)))
    throw new HttpError('Sender cannot match sponsor or recipient', 402);
  try { return await checkPreparedTransfer(prepared, { payer, terms, resource, holdExpiresAt }); }
  catch (error) { throw new HttpError(error.message, 502); }
}

// The Worker only accepts a V1 sponsored TransferWithMemo. Keep this narrow
// serializer in parity with the SDK signDigest in the buyer integration test.
export async function accountHex(address) {
  let encoded;
  try { encoded = encodedAccount(address); }
  catch (error) { throw new HttpError(error.message); }
  const data = encoded.slice(0, -8);
  const checksum = await sha256Hex(hexToBytes(await sha256Hex(hexToBytes(data))));
  if (!checksum.startsWith(encoded.slice(-8))) throw new HttpError('Invalid account checksum');
  return data.slice(2);
}

function word(value, size) {
  if (!/^\d{1,20}$/.test(String(value)) || typeof value === 'number' && !Number.isSafeInteger(value))
    throw new HttpError('Invalid transaction integer', 402);
  const hex = BigInt(value).toString(16);
  if (hex.length > size * 2) throw new HttpError('Transaction integer out of range', 402);
  return hex.padStart(size * 2, '0');
}

export async function checkSessionDigest(tx, expected) {
  const h = tx.header;
  const [sender, sponsor, recipient] = await Promise.all([h.sender, h.sponsor.account, tx.payload.toAddress].map(accountHex));
  if ([recipient, sponsor].some(account => account.slice(0, 58) === sender.slice(0, 58)))
    throw new HttpError('Sender cannot match sponsor or recipient', 402);
  const payload = '16' + recipient + tx.payload.memo + word(tx.payload.amount, 8);
  const size = payload.length / 2;
  const headerSize = 94; // V0 fixed fields, two-byte bitmap and sponsor account
  const count = BigInt('0x' + word(h.numSignatures ?? 1, 8)) + 1n;
  const energy = 100n * count + BigInt(headerSize + size) + BigInt('0x' + word(h.executionEnergyAmount, 8));
  const header = '0001' + sender + word(h.nonce, 8) + word(energy, 8) + word(size, 4) + word(h.expiry, 8) + sponsor;
  const digest = await sha256Hex(hexToBytes(word(1, 32) + header + payload));
  if (digest !== expected) throw new HttpError('Authorization digest mismatch', 402);
}

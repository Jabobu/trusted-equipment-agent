import { HttpError, hexToBytes, sha256Hex } from './worker-payment.mjs';

import { checkPreparedTransfer } from './browser/session-terms.js';
export { sessionPurchaseTerms, buildSponsorReceipt, expectedSponsorMemoHex } from './browser/session-terms.js';

export async function validatePreparedTransaction(prepared, { payer, terms, resource }) {
  const [sender, recipient, sponsor] = await Promise.all([payer, terms.payTo, terms.extra.feePayer].map(accountHex));
  if ([recipient, sponsor].some(address => address.slice(0, 58) === sender.slice(0, 58)))
    throw new HttpError('Sender cannot match sponsor or recipient', 402);
  try { return await checkPreparedTransfer(prepared, { payer, terms, resource }); }
  catch (error) { throw new HttpError(error.message, 502); }
}

// The Worker only accepts a V1 sponsored TransferWithMemo. Keep this narrow
// serializer in parity with the SDK signDigest in the buyer integration test.
export async function accountHex(address) {
  if (typeof address !== 'string' || address.length !== 50) throw new HttpError('Invalid account');
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let value = 0n;
  for (const char of address) {
    const digit = alphabet.indexOf(char);
    if (digit < 0) throw new HttpError('Invalid base58 account');
    value = value * 58n + BigInt(digit);
  }
  const encoded = value.toString(16).padStart(74, '0');
  if (encoded.length !== 74 || !encoded.startsWith('01')) throw new HttpError('Invalid account version');
  const data = encoded.slice(0,-8);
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
  if (sender.slice(0,58) === sponsor.slice(0,58)) throw new HttpError('Self-sponsored transaction', 402);
  const payload = '16' + recipient + tx.payload.memo + word(tx.payload.amount, 8);
  const size = payload.length / 2;
  const headerSize = 94; // V0 fixed fields, two-byte bitmap and sponsor account
  const count = BigInt('0x' + word(h.numSignatures ?? 1, 8)) + 1n;
  const energy = 100n * count + BigInt(headerSize + size) + BigInt('0x' + word(h.executionEnergyAmount, 8));
  const header = '0001' + sender + word(h.nonce, 8) + word(energy, 8) + word(size, 4) + word(h.expiry, 8) + sponsor;
  const digest = await sha256Hex(hexToBytes(word(1, 32) + header + payload));
  if (digest !== expected) throw new HttpError('Authorization digest mismatch', 402);
}

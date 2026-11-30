// Verify an actual disposable coordinator receipt-store trace without printing receipts.
import { readFileSync } from 'node:fs';
import { reconstructConfirmedReceipts } from '../apps/cell/generate_live_terminal_release_proof.ts';
const path = process.argv[2];
if (!path) throw Error('usage: prc_receipt_store.mjs receipt-store.jsonl');
const events = readFileSync(path, 'utf8').trim().split(/\r?\n/).map(line => JSON.parse(line));
const result = reconstructConfirmedReceipts(events);
if (result.receipts.length !== 3 || result.expectedTerminalSequence !== 2 ||
    !result.terminalReceipt || result.terminalReceipt.readUInt32LE(32) !== 2) {
  throw Error('expected receipt0, one accepted receipt and terminal sequence 2');
}
console.log('PRC_ACTUAL_RETRY_PREFIX_AND_ABORT_RECONSTRUCTED');

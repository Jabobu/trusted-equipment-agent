// Disposable test fixture: run the actual receipt-only Noir witness natively.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { NativeNoir } from '../scripts/lib/native_witness.ts';
const [capturePath, circuitPath, expected] = process.argv.slice(2);
if (!capturePath || !circuitPath || !['accept', 'reject'].includes(expected)) throw Error('usage: capture circuit accept|reject');
const c = JSON.parse(readFileSync(capturePath, 'utf8'));
const circuit = JSON.parse(readFileSync(circuitPath, 'utf8'));
// The terminal fixture is produced by run_lease_dispatch.sh with
// PRC_TERMINAL_FIXTURE_OUTPUT; ordinary captures use the receipts array.
const receipt = Buffer.from(c.cosigned_terminal_hex ?? c.receipts.find(x => x.sequence === 1).receipt_hex, 'hex');
const arr = value => Array.from(Buffer.from(value, 'hex'));
const inputs = { receipt_bytes: Array.from(receipt), jetson_pubkey_x: arr(c.jetson_pubkey_x ?? c.issuer_xy.slice(0, 64)), jetson_pubkey_y: arr(c.jetson_pubkey_y ?? c.issuer_xy.slice(64)), client_pubkey_x: arr(c.client_pubkey_x ?? c.customer_xy.slice(0, 64)), client_pubkey_y: arr(c.client_pubkey_y ?? c.customer_xy.slice(64)) };
let accepted = false;
try { await new NativeNoir(circuit).execute(inputs); accepted = true; }
catch (error) {
  if (expected === 'accept' || !String(error).includes('Receipt-only settlement requires a work command digest')) throw error;
  console.log('WITNESS_REJECTED', String(error));
}
if (accepted !== (expected === 'accept')) throw Error(`unexpected witness result: accepted=${accepted}`);
console.log(JSON.stringify({ result: accepted ? 'accepted' : 'rejected', receipt_sha256: createHash('sha256').update(receipt).digest('hex'), circuit_sha256: createHash('sha256').update(readFileSync(circuitPath)).digest('hex') }));

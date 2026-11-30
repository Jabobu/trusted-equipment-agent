import { createHash } from 'node:crypto';
import { describe, expect, test } from 'vitest';
import { reconstructConfirmedReceipts } from '../../apps/cell/generate_live_terminal_release_proof.js';

function receipt(sequence: number, predecessor?: Buffer): Buffer {
    const value = Buffer.alloc(334);
    value.writeUInt32LE(sequence, 32);
    if (predecessor) createHash('sha256').update(predecessor).digest().copy(value, 36);
    return value;
}
const event = (name: string, value: Buffer) => ({ event: name, receipt: value.toString('hex') });

describe('PRC terminal receipt store reconstruction', () => {
    test('counts an accepted prefix once on retry and anchors the pending abort to it', () => {
        const zero = receipt(0); const accepted = receipt(1, zero); const terminal = receipt(2, accepted);
        const reconstructed = reconstructConfirmedReceipts([
            event('confirm_state', zero), event('prc_receipt_confirmed', accepted),
            event('prc_receipt_confirmed', accepted), event('prc_abort_pending_close', terminal),
        ]);
        expect(reconstructed.receipts).toHaveLength(3);
        expect(reconstructed.expectedTerminalSequence).toBe(2);
        expect(reconstructed.terminalReceipt).toEqual(terminal);
        expect(reconstructConfirmedReceipts([
            event('confirm_state', zero), event('prc_receipt_confirmed', accepted),
            event('prc_receipt_confirmed', accepted), event('close_job', terminal),
        ]).expectedTerminalSequence).toBe(2);
        const wrong = receipt(2, zero);
        expect(() => reconstructConfirmedReceipts([
            event('confirm_state', zero), event('prc_receipt_confirmed', accepted), event('prc_abort_pending_close', wrong),
        ])).toThrow('PRC terminal does not extend');
        const conflict = Buffer.from(accepted); conflict[0] = 1;
        expect(() => reconstructConfirmedReceipts([
            event('confirm_state', zero), event('prc_receipt_confirmed', accepted), event('prc_receipt_confirmed', conflict),
        ])).toThrow('PRC confirmation does not extend');
    });
    test('a close without accepted work follows Receipt0', () => {
        const zero = receipt(0);
        expect(reconstructConfirmedReceipts([
            event('confirm_state', zero), event('close_job', receipt(1, zero)),
        ]).expectedTerminalSequence).toBe(1);
    });
});

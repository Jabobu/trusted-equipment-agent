import { describe, expect, it, vi } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Fr } from '@aztec-labs/aztec.js/fields';

vi.mock('../../scripts/lib/platform_attestation.js', () => ({
    parseAndVerifyPlatformAttestationEvidence: () => ({ receiptPublicKey: Buffer.alloc(64, 0x42) }),
}));

import { main as generateCosigProof, receiptStoreCapture } from '../../apps/client/generate_live_cosig_proof.js';
import { simulateDispute } from '../../apps/cell/distributed_cell_dispute.js';
import { parseArgs as closeArgs, runFinalizeOnly, assertFinalizeReadback } from '../../apps/client/distributed_client_close_finalize.js';

function receipt(sequence: number, signature: number): string {
    const value = Buffer.alloc(334);
    value.writeUInt32LE(sequence, 32);
    value.fill(signature, 270, 334);
    return value.toString('hex');
}

describe('provider settlement actors', () => {
    it('requires every finalization readback binding and verifies the final state', () => {
        const tx = `0x${'ab'.repeat(32)}`;
        const hash = `0x${'00'.repeat(31)}01`;
        const anchor = `0x${'00'.repeat(31)}02`;
        const args = ['--manifest', 'manifest.json', '--finalize-only', '--readback-finalize',
            '--expected-finalize-tx-hash', tx, '--expected-finalize-sequence', '2',
            '--expected-finalize-hash', hash, '--expected-finalize-anchor', anchor,
            '--expected-finalize-window', '3'];
        expect(closeArgs(args).readbackFinalize).toBe(true);
        expect(() => closeArgs(args.slice(0, -2))).toThrow('finalize readback requires');
        const expected = { sequence: 2n, finalHash: hash, anchor, window: 3n };
        const state = { status: 4n, settledSequence: 2n, challengeWindow: 3n,
            finalReceiptHash: new Fr(1n), latestReceiptHash: new Fr(2n) };
        expect(() => assertFinalizeReadback(state, expected)).not.toThrow();
        expect(() => assertFinalizeReadback({...state, status: 2n}, expected)).toThrow();
        expect(() => assertFinalizeReadback({...state, settledSequence: 1n}, expected)).toThrow();
        expect(() => assertFinalizeReadback({...state, finalReceiptHash: new Fr(3n)}, expected)).toThrow();
        expect(() => assertFinalizeReadback({...state, latestReceiptHash: new Fr(3n)}, expected)).toThrow();
        expect(() => assertFinalizeReadback({...state, challengeWindow: 4n}, expected)).toThrow();
    });
    it('requires an explicitly bound, zero-send close readback mode', () => {
        const base = ['--manifest', 'manifest.json', '--proof', 'proof.json'];
        const hash = `0x${'ab'.repeat(32)}`;
        expect(() => closeArgs([...base, '--readback-close'])).toThrow('--readback-close requires');
        expect(() => closeArgs([...base, '--readback-close', '--close-only', '--continue-close-pending', '--challenge-window', '3']))
            .toThrow('--continue-close-pending and --expected-close-tx-hash must be supplied together');
        expect(() => closeArgs([...base, '--readback-close', '--close-only', '--continue-close-pending',
            '--expected-close-tx-hash', hash, '--challenge-window', '3', '--finalize-only'])).toThrow('--readback-close requires');
        const args = closeArgs([...base, '--readback-close', '--close-only', '--continue-close-pending',
            '--expected-close-tx-hash', hash, '--challenge-window', '3']);
        expect(args.readbackClose).toBe(true);
        expect(args.expectedCloseTxHash).toBe(hash);
    });
    it('reads confirmed receipts and keys, excluding a unilateral terminal receipt', () => {
        const events = [
            { event: 'begin_job', receipt: receipt(0, 0), client_pubkey: '11'.repeat(64) },
            { event: 'confirm_state', receipt: receipt(0, 1) },
            { event: 'confirm_state', receipt: receipt(1, 2) },
            { event: 'close_job', receipt: receipt(2, 0) },
        ];
        const capture = receiptStoreCapture(events.map(event => JSON.stringify(event)).join('\n'), '00');
        expect(capture.receipts.map((entry: any) => entry.sequence)).toEqual([0, 1]);
        expect(capture.client_pubkey_x).toBe('11'.repeat(32));
        expect(capture.jetson_pubkey_y).toBe('42'.repeat(32));
    });
    it('keeps a confirmed PRC prefix once across duplicate confirmation events', () => {
        const zero = Buffer.from(receipt(0, 1), 'hex');
        const accepted = Buffer.from(receipt(1, 2), 'hex');
        createHash('sha256').update(zero).digest().copy(accepted, 36);
        const events = [
            { event: 'begin_job', receipt: receipt(0, 0), client_pubkey: '11'.repeat(64) },
            { event: 'confirm_state', receipt: zero.toString('hex') },
            { event: 'prc_receipt_confirmed', receipt: accepted.toString('hex') },
            { event: 'prc_receipt_confirmed', receipt: accepted.toString('hex') },
        ];
        const capture = receiptStoreCapture(events.map(event => JSON.stringify(event)).join('\n'), '00');
        expect(capture.receipts.map((entry: any) => entry.sequence)).toEqual([0, 1]);
        expect(capture.receipts[1].receipt_hex).toBe(accepted.toString('hex'));
    });
    it('refuses a PRC confirmation that does not extend the confirmed prefix', () => {
        const events = [
            { event: 'begin_job', receipt: receipt(0, 0), client_pubkey: '11'.repeat(64) },
            { event: 'confirm_state', receipt: receipt(0, 1) },
            { event: 'prc_receipt_confirmed', receipt: receipt(1, 2) },
        ];
        expect(() => receiptStoreCapture(events.map(event => JSON.stringify(event)).join('\n'), '00'))
            .toThrow('PRC confirmation does not extend the confirmed receipt prefix');
    });
    it('refuses an explicitly selected receipt without a customer signature before proving', async () => {
        const directory = mkdtempSync(join(tmpdir(), 'provider-settlement-'));
        try {
            const capturePath = join(directory, 'capture.json');
            writeFileSync(capturePath, JSON.stringify({ receipts: [
                { sequence: 0, receipt_hex: receipt(0, 1) },
                { sequence: 1, receipt_hex: receipt(1, 0) },
            ] }));
            await expect(generateCosigProof(['--capture', capturePath, '--sequence', '1', '--out', join(directory, 'proof.json')]))
                .rejects.toThrow('settlement receipt is not co-signed');
        } finally {
            rmSync(directory, { recursive: true, force: true });
        }
    });
    it('classifies only the contract window assertion as a missed dispute', async () => {
        expect(await simulateDispute({ simulate: async () => { throw Error('Challenge window expired'); } }, {})).toBe('window_expired');
        await expect(simulateDispute({ simulate: async () => { throw Error('other error'); } }, {})).rejects.toThrow('other error');
        expect(await simulateDispute({ simulate: async () => {} }, {})).toBe('ok');
    });
    it('finalizes only after successful simulation, using observed sequence', async () => {
        const send = vi.fn(async () => {});
        const create = vi.fn((sequence: bigint) => ({ simulate: async () => { expect(sequence).toBe(7n); throw Error('too early'); }, send }));
        await expect(runFinalizeOnly({ status: 2n, settledSequence: 7n }, create)).rejects.toThrow('too early');
        expect(send).not.toHaveBeenCalled();
        const simulate = vi.fn(async () => {});
        expect(await runFinalizeOnly({ status: 3n, settledSequence: 7n }, sequence => {
            expect(sequence).toBe(7n); return { simulate, send };
        })).toBe('sent');
        expect(simulate).toHaveBeenCalledOnce();
        expect(send).toHaveBeenCalledOnce();
        expect(await runFinalizeOnly({ status: 4n, settledSequence: 7n }, create)).toBe('already_finalized');
        expect(create).toHaveBeenCalledOnce();
    });
});

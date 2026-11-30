import { describe, expect, it } from 'vitest';
import { stopWalletAfterReceiptSync, waitForReceiptSync } from '../../scripts/lib/receipt_sync.js';

describe('receipt block synchronization', () => {
    it('retries until the PXE anchor reaches the mined receipt before reading', async () => {
        let calls = 0;
        const wallet = { pxe: {
            sync: async () => { calls++; },
            getSyncedBlockHeader: async () => ({ getBlockNumber: () => calls === 1 ? 40 : 41 }),
        } };
        await waitForReceiptSync(wallet, { blockNumber: 41 }, { timeoutMs: 1000, pollMs: 0 });
        expect(calls).toBe(2);
    });

    it('accepts a later anchor', async () => {
        const wallet = { pxe: {
            sync: async () => {},
            getSyncedBlockHeader: async () => ({ getBlockNumber: () => 42 }),
        } };
        await waitForReceiptSync(wallet, { blockNumber: 41 });
    });

    it('fails clearly on a stale or hung sync', async () => {
        const stale = { pxe: {
            sync: async () => {},
            getSyncedBlockHeader: async () => ({ getBlockNumber: () => 40 }),
        } };
        await expect(waitForReceiptSync(stale, { blockNumber: 41 }, { timeoutMs: 20, pollMs: 1 }))
            .rejects.toThrow('Timed out waiting for PXE to sync receipt block 41 (last synced 40)');
        const hung = { pxe: { sync: () => new Promise(() => {}), getSyncedBlockHeader: async () => ({}) } };
        await expect(waitForReceiptSync(hung, { blockNumber: 41 }, { timeoutMs: 20 }))
            .rejects.toThrow('Timed out waiting for PXE to sync receipt block 41');
    });

    it('preserves a sync timeout even if wallet cleanup waits for the hung operation', async () => {
        let stopped = false;
        const wallet = {
            pxe: { sync: () => new Promise(() => {}), getSyncedBlockHeader: async () => ({}) },
            stop: async () => { stopped = true; return new Promise<void>(() => {}); },
        };
        const actor = async () => {
            try { await waitForReceiptSync(wallet, { blockNumber: 9 }, { timeoutMs: 20 }); }
            finally { await stopWalletAfterReceiptSync(wallet, 20); }
        };
        await expect(actor()).rejects.toThrow('Timed out waiting for PXE to sync receipt block 9');
        expect(stopped).toBe(true);
    });

    it('waits for ordinary cleanup on success', async () => {
        let stopped = false;
        await stopWalletAfterReceiptSync({ stop: async () => { stopped = true; } });
        expect(stopped).toBe(true);
    });

    it('fails closed when the receipt or PXE does not expose a block', async () => {
        await expect(waitForReceiptSync({}, {})).rejects.toThrow('mined receipt has no valid block number');
        await expect(waitForReceiptSync({}, { blockNumber: 3 })).rejects.toThrow('embedded wallet sync API is unavailable');
        await expect(waitForReceiptSync({ pxe: { sync: async () => {}, getSyncedBlockHeader: async () => ({}) } },
            { blockNumber: 3 })).rejects.toThrow('synced header has no valid block number');
    });
});

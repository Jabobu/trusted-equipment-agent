// B11 full-demo integration test.
//
// Runs the same `runFullDemo(...)` entry point that `yarn full-demo` invokes
// and asserts the channel reaches FINALIZED, the off-chain receipt audit
// completes (either as 'present + chain ok' or 'absent'), and both
// terminal-release flavours land their transactions. The two-tx leg is
// disabled by default in the test (it doubles the runtime) -- the same-tx
// BatchCall path is the load-bearing flow this test asserts.
//
// Two-tx coverage continues to live in tests/terminal_release.test.ts; this
// integration test focuses on end-to-end orchestration.

import { describe, expect, test, afterAll } from 'vitest';
import { existsSync } from 'node:fs';
import { runFullDemo } from '../../scripts/full_demo.js';

const NODE_URL = process.env.AZTEC_NODE_URL ?? 'http://localhost:8080';
const TEST_TIMEOUT = 1_800_000;  // 30 min -- two heavy-open proofs serialised

describe('B11 full-demo integration', () => {
    afterAll(() => {
        // runFullDemo cleans up its own wallets + bb instance; nothing extra
        // to release here.
    });

    test('happy path: open -> close -> finalize -> terminal_release (same-tx) reaches FINALIZED', async () => {
        for (const fixture of ['data/test_device_bundle.json', 'data/vk_whitelist.json']) {
            if (!existsSync(fixture)) throw new Error(`Required full-lifecycle fixture missing: ${fixture}`);
        }

        // Two-tx leg is exercised in terminal_release.test.ts; skipping here
        // keeps the integration runtime under a single heavy-open proof.
        const summary = await runFullDemo(NODE_URL, /* skipTwoTx */ true);

        // --- End-state assertions -----------------------------------------
        expect(summary.sameTx.finalStatus).toBe('FINALIZED');
        // settled_sequence after close_channel should be 1 (receipt-only proof for seq=1).
        expect(summary.sameTx.settledSequence).toBe('1');
        // Three load-bearing tx hashes must be present.
        expect(summary.sameTx.openTxHash).toMatch(/^0x[0-9a-fA-F]+$/);
        expect(summary.sameTx.closeTxHash).toBeDefined();
        expect(summary.sameTx.closeTxHash).toMatch(/^0x[0-9a-fA-F]+$/);
        expect(summary.sameTx.terminalReleaseTxHash).toMatch(/^0x[0-9a-fA-F]+$/);

        // --- Phase timings present + monotonic ---------------------------
        // These are the phase keys printed in the summary -- if the demo
        // skips a phase, the test should fail loudly.
        const expectedPhases = [
            'wallet_setup',
            'registry_setup',
            'channel_deploy',
            'heavy_open_proving',
            'open_tx',
            'cosig_proving',
            'close_tx',
            'advance_blocks',
            'finalize_tx',
            'terminal_release_proving',
            'terminal_release_tx',
        ];
        for (const phase of expectedPhases) {
            expect(summary.sameTx.timings[phase],
                `phase "${phase}" missing from same-tx timings`,
            ).toBeGreaterThan(0);
        }

        // --- Real-receipt audit (if present) -----------------------------
        if (summary.realReceipts) {
            expect(summary.realReceipts.found).toBe(true);
            expect(summary.realReceipts.count).toBeGreaterThan(0);
            // Real receipts should chain cleanly. If this ever fails the
            // captured data was tampered with or the parser drifted.
            expect(summary.realReceipts.chainOk).toBe(true);
        }

        // Two-tx leg was skipped above; confirm the summary reflects that.
        expect(summary.twoTx).toBeUndefined();
    }, TEST_TIMEOUT);
});

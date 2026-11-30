import { describe, expect, test } from 'vitest';

import {
    minimumBlocksPastDeadline,
    safeBlockCount,
} from '../../scripts/lab_advance_acceptance_deadline.js';

describe('disposable acceptance-deadline advancement', () => {
    test('calculates the exact minimum count needed to cross the deadline', () => {
        expect(minimumBlocksPastDeadline(15n, 264n)).toBe(250n);
        expect(minimumBlocksPastDeadline(264n, 264n)).toBe(1n);
        expect(minimumBlocksPastDeadline(265n, 264n)).toBe(0n);
    });

    test('rejects invalid or unsafe block counts', () => {
        expect(() => minimumBlocksPastDeadline(-1n, 10n)).toThrow(/non-negative/);
        expect(() => minimumBlocksPastDeadline(1n, -10n)).toThrow(/non-negative/);
        expect(() => safeBlockCount(-1n)).toThrow(/safe integer range/);
        expect(() => safeBlockCount(BigInt(Number.MAX_SAFE_INTEGER) + 1n))
            .toThrow(/safe integer range/);
    });

    test('keeps deadline advancement out of the unopened recovery actor', async () => {
        const actor = await import('node:fs/promises').then(({ readFile }) =>
            readFile(
                new URL('../../apps/client/distributed_client_unopened_recovery.ts', import.meta.url),
                'utf8',
            )
        );
        expect(actor).not.toContain('advanceBlocksByDeploy');
        expect(actor).not.toContain('minimumBlocksPastDeadline');
    });
});

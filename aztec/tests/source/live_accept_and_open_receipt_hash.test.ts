import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';

import {
    receipt0HashFieldBytes,
} from '../../apps/cell/live_accept_and_open_builder.js';

describe('live accept-and-open receipt-0 hash boundary', () => {
    it('serializes the reduced circuit field rather than the raw SHA-256 digest', () => {
        const receipt = Buffer.from('receipt-0 reduction regression', 'utf8');
        const rawDigest = createHash('sha256').update(receipt).digest('hex');

        expect(rawDigest).toBe(
            'be845031221f23be38d5f71af7dbed525329219e3a845ce81fc0d897fec11f32',
        );
        expect(receipt0HashFieldBytes(receipt).toString('hex')).toBe(
            '2d5764d87e8a43410fe525f77357e43ada8d68c4cd580b34541af7dc2ec11f2f',
        );
        expect(receipt0HashFieldBytes(receipt).toString('hex')).not.toBe(rawDigest);
    });
});

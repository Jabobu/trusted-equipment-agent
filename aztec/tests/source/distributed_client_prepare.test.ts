import { Fr } from '@aztec-labs/aztec.js/fields';
import { describe, expect, test } from 'vitest';

import { manifestField } from '../../apps/client/distributed_client_prepare.js';

describe('distributed client registration-manifest fields', () => {
    test('accepts canonical 64-hex fields without a 0x prefix', () => {
        const value = new Fr(42n);
        const canonical = value.toBuffer().toString('hex');

        expect(manifestField(canonical).equals(value)).toBe(true);
    });

    test.each([
        ['prefixed', `0x${'0'.repeat(63)}1`],
        ['mixed-case', `${'0'.repeat(63)}A`],
        ['short', '0'.repeat(63)],
        ['long', '0'.repeat(65)],
        ['non-hex', `${'0'.repeat(63)}g`],
    ])('rejects %s manifest fields', (_label, value) => {
        expect(() => manifestField(value)).toThrow(
            'manifest field must be exactly 64 lowercase unprefixed hexadecimal characters',
        );
    });
});

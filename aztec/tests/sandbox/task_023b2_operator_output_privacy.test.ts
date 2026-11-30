import { describe, expect, it } from 'vitest';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { checkRegistrationEffect } from './registration_effect.js';

describe('mined registration privacy inspection', () => {
    it('detects deliberate disclosure of either private value independently', () => {
        const inputs = Array.from({ length: 8 }, (_, i) => new Fr(i + 101));
        const operator = inputs[7];
        const commitment = inputs[4];
        const operatorLeak = checkRegistrationEffect(operator.toBuffer(), operator, inputs);
        expect(operatorLeak.operatorExactBytesPresentInPublicTxEffect).toBe(true);
        expect(operatorLeak.cellCommitmentExactBytesPresentInPublicTxEffect).toBe(false);
        const commitmentLeak = checkRegistrationEffect(commitment.toBuffer(), operator, inputs);
        expect(commitmentLeak.cellCommitmentExactBytesPresentInPublicTxEffect).toBe(true);
        expect(commitmentLeak.operatorExactBytesPresentInPublicTxEffect).toBe(false);
    });
});

import type { Fr } from '@aztec-labs/aztec.js/fields';

export function checkRegistrationEffect(effect: Buffer, operator: Fr, publicInputs: Fr[]) {
    if (publicInputs.length !== 8) throw new Error('Expected eight registration proof inputs');
    const present = publicInputs.map(field => effect.includes(field.toBuffer()));
    return {
        operatorExactBytesPresentInPublicTxEffect: effect.includes(operator.toBuffer()),
        cellCommitmentExactBytesPresentInPublicTxEffect: present[4],
        proofPublicInputExactBytesPresentInPublicTxEffect: present,
    };
}

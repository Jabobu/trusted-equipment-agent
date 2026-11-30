import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { describe, expect, test } from 'vitest';

import {
    assertClosePreflight,
    assertClosePendingContinuationPreflight,
    assertDisputePreflight,
    assertDisputedContinuationPreflight,
    assertPreProofChannelPins,
    assertTerminalReleaseBeforeFinalizationPreflight,
    assertTerminalReleasePreflight,
    computeAcceptanceBudget,
    STATUS_FINALIZED,
    STATUS_CLOSE_PENDING,
    STATUS_DISPUTED,
    STATUS_OPEN,
    STATUS_UNINITIALIZED,
    type OnchainChannelState,
} from '../../scripts/lib/onchain_preflight.js';

describe('on-chain preflight helpers', () => {
    test('acceptance budget is computed from the supplied on-chain deadline', () => {
        const budget = computeAcceptanceBudget({
            currentBlock: 100n,
            deadlineBlock: 150n,
            proofBudgetMs: 420_000n,
            blockTimeMs: 12_000n,
            txBlocks: 2n,
            safetyBlocks: 5n,
        });
        expect(budget.proofBudgetBlocks).toBe(35n);
        expect(budget.requiredBlocks).toBe(42n);
        expect(budget.remainingBlocks).toBe(50n);
        expect(budget.ok).toBe(true);

        const tight = computeAcceptanceBudget({
            currentBlock: 120n,
            deadlineBlock: 150n,
            proofBudgetMs: 420_000n,
            blockTimeMs: 12_000n,
            txBlocks: 2n,
            safetyBlocks: 5n,
        });
        expect(tight.ok).toBe(false);
    });

    test('terminal release rejects proof prev hash that does not match finalized channel hash', () => {
        const state = fakeState({
            status: STATUS_FINALIZED,
            finalReceiptHash: new Fr(11n),
        });
        expect(() => assertTerminalReleasePreflight({
            state,
            proof: {
                publicInputs: [
                    '0',
                    '0',
                    '0',
                    new Fr(11n).toString(),
                    '0',
                    new Fr(13n).toString(),
                ],
                metadata: {
                    prevReceiptHash: new Fr(12n).toString(),
                    openChainAnchor: new Fr(13n).toString(),
                },
            },
        })).toThrow(/terminal prevReceiptHash metadata mismatch/);
    });

    test('terminal release rejects proof open anchor that does not match receipt0 anchor', () => {
        const state = fakeState({
            status: STATUS_FINALIZED,
            finalReceiptHash: new Fr(11n),
            latestReceiptHash: new Fr(13n),
        });
        expect(() => assertTerminalReleasePreflight({
            state,
            proof: {
                publicInputs: [
                    '0',
                    '0',
                    '0',
                    new Fr(11n).toString(),
                    '0',
                    new Fr(14n).toString(),
                ],
                metadata: {
                    prevReceiptHash: new Fr(11n).toString(),
                    openChainAnchor: new Fr(14n).toString(),
                },
            },
        })).toThrow(/terminal openChainAnchor metadata mismatch/);
    });

    const terminalProof = (prev: bigint, anchor: bigint) => ({
        publicInputs: ['0', '0', '0', new Fr(prev).toString(), '0', new Fr(anchor).toString()],
        metadata: { prevReceiptHash: new Fr(prev).toString(), openChainAnchor: new Fr(anchor).toString() },
    });

    test('pre-final terminal release follows contract R4 for OPEN, CLOSE_PENDING and DISPUTED', () => {
        expect(() => assertTerminalReleaseBeforeFinalizationPreflight({
            state: fakeState({ status: STATUS_OPEN, latestReceiptHash: new Fr(13n), finalReceiptHash: new Fr(0n) }),
            proof: terminalProof(13n, 13n),
        })).not.toThrow();
        for (const status of [STATUS_CLOSE_PENDING, STATUS_DISPUTED]) {
            expect(() => assertTerminalReleaseBeforeFinalizationPreflight({
                state: fakeState({ status, latestReceiptHash: new Fr(13n), finalReceiptHash: new Fr(11n) }),
                proof: terminalProof(11n, 13n),
            })).not.toThrow();
        }
    });

    test('pre-final terminal release never skips an anchored accepted prefix', () => {
        for (const status of [STATUS_CLOSE_PENDING, STATUS_DISPUTED]) {
            expect(() => assertTerminalReleaseBeforeFinalizationPreflight({
                state: fakeState({ status, latestReceiptHash: new Fr(13n), finalReceiptHash: new Fr(11n) }),
                proof: terminalProof(13n, 13n),
            })).toThrow(/terminal prevReceiptHash metadata mismatch/);
        }
    });

    test('pre-final terminal release checks the open anchor', () => {
        expect(() => assertTerminalReleaseBeforeFinalizationPreflight({
            state: fakeState({ status: STATUS_OPEN, latestReceiptHash: new Fr(13n), finalReceiptHash: new Fr(0n) }),
            proof: terminalProof(13n, 14n),
        })).toThrow(/terminal openChainAnchor metadata mismatch/);
    });

    test('pre-final terminal release refuses unopened and finalized channels', () => {
        for (const status of [STATUS_UNINITIALIZED, STATUS_FINALIZED, 5n]) {
            expect(() => assertTerminalReleaseBeforeFinalizationPreflight({
                state: fakeState({ status, latestReceiptHash: new Fr(13n), finalReceiptHash: new Fr(11n) }),
                proof: terminalProof(11n, 13n),
            })).toThrow(/pre-final terminal release on-chain status must be OPEN, CLOSE_PENDING or DISPUTED/);
        }
    });

    test('pre-final terminal release after close/dispute needs an anchored final receipt', () => {
        expect(() => assertTerminalReleaseBeforeFinalizationPreflight({
            state: fakeState({ status: STATUS_CLOSE_PENDING, latestReceiptHash: new Fr(13n), finalReceiptHash: new Fr(0n) }),
            proof: terminalProof(13n, 13n),
        })).toThrow(/requires an anchored final receipt hash/);
    });

    test('close preflight requires the proof receipt0 baseline to match latest_receipt_hash', () => {
        const state = fakeState({
            status: STATUS_OPEN,
            latestReceiptHash: new Fr(21n),
            clientAuthorizationKeyCommitment: new Fr(23n),
            sessionReceiptKeyCommitment: new Fr(24n),
        });
        expect(() => assertClosePreflight({
            state,
            proofBaselineReceipt0Hash: new Fr(22n),
            proof: {
                publicInputs: [
                    new Fr(30n).toString(),
                    '0',
                    '1',
                    new Fr(21n).toString(),
                    new Fr(23n).toString(),
                    new Fr(24n).toString(),
                ],
                metadata: { receiptHash: new Fr(30n).toString() },
            },
        })).toThrow(/close proof receipt0 baseline mismatch/);
    });

    test('close preflight rejects old three-output settlement proofs', () => {
        const state = fakeState({
            status: STATUS_OPEN,
            latestReceiptHash: new Fr(21n),
        });
        expect(() => assertClosePreflight({
            state,
            proof: {
                publicInputs: [new Fr(30n).toString(), '0', '1'],
                metadata: { receiptHash: new Fr(30n).toString() },
            },
        })).toThrow(/settlement proof publicInputs must have 6 fields/);
    });

    test('close preflight rejects a proof open anchor that does not match the channel', () => {
        const state = fakeState({
            status: STATUS_OPEN,
            latestReceiptHash: new Fr(21n),
            clientAuthorizationKeyCommitment: new Fr(23n),
            sessionReceiptKeyCommitment: new Fr(24n),
        });
        expect(() => assertClosePreflight({
            state,
            proof: validCloseProof({
                openChainAnchor: new Fr(22n),
                clientKeyCommitment: new Fr(23n),
                receiptKeyCommitment: new Fr(24n),
            }),
        })).toThrow(/close proof open anchor mismatch/);
    });

    test('close preflight rejects a proof client-key commitment that does not match open', () => {
        const state = fakeState({
            status: STATUS_OPEN,
            latestReceiptHash: new Fr(21n),
            clientAuthorizationKeyCommitment: new Fr(23n),
            sessionReceiptKeyCommitment: new Fr(24n),
        });
        expect(() => assertClosePreflight({
            state,
            proof: validCloseProof({
                openChainAnchor: new Fr(21n),
                clientKeyCommitment: new Fr(99n),
                receiptKeyCommitment: new Fr(24n),
            }),
        })).toThrow(/close proof client key commitment mismatch/);
    });

    test('close preflight rejects a proof receipt-key commitment that does not match open', () => {
        const state = fakeState({
            status: STATUS_OPEN,
            latestReceiptHash: new Fr(21n),
            clientAuthorizationKeyCommitment: new Fr(23n),
            sessionReceiptKeyCommitment: new Fr(24n),
        });
        expect(() => assertClosePreflight({
            state,
            proof: validCloseProof({
                openChainAnchor: new Fr(21n),
                clientKeyCommitment: new Fr(23n),
                receiptKeyCommitment: new Fr(99n),
            }),
        })).toThrow(/close proof receipt key commitment mismatch/);
    });

    test('close-pending continuation binds the frozen proof to exact on-chain close state', () => {
        const state = fakeState({
            status: STATUS_CLOSE_PENDING,
            latestReceiptHash: new Fr(21n),
            clientAuthorizationKeyCommitment: new Fr(23n),
            sessionReceiptKeyCommitment: new Fr(24n),
            finalReceiptHash: new Fr(30n),
            settledSequence: 1n,
        });
        expect(() => assertClosePendingContinuationPreflight({
            state,
            proofBaselineReceipt0Hash: new Fr(21n),
            proof: validCloseProof(),
        })).not.toThrow();
    });

    test('close-pending continuation rejects a mismatched settled sequence', () => {
        const state = fakeState({
            status: STATUS_CLOSE_PENDING,
            latestReceiptHash: new Fr(21n),
            clientAuthorizationKeyCommitment: new Fr(23n),
            sessionReceiptKeyCommitment: new Fr(24n),
            finalReceiptHash: new Fr(30n),
            settledSequence: 2n,
        });
        expect(() => assertClosePendingContinuationPreflight({
            state,
            proofBaselineReceipt0Hash: new Fr(21n),
            proof: validCloseProof(),
        })).toThrow(/close-pending continuation settled sequence mismatch/);
    });

    test('close-pending continuation rejects OPEN state before any continuation action', () => {
        const state = fakeState({
            status: STATUS_OPEN,
            latestReceiptHash: new Fr(21n),
            clientAuthorizationKeyCommitment: new Fr(23n),
            sessionReceiptKeyCommitment: new Fr(24n),
            finalReceiptHash: new Fr(30n),
            settledSequence: 1n,
        });
        expect(() => assertClosePendingContinuationPreflight({
            state,
            proofBaselineReceipt0Hash: new Fr(21n),
            proof: validCloseProof(),
        })).toThrow(/must be CLOSE_PENDING, got OPEN/);
    });

    test('dispute preflight accepts a strictly higher pinned receipt', () => {
        const state = fakeState({
            status: STATUS_CLOSE_PENDING,
            latestReceiptHash: new Fr(21n),
            clientAuthorizationKeyCommitment: new Fr(23n),
            sessionReceiptKeyCommitment: new Fr(24n),
            settledSequence: 1n,
        });
        expect(() => assertDisputePreflight({
            state,
            proof: validCloseProof({ sequence: 2n }),
        })).not.toThrow();
    });

    test('dispute preflight rejects OPEN and an equal sequence', () => {
        const open = fakeState({
            status: STATUS_OPEN,
            latestReceiptHash: new Fr(21n),
            clientAuthorizationKeyCommitment: new Fr(23n),
            sessionReceiptKeyCommitment: new Fr(24n),
            settledSequence: 1n,
        });
        expect(() => assertDisputePreflight({
            state: open,
            proof: validCloseProof({ sequence: 2n }),
        })).toThrow(/must be CLOSE_PENDING, got OPEN/);
        expect(() => assertDisputePreflight({
            state: { ...open, status: STATUS_CLOSE_PENDING },
            proof: validCloseProof({ sequence: 1n }),
        })).toThrow(/strictly increase/);
    });

    test('disputed continuation binds the stored higher receipt and sequence', () => {
        const state = fakeState({
            status: STATUS_DISPUTED,
            latestReceiptHash: new Fr(21n),
            clientAuthorizationKeyCommitment: new Fr(23n),
            sessionReceiptKeyCommitment: new Fr(24n),
            finalReceiptHash: new Fr(30n),
            settledSequence: 2n,
        });
        expect(() => assertDisputedContinuationPreflight({
            state,
            proof: validCloseProof({ sequence: 2n }),
        })).not.toThrow();
        expect(() => assertDisputedContinuationPreflight({
            state,
            proof: validCloseProof({ sequence: 3n }),
        })).toThrow(/settled sequence mismatch/);
    });

    test('pre-proof channel preflight rejects manifest pin drift before proving', () => {
        const budget = computeAcceptanceBudget({
            currentBlock: 100n,
            deadlineBlock: 150n,
            proofBudgetMs: 1n,
            blockTimeMs: 1n,
            txBlocks: 0n,
            safetyBlocks: 0n,
        });
        const registry = AztecAddress.fromBigIntUnsafe(1n);
        const state = fakeState({
            status: STATUS_UNINITIALIZED,
            registryAddress: registry,
            registryRoot: new Fr(2n),
            vkMerkleRoot: new Fr(3n),
            dealTermsCommitment: new Fr(4n),
            latestReceiptHash: Fr.ZERO,
        });

        expect(() => assertPreProofChannelPins({
            state,
            expectedRegistryAddress: registry,
            expectedRegistryRoot: new Fr(2n),
            expectedVkMerkleRoot: new Fr(3n),
            expectedDealTermsCommitment: new Fr(99n),
            budget,
        })).toThrow(/deal terms commitment mismatch/);
    });
});

function validCloseProof(overrides?: {
    receiptHash?: Fr;
    sequence?: bigint;
    openChainAnchor?: Fr;
    clientKeyCommitment?: Fr;
    receiptKeyCommitment?: Fr;
}): Record<string, any> {
    const receiptHash = overrides?.receiptHash ?? new Fr(30n);
    return {
        publicInputs: [
            receiptHash.toString(),
            '0',
            (overrides?.sequence ?? 1n).toString(),
            (overrides?.openChainAnchor ?? new Fr(21n)).toString(),
            (overrides?.clientKeyCommitment ?? new Fr(23n)).toString(),
            (overrides?.receiptKeyCommitment ?? new Fr(24n)).toString(),
        ],
        metadata: { receiptHash: receiptHash.toString() },
    };
}

function fakeState(overrides: Partial<OnchainChannelState>): OnchainChannelState {
    return {
        status: 0n,
        registryAddress: AztecAddress.fromBigIntUnsafe(0n),
        registryRoot: Fr.ZERO,
        vkMerkleRoot: Fr.ZERO,
        dealTermsCommitment: Fr.ZERO,
        acceptanceDeadlineBlock: 0n,
        challengeWindow: 5n,
        latestReceiptHash: Fr.ZERO,
        clientAuthorizationKeyCommitment: Fr.ZERO,
        sessionReceiptKeyCommitment: Fr.ZERO,
        finalReceiptHash: Fr.ZERO,
        settledSequence: 0n,
        currentBlock: 0n,
        currentBlockSource: 'argument',
        ...overrides,
    };
}

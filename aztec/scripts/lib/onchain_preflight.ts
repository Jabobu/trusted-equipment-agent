import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';

export const STATUS_UNINITIALIZED = 0n;
export const STATUS_OPEN = 1n;
export const STATUS_CLOSE_PENDING = 2n;
export const STATUS_DISPUTED = 3n;
export const STATUS_FINALIZED = 4n;

const STATUS_LABELS: Record<string, string> = {
    '0': 'UNINITIALIZED',
    '1': 'OPEN',
    '2': 'CLOSE_PENDING',
    '3': 'DISPUTED',
    '4': 'FINALIZED',
};

export function statusLabel(s: bigint | string): string {
    return STATUS_LABELS[s.toString()] ?? `UNKNOWN(${s})`;
}

export interface OnchainChannelState {
    status: bigint;
    registryAddress: AztecAddress;
    registryRoot: Fr;
    currentRegistryRoot?: Fr;
    currentRegistryRootError?: string;
    vkMerkleRoot: Fr;
    dealTermsCommitment: Fr;
    acceptanceDeadlineBlock: bigint;
    challengeWindow: bigint;
    latestReceiptHash: Fr;
    clientAuthorizationKeyCommitment: Fr;
    sessionReceiptKeyCommitment: Fr;
    finalReceiptHash: Fr;
    settledSequence: bigint;
    currentBlock: bigint;
    currentBlockSource: 'aztec_node' | 'argument';
}

export interface AcceptanceBudget {
    ok: boolean;
    currentBlock: bigint;
    deadlineBlock: bigint;
    remainingBlocks: bigint;
    proofBudgetMs: bigint;
    blockTimeMs: bigint;
    proofBudgetBlocks: bigint;
    txBlocks: bigint;
    safetyBlocks: bigint;
    requiredBlocks: bigint;
}

export async function readOnchainChannelState(params: {
    nodeUrl: string;
    channel: any;
    from: AztecAddress;
    registry?: any;
    currentBlock?: bigint;
}): Promise<OnchainChannelState> {
    const from = params.from;
    const currentBlock = params.currentBlock ?? await readCurrentBlock(params.nodeUrl);
    const [
        status,
        registryAddress,
        registryRoot,
        vkMerkleRoot,
        dealTermsCommitment,
        acceptanceDeadlineBlock,
        challengeWindow,
        latestReceiptHash,
        clientAuthorizationKeyCommitment,
        sessionReceiptKeyCommitment,
        finalReceiptHash,
        settledSequence,
        registryDiagnostic,
    ] = await Promise.all([
        simulateBigint(params.channel.methods.get_status(), from),
        simulateAddress(params.channel.methods.get_registry_address(), from),
        simulateFr(params.channel.methods.get_registry_root(), from),
        simulateFr(params.channel.methods.get_vk_merkle_root(), from),
        simulateFr(params.channel.methods.get_deal_terms_commitment(), from),
        simulateBigint(params.channel.methods.get_acceptance_deadline_block(), from),
        simulateBigint(params.channel.methods.get_challenge_window(), from),
        simulateFr(params.channel.methods.get_latest_receipt_hash(), from),
        simulateFr(params.channel.methods.get_client_authorization_key_commitment(), from),
        simulateFr(params.channel.methods.get_session_receipt_key_commitment(), from),
        simulateFr(params.channel.methods.get_final_receipt_hash(), from),
        simulateBigint(params.channel.methods.get_settled_sequence(), from),
        readRegistryRootDiagnostic(params.registry, from),
    ]);

    return {
        status,
        registryAddress,
        registryRoot,
        currentRegistryRoot: registryDiagnostic.root,
        currentRegistryRootError: registryDiagnostic.error,
        vkMerkleRoot,
        dealTermsCommitment,
        acceptanceDeadlineBlock,
        challengeWindow,
        latestReceiptHash,
        clientAuthorizationKeyCommitment,
        sessionReceiptKeyCommitment,
        finalReceiptHash,
        settledSequence,
        currentBlock,
        currentBlockSource: params.currentBlock === undefined ? 'aztec_node' : 'argument',
    };
}

export async function readCurrentBlock(nodeUrl: string): Promise<bigint> {
    const { createAztecNodeClient } = await import('@aztec-labs/aztec.js/node');
    const node = createAztecNodeClient(nodeUrl);
    return BigInt(await node.getBlockNumber());
}

export function computeAcceptanceBudget(params: {
    currentBlock: bigint;
    deadlineBlock: bigint;
    proofBudgetMs: bigint;
    blockTimeMs: bigint;
    txBlocks: bigint;
    safetyBlocks: bigint;
}): AcceptanceBudget {
    if (params.blockTimeMs <= 0n) {
        throw new Error('blockTimeMs must be positive');
    }
    const proofBudgetBlocks = ceilDiv(params.proofBudgetMs, params.blockTimeMs);
    const requiredBlocks = proofBudgetBlocks + params.txBlocks + params.safetyBlocks;
    const remainingBlocks = params.deadlineBlock - params.currentBlock;
    return {
        ok: params.currentBlock <= params.deadlineBlock && remainingBlocks >= requiredBlocks,
        currentBlock: params.currentBlock,
        deadlineBlock: params.deadlineBlock,
        remainingBlocks,
        proofBudgetMs: params.proofBudgetMs,
        blockTimeMs: params.blockTimeMs,
        proofBudgetBlocks,
        txBlocks: params.txBlocks,
        safetyBlocks: params.safetyBlocks,
        requiredBlocks,
    };
}

export function assertAcceptanceBudget(budget: AcceptanceBudget): void {
    if (!budget.ok) {
        throw new Error(
            `acceptance deadline budget insufficient: remaining=${budget.remainingBlocks} ` +
            `required=${budget.requiredBlocks} current=${budget.currentBlock} ` +
            `deadline=${budget.deadlineBlock}`,
        );
    }
}

export function assertPreOpenOnchainPins(params: {
    state: OnchainChannelState;
    proofMetadata: Record<string, unknown>;
    expectedRegistryAddress?: AztecAddress;
    expectedVkMerkleRoot?: Fr;
    budget: AcceptanceBudget;
}): void {
    requireStatus(params.state.status, STATUS_UNINITIALIZED, 'pre-open');
    assertZero(params.state.latestReceiptHash, 'pre-open latest_receipt_hash');
    assertAcceptanceBudget(params.budget);
    if (params.expectedRegistryAddress !== undefined) {
        requireAddressEqual(
            params.state.registryAddress,
            params.expectedRegistryAddress,
            'channel registry address',
        );
    }
    if (params.expectedVkMerkleRoot !== undefined) {
        requireFrEqual(params.state.vkMerkleRoot, params.expectedVkMerkleRoot, 'VK Merkle root');
    }
    requireFrEqual(
        fieldFromAny(params.proofMetadata.registryRoot, 'proof.metadata.registryRoot'),
        params.state.registryRoot,
        'registry root snapshot',
    );
    requireFrEqual(
        fieldFromAny(params.proofMetadata.dealTermsCommitment, 'proof.metadata.dealTermsCommitment'),
        params.state.dealTermsCommitment,
        'deal terms commitment',
    );
}

export function assertPreProofChannelPins(params: {
    state: OnchainChannelState;
    expectedRegistryAddress: AztecAddress;
    expectedVkMerkleRoot: Fr;
    expectedRegistryRoot: Fr;
    expectedDealTermsCommitment: Fr;
    budget: AcceptanceBudget;
}): void {
    requireStatus(params.state.status, STATUS_UNINITIALIZED, 'pre-proof');
    assertZero(params.state.latestReceiptHash, 'pre-proof latest_receipt_hash');
    assertAcceptanceBudget(params.budget);
    requireAddressEqual(
        params.state.registryAddress,
        params.expectedRegistryAddress,
        'channel registry address',
    );
    requireFrEqual(params.state.vkMerkleRoot, params.expectedVkMerkleRoot, 'VK Merkle root');
    requireFrEqual(
        params.state.registryRoot,
        params.expectedRegistryRoot,
        'registry root snapshot',
    );
    requireFrEqual(
        params.state.dealTermsCommitment,
        params.expectedDealTermsCommitment,
        'deal terms commitment',
    );
}

export function assertClosePreflight(params: {
    state: OnchainChannelState;
    proof: Record<string, any>;
    proofBaselineReceipt0Hash?: Fr;
}): void {
    requireStatus(params.state.status, STATUS_OPEN, 'close');
    if (params.state.latestReceiptHash.toBigInt() === 0n) {
        throw new Error('close preflight failed: latest_receipt_hash is zero');
    }
    if (!Array.isArray(params.proof.publicInputs) || params.proof.publicInputs.length !== 6) {
        throw new Error(
            `close preflight failed: settlement proof publicInputs must have 6 fields, ` +
            `got ${Array.isArray(params.proof.publicInputs) ? params.proof.publicInputs.length : 'missing'}`,
        );
    }
    requireFrEqual(
        fieldFromAny(params.proof.publicInputs[3], 'proof.publicInputs[3]'),
        params.state.latestReceiptHash,
        'close proof open anchor',
    );
    requireFrEqual(
        fieldFromAny(params.proof.publicInputs[4], 'proof.publicInputs[4]'),
        params.state.clientAuthorizationKeyCommitment,
        'close proof client key commitment',
    );
    requireFrEqual(
        fieldFromAny(params.proof.publicInputs[5], 'proof.publicInputs[5]'),
        params.state.sessionReceiptKeyCommitment,
        'close proof receipt key commitment',
    );
    requireFrEqual(
        fieldFromAny(params.proof.publicInputs?.[0], 'proof.publicInputs[0]'),
        fieldFromAny(params.proof.metadata?.receiptHash, 'proof.metadata.receiptHash'),
        'close receipt hash metadata',
    );
    if (params.proofBaselineReceipt0Hash !== undefined) {
        requireFrEqual(
            params.proofBaselineReceipt0Hash,
            params.state.latestReceiptHash,
            'close proof receipt0 baseline',
        );
    }
}

export function assertClosePendingContinuationPreflight(params: {
    state: OnchainChannelState;
    proof: Record<string, any>;
    proofBaselineReceipt0Hash?: Fr;
}): void {
    requireStatus(params.state.status, STATUS_CLOSE_PENDING, 'close/finalize continuation');
    if (!Array.isArray(params.proof.publicInputs) || params.proof.publicInputs.length !== 6) {
        throw new Error(
            `close/finalize continuation failed: settlement proof publicInputs must have 6 fields, ` +
            `got ${Array.isArray(params.proof.publicInputs) ? params.proof.publicInputs.length : 'missing'}`,
        );
    }
    requireFrEqual(
        fieldFromAny(params.proof.publicInputs[0], 'proof.publicInputs[0]'),
        params.state.finalReceiptHash,
        'close-pending continuation final receipt hash',
    );
    const proofSequence = fieldFromAny(
        params.proof.publicInputs[2],
        'proof.publicInputs[2]',
    ).toBigInt();
    if (proofSequence !== params.state.settledSequence) {
        throw new Error(
            `close-pending continuation settled sequence mismatch: ` +
            `proof=${proofSequence} onchain=${params.state.settledSequence}`,
        );
    }
    requireFrEqual(
        fieldFromAny(params.proof.publicInputs[3], 'proof.publicInputs[3]'),
        params.state.latestReceiptHash,
        'close-pending continuation open anchor',
    );
    requireFrEqual(
        fieldFromAny(params.proof.publicInputs[4], 'proof.publicInputs[4]'),
        params.state.clientAuthorizationKeyCommitment,
        'close-pending continuation client key commitment',
    );
    requireFrEqual(
        fieldFromAny(params.proof.publicInputs[5], 'proof.publicInputs[5]'),
        params.state.sessionReceiptKeyCommitment,
        'close-pending continuation receipt key commitment',
    );
    requireFrEqual(
        fieldFromAny(params.proof.publicInputs[0], 'proof.publicInputs[0]'),
        fieldFromAny(params.proof.metadata?.receiptHash, 'proof.metadata.receiptHash'),
        'close-pending continuation receipt hash metadata',
    );
    if (params.proofBaselineReceipt0Hash !== undefined) {
        requireFrEqual(
            params.proofBaselineReceipt0Hash,
            params.state.latestReceiptHash,
            'close-pending continuation receipt0 baseline',
        );
    }
}

export function assertDisputePreflight(params: {
    state: OnchainChannelState;
    proof: Record<string, any>;
}): void {
    requireStatus(params.state.status, STATUS_CLOSE_PENDING, 'dispute');
    assertSettlementProofPins(params.state, params.proof, 'dispute');
    const proofSequence = fieldFromAny(
        params.proof.publicInputs[2],
        'proof.publicInputs[2]',
    ).toBigInt();
    if (proofSequence <= params.state.settledSequence) {
        throw new Error(
            `dispute sequence must strictly increase: ` +
            `proof=${proofSequence} onchain=${params.state.settledSequence}`,
        );
    }
}

export function assertDisputedContinuationPreflight(params: {
    state: OnchainChannelState;
    proof: Record<string, any>;
}): void {
    requireStatus(params.state.status, STATUS_DISPUTED, 'disputed/finalize continuation');
    assertSettlementProofPins(params.state, params.proof, 'disputed continuation');
    requireFrEqual(
        fieldFromAny(params.proof.publicInputs[0], 'proof.publicInputs[0]'),
        params.state.finalReceiptHash,
        'disputed continuation final receipt hash',
    );
    const proofSequence = fieldFromAny(
        params.proof.publicInputs[2],
        'proof.publicInputs[2]',
    ).toBigInt();
    if (proofSequence !== params.state.settledSequence) {
        throw new Error(
            `disputed continuation settled sequence mismatch: ` +
            `proof=${proofSequence} onchain=${params.state.settledSequence}`,
        );
    }
}

function assertSettlementProofPins(
    state: OnchainChannelState,
    proof: Record<string, any>,
    label: string,
): void {
    if (!Array.isArray(proof.publicInputs) || proof.publicInputs.length !== 6) {
        throw new Error(
            `${label} failed: settlement proof publicInputs must have 6 fields, ` +
            `got ${Array.isArray(proof.publicInputs) ? proof.publicInputs.length : 'missing'}`,
        );
    }
    requireFrEqual(
        fieldFromAny(proof.publicInputs[3], 'proof.publicInputs[3]'),
        state.latestReceiptHash,
        `${label} open anchor`,
    );
    requireFrEqual(
        fieldFromAny(proof.publicInputs[4], 'proof.publicInputs[4]'),
        state.clientAuthorizationKeyCommitment,
        `${label} client key commitment`,
    );
    requireFrEqual(
        fieldFromAny(proof.publicInputs[5], 'proof.publicInputs[5]'),
        state.sessionReceiptKeyCommitment,
        `${label} receipt key commitment`,
    );
    requireFrEqual(
        fieldFromAny(proof.publicInputs[0], 'proof.publicInputs[0]'),
        fieldFromAny(proof.metadata?.receiptHash, 'proof.metadata.receiptHash'),
        `${label} receipt hash metadata`,
    );
}

export function assertFinalizePostconditions(state: OnchainChannelState): void {
    requireStatus(state.status, STATUS_FINALIZED, 'finalize');
    if (state.finalReceiptHash.toBigInt() === 0n) {
        throw new Error('finalize postcondition failed: final_receipt_hash is zero');
    }
}

export function assertTerminalReleasePreflight(params: {
    state: OnchainChannelState;
    proof: Record<string, any>;
}): void {
    requireStatus(params.state.status, STATUS_FINALIZED, 'terminal release');
    if (!Array.isArray(params.proof.publicInputs) || params.proof.publicInputs.length !== 6) {
        throw new Error(
            `terminal_release proof publicInputs must have 6 fields, ` +
            `got ${Array.isArray(params.proof.publicInputs) ? params.proof.publicInputs.length : 'missing'}`,
        );
    }
    const metadataPrev = fieldFromAny(
        params.proof.metadata?.prevReceiptHash,
        'proof.metadata.prevReceiptHash',
    );
    const publicInputPrev = fieldFromAny(params.proof.publicInputs?.[3], 'proof.publicInputs[3]');
    const metadataOpenAnchor = fieldFromAny(
        params.proof.metadata?.openChainAnchor,
        'proof.metadata.openChainAnchor',
    );
    const publicInputOpenAnchor = fieldFromAny(
        params.proof.publicInputs?.[5],
        'proof.publicInputs[5]',
    );
    requireFrEqual(metadataPrev, params.state.finalReceiptHash, 'terminal prevReceiptHash metadata');
    requireFrEqual(publicInputPrev, params.state.finalReceiptHash, 'terminal public input[3]');
    requireFrEqual(
        metadataOpenAnchor,
        params.state.latestReceiptHash,
        'terminal openChainAnchor metadata',
    );
    requireFrEqual(
        publicInputOpenAnchor,
        params.state.latestReceiptHash,
        'terminal public input[5]',
    );
}

/**
 * Terminal release before payment finalization, for the cell's explicit
 * pre-final release. The contract makes release independent of payment
 * status (R4): the open anchor must equal the latest receipt hash (receipt 0)
 * and the terminal receipt must chain from receipt 0 or from the final receipt
 * that close/dispute anchored.
 *
 * Stricter than the contract in one respect, as the finalize-first rule in
 * assertTerminalReleasePreflight is: once close/dispute has anchored a final
 * receipt, the terminal receipt must chain from it, so an accepted prefix is
 * never skipped. FINALIZED channels use assertTerminalReleasePreflight.
 */
export function assertTerminalReleaseBeforeFinalizationPreflight(params: {
    state: OnchainChannelState;
    proof: Record<string, any>;
}): void {
    const status = params.state.status;
    if (status !== STATUS_OPEN && status !== STATUS_CLOSE_PENDING && status !== STATUS_DISPUTED) {
        throw new Error(
            `pre-final terminal release on-chain status must be OPEN, CLOSE_PENDING or DISPUTED, got ${statusLabel(status)}`,
        );
    }
    if (!Array.isArray(params.proof.publicInputs) || params.proof.publicInputs.length !== 6) {
        throw new Error(
            `terminal_release proof publicInputs must have 6 fields, ` +
            `got ${Array.isArray(params.proof.publicInputs) ? params.proof.publicInputs.length : 'missing'}`,
        );
    }
    const settled = params.state.finalReceiptHash.toBigInt() !== 0n;
    if (status !== STATUS_OPEN && !settled) {
        throw new Error('pre-final terminal release after close/dispute requires an anchored final receipt hash');
    }
    const expectedPrev = settled ? params.state.finalReceiptHash : params.state.latestReceiptHash;
    const checks: Array<[unknown, string, Fr, string]> = [
        [params.proof.metadata?.prevReceiptHash, 'proof.metadata.prevReceiptHash', expectedPrev, 'terminal prevReceiptHash metadata'],
        [params.proof.publicInputs?.[3], 'proof.publicInputs[3]', expectedPrev, 'terminal public input[3]'],
        [params.proof.metadata?.openChainAnchor, 'proof.metadata.openChainAnchor', params.state.latestReceiptHash, 'terminal openChainAnchor metadata'],
        [params.proof.publicInputs?.[5], 'proof.publicInputs[5]', params.state.latestReceiptHash, 'terminal public input[5]'],
    ];
    for (const [value, name, expected, label] of checks) {
        requireFrEqual(fieldFromAny(value, name), expected, label);
    }
}

export function requireStatus(actual: bigint, expected: bigint, label: string): void {
    if (actual !== expected) {
        throw new Error(
            `${label} on-chain status must be ${statusLabel(expected)}, got ${statusLabel(actual)}`,
        );
    }
}

export function requireFrEqual(actual: Fr, expected: Fr, label: string): void {
    if (actual.toBigInt() !== expected.toBigInt()) {
        throw new Error(`${label} mismatch: actual=${frHex(actual)} expected=${frHex(expected)}`);
    }
}

export function fieldFromAny(value: unknown, name: string): Fr {
    if (value === undefined || value === null) {
        throw new Error(`${name} is missing`);
    }
    if (value instanceof Fr) {
        return value;
    }
    if (typeof value === 'bigint') {
        return new Fr(value);
    }
    if (typeof value === 'number') {
        return new Fr(BigInt(value));
    }
    const text = value.toString();
    if (text.startsWith('PENDING_')) {
        throw new Error(`${name} is pending`);
    }
    if (text.startsWith('0x')) {
        return Fr.fromString(text);
    }
    if (/^[0-9a-fA-F]{64}$/.test(text)) {
        return Fr.fromString(`0x${text}`);
    }
    return new Fr(BigInt(text));
}

export function frHex(value: Fr): string {
    return `0x${value.toBigInt().toString(16).padStart(64, '0')}`;
}

async function simulateBigint(method: any, from: AztecAddress): Promise<bigint> {
    const { result } = await method.simulate({ from });
    return fieldFromAny(result, 'view result').toBigInt();
}

async function simulateFr(method: any, from: AztecAddress): Promise<Fr> {
    const { result } = await method.simulate({ from });
    return fieldFromAny(result, 'view result');
}

async function simulateAddress(method: any, from: AztecAddress): Promise<AztecAddress> {
    const { result } = await method.simulate({ from });
    return AztecAddress.fromStringUnsafe(result.toString());
}

async function readRegistryRootDiagnostic(
    registry: any | undefined,
    from: AztecAddress,
): Promise<{ root?: Fr; error?: string }> {
    if (registry === undefined) {
        return {};
    }
    try {
        return { root: await simulateFr(registry.methods.get_registry_root(), from) };
    } catch (err) {
        return { error: err instanceof Error ? err.message : String(err) };
    }
}

function assertZero(value: Fr, label: string): void {
    if (value.toBigInt() !== 0n) {
        throw new Error(`${label} must be zero, got ${frHex(value)}`);
    }
}

function requireAddressEqual(actual: AztecAddress, expected: AztecAddress, label: string): void {
    if (actual.toString() !== expected.toString()) {
        throw new Error(`${label} mismatch: actual=${actual} expected=${expected}`);
    }
}

function ceilDiv(numerator: bigint, denominator: bigint): bigint {
    return (numerator + denominator - 1n) / denominator;
}

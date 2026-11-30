/**
 * Shared utilities for ManufacturingChannel scripts and tests.
 *
 * - Wallet setup (EmbeddedWallet + SponsoredFPC)
 * - Receipt construction and ECDSA P-256 signing
 * - Proof data loading
 */

import { createNativeWallet } from './native_wallet.js';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';
import { SponsoredFPCContract } from '@aztec-labs/noir-contracts.js/SponsoredFPC';
import { TokenContract } from '@aztec-labs/noir-contracts.js/Token';
import { NO_FROM } from '@aztec-labs/aztec.js/account';
import { Fq, Fr } from '@aztec-labs/aztec.js/fields';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
// CP-D3 Stage 2: deriveKeys for the channel-as-escrow-recipient pattern.
// We deploy ManufacturingChannel with explicit public keys derived from a
// fresh secret, then registerContract on the wallet's PXE so the simulating
// PXE can decrypt UintNotes delivered to the channel address (see
// e2e_crowdfunding_and_claim.test.ts pattern).
import { deriveKeys } from '@aztec-labs/aztec.js/keys';
import {
    createHash,
    generateKeyPairSync,
    sign,
} from 'node:crypto';
import { readFileSync, existsSync, lstatSync } from 'node:fs';
import { getSponsoredFPCInstance } from '../sponsored_fpc.js';
import { poseidon2Hash, validateVkWhitelistTree } from './vk_whitelist_tree.js';
import {
    parseProvingBackendLabel,
    parseProvingThreads,
    provingBackendConfig,
} from './proving_backend.js';
import {
    simulateWithGasMetadata,
    type ControlledGasMeasurement,
} from './gas_measurement.js';
import {
    ATTESTATION_PROFILE_ID,
    HARDWARE_PROFILE_ID,
    VERIFICATION_POLICY_ID,
} from './device_admission_artifacts.js';
import { circuitTargetPath } from './circuit_paths.js';

// ============================================================================
// Constants (from runtime/cell/tee/ta/include/receipt.h)
// ============================================================================

export const RECEIPT_SIZE = 334;
export const SIGNABLE_SIZE = 206;
export const MAX_CMD_SIZE = 512;
export const MAX_SENSOR_SIZE = 512;

export const OFF_JOB_ID = 0;
export const OFF_SEQUENCE = 32;
export const OFF_PREV_HASH = 36;
export const OFF_CMD_DIGEST = 68;
export const OFF_VERDICT = 100;
export const OFF_SENSOR_DIGEST = 101;
export const OFF_POST_FK = 133;
export const OFF_TIMESTAMP = 134;
export const OFF_RECEIPT_DOMAIN = 142;
export const OFF_ORIGIN_HASH = 174;
export const OFF_JETSON_SIG = 206;
export const OFF_CLIENT_COSIG = 270;
export const VERDICT_ACCEPT = 0;
export const REGISTRY_TREE_DEPTH = 8;
export const RECEIPT_V2_DOMAIN = Buffer.from(
    '1b1f26b3931f55cbf1e56f111f6f7d2845c52e476dc90d061ea3171d160bea8a',
    'hex',
);
export const CLIENT_AUTH_KEY_COMMITMENT_DOMAIN = Buffer.from(
    'JETSON_MFG_CLIENT_AUTH_KEY_V1',
    'ascii',
);
export const SESSION_RECEIPT_KEY_COMMITMENT_DOMAIN = Buffer.from(
    'JETSON_MFG_RECEIPT_KEY_V1',
    'ascii',
);

/**
 * Mirror of Noir receipt_lib::bytes32_to_field.
 *
 * Admission Objects v0 freezes this as BN254 reduction of the full 32-byte
 * big-endian buffer. Any TS-side value that is meant to match a circuit or
 * contract field derived from raw bytes must use this exact convention.
 */
export function bytes32ToField(bytes: Buffer | Uint8Array): Fr {
    if (bytes.length !== 32) {
        throw new Error(`bytes32ToField expects 32 bytes, got ${bytes.length}`);
    }
    return Fr.fromBufferReduce(Buffer.from(bytes));
}

/**
 * field32(x): exact 32-byte big-endian BN254 field encoding.
 */
export function field32(field: Fr): Buffer {
    return Buffer.from(field.toBuffer());
}

/** Back-compat name for receipt builders. New code should call field32(...). */
export const fieldToJobIdBytes = field32;

export interface DealTermsCommitmentParams {
    dealId: Fr;
    rulesCid: Fr;
    escrowAmount: Fr;
    maxTransitions: Fr;
    registryRoot: Fr;
    admissionProfileCommitment: Fr;
    deviceBindingCommitment: Fr;
    cellCommitment: Fr;
    availabilityEpochSnapshot: Fr;
    openingAuthorizationHash: Fr;
    cellAddress: AztecAddress;
    clientAddress: AztecAddress;
    // Privacy / transcript-v4: token_address is now bound into the deal-terms
    // commitment so the channel can drop the v3 PublicImmutable token pin and
    // recover D4 enforcement via the v4 D1 recompute (wrong token => commitment
    // mismatch). All callers MUST pass the same token they pass to
    // init_and_deposit.
    tokenAddress: AztecAddress;
}

/**
 * Compute the empty registry root used by DeviceRegistry before any device is registered.
 */
export async function computeEmptyRegistryRoot(depth = REGISTRY_TREE_DEPTH): Promise<Fr> {
    let root = Fr.ZERO;
    for (let level = 0; level < depth; level++) {
        root = await poseidon2Hash([root, root]);
    }
    return root;
}

/**
 * Compute the private deal-terms commitment verified by ManufacturingChannel
 * (transcript-v5). 13-field Poseidon2 absorption per Admission Objects v0.
 */
export async function computeDealTermsCommitment(params: DealTermsCommitmentParams): Promise<Fr> {
    return poseidon2Hash([
        params.dealId,
        params.rulesCid,
        params.escrowAmount,
        params.maxTransitions,
        params.registryRoot,
        params.admissionProfileCommitment,
        params.deviceBindingCommitment,
        params.cellCommitment,
        params.availabilityEpochSnapshot,
        params.openingAuthorizationHash,
        new Fr(params.cellAddress.toBigInt()),
        new Fr(params.clientAddress.toBigInt()),
        new Fr(params.tokenAddress.toBigInt()),
    ]);
}

export function computeClientAuthorizationKeyCommitment(
    dealId: Fr,
    clientPubkeyX: Buffer,
    clientPubkeyY: Buffer,
): Fr {
    if (clientPubkeyX.length !== 32 || clientPubkeyY.length !== 32) {
        throw new Error(
            `computeClientAuthorizationKeyCommitment: pubkey halves must be 32 bytes ` +
            `(got x=${clientPubkeyX.length}, y=${clientPubkeyY.length})`,
        );
    }
    return bytes32ToField(sha256(Buffer.concat([
        CLIENT_AUTH_KEY_COMMITMENT_DOMAIN,
        field32(dealId),
        clientPubkeyX,
        clientPubkeyY,
    ])));
}

export function computeSessionReceiptKeyCommitment(
    dealId: Fr,
    receiptPubkeyX: Buffer,
    receiptPubkeyY: Buffer,
): Fr {
    if (receiptPubkeyX.length !== 32 || receiptPubkeyY.length !== 32) {
        throw new Error(
            `computeSessionReceiptKeyCommitment: pubkey halves must be 32 bytes ` +
            `(got x=${receiptPubkeyX.length}, y=${receiptPubkeyY.length})`,
        );
    }
    const receiptKeyHash = sha256(Buffer.concat([receiptPubkeyX, receiptPubkeyY]));
    return bytes32ToField(sha256(Buffer.concat([
        SESSION_RECEIPT_KEY_COMMITMENT_DOMAIN,
        field32(dealId),
        receiptKeyHash,
    ])));
}

// ============================================================================
// Registry Merkle path helpers (depth-8, single-leaf convenience for tests)
// ============================================================================

/**
 * Build a depth-8 Merkle membership path for a single `deviceLeaf` placed at
 * index 0, with every other slot equal to Fr.ZERO. Matches the C15 fold
 * convention in accept_and_open/src/main.nr: `indexBits[i] = false` means the
 * current node is the LEFT child at that level.
 *
 * Returns the resulting `root` (non-zero whenever `deviceLeaf` is non-zero),
 * the 8 sibling values along the path, and the 8 index bits (all false).
 */
export async function buildSingleLeafRegistryPath(
    deviceLeaf: Fr,
    depth: number = REGISTRY_TREE_DEPTH,
): Promise<{ root: Fr; path: Fr[]; indexBits: boolean[] }> {
    const path: Fr[] = [];
    const indexBits: boolean[] = [];

    // zeroHash(i) = Poseidon2 fold of two zeroHash(i-1) values; zeroHash(0) = Fr.ZERO.
    let zeroSibling = Fr.ZERO;
    let node = deviceLeaf;
    for (let i = 0; i < depth; i++) {
        path.push(zeroSibling);
        indexBits.push(false);
        node = await poseidon2Hash([node, zeroSibling]);
        zeroSibling = await poseidon2Hash([zeroSibling, zeroSibling]);
    }

    return { root: node, path, indexBits };
}

// ============================================================================
// B9 canonical-open helpers (AZTEC_SPEC §16.9 / §16.11 / §16.14)
// ============================================================================
//
// These helpers are the TypeScript mirror of the Noir/contract surface for
// the B9 heavy-open path. They are shared by scripts and the
// accept_and_open.test.ts test harness so cross-language drift is caught.

/**
 * Domain separator for the partial-open nullifier.
 *
 * ASCII "MFG_PO_V1" = 0x4d46475f504f5f5631 (9 bytes). MUST match
 * DeviceRegistry.main.nr's `MFG_PARTIAL_OPEN_DOMAIN` global exactly — changing
 * either side without the other silently breaks the same-tx nullifier linkage
 * between occupy_for_open and the B9 accept_and_open_channel consumer.
 */
export const MFG_PARTIAL_OPEN_DOMAIN: Fr = new Fr(0x4d46475f504f5f5631n);

/**
 * Domain separator for the terminal-release mint nullifier.
 *
 * ASCII "MFG_TM_V1" = 0x4d46475f544d5f5631 (9 bytes). MUST match
 * ManufacturingChannel.main.nr's `MFG_TERMINAL_MINT_DOMAIN` global exactly --
 * the channel emits `Poseidon2(MFG_TERMINAL_MINT_DOMAIN, deal_terms_commitment,
 * cell_commitment, occupied_epoch)` at terminal_release-time to enforce the
 * "at most one release ticket per channel" invariant (§16.12). A drift between
 * the two sides silently breaks the duplicate-nullifier canary and reopens the
 * ticket-pop non-determinism hazard that motivated the nullifier.
 */
export const MFG_TERMINAL_MINT_DOMAIN: Fr = new Fr(0x4d46475f544d5f5631n);

/**
 * Plain TS mirror of the Noir `PartialOpenHandle` struct returned by
 * DeviceRegistry.occupy_for_open(...). Carried as call-argument data into
 * ManufacturingChannel.accept_and_open_channel(...) in the same transaction.
 */
export interface PartialOpenHandle {
    dealTermsCommitment: Fr;
    cellCommitment: Fr;
    occupiedEpoch: Fr;
}

/**
 * Re-derive the partial-open nullifier emitted by
 * DeviceRegistry.occupy_for_open(...). Mirrors `compute_partial_open_nullifier`
 * in registry_contract/src/main.nr. B9's consumer uses this to re-derive the
 * expected pending nullifier before calling assert_nullifier_exists(...).
 */
export async function computePartialOpenNullifier(
    dealTermsCommitment: Fr,
    cellCommitment: Fr,
    occupiedEpoch: Fr,
): Promise<Fr> {
    return poseidon2Hash([
        MFG_PARTIAL_OPEN_DOMAIN,
        dealTermsCommitment,
        cellCommitment,
        occupiedEpoch,
    ]);
}

/**
 * Re-derive the terminal-release mint nullifier emitted by
 * ManufacturingChannel.terminal_release(...). Mirrors
 * `compute_terminal_mint_nullifier` in contract/src/main.nr.
 *
 * Tests use this to assert the duplicate-nullifier revert fires when a
 * second terminal_release call is attempted against the same (deal, cell,
 * epoch) tuple (see §16.12 / B4f canary).
 */
export async function computeTerminalMintNullifier(
    dealTermsCommitment: Fr,
    cellCommitment: Fr,
    occupiedEpoch: Fr,
): Promise<Fr> {
    return poseidon2Hash([
        MFG_TERMINAL_MINT_DOMAIN,
        dealTermsCommitment,
        cellCommitment,
        occupiedEpoch,
    ]);
}

/**
 * Ordered heavy-open public-input vector (Admission Objects v0 + P0b binding).
 *
 * Field order is load-bearing: the circuit declares public_inputs[0..13] in
 * exactly this layout, and contract assertions A4-A13 index by position.
 * `sequence` is always Fr.ZERO (C3), kept explicit so single-mutation tests
 * (N-series) can flip it.
 *
 * Slot 8 (session_receipt_key_hash) is still used for B4f terminal-release
 * binding. Slots 10 and 11 are public per-session commitments used by P0b
 * settlement close/dispute checks.
 */
export interface HeavyOpenPublicInputs {
    receipt0Hash: Fr;                  // public_inputs[0] — C5
    dealId: Fr;                        // public_inputs[1] — C4, A5
    sequence: Fr;                      // public_inputs[2] — C3, A4 (always 0)
    registryRoot: Fr;                  // public_inputs[3] — C15, A6
    deviceBindingCommitment: Fr;       // public_inputs[4] — C17, A7
    cellCommitment: Fr;                // public_inputs[5] — C16, A8
    openingAuthorizationHash: Fr;      // public_inputs[6] — C21, A9
    availabilityEpochSnapshot: Fr;     // public_inputs[7] — A10
    sessionReceiptKeyHash: Fr;         // public_inputs[8] — C13, A13 (non-zero)
    admissionProfileCommitment: Fr;    // public_inputs[9] — admission tuple pin
    clientAuthorizationKeyCommitment: Fr; // public_inputs[10] — P0b open-time client key pin
    sessionReceiptKeyCommitment: Fr;   // public_inputs[11] — P0b open-time receipt key pin
    chainContext: Fr;                  // public_inputs[12] — statement/chain pin
    registryAddress: Fr;               // public_inputs[13] — exact registry instance
}

/**
 * Pack the 14-field public-input vector for the accept_and_open heavy-open
 * proof per §16.14.1. Any reordering must be mirrored in the circuit input
 * declaration and in ManufacturingChannel.accept_and_open_channel's A#
 * assertions.
 */
export function packHeavyOpenPublicInputs(inputs: HeavyOpenPublicInputs): Fr[] {
    return [
        inputs.receipt0Hash,
        inputs.dealId,
        inputs.sequence,
        inputs.registryRoot,
        inputs.deviceBindingCommitment,
        inputs.cellCommitment,
        inputs.openingAuthorizationHash,
        inputs.availabilityEpochSnapshot,
        inputs.sessionReceiptKeyHash,
        inputs.admissionProfileCommitment,
        inputs.clientAuthorizationKeyCommitment,
        inputs.sessionReceiptKeyCommitment,
        inputs.chainContext,
        inputs.registryAddress,
    ];
}

/**
 * Ordered terminal-release public-input vector (AZTEC_SPEC §16.12).
 *
 * Layout (6 fields) matches circuit/terminal_release/src/main.nr exactly;
 * contract assertions R3..R5 and helper _terminal_release_public (R4)
 * index by position.
 */
export interface TerminalReleasePublicInputs {
    terminalReceiptHash: Fr;           // public_inputs[0] — T1
    dealId: Fr;                        // public_inputs[1] — T2, R3
    sequence: Fr;                      // public_inputs[2] — T3
    prevReceiptHash: Fr;               // public_inputs[3] — T10, R4
    sessionReceiptKeyHash: Fr;         // public_inputs[4] — T11, R5
    openChainAnchor: Fr;               // public_inputs[5] — T12, R4
}

export function packTerminalReleasePublicInputs(
    inputs: TerminalReleasePublicInputs,
): Fr[] {
    return [
        inputs.terminalReceiptHash,
        inputs.dealId,
        inputs.sequence,
        inputs.prevReceiptHash,
        inputs.sessionReceiptKeyHash,
        inputs.openChainAnchor,
    ];
}

/**
 * Plain TypeScript mirror of ManufacturingChannel.SessionKeyNote.
 *
 * The note is minted per accept_and_open caller and discovered via their PXE;
 * this mirror is used by helpers that need to reason about the note payload
 * without the artifact-bound types.
 */
export interface SessionKeyNoteFields {
    dealId: Fr;
    sessionReceiptKeyHash: Fr;
    randomness: Fr;
    owner: AztecAddress;
}

/**
 * Plain TypeScript mirror of ManufacturingChannel.AvailabilityReleaseTicket.
 *
 * `ticketCommitment` is Poseidon2 over the five packed fields, matching
 * spend_release_ticket (S3) and release_after_terminal_receipt (O10).
 */
export interface AvailabilityReleaseTicketFields {
    dealTermsCommitment: Fr;
    cellCommitment: Fr;
    occupiedEpoch: Fr;
    randomness: Fr;
    owner: AztecAddress;
}

export async function computeAvailabilityReleaseTicketCommitment(
    ticket: AvailabilityReleaseTicketFields,
): Promise<Fr> {
    return poseidon2Hash([
        ticket.dealTermsCommitment,
        ticket.cellCommitment,
        ticket.occupiedEpoch,
        ticket.randomness,
        ticket.owner.toField(),
    ]);
}

// ============================================================================
// Wallet Setup
// ============================================================================

export const DEFAULT_NODE_URL = process.env.AZTEC_NODE_URL ?? 'http://localhost:8080';

export type FeePaymentMode = 'sponsored' | 'preexisting_fee_juice';

export function parseFeePaymentMode(
    value = process.env.AZTEC_FEE_PAYMENT_MODE,
): FeePaymentMode {
    if (value === undefined || value === '') return 'sponsored';
    if (value === 'sponsored' || value === 'preexisting_fee_juice') return value;
    throw new Error(
        `AZTEC_FEE_PAYMENT_MODE must be sponsored or preexisting_fee_juice, got ${value}`,
    );
}

export function actorSendOpts(
    from: AztecAddress,
    mode: FeePaymentMode,
    sponsoredPaymentMethod: SponsoredFeePaymentMethod,
): any {
    return mode === 'preexisting_fee_juice'
        ? { from }
        : { from, fee: { paymentMethod: sponsoredPaymentMethod } };
}

export function feePaymentManifestFields(params: {
    mode: FeePaymentMode;
    actorAddress: AztecAddress;
    sponsoredFpcAddress: AztecAddress;
}) {
    const direct = params.mode === 'preexisting_fee_juice';
    return {
        fee_payment_model: direct ? 'PREEXISTING_FEE_JUICE' : 'SponsoredFPC',
        fee_payment_asset: 'fee_juice',
        fee_payer_address: direct
            ? params.actorAddress.toString()
            : params.sponsoredFpcAddress.toString(),
    };
}

export interface TestWalletOptions {
    ephemeral?: boolean;
    alias?: string;
    reuseExisting?: boolean;
    feePaymentMode?: FeePaymentMode;
    gasMeasurement?: {
        operationLabel: string;
    };
}

/**
 * Public transaction metric for manifests. Raw measurement records (process
 * IDs, attempt identifiers, PXE host) stay in the measurement directory and are
 * never copied here, even when the receipt carries one.
 */
export function receiptMetric(label: string, receipt: any, extra: Record<string, unknown> = {}) {
    return {
        label,
        tx_hash: receipt?.txHash?.toString?.() ?? String(receipt?.txHash ?? ''),
        status: receipt?.status ?? null,
        execution_result: receipt?.executionResult ?? null,
        transaction_fee: receipt?.transactionFee !== undefined
            ? receipt.transactionFee.toString()
            : null,
        block_hash: receipt?.blockHash?.toString?.() ?? null,
        block_number: receipt?.blockNumber !== undefined
            ? receipt.blockNumber.toString()
            : null,
        epoch_number: receipt?.epochNumber !== undefined
            ? receipt.epochNumber.toString()
            : null,
        ...extra,
    };
}

export type ReceiptMetric = ReturnType<typeof receiptMetric>;

/**
 * Create an EmbeddedWallet connected to a local Aztec node,
 * register the SponsoredFPC, and deploy a Schnorr account.
 */
export async function createTestWallet(
    nodeUrl = DEFAULT_NODE_URL,
    options: TestWalletOptions = {},
) {
    const aztecNode = await createAztecNodeClient(nodeUrl);
    const sponsoredFPC = await getSponsoredFPCInstance();
    const sponsoredPaymentMethod = new SponsoredFeePaymentMethod(sponsoredFPC.address);
    const alias = options.alias ?? '';
    const ephemeral = options.ephemeral ?? true;
    const feePaymentMode = options.feePaymentMode ?? parseFeePaymentMode();

    const wallet = await createNativeWallet(aztecNode, { ephemeral });
    await wallet.registerContract(sponsoredFPC, SponsoredFPCContract.artifact);

    const existingAccount = options.reuseExisting
        ? (await wallet.getAccounts()).find((account: { alias?: string }) => account.alias === alias)
        : undefined;
    let address;
    let accountCreated = false;
    let accountDeployReceipt;
    let accountDeployGasMeasurement: ControlledGasMeasurement | undefined;

    if (existingAccount !== undefined) {
        address = existingAccount.item;
    } else {
        if (feePaymentMode === 'preexisting_fee_juice') {
            throw new Error(
                `direct Fee Juice mode requires a pre-funded initialized account alias; `
                + `bootstrap alias "${alias}" before opening it`,
            );
        }
        // Deploy a Schnorr account.
        const account = await wallet.createSchnorrAccount(Fr.random(), Fr.random(), Fq.random(), alias);
        const deployMethod = await account.getDeployMethod();
        const deployOptions = {
            from: NO_FROM,
            fee: { paymentMethod: sponsoredPaymentMethod },
        };
        if (options.gasMeasurement !== undefined) {
            const nodeInfo = await aztecNode.getNodeInfo();
            accountDeployGasMeasurement = await simulateWithGasMetadata(
                simulationOptions => deployMethod.simulate(simulationOptions),
                deployOptions,
                {
                    operationLabel: options.gasMeasurement.operationLabel,
                    chainId: nodeInfo.l1ChainId,
                    rollupVersion: nodeInfo.rollupVersion,
                    operationIdentity: {
                        account_type: 'SchnorrAccount',
                        wallet_alias: alias,
                        payment_method: 'SponsoredFPC',
                    },
                },
            );
        }
        const deployResult = await deployMethod.send(deployOptions);
        accountDeployReceipt = deployResult.receipt;

        const accounts = await wallet.getAccounts();
        const created = alias
            ? accounts.find((account: { alias?: string }) => account.alias === alias)
            : accounts[accounts.length - 1];
        if (created === undefined) {
            throw new Error(`createTestWallet: failed to create account for alias "${alias}"`);
        }
        address = created.item;
        accountCreated = true;
    }

    return {
        wallet,
        address,
        accountCreated,
        accountDeployReceipt,
        accountDeployGasMeasurement,
        walletAlias: alias,
        walletEphemeral: ephemeral,
        sponsoredFpcAddress: sponsoredFPC.address,
        sponsoredPaymentMethod,
        feePaymentMode,
        feePayerAddress: feePaymentMode === 'preexisting_fee_juice'
            ? address
            : sponsoredFPC.address,
        sendOpts: actorSendOpts(address, feePaymentMode, sponsoredPaymentMethod),
    };
}

// ============================================================================
// ECDSA P-256 (secp256r1)
// ============================================================================

// secp256r1 (P-256) curve order
const SECP256R1_ORDER = BigInt(
    '0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',
);
const SECP256R1_HALF_ORDER = SECP256R1_ORDER / 2n;

export function sha256(data: Buffer | Uint8Array): Buffer {
    return createHash('sha256').update(data).digest();
}

/**
 * Normalize an ECDSA signature's s-value to the lower half of the curve order.
 * Noir's ecdsa_secp256r1::verify_signature requires s <= order/2
 * to prevent signature malleability (BIP-62 style).
 * Node.js crypto.sign() does NOT guarantee this.
 */
export function normalizeSignature(sig: Buffer): Buffer {
    const r = sig.subarray(0, 32);
    const sBytes = sig.subarray(32, 64);
    let s = BigInt('0x' + sBytes.toString('hex'));

    if (s > SECP256R1_HALF_ORDER) {
        s = SECP256R1_ORDER - s;
        const normalized = Buffer.alloc(64);
        r.copy(normalized, 0);
        const sHex = s.toString(16).padStart(64, '0');
        Buffer.from(sHex, 'hex').copy(normalized, 32);
        return normalized;
    }

    return Buffer.from(sig);
}

/**
 * Generate an ECDSA P-256 test keypair.
 * Returns raw 32-byte x,y coordinates for the circuit.
 */
export function generateTestKeypair() {
    const { publicKey, privateKey } = generateKeyPairSync('ec', {
        namedCurve: 'P-256',
    });
    const jwk = publicKey.export({ format: 'jwk' });
    return {
        publicKey,
        privateKey,
        pubkeyX: Buffer.from(jwk.x!, 'base64url'),
        pubkeyY: Buffer.from(jwk.y!, 'base64url'),
    };
}

/**
 * Sign a receipt's signable portion (bytes 0-205) with ECDSA P-256.
 * Returns raw r||s (64 bytes) in ieee-p1363 format, low-s normalized.
 */
export function signReceipt(receipt: Buffer, privateKey: any): Buffer {
    const signable = receipt.subarray(0, SIGNABLE_SIZE);
    const raw = sign('sha256', signable, {
        key: privateKey,
        dsaEncoding: 'ieee-p1363',
    });
    return normalizeSignature(Buffer.from(raw));
}

/**
 * Co-sign a receipt as the client.
 * Signs SHA-256(receipt with client_cosig bytes zeroed) — matching protocol.py.
 * Returns raw r||s (64 bytes) in ieee-p1363 format, low-s normalized.
 */
export function cosignReceipt(receipt: Buffer, clientPrivateKey: any): Buffer {
    const receiptForHash = Buffer.from(receipt);
    receiptForHash.fill(0, OFF_CLIENT_COSIG, OFF_CLIENT_COSIG + 64);
    const raw = sign('sha256', receiptForHash, {
        key: clientPrivateKey,
        dsaEncoding: 'ieee-p1363',
    });
    return normalizeSignature(Buffer.from(raw));
}

// ============================================================================
// Receipt Construction
// ============================================================================

export interface ReceiptParams {
    jobId: Buffer;          // 32 bytes
    sequence: number;
    prevHash: Buffer;       // 32 bytes
    originHash?: Buffer;    // 32 bytes; zero for receipt_0, receipt_0 hash for later receipts
    commandDigest: Buffer;  // 32 bytes
    verdict?: number;       // default: 0 (ACCEPT)
    sensorDigest?: Buffer;  // 32 bytes, default: zeros
    postFkOk?: number;      // default: 1
    timestampMs?: bigint;   // default: Date.now()
}

/**
 * Build a 334-byte receipt-v2 buffer. Signature fields are zeroed.
 */
export function buildMockReceipt(params: ReceiptParams): Buffer {
    const receipt = Buffer.alloc(RECEIPT_SIZE, 0);
    const zero32 = Buffer.alloc(32, 0);
    const originHash = params.originHash ??
        (params.sequence === 0
            ? zero32
            : params.sequence === 1
                ? params.prevHash
                : undefined);

    if (originHash === undefined) {
        throw new Error('buildMockReceipt: originHash is required for receipt-v2 sequence > 1');
    }
    for (const [name, value] of Object.entries({
        jobId: params.jobId,
        prevHash: params.prevHash,
        originHash,
        commandDigest: params.commandDigest,
        sensorDigest: params.sensorDigest ?? zero32,
    })) {
        if (value.length !== 32) {
            throw new Error(`buildMockReceipt: ${name} must be 32 bytes, got ${value.length}`);
        }
    }

    params.jobId.copy(receipt, OFF_JOB_ID);
    receipt.writeUInt32LE(params.sequence, OFF_SEQUENCE);
    params.prevHash.copy(receipt, OFF_PREV_HASH);
    params.commandDigest.copy(receipt, OFF_CMD_DIGEST);
    receipt[OFF_VERDICT] = params.verdict ?? VERDICT_ACCEPT;
    (params.sensorDigest ?? Buffer.alloc(32, 0)).copy(receipt, OFF_SENSOR_DIGEST);
    receipt[OFF_POST_FK] = params.postFkOk ?? 1;
    receipt.writeBigUInt64LE(params.timestampMs ?? BigInt(Date.now()), OFF_TIMESTAMP);
    RECEIPT_V2_DOMAIN.copy(receipt, OFF_RECEIPT_DOMAIN);
    originHash.copy(receipt, OFF_ORIGIN_HASH);

    return receipt;
}

/**
 * Load VK whitelist tree from data/vk_whitelist.json.
 */
export function loadVKTree(path = 'data/vk_whitelist.json') {
    if (!existsSync(path)) {
        throw new Error(`VK tree not found: ${path}. Run: yarn vk-tree`);
    }
    return JSON.parse(readFileSync(path, 'utf-8'));
}

// ============================================================================
// B11 settlement orchestration helpers
//
// These helpers encapsulate the full init_and_deposit + canonical-open +
// close + finalize + terminal-release flow so the high-level demo and
// distributed lifecycle consumers never have to reach
// for the raw `init_and_deposit(...)`, `accept_and_open_channel(...)`, or
// `terminal_release(...)` ABIs themselves. Centralising the call shapes here
// also keeps the settle/jetson/demo scripts in sync as the contract surface
// evolves -- one helper edit, three callers.
//
// Layered API:
//   - loadSettlementBundle(...)        load+parse the test_device_bundle.json
//   - loadVkWhitelistTree(...)         load+parse the vk_whitelist.json
//   - setupRegistryWithDevice(...)     deploy DeviceRegistry + register_device
//   - deployManufacturingChannel(...)  deploy channel only (Privacy-v3:
//                                       init_and_deposit is a separate call)
//   - initAndDeposit(...)              client-side init + escrow deposit (Q11
//                                       merge); the only TS path that calls
//                                       the contract's init_and_deposit ABI
//   - runCanonicalOpen(...)            BatchCall([occupy_for_open, accept_and_open_channel])
//   - runTerminalReleaseBatch(...)     BatchCall([terminal_release, release_after_terminal_receipt])
//   - runTerminalReleaseTwoTx(...)     two-tx version of the same flow
//   - advanceBlocksByDeploy(...)       mine N blocks via throwaway deploys
//   - readChannelStatus / Sequence
//   - phaseTimer(...)                  small wall-clock helper for phase tables
// ============================================================================

import type { FieldLike } from '@aztec-labs/aztec.js/abi';
import { BatchCall } from '@aztec-labs/aztec.js/contracts';

// ManufacturingChannel status sentinels (must match contract/src/main.nr).
export const STATUS_UNINITIALIZED = 0n;
export const STATUS_OPEN = 1n;
export const STATUS_CLOSE_PENDING = 2n;
export const STATUS_DISPUTED = 3n;
export const STATUS_FINALIZED = 4n;

export const STATUS_LABELS: Record<string, string> = {
    '0': 'UNINITIALIZED',
    '1': 'OPEN',
    '2': 'CLOSE_PENDING',
    '3': 'DISPUTED',
    '4': 'FINALIZED',
};

export function statusLabel(s: bigint | string): string {
    return STATUS_LABELS[s.toString()] ?? `UNKNOWN(${s})`;
}

// VK whitelist leaf positions (must match contract/src/main.nr).
export const VK_LEAF_SETTLEMENT = 0;
export const VK_LEAF_ACCEPT_AND_OPEN = 1;
export const VK_LEAF_TERMINAL_RELEASE = 2;

export const SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME = 'receipt_base_cosig_receipt_only';
export const SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH =
    'circuit/target/receipt_base_cosig_receipt_only.json';
export const SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA = 'live_receipt_only_cosig_proof_v1';

/**
 * Atomic test-device bundle produced by `yarn data:test-bundle`. The fixture
 * pins the enrolled P-256 attestation identity, registered-cell leaf, private
 * registration blind, and cell commitment used by source and sandbox tests.
 *
 * The three measurement fields and synthetic registration witness are required
 * in the current source-only test fixture. Live registration never consumes
 * the synthetic witness.
 */
export interface SettlementBundleJson {
    schemaVersion: 'atomic-test-device-bundle/v1';
    profile: 'platform-attestation-v1-test-fixture';
    deviceIdHex: string;
    attestationKeyIdHex: string;
    attestationPrivateKeyPem: string;
    admissionAuthorityKeyHash: string;
    taShdrMeasurementHex: string;
    taRuntimeMeasurementHex: string;
    teeRuntimeMeasurementHex: string;
    hardwareProfileId: string;
    firmwareProfileId: string;
    attestationProfileId: string;
    verificationPolicyId: string;
    admissionProfileCommitment: string;
    registeredCellLeaf: string;
    registrationNullifier: string;
    cellCommitment: string;
    commitmentEpoch: string;
    chainContext: string;
    registryAddress: string;
    cellOperatorAddress: string;
    cellCommitmentStatementHash: string;
    certificate: Record<string, string>;
    atomicRegistrationFixture: import('./atomic_registration_fixture.js').AtomicRegistrationFixtureMaterial;
    deviceRegProof: {
        vkAsFields: string[];
        proofAsFields: string[];
        publicInputs: string[];
        vkHash: string;
    };
}

export function loadSettlementBundle(
    path = 'data/test_device_bundle.json',
): SettlementBundleJson {
    if (!existsSync(path)) {
        throw new Error(`${path} not found. Run: yarn data:test-bundle`);
    }
    return JSON.parse(readFileSync(path, 'utf-8'));
}

/**
 * Adapter that lifts an on-disk Admission Objects v0 bundle into the test
 * device shape required by the heavy-open builder. This is intentionally a
 * clean-migration parser: old v2-three-hash bundles are rejected instead of
 * being silently mixed with v0 registry state.
 */
export function bundleJsonToTestDeviceBundle(
    bundleJson: SettlementBundleJson,
): {
    profile: 'platform-attestation-v1-test-fixture';
    deviceIdHex: string;
    attestationKeyIdHex: string;
    attestationPrivateKeyPem: string;
    admissionAuthorityKeyHash: string;
    taShdrMeasurementHex: string;
    taRuntimeMeasurementHex: string;
    teeRuntimeMeasurementHex: string;
    admissionProfileCommitment?: string;
    cellCommitment?: string;
    chainContext?: string;
    registryAddress?: string;
    commitmentEpoch?: string;
    cellCommitmentStatementHash?: string;
} {
    if (bundleJson.schemaVersion !== 'atomic-test-device-bundle/v1' ||
        bundleJson.profile !== 'platform-attestation-v1-test-fixture') {
        throw new Error(
            'bundleJsonToTestDeviceBundle: expected atomic test-device bundle; ' +
            'regenerate data/test_device_bundle.json',
        );
    }
    if (bundleJson.deviceRegProof.publicInputs.length !== 8) {
        throw new Error(
            'bundleJsonToTestDeviceBundle: device_reg public inputs must have 8 slots',
        );
    }
    return {
        profile: bundleJson.profile,
        deviceIdHex: bundleJson.deviceIdHex,
        attestationKeyIdHex: bundleJson.attestationKeyIdHex,
        attestationPrivateKeyPem: bundleJson.attestationPrivateKeyPem,
        admissionAuthorityKeyHash: bundleJson.admissionAuthorityKeyHash,
        taShdrMeasurementHex: bundleJson.taShdrMeasurementHex,
        taRuntimeMeasurementHex: bundleJson.taRuntimeMeasurementHex,
        teeRuntimeMeasurementHex: bundleJson.teeRuntimeMeasurementHex,
        admissionProfileCommitment: bundleJson.admissionProfileCommitment,
        cellCommitment: bundleJson.cellCommitment,
        chainContext: bundleJson.chainContext,
        registryAddress: bundleJson.registryAddress,
        commitmentEpoch: bundleJson.commitmentEpoch,
        cellCommitmentStatementHash: bundleJson.cellCommitmentStatementHash,
    };
}

/**
 * Parsed VK whitelist tree -- `root` ready to feed into the channel deployer,
 * plus the raw leaves for downstream Merkle-path generation.
 */
export interface VkWhitelistTree {
    root: Fr;
    leaves: string[];
    namedSlots: VkWhitelistNamedSlot[];
    vkCount: number;
}

export interface VkWhitelistNamedSlot {
    leafIndex: number;
    name: string;
    circuitPath: string;
    vkHash: string;
}

export function loadVkWhitelistTree(
    path = 'data/vk_whitelist.json',
): VkWhitelistTree {
    if (!existsSync(path)) {
        throw new Error(`${path} not found. Run: yarn vk-tree generate`);
    }
    const parsed = JSON.parse(readFileSync(path, 'utf-8'));
    return {
        root: Fr.fromString(parsed.root),
        leaves: parsed.leaves,
        namedSlots: parsed.namedSlots ?? [],
        vkCount: parsed.vkCount,
    };
}

/**
 * Load a whitelist and require it to be the approved release tree: leaves,
 * named slots, VK hashes, rebuilt root and `APPROVED_VK_WHITELIST_ROOT`
 * (`validateVkWhitelistTree`). Funding uses this before any wallet or send.
 */
export async function loadApprovedVkWhitelistTree(
    path: string,
    opts: { expectedRoot?: string } = {},
): Promise<VkWhitelistTree> {
    let stats;
    try {
        stats = lstatSync(path);
    } catch {
        throw new Error(`VK whitelist not found: ${path}`);
    }
    if (!stats.isFile()) {
        throw new Error(`VK whitelist must be a regular non-symlink file: ${path}`);
    }
    let parsed: unknown;
    try {
        parsed = JSON.parse(readFileSync(path, 'utf-8'));
    } catch (error) {
        throw new Error(`VK whitelist is not valid JSON: ${path}: ${(error as Error).message}`);
    }
    return validateVkWhitelistTree(parsed, opts);
}

export function assertSettlementVkSlot(vkTree: VkWhitelistTree): void {
    assertNamedSettlementVkSlot(
        vkTree,
        SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME,
        SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH,
    );
}

function assertNamedSettlementVkSlot(
    vkTree: VkWhitelistTree,
    expectedName: string,
    expectedPath: string,
): void {
    const slot = vkTree.namedSlots.find(
        item => Number(item.leafIndex) === VK_LEAF_SETTLEMENT,
    );
    if (slot === undefined) {
        throw new Error(`VK whitelist missing ${expectedName} named slot at leaf ${VK_LEAF_SETTLEMENT}`);
    }
    if (slot.name !== expectedName) {
        throw new Error(`VK settlement leaf ${VK_LEAF_SETTLEMENT} is ${slot.name}, expected ${expectedName}`);
    }
    if (slot.circuitPath !== expectedPath) {
        throw new Error(`VK settlement leaf ${VK_LEAF_SETTLEMENT} path drift: ${slot.circuitPath}`);
    }
    if (vkTree.leaves[VK_LEAF_SETTLEMENT] !== slot.vkHash) {
        throw new Error(`VK settlement named slot hash does not match leaf ${VK_LEAF_SETTLEMENT}`);
    }
}

/**
 * Deploy a DeviceRegistry and register the bundle's proof-derived commitment.
 */
export async function setupRegistryWithDevice(params: {
    DeviceRegistryContract: any;
    wallet: any;
    sendOpts: any;
    bundle: SettlementBundleJson;
    owner: AztecAddress;
    cellCommitment?: Fr;
}): Promise<{
    registry: any;
    cellCommitment: Fr;
    chainContext: Fr;
    admissionAuthorityKeyHash: Fr;
    deviceRegVkHash: Fr;
    txReceipts: {
        registryDeploy: any;
        registerDevice: any;
    };
    txMetrics: ReceiptMetric[];
}> {
    if (params.bundle.schemaVersion !== 'atomic-test-device-bundle/v1') {
        throw new Error(
            'setupRegistryWithDevice: test_device_bundle must be regenerated for ' +
            'atomic attestation (run yarn data:test-bundle after recompiling device_reg)',
        );
    }
    if (
        params.bundle.deviceRegProof.publicInputs.length !== 8
    ) {
        throw new Error('setupRegistryWithDevice: incomplete atomic bundle');
    }

    const fixtureProof = params.bundle.deviceRegProof;
    // Atomic v1: admission_authority_key_hash is public_inputs[2].
    const admissionAuthorityKeyHash = Fr.fromString(fixtureProof.publicInputs[2]);
    const deviceRegVkHash = Fr.fromString(fixtureProof.vkHash);
    const hardwareProfileId = Fr.fromString(params.bundle.hardwareProfileId);
    const firmwareProfileId = Fr.fromString(params.bundle.firmwareProfileId);
    const attestationProfileId = Fr.fromString(params.bundle.attestationProfileId);
    const verificationPolicyId = Fr.fromString(params.bundle.verificationPolicyId);

    const cellCommitment = Fr.fromString(params.bundle.cellCommitment);
    const chainContext = Fr.fromString(params.bundle.chainContext);
    if (params.cellCommitment !== undefined &&
        !params.cellCommitment.equals(cellCommitment)) {
        throw new Error('setupRegistryWithDevice: cellCommitment differs from proof output');
    }
    if (params.sendOpts?.from === undefined) {
        throw new Error('setupRegistryWithDevice: sendOpts.from is required for caller-bound registration');
    }
    if (params.owner.toString() !== params.sendOpts.from.toString()) {
        throw new Error('setupRegistryWithDevice: owner must match sendOpts.from for caller-bound registration');
    }

    const { contract: registry, receipt: registryDeployReceipt } =
        await params.DeviceRegistryContract.deploy(
            params.wallet,
            admissionAuthorityKeyHash as unknown as FieldLike,
            deviceRegVkHash as unknown as FieldLike,
            hardwareProfileId as unknown as FieldLike,
            firmwareProfileId as unknown as FieldLike,
            attestationProfileId as unknown as FieldLike,
            verificationPolicyId as unknown as FieldLike,
            chainContext as unknown as FieldLike,
        ).send(params.sendOpts);

    const proof = Fr.fromString(fixtureProof.publicInputs[6]).equals(registry.address.toField()) &&
        Fr.fromString(fixtureProof.publicInputs[7]).equals(params.owner.toField())
        ? fixtureProof
        : await generateSyntheticAddressBoundDeviceRegProof(
            params.bundle,
            chainContext,
            registry.address.toField(),
            params.owner.toField(),
        );
    const expectedPublicInputs = [
        fixtureProof.publicInputs[0],
        fixtureProof.publicInputs[1],
        fixtureProof.publicInputs[2],
        fixtureProof.publicInputs[3],
        params.bundle.cellCommitment,
        chainContext.toString(),
        registry.address.toField().toString(),
        params.owner.toField().toString(),
    ];
    for (let i = 0; i < expectedPublicInputs.length; i++) {
        if (!Fr.fromString(proof.publicInputs[i]).equals(
            Fr.fromString(String(expectedPublicInputs[i])),
        )) {
            throw new Error(
                `setupRegistryWithDevice: generated public_inputs[${i}] mismatch`,
            );
        }
    }
    if (!Fr.fromString(proof.vkHash).equals(deviceRegVkHash)) {
        throw new Error('setupRegistryWithDevice: generated device_reg VK mismatch');
    }

    const { receipt: registerDeviceReceipt } = await registry.methods
        .register_device(
            proof.vkAsFields as unknown as FieldLike[],
            proof.proofAsFields as unknown as FieldLike[],
            proof.publicInputs as unknown as FieldLike[],
            params.owner,
        )
        .send(params.sendOpts);

    return {
        registry,
        cellCommitment,
        chainContext,
        admissionAuthorityKeyHash,
        deviceRegVkHash,
        txReceipts: {
            registryDeploy: registryDeployReceipt,
            registerDevice: registerDeviceReceipt,
        },
        txMetrics: [
            receiptMetric('device_registry_deploy', registryDeployReceipt),
            receiptMetric('register_device', registerDeviceReceipt),
        ],
    };
}

export async function generateSyntheticAddressBoundDeviceRegProof(
    bundle: SettlementBundleJson,
    chainContext: Fr,
    registryAddress: Fr,
    cellOperatorAddress: Fr,
): Promise<SettlementBundleJson['deviceRegProof']> {
    const { proveAtomicRegistrationFixture } = await import(
        './atomic_registration_fixture.js'
    );
    const result = await proveAtomicRegistrationFixture({
        material: bundle.atomicRegistrationFixture,
        chainContext,
        registryAddress,
        cellOperatorAddress,
        circuitPath: circuitTargetPath('device_reg.json'),
        threads: 1,
    });
    if (!Fr.fromString(result.cellCommitment).equals(
        Fr.fromString(bundle.cellCommitment),
    )) {
        throw new Error('address-rebound atomic fixture changed cell commitment');
    }
    return result.proof;
}

/**
 * Plain TS mirror of the GoldenHeavyOpenPackage subset that
 * deployManufacturingChannel(...) needs to materialize the channel's deal
 * terms note. Intentionally narrow so the helper stays callable from scripts
 * that build the package via different routes (e.g. real-receipt-driven
 * builders not yet shipped).
 */
export interface ChannelDeploymentInputs {
    dealId: Fr;
    rulesCid: Fr;
    escrowAmount: Fr;
    maxTransitions: Fr;
    registryRoot: Fr;
    admissionProfileCommitment: Fr;
    deviceBindingCommitment: Fr;
    cellCommitment: Fr;
    availabilityEpochSnapshot: Fr;
    openingAuthorizationHash: Fr;
    dealTermsCommitment: Fr;
    chainContext: Fr;
}

/**
 * Deploy a ManufacturingChannel pinned to the supplied (vk_root,
 * registry, deal_terms_commitment, acceptance_deadline_block).
 *
 * Privacy-v3 / transcript-v4: this helper now ONLY deploys the channel.
 * DealTermsNote + SettlementTicket + SettlementRoutingNote materialization
 * and the Token.transfer_in_private escrow movement all live in the
 * contract's `init_and_deposit(...)` private function, which the caller
 * invokes separately via `initAndDeposit(...)` below. The `cell` /
 * `client` / `escrow_amount` / `max_transitions` arguments dropped under
 * v3 and `token_address` dropped under transcript-v4; all five flow
 * through `init_and_deposit` and (for the four v3 fields plus
 * token_address) end up in the bilateral SettlementRoutingNote.
 *
 * Test fixtures, the full demo, and distributed lifecycle consumers follow
 * the standard "deploy then init_and_deposit" sequence.
 */
export async function deployManufacturingChannel(params: {
    ManufacturingChannelContract: any;
    wallet: any;
    sendOpts: any;
    vkMerkleRoot: Fr;
    challengeWindow: bigint;
    registry: { address: AztecAddress };
    deal: Pick<
        ChannelDeploymentInputs,
        'registryRoot' | 'dealTermsCommitment' | 'chainContext'
    >;
    // Privacy-v3 / transcript-v4: channel-side escrow surface kept-public
    // field set is now just acceptance_deadline_block.
    // acceptanceWindow: blocks-from-deploy until refund_unopened_deal opens.
    //                   Defaults to 250 (~50min on a 12s block).
    // The v3 PublicImmutable token_address pin is gone; supply the token
    // address to `initAndDeposit(...)` instead, where the v4 deal-terms
    // commitment recompute (D1) folds in D4 token-denomination enforcement.
    acceptanceWindow?: bigint;
    sendInteraction?: (interaction: any, sendOpts: any) => Promise<any>;
}): Promise<{
    channel: any;
    channelInstance: any;
    channelSecretKey: Fr;
    txReceipt: any;
    txMetric: ReceiptMetric;
}> {
    const acceptanceWindow = params.acceptanceWindow ?? 250n;

    // Privacy-v3 (carried forward from CP-D3 Stage 2): deploy with explicit
    // public keys derived from a fresh secret so the channel can be a
    // recipient of private UintNotes (the escrow lands at
    // Token.balances.at(channel) via init_and_deposit's nested
    // transfer_in_private). The wallet then registerContracts the instance
    // with the secret key, allowing the simulating PXE to decrypt notes
    // addressed to the channel and find them at finalize time. Canonical
    // "contract as escrow recipient" pattern from
    // e2e_crowdfunding_and_claim.test.ts.
    const channelSecretKey = Fr.random();
    const channelPublicKeys = (await deriveKeys(channelSecretKey)).publicKeys;

    const channelDeployment = params.ManufacturingChannelContract.deploy(
        params.wallet,
        params.vkMerkleRoot as unknown as FieldLike,
        new Fr(params.challengeWindow) as unknown as FieldLike,
        params.deal.registryRoot as unknown as FieldLike,
        params.deal.dealTermsCommitment as unknown as FieldLike,
        params.registry.address,
        params.deal.chainContext as unknown as FieldLike,
        new Fr(acceptanceWindow) as unknown as FieldLike,
        {
            publicKeys: channelPublicKeys,
            // v5 no longer lets getInstance() guess the deployer before send.
            // Pin the same sender already used by the deployment transaction.
            deployer: params.sendOpts.from,
        },
    );
    const channelInstance = await channelDeployment.getInstance();
    await params.wallet.registerContract(
        channelInstance,
        params.ManufacturingChannelContract.artifact,
        channelSecretKey,
    );
    const channelSendOpts = {
        ...params.sendOpts,
        // The constructor initializes private storage that may need the
        // contract's own scope; mirror crowdfunding's deploy invocation.
        additionalScopes: [channelInstance.address],
    };
    const { contract: channel, receipt } = params.sendInteraction === undefined
        ? await channelDeployment.send(channelSendOpts)
        : await params.sendInteraction(channelDeployment, channelSendOpts);

    return {
        channel,
        channelInstance,
        channelSecretKey,
        txReceipt: receipt,
        txMetric: receiptMetric('manufacturing_channel_deploy', receipt),
    };
}

// ============================================================================
// CP-D3 Stage 2: ManufacturingChannel low-level deploy with the channel-as-
// escrow-recipient pattern. Used by tests (accept_and_open.test.ts,
// terminal_release.test.ts) that need to drive the constructor directly with
// custom deal_terms_commitment / registry_root values that don't match the
// shared golden package.
// ============================================================================

/**
 * Deploy a ManufacturingChannel with explicit public keys derived from a
 * fresh secret, then registerContract the instance with the wallet so the
 * simulating PXE can decrypt UintNotes addressed to the channel (escrow
 * recipient pattern).
 *
 * This is the low-level escape hatch for tests that drive the constructor
 * directly. Most callers should use deployManufacturingChannel(...).
 */
export async function deployManufacturingChannelLowLevel(params: {
    ManufacturingChannelContract: any;
    wallet: any;
    sendOpts: any;
    constructorArgs: any[];
}): Promise<{ channel: any; txReceipt: any; txMetric: ReceiptMetric }> {
    const channelSecretKey = Fr.random();
    const channelPublicKeys = (await deriveKeys(channelSecretKey)).publicKeys;

    const deployment = params.ManufacturingChannelContract.deploy(
        params.wallet,
        ...params.constructorArgs,
        {
            publicKeys: channelPublicKeys,
            deployer: params.sendOpts.from,
        },
    );
    const instance = await deployment.getInstance();
    await params.wallet.registerContract(
        instance,
        params.ManufacturingChannelContract.artifact,
        channelSecretKey,
    );
    const { contract: channel, receipt } = await deployment.send({
        ...params.sendOpts,
        additionalScopes: [instance.address],
    });
    return {
        channel,
        txReceipt: receipt,
        txMetric: receiptMetric('manufacturing_channel_deploy_low_level', receipt),
    };
}

// ============================================================================
// CP-D3 Stage 2: TokenContract setup helpers + escrow-deposit helper
// (privacy-first -- all flows are private end to end)
// ============================================================================

/**
 * Deploy a fresh fixture TokenContract and mint `amount` to the client's
 * **private** balance (via mint_to_private). Returns the deployed token.
 *
 * Privacy choice: we mint privately so the client's balance is not
 * publicly readable. depositEscrow then calls Token.transfer_in_private
 * to move from the client's private balance to the channel's private
 * balance. There is no public-balance touch anywhere in the deposit flow.
 *
 * In production the token would already exist (deployed by the OEM or a
 * marketplace operator); the deploy-per-test pattern is purely a fixture
 * convenience so each test starts from a known balance.
 */
export async function deployTokenAndMintToClient(params: {
    wallet: any;
    sendOpts: any;
    admin: AztecAddress;
    client: AztecAddress;
    amount: bigint;
    name?: string;
    symbol?: string;
    decimals?: number;
}): Promise<{
    token: TokenContract;
    txReceipts: {
        tokenDeploy: any;
        tokenMint: any;
    };
    txMetrics: ReceiptMetric[];
}> {
    const name = params.name ?? 'EscrowToken';
    const symbol = params.symbol ?? 'ESC';
    const decimals = params.decimals ?? 18;

    const { contract: token, receipt: tokenDeployReceipt } = await TokenContract.deploy(
        params.wallet,
        params.admin,
        name,
        symbol,
        decimals,
    ).send(params.sendOpts);

    // mint_to_private from the admin (private fn) so the client's private
    // balance ends up holding the escrow amount. depositEscrow's
    // transfer_in_private will then nullify a UintNote at
    // balances.at(client) and mint a successor at balances.at(channel).
    const { receipt: tokenMintReceipt } = await token.methods
        .mint_to_private(params.client, params.amount)
        .send(params.sendOpts);

    return {
        token,
        txReceipts: {
            tokenDeploy: tokenDeployReceipt,
            tokenMint: tokenMintReceipt,
        },
        txMetrics: [
            receiptMetric('escrow_token_deploy', tokenDeployReceipt, {
                token_symbol: symbol,
            }),
            receiptMetric('escrow_token_private_mint', tokenMintReceipt, {
                amount: params.amount.toString(),
                token_symbol: symbol,
            }),
        ],
    };
}

/**
 * Privacy-v3 / Q11 + transcript-v5: drive the channel's merged
 * `init_and_deposit(...)` private function. Replaces the pre-v3 separate
 * `initialize_deal_terms + deposit_escrow` calls (and the Q10 BatchCall
 * bundling helper that wrapped them).
 *
 * In one tx:
 *   - validates caller == client (msg_sender),
 *   - recomputes deal_terms_commitment_v5 and asserts against the channel
 *     pin (D1; folds in D4 -- a wrong token_address arg drives the recompute
 *     away from the pin),
 *   - emits the per-instance MFG_INIT_DOMAIN nullifier (D2 one-shot),
 *   - mints DealTermsNotes (cell + client),
 *   - mints SettlementRoutingNotes (cell with CELL_ROLE, client with CLIENT_ROLE),
 *     each carrying token_address so finalize/cancel/refund can recover
 *     the token contract from private data,
 *   - mints SettlementTickets (cell + client),
 *   - calls Token.transfer_in_private(client, channel, escrow_amount, 0).
 *
 * `escrow_amount`, `max_transitions`, and `token_address` MUST equal the
 * values that were baked into the channel's `deal_terms_commitment` at
 * construction; otherwise the contract's D1 recompute revert fires.
 *
 * The cell + token arguments are supplied here (rather than at deploy) per
 * Privacy-v3 section 6.1 and transcript-v4 §4; the client is implicit
 * (== sendOpts.from / msg_sender).
 */
export async function initAndDeposit(params: {
    wallet: any;
    sendOpts: any;
    channel: any;
    token: TokenContract;
    cell: AztecAddress;
    deal: ChannelDeploymentInputs;
    sendInteraction?: (interaction: any, sendOpts: any) => Promise<any>;
}): Promise<{ txHash: string; receipt: any; txMetric: ReceiptMetric }> {
    // additionalScopes: include the channel address so the simulating PXE
    // can both decrypt the new UintNotes delivered to the channel and read
    // the channel's own private storage -- crowdfunding uses the same
    // pattern in e2e_crowdfunding_and_claim.test.ts when donate's
    // transfer_in_private nests through the contract.
    const interaction = params.channel.methods.init_and_deposit(
            params.deal.dealId as unknown as FieldLike,
            params.deal.rulesCid as unknown as FieldLike,
            params.deal.escrowAmount as unknown as FieldLike,
            params.deal.maxTransitions as unknown as FieldLike,
            params.deal.admissionProfileCommitment as unknown as FieldLike,
            params.deal.deviceBindingCommitment as unknown as FieldLike,
            params.deal.cellCommitment as unknown as FieldLike,
            params.deal.availabilityEpochSnapshot as unknown as FieldLike,
            params.deal.openingAuthorizationHash as unknown as FieldLike,
            params.cell,
            params.token.address,
        );
    const sendOptions = {
        ...params.sendOpts,
        additionalScopes: [params.channel.address],
    };
    const { receipt } = params.sendInteraction === undefined
        ? await interaction.send(sendOptions)
        : await params.sendInteraction(interaction, sendOptions);
    return {
        txHash: receipt.txHash?.toString?.() ?? String(receipt.txHash),
        receipt,
        txMetric: receiptMetric('init_and_deposit', receipt, {
            escrow_amount: params.deal.escrowAmount.toString(),
            token_address: params.token.address.toString(),
        }),
    };
}

/**
 * Inputs for the canonical-open BatchCall. Naming mirrors the heavy-open
 * builder so `runCanonicalOpen({ ...goldenSubset, ...proofArtifacts })` is
 * the natural call site.
 */
export interface CanonicalOpenInputs {
    cellCommitment: Fr;
    availabilityEpochSnapshot: Fr;
    dealTermsCommitment: Fr;
    partialOpenHandle: {
        dealTermsCommitment: Fr;
        cellCommitment: Fr;
        occupiedEpoch: Fr;
    };
    proof: {
        vkAsFields: string[];
        proofAsFields: string[];
        publicInputs: string[];
    };
    vkMerklePath: Fr[];
}

/**
 * BatchCall the canonical open: `occupy_for_open(...)` on the registry then
 * `accept_and_open_channel(...)` on the channel, both inside one Aztec tx so
 * the partial-open handle nullifier links the two calls atomically.
 *
 * After success the channel's status flips UNINITIALIZED -> OPEN and
 * `latest_receipt_hash` is written to receipt_0_hash. The caller is expected
 * to read those back via the channel's view methods.
 */
export async function runCanonicalOpen(params: {
    wallet: any;
    sendOpts: any;
    registry: any;
    channel: any;
    open: CanonicalOpenInputs;
    sendInteraction?: (interaction: any, sendOpts: any) => Promise<any>;
}): Promise<{ txHash: string; receipt: any; txMetric: ReceiptMetric }> {
    const occupyCall = params.registry.methods.occupy_for_open(
        params.open.cellCommitment as unknown as FieldLike,
        params.open.availabilityEpochSnapshot as unknown as FieldLike,
        params.open.dealTermsCommitment as unknown as FieldLike,
    );
    const acceptCall = params.channel.methods.accept_and_open_channel(
        params.open.proof.vkAsFields as unknown as FieldLike[],
        params.open.proof.proofAsFields as unknown as FieldLike[],
        params.open.proof.publicInputs as unknown as FieldLike[],
        params.open.vkMerklePath as unknown as FieldLike[],
        new Fr(VK_LEAF_ACCEPT_AND_OPEN) as unknown as FieldLike,
        {
            deal_terms_commitment: params.open.partialOpenHandle.dealTermsCommitment as unknown as FieldLike,
            cell_commitment: params.open.partialOpenHandle.cellCommitment as unknown as FieldLike,
            occupied_epoch: params.open.partialOpenHandle.occupiedEpoch as unknown as FieldLike,
        },
    );

    const batch = new BatchCall(params.wallet, [occupyCall, acceptCall]);
    const { receipt } = params.sendInteraction === undefined
        ? await batch.send(params.sendOpts)
        : await params.sendInteraction(batch, params.sendOpts);
    return {
        txHash: receipt.txHash?.toString?.() ?? String(receipt.txHash),
        receipt,
        txMetric: receiptMetric('canonical_open_batch', receipt),
    };
}

/**
 * Shared inputs for both the same-tx (BatchCall) and two-tx terminal-release
 * flavours. `ticketRandomness` is operator-supplied per AZTEC_SPEC §16.12 R7
 * (and the scripts expose it as a CLI surface so demos can pin it).
 */
export interface TerminalReleaseInputs {
    proof: {
        vkAsFields: string[];
        proofAsFields: string[];
        publicInputs: string[];
    };
    vkMerklePath: Fr[];
    operator: AztecAddress;
    ticketRandomness: Fr;
    dealTermsCommitment: Fr;
    cellCommitment: Fr;
    occupiedEpoch: Fr;
}

/**
 * Same-tx flavour: BatchCall the channel's `terminal_release(...)` and the
 * registry's `release_after_terminal_receipt(...)` together. The ticket is
 * minted privately inside the same Aztec tx that consumes it via the
 * registry's nested call back into `spend_release_ticket`.
 *
 * This is the headline pattern §16.12 calls out: one tx, OCCUPIED -> AVAILABLE
 * end to end.
 */
export async function runTerminalReleaseBatch(params: {
    wallet: any;
    sendOpts: any;
    channel: any;
    registry: any;
    release: TerminalReleaseInputs;
    sendInteraction?: (interaction: any, sendOpts: any) => Promise<any>;
}): Promise<{ txHash: string; receipt: any; txMetric: ReceiptMetric }> {
    const terminalCall = params.channel.methods.terminal_release(
        params.release.proof.vkAsFields as unknown as FieldLike[],
        params.release.proof.proofAsFields as unknown as FieldLike[],
        params.release.proof.publicInputs as unknown as FieldLike[],
        params.release.vkMerklePath as unknown as FieldLike[],
        new Fr(VK_LEAF_TERMINAL_RELEASE) as unknown as FieldLike,
        params.release.operator,
        params.release.ticketRandomness as unknown as FieldLike,
    );
    const releaseCall = params.registry.methods.release_after_terminal_receipt(
        params.release.dealTermsCommitment as unknown as FieldLike,
        params.release.cellCommitment as unknown as FieldLike,
        params.release.occupiedEpoch as unknown as FieldLike,
        params.release.ticketRandomness as unknown as FieldLike,
        params.channel.address,
    );

    const batch = new BatchCall(params.wallet, [terminalCall, releaseCall]);
    const { receipt } = params.sendInteraction === undefined
        ? await batch.send(params.sendOpts)
        : await params.sendInteraction(batch, params.sendOpts);
    return {
        txHash: receipt.txHash?.toString?.() ?? String(receipt.txHash),
        receipt,
        txMetric: receiptMetric('terminal_release_batch', receipt),
    };
}

/**
 * Two-tx flavour: terminal_release(...) in tx1, then
 * release_after_terminal_receipt(...) in tx2. The ticket lands in the
 * operator's PrivateSet and is consumed by tx2's nested call into the
 * channel's `spend_release_ticket`. Useful when an operator wants to defer
 * the bookkeeping (e.g. batch many releases in tx2) or to validate the
 * pop-from-set path independently of the same-tx atomicity.
 */
export async function runTerminalReleaseTwoTx(params: {
    sendOpts: any;
    channel: any;
    registry: any;
    release: TerminalReleaseInputs;
}): Promise<{
    terminalTxHash: string;
    releaseTxHash: string;
    terminalReceipt: any;
    releaseReceipt: any;
    txMetrics: ReceiptMetric[];
}> {
    const { receipt: terminalReceipt } = await params.channel.methods
        .terminal_release(
            params.release.proof.vkAsFields as unknown as FieldLike[],
            params.release.proof.proofAsFields as unknown as FieldLike[],
            params.release.proof.publicInputs as unknown as FieldLike[],
            params.release.vkMerklePath as unknown as FieldLike[],
            new Fr(VK_LEAF_TERMINAL_RELEASE) as unknown as FieldLike,
            params.release.operator,
            params.release.ticketRandomness as unknown as FieldLike,
        )
        .send(params.sendOpts);

    const { receipt: releaseReceipt } = await params.registry.methods
        .release_after_terminal_receipt(
            params.release.dealTermsCommitment as unknown as FieldLike,
            params.release.cellCommitment as unknown as FieldLike,
            params.release.occupiedEpoch as unknown as FieldLike,
            params.release.ticketRandomness as unknown as FieldLike,
            params.channel.address,
        )
        .send(params.sendOpts);

    return {
        terminalTxHash: terminalReceipt.txHash?.toString?.() ?? String(terminalReceipt.txHash),
        releaseTxHash: releaseReceipt.txHash?.toString?.() ?? String(releaseReceipt.txHash),
        terminalReceipt,
        releaseReceipt,
        txMetrics: [
            receiptMetric('terminal_release', terminalReceipt),
            receiptMetric('release_after_terminal_receipt', releaseReceipt),
        ],
    };
}

/**
 * Mine N blocks on the host Aztec sandbox by submitting throwaway
 * DeviceRegistry deploys. Each deploy lands in a new block, advancing the
 * channel's view of `block_number` past `close_block + challenge_window`.
 *
 * This is the same "deploy a dummy contract to mine a block" technique used
 * by the receipt-only dispute path; centralised here so the full demo and
 * distributed lifecycle share one implementation.
 */
export async function advanceBlocksByDeploy(params: {
    n: number;
    DeviceRegistryContract: any;
    wallet: any;
    sendOpts: any;
    admissionAuthorityKeyHash: Fr;
    deviceRegVkHash: Fr;
    hardwareProfileId?: Fr;
    firmwareProfileId?: Fr;
    attestationProfileId?: Fr;
    verificationPolicyId?: Fr;
    chainContext: Fr;
}): Promise<void> {
    for (let i = 0; i < params.n; i++) {
        await params.DeviceRegistryContract.deploy(
            params.wallet,
            params.admissionAuthorityKeyHash as unknown as FieldLike,
            params.deviceRegVkHash as unknown as FieldLike,
            (params.hardwareProfileId ?? HARDWARE_PROFILE_ID) as unknown as FieldLike,
            (params.firmwareProfileId ?? new Fr(1n)) as unknown as FieldLike,
            (params.attestationProfileId ?? ATTESTATION_PROFILE_ID) as unknown as FieldLike,
            (params.verificationPolicyId ?? VERIFICATION_POLICY_ID) as unknown as FieldLike,
            params.chainContext as unknown as FieldLike,
        ).send(params.sendOpts);
    }
}

export async function readChannelStatus(channel: any, from: AztecAddress): Promise<bigint> {
    const { result } = await channel.methods.get_status().simulate({ from });
    return viewFieldToBigInt(result, 'get_status');
}

export async function readSettledSequence(channel: any, from: AztecAddress): Promise<bigint> {
    const { result } = await channel.methods.get_settled_sequence().simulate({ from });
    return viewFieldToBigInt(result, 'get_settled_sequence');
}

export async function readLatestReceiptHash(channel: any, from: AztecAddress): Promise<Fr> {
    const { result } = await channel.methods.get_latest_receipt_hash().simulate({ from });
    return viewFieldToFr(result, 'get_latest_receipt_hash');
}

export async function readFinalReceiptHash(channel: any, from: AztecAddress): Promise<Fr> {
    const { result } = await channel.methods.get_final_receipt_hash().simulate({ from });
    return viewFieldToFr(result, 'get_final_receipt_hash');
}

export async function readChannelOpenSnapshot(
    channel: any,
    wallet: any,
    from: AztecAddress,
): Promise<{
    status: bigint;
    latestReceiptHash: Fr;
}> {
    const { result: [statusResult, latestResult] } = await new BatchCall(wallet, [
        channel.methods.get_status(),
        channel.methods.get_latest_receipt_hash(),
    ]).simulate({ from });
    return {
        status: viewFieldToBigInt(statusResult.result, 'get_status'),
        latestReceiptHash: viewFieldToFr(latestResult.result, 'get_latest_receipt_hash'),
    };
}

function viewFieldToFr(value: unknown, name: string): Fr {
    return new Fr(viewFieldToBigInt(value, name));
}

function viewFieldToBigInt(value: unknown, name: string): bigint {
    if (value instanceof Fr) {
        return value.toBigInt();
    }
    if (typeof value === 'bigint') {
        return value;
    }
    if (typeof value === 'number') {
        return BigInt(value);
    }
    if (typeof value === 'string') {
        const text = value.trim();
        if (/^0x[0-9a-f]+$/i.test(text)) {
            return Fr.fromString(text).toBigInt();
        }
        if (/^[0-9a-f]{64}$/i.test(text)) {
            return Fr.fromString(`0x${text}`).toBigInt();
        }
        if (/^[0-9]+$/.test(text)) {
            return BigInt(text);
        }
    }
    throw new Error(`${name} returned unsupported field value: ${String(value)}`);
}

/**
 * Lightweight per-phase wall-clock timer for the demo / settlement scripts.
 *
 *   const t = phaseTimer();
 *   t.start('open');      ... await runCanonicalOpen(...);   t.end('open');
 *   t.start('close');     ... await channel.close_channel(); t.end('close');
 *   t.print();
 *   const summary = t.summary();   // { open: 1234, close: 567, ... }
 */
export interface PhaseTimer {
    start(name: string): void;
    end(name: string): number;
    summary(): Record<string, number>;
    print(prefix?: string): void;
}

export function phaseTimer(): PhaseTimer {
    const starts = new Map<string, number>();
    const totals = new Map<string, number>();
    const order: string[] = [];

    return {
        start(name: string) {
            starts.set(name, performance.now());
            if (!order.includes(name)) order.push(name);
        },
        end(name: string) {
            const startedAt = starts.get(name);
            if (startedAt === undefined) {
                throw new Error(`phaseTimer.end: phase "${name}" was never started`);
            }
            const elapsed = performance.now() - startedAt;
            totals.set(name, (totals.get(name) ?? 0) + elapsed);
            starts.delete(name);
            return elapsed;
        },
        summary() {
            const out: Record<string, number> = {};
            for (const k of order) {
                if (totals.has(k)) out[k] = totals.get(k)!;
            }
            return out;
        },
        print(prefix = '  ') {
            const totalMs = Array.from(totals.values()).reduce((a, b) => a + b, 0);
            const nameWidth = Math.max(12, ...order.map(n => n.length));
            for (const k of order) {
                const ms = totals.get(k);
                if (ms === undefined) continue;
                const seconds = (ms / 1000).toFixed(2);
                console.log(`${prefix}${k.padEnd(nameWidth)} ${seconds.padStart(8)} s`);
            }
            console.log(`${prefix}${'TOTAL'.padEnd(nameWidth)} ${(totalMs / 1000).toFixed(2).padStart(8)} s`);
        },
    };
}

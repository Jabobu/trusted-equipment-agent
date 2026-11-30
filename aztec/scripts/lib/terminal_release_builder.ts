// Golden builder for the B4f terminal-release test surface.
//
// AZTEC_SPEC section 16.12 classifies a terminal CMD_CLOSE_JOB receipt as a
// "clean close": command_digest zero, policy_verdict ACCEPT (0), sensor_digest
// zero, post_fk_ok zero, client_cosig zero, signed by the same TA key the
// client attested at accept_and_open time. This builder emits exactly that
// shape against the attested key from buildGoldenHeavyOpenPackage, so the
// resulting proof binds to the accept_and_open's SessionKeyNote and can
// drive the R4/R5 contract assertions on-chain.
//
// Mutation discipline is the same as accept_and_open_builder: spread-override
// the returned object for N-series negatives.

import { Fr } from '@aztec-labs/aztec.js/fields';
import {
    OFF_CLIENT_COSIG,
    OFF_JETSON_SIG,
    bytes32ToField,
    buildMockReceipt,
    fieldToJobIdBytes,
    sha256,
    signReceipt,
    type TerminalReleasePublicInputs,
} from './utils.js';
import type { GoldenHeavyOpenPackage, TestKeypair } from './accept_and_open_builder.js';

export interface GoldenTerminalRelease {
    /** The heavy-open package this release chains from; defines the TA key (C13) and deal id. */
    openGolden: GoldenHeavyOpenPackage;

    /** 334-byte receipt-v2: clean-close shape, signed by openGolden.jetsonEcdsaKey. */
    terminalReceiptBytes: Buffer;
    terminalReceiptHash: Fr;

    /** Sequence installed in bytes[32..36]. Default 1 — immediately follows receipt_0. */
    sequence: number;

    /**
     * prev_receipt_hash carried in bytes[36..68]. Defaults to
     * `sha256(openGolden.receipt0Bytes)` so the release chains directly from
     * the opened baseline (R4 `latest_receipt_hash` path). Negative tests can
     * override this for the mismatch canary.
     */
    prevReceiptBytes32: Buffer;      // 32 B
    prevReceiptHash: Fr;             // bytes32_to_field(prev_receipt_bytes32)

    /** 6-field public-input vector exactly as terminal_release/src/main.nr returns. */
    terminalReleasePublicInputs: TerminalReleasePublicInputs;
}

export interface TerminalReleaseOverrides {
    /**
     * Override the signing keypair. If supplied, T9 (ECDSA verify) still
     * passes; R5 will fail on-chain because the recomputed key hash differs
     * from the SessionKeyNote. Used by the wrong-signer canary.
     */
    signerKey?: TestKeypair;
    sequence?: number;
    /**
     * 32-byte prev_receipt hash to install. Defaults to sha256(openGolden.receipt0Bytes)
     * (chains from open). Pass a fresh 32-byte buffer (e.g. crypto.randomBytes(32))
     * to drive the R4 negative.
     */
    prevReceiptBytes32?: Buffer;
    /**
     * 32-byte signed origin_hash to install. Defaults to sha256(openGolden.receipt0Bytes).
     * Negative tests can override this to produce a proof that verifies but fails
     * R4's open-chain-anchor comparison on-chain.
     */
    originHash?: Buffer;
    /**
     * Policy verdict byte. Default 0 (ACCEPT). Any non-zero value drives the
     * T5 witness-gen revert in the circuit.
     */
    verdict?: number;
    postFkOk?: number;
    /** Non-zero command_digest drives the T4 witness-gen revert. */
    commandDigest?: Buffer;
    /** Non-zero sensor_digest drives the T6 witness-gen revert. */
    sensorDigest?: Buffer;
    /**
     * If set, a non-zero client_cosig is installed after signing so T8 fires.
     * The builder signs *before* setting the cosig so the Jetson signature is
     * still valid over the signable prefix.
     */
    clientCosig?: Buffer;
    /** Timestamp for deterministic golden vectors. */
    timestampMs?: bigint;
}

const FIXED_TIMESTAMP_MS = 1_700_000_500_000n;

export function buildGoldenTerminalReleasePackage(
    openGolden: GoldenHeavyOpenPackage,
    overrides: TerminalReleaseOverrides = {},
): GoldenTerminalRelease {
    const signerKey = overrides.signerKey ?? openGolden.jetsonEcdsaKey;
    const sequence = overrides.sequence ?? 1;

    // Default: chain from the opened baseline. R4 then matches
    // latest_receipt_hash (written at _accept_and_open_public).
    const receipt0Full32 = sha256(openGolden.receipt0Bytes);
    const prevReceiptBytes32 = overrides.prevReceiptBytes32 ?? receipt0Full32;
    if (prevReceiptBytes32.length !== 32) {
        throw new Error(
            `terminal_release builder: prevReceiptBytes32 must be 32 bytes, got ${prevReceiptBytes32.length}`,
        );
    }
    const originHash = overrides.originHash ?? receipt0Full32;
    if (originHash.length !== 32) {
        throw new Error(
            `terminal_release builder: originHash must be 32 bytes, got ${originHash.length}`,
        );
    }

    const jobId = fieldToJobIdBytes(openGolden.dealId);

    const terminalReceiptBytes = buildMockReceipt({
        jobId,
        sequence,
        prevHash: prevReceiptBytes32,
        originHash,
        commandDigest: overrides.commandDigest ?? Buffer.alloc(32, 0),      // T4
        verdict: overrides.verdict ?? 0,                                    // T5 (ACCEPT)
        sensorDigest: overrides.sensorDigest ?? Buffer.alloc(32, 0),        // T6
        postFkOk: overrides.postFkOk ?? 0,                                  // T7
        timestampMs: overrides.timestampMs ?? FIXED_TIMESTAMP_MS,
    });

    // Sign over the signable prefix before stamping client_cosig, so the
    // jetson signature is still valid even when the negative test forces a
    // non-zero cosig to drive T8.
    const jetsonSig = signReceipt(terminalReceiptBytes, signerKey.privateKey);
    jetsonSig.copy(terminalReceiptBytes, OFF_JETSON_SIG);

    if (overrides.clientCosig !== undefined) {
        if (overrides.clientCosig.length !== 64) {
            throw new Error(
                `terminal_release builder: clientCosig must be 64 bytes, got ${overrides.clientCosig.length}`,
            );
        }
        overrides.clientCosig.copy(terminalReceiptBytes, OFF_CLIENT_COSIG);
    }
    // Otherwise cosig stays zeroed by buildMockReceipt (T8 happy path).

    const terminalReceiptHash = bytes32ToField(sha256(terminalReceiptBytes));
    const prevReceiptHash = bytes32ToField(prevReceiptBytes32);
    const openChainAnchor = bytes32ToField(originHash);

    const terminalReleasePublicInputs: TerminalReleasePublicInputs = {
        terminalReceiptHash,
        dealId: openGolden.dealId,
        sequence: new Fr(BigInt(sequence)),
        prevReceiptHash,
        sessionReceiptKeyHash: bytes32ToField(
            sha256(Buffer.concat([signerKey.pubkeyX, signerKey.pubkeyY])),
        ),
        openChainAnchor,
    };

    return {
        openGolden,
        terminalReceiptBytes,
        terminalReceiptHash,
        sequence,
        prevReceiptBytes32,
        prevReceiptHash,
        terminalReleasePublicInputs,
    };
}

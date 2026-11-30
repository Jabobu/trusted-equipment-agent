// Signature-mutation helpers for §16.15 single-mutation negative tests.
//
// The circuits enforce ECDSA P-256 low-s normalization (see
// receipt_lib::ecdsa_low_s::assert_low_s) by asserting `s <= n/2`. The
// production signers (signReceipt / cosignReceipt / signOpeningAuthorization)
// always emit low-s-normalized signatures, so the only way to reach the
// `assert_low_s` failure path in a test is to *invert* the normalization on a
// known-good signature. `makeHighSSignature` does exactly that: it flips the
// `s` half to `n - s`, producing a still-mathematically-valid ECDSA signature
// (the same (r, s_low) and (r, n - s_low) verify equivalently in textbook
// ECDSA) but which the circuit must reject as malleable.
//
// secp256r1 curve order (matches receipt_lib::ecdsa_low_s::SECP256R1_HALF_N_*):
//   n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

const SECP256R1_ORDER = BigInt(
    '0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',
);

/**
 * Convert a low-s signature into its high-s twin: (r, s) -> (r, n - s).
 *
 * Both forms verify under standard ECDSA, but circuits that call
 * `assert_low_s` (B9 C20, B4f T9) reject the high-s form. Used by the
 * §16.15.4 N4b canary and the B4f T9 high-s canary.
 */
export function makeHighSSignature(sig: Buffer): Buffer {
    if (sig.length !== 64) {
        throw new Error(
            `makeHighSSignature: expected 64-byte signature, got ${sig.length}`,
        );
    }
    const r = sig.subarray(0, 32);
    const sBytes = sig.subarray(32, 64);
    const s = BigInt('0x' + sBytes.toString('hex'));
    const sHigh = SECP256R1_ORDER - s;
    const out = Buffer.alloc(64);
    r.copy(out, 0);
    Buffer.from(sHigh.toString(16).padStart(64, '0'), 'hex').copy(out, 32);
    return out;
}

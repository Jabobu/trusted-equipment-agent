// ECDSA secp256r1 low-s enforcement.
//
// Per AZTEC_SPEC section 16.14.2 C20, the heavy-open circuit must reject any ECDSA
// P-256 signature whose `s` component lies above n/2, where n is the
// secp256r1 curve order. Without this check, the same message admits two
// valid (r, s) pairs and an attacker could replay the partner signature.
//
// secp256r1 curve order n =
//   0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
// (n - 1) / 2 =
//   0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8
// Split into two 16-byte big-endian halves so the comparison can use
// native u128 arithmetic instead of pulling in a big-int library.

pub global SECP256R1_HALF_N_HIGH: u128 = 0x7FFFFFFF800000007FFFFFFFFFFFFFFF;
pub global SECP256R1_HALF_N_LOW:  u128 = 0xDE737D56D38BCF4279DCE5617E3192A8;

pub fn assert_low_s(signature: [u8; 64]) {
    // s lives in signature[32..64], big-endian.
    let mut s_high: u128 = 0;
    let mut s_low:  u128 = 0;
    for i in 0..16 {
        s_high = (s_high << 8) | (signature[32 + i] as u128);
        s_low  = (s_low  << 8) | (signature[48 + i] as u128);
    }
    let high_lt = s_high <  SECP256R1_HALF_N_HIGH;
    let high_eq = s_high == SECP256R1_HALF_N_HIGH;
    let low_le  = s_low  <= SECP256R1_HALF_N_LOW;
    assert(high_lt | (high_eq & low_le), "C20: opening_auth s > n/2 (low-s violated)");
}

// -----------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------

// Build a 64-byte signature whose s half equals the supplied 32 big-endian
// bytes. r is left zero; assert_low_s ignores r.
fn sig_with_s(s_bytes: [u8; 32]) -> [u8; 64] {
    let mut sig: [u8; 64] = [0; 64];
    for i in 0..32 {
        sig[32 + i] = s_bytes[i];
    }
    sig
}

// (n - 1) / 2 in 32 big-endian bytes.
fn half_n_bytes() -> [u8; 32] {
    [
        0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00,
        0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42,
        0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
    ]
}

#[test]
fn low_s_at_boundary_passes() {
    // s == (n - 1) / 2 must be accepted.
    let sig = sig_with_s(half_n_bytes());
    assert_low_s(sig);
}

#[test]
fn low_s_below_boundary_passes() {
    // s == (n - 1) / 2 - 1 must be accepted.
    let mut s = half_n_bytes();
    s[31] -= 1;
    let sig = sig_with_s(s);
    assert_low_s(sig);
}

#[test(should_fail_with = "C20: opening_auth s > n/2 (low-s violated)")]
fn low_s_above_boundary_traps() {
    // s == (n - 1) / 2 + 1 must be rejected.
    let mut s = half_n_bytes();
    s[31] += 1;
    let sig = sig_with_s(s);
    assert_low_s(sig);
}

// SHA-256 of a fixed-size byte array, using std::hash::sha256_compression

use std::hash::sha256_compression;

// SHA-256 initial hash values (FIPS 180-4 section 5.3.3)
global SHA256_INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

// SHA-256 hash of a fixed-size byte array.
// Implements FIPS 180-4: padding + message schedule + compression.
pub fn sha256<let N: u32>(input: [u8; N]) -> [u8; 32] {
    // Total message length in bits
    let msg_bits: u64 = N as u64 * 8;

    // Padded length: message + 1 byte (0x80) + padding zeros + 8 bytes (length)
    // Must be a multiple of 64 bytes (512 bits)
    let padded_len: u32 = ((N + 1 + 8 + 63) / 64) * 64;
    let num_blocks: u32 = padded_len / 64;

    // Build padded message. The padded buffer is derived from N, not a fixed
    // ceiling.
    let mut padded: [u8; ((N + 72) / 64) * 64] = [0; ((N + 72) / 64) * 64];
    // Copy input
    for i in 0..N {
        padded[i] = input[i];
    }
    // Append 0x80
    padded[N] = 0x80;
    // Zeros are already there from initialization
    // Append length as big-endian u64 in the last 8 bytes of the padded message
    let len_offset = padded_len - 8;
    for i in 0..8 {
        padded[len_offset + i] = ((msg_bits >> ((7 - i) as u64 * 8)) & 0xff) as u8;
    }

    // Process each 64-byte block
    let mut state = SHA256_INIT;
    for block_idx in 0..num_blocks {
        let block_start = block_idx * 64;
        // Pack 64 bytes into 16 u32s (big-endian)
        let mut block: [u32; 16] = [0; 16];
        for w in 0..16 {
            let byte_off = block_start + w * 4;
            block[w] = (padded[byte_off] as u32 << 24)
                | (padded[byte_off + 1] as u32 << 16)
                | (padded[byte_off + 2] as u32 << 8)
                | (padded[byte_off + 3] as u32);
        }
        state = sha256_compression(block, state);
    }

    // Convert state to bytes (big-endian)
    let mut result: [u8; 32] = [0; 32];
    for i in 0..8 {
        result[i * 4] = ((state[i] >> 24) & 0xff) as u8;
        result[i * 4 + 1] = ((state[i] >> 16) & 0xff) as u8;
        result[i * 4 + 2] = ((state[i] >> 8) & 0xff) as u8;
        result[i * 4 + 3] = (state[i] & 0xff) as u8;
    }
    result
}

// -----------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------

#[test]
fn test_sha256_empty() {
    // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    let input: [u8; 0] = [];
    let hash = sha256(input);
    assert(hash[0] == 0xe3);
    assert(hash[1] == 0xb0);
    assert(hash[2] == 0xc4);
    assert(hash[3] == 0x42);
    assert(hash[31] == 0x55);
}

#[test]
fn test_sha256_abc() {
    // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    let input: [u8; 3] = [0x61, 0x62, 0x63]; // "abc"
    let hash = sha256(input);
    assert(hash[0] == 0xba);
    assert(hash[1] == 0x78);
    assert(hash[2] == 0x16);
    assert(hash[3] == 0xbf);
    assert(hash[31] == 0xad);
}

// Receipt wire format constants and extraction helpers
use crate::sha256::sha256;
//
// Receipt wire format v2 (334 bytes, from runtime/cell/tee/ta/include/receipt.h):
//   Offset  Size  Field
//     0      32   job_id
//    32       4   sequence (LE u32)
//    36      32   prev_hash
//    68      32   command_digest
//   100       1   policy_verdict
//   101      32   sensor_digest
//   133       1   post_fk_ok
//   134       8   timestamp_ms (LE u64)
//   142      32   receipt_domain = SHA256("JETSON_MFG_RECEIPT_V2")
//   174      32   origin_hash (receipt0 hash; zero for receipt0)
//   206      64   jetson_sig (ECDSA r||s)
//   270      64   client_cosig
//   334 total
//
// Signable portion: bytes 0-205 (RECEIPT_SIGNABLE_SIZE = 206)

// -----------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------

pub global RECEIPT_SIZE: u32 = 334;
pub global SIGNABLE_SIZE: u32 = 206;

// Receipt field offsets
pub global OFF_JOB_ID: u32 = 0;
pub global OFF_SEQUENCE: u32 = 32;
pub global OFF_PREV_HASH: u32 = 36;
pub global OFF_CMD_DIGEST: u32 = 68;
pub global OFF_VERDICT: u32 = 100;
pub global OFF_SENSOR_DIGEST: u32 = 101;
pub global OFF_POST_FK: u32 = 133;
pub global OFF_TIMESTAMP: u32 = 134;
pub global OFF_RECEIPT_DOMAIN: u32 = 142;
pub global OFF_ORIGIN_HASH: u32 = 174;
pub global OFF_JETSON_SIG: u32 = 206;
pub global OFF_CLIENT_COSIG: u32 = 270;

pub global RECEIPT_V2_DOMAIN: [u8; 32] = [
    0x1b, 0x1f, 0x26, 0xb3, 0x93, 0x1f, 0x55, 0xcb,
    0xf1, 0xe5, 0x6f, 0x11, 0x1f, 0x6f, 0x7d, 0x28,
    0x45, 0xc5, 0x2e, 0x47, 0x6d, 0xc9, 0x0d, 0x06,
    0x1e, 0xa3, 0x17, 0x1d, 0x16, 0x0b, 0xea, 0x8a,
];

// P0b per-session settlement key commitments. Must match
// scripts/lib/utils.ts byte-for-byte.
pub global CLIENT_AUTH_KEY_DOMAIN: [u8; 29] = [
    0x4a, 0x45, 0x54, 0x53, 0x4f, 0x4e, 0x5f, 0x4d,
    0x46, 0x47, 0x5f, 0x43, 0x4c, 0x49, 0x45, 0x4e,
    0x54, 0x5f, 0x41, 0x55, 0x54, 0x48, 0x5f, 0x4b,
    0x45, 0x59, 0x5f, 0x56, 0x31,
];
pub global RECEIPT_KEY_DOMAIN: [u8; 25] = [
    0x4a, 0x45, 0x54, 0x53, 0x4f, 0x4e, 0x5f, 0x4d,
    0x46, 0x47, 0x5f, 0x52, 0x45, 0x43, 0x45, 0x49,
    0x50, 0x54, 0x5f, 0x4b, 0x45, 0x59, 0x5f, 0x56,
    0x31,
];

// -----------------------------------------------------------------------
// Extraction helpers
// -----------------------------------------------------------------------

pub fn extract_bytes_32(receipt: [u8; RECEIPT_SIZE], offset: u32) -> [u8; 32] {
    let mut out: [u8; 32] = [0; 32];
    for i in 0..32 {
        out[i] = receipt[offset + i];
    }
    out
}

pub fn extract_bytes_64(receipt: [u8; RECEIPT_SIZE], offset: u32) -> [u8; 64] {
    let mut out: [u8; 64] = [0; 64];
    for i in 0..64 {
        out[i] = receipt[offset + i];
    }
    out
}

pub fn extract_signable(receipt: [u8; RECEIPT_SIZE]) -> [u8; SIGNABLE_SIZE] {
    let mut out: [u8; SIGNABLE_SIZE] = [0; SIGNABLE_SIZE];
    for i in 0..SIGNABLE_SIZE {
        out[i] = receipt[i];
    }
    out
}

pub fn assert_receipt_v2_domain(receipt: [u8; RECEIPT_SIZE]) {
    let domain = extract_bytes_32(receipt, OFF_RECEIPT_DOMAIN);
    assert(domain == RECEIPT_V2_DOMAIN, "receipt-v2 domain mismatch");
}

pub fn extract_origin_hash(receipt: [u8; RECEIPT_SIZE]) -> [u8; 32] {
    extract_bytes_32(receipt, OFF_ORIGIN_HASH)
}

pub fn assert_origin_zero(receipt: [u8; RECEIPT_SIZE]) {
    let origin_hash = extract_origin_hash(receipt);
    for i in 0..32 {
        assert(origin_hash[i] == 0, "receipt-v2 origin must be zero");
    }
}

pub fn assert_origin_nonzero(receipt: [u8; RECEIPT_SIZE]) {
    let origin_hash = extract_origin_hash(receipt);
    let mut is_nonzero = false;
    for i in 0..32 {
        if origin_hash[i] != 0 {
            is_nonzero = true;
        }
    }
    assert(is_nonzero, "receipt-v2 origin must be nonzero");
}

// Extract LE u32 from receipt bytes
pub fn extract_u32_le(receipt: [u8; RECEIPT_SIZE], offset: u32) -> u32 {
    (receipt[offset] as u32)
        | ((receipt[offset + 1] as u32) << 8)
        | ((receipt[offset + 2] as u32) << 16)
        | ((receipt[offset + 3] as u32) << 24)
}

// Convert a 32-byte hash to a Field using BN254 reduction.
pub fn bytes32_to_field(bytes: [u8; 32]) -> Field {
    let mut result: Field = 0;
    for i in 0..32 {
        result = result * 256 + bytes[i] as Field;
    }
    result
}

// Convert a 32-byte job_id to a Field (same BN254 reduction).
pub fn job_id_to_field(receipt: [u8; RECEIPT_SIZE]) -> Field {
    let job_id = extract_bytes_32(receipt, OFF_JOB_ID);
    bytes32_to_field(job_id)
}

pub fn compute_client_authorization_key_commitment(
    session_id_bytes: [u8; 32],
    client_pubkey_x: [u8; 32],
    client_pubkey_y: [u8; 32],
) -> Field {
    let mut input: [u8; 125] = [0; 125];
    for i in 0..29 {
        input[i] = CLIENT_AUTH_KEY_DOMAIN[i];
    }
    for i in 0..32 {
        input[29 + i] = session_id_bytes[i];
        input[61 + i] = client_pubkey_x[i];
        input[93 + i] = client_pubkey_y[i];
    }
    bytes32_to_field(sha256(input))
}

pub fn compute_session_receipt_key_commitment(
    session_id_bytes: [u8; 32],
    session_receipt_key_hash_bytes: [u8; 32],
) -> Field {
    let mut input: [u8; 89] = [0; 89];
    for i in 0..25 {
        input[i] = RECEIPT_KEY_DOMAIN[i];
    }
    for i in 0..32 {
        input[25 + i] = session_id_bytes[i];
        input[57 + i] = session_receipt_key_hash_bytes[i];
    }
    bytes32_to_field(sha256(input))
}

// -----------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------

#[test]
fn test_bytes32_to_field_roundtrip() {
    let mut bytes: [u8; 32] = [0; 32];
    bytes[0] = 0x01;
    bytes[30] = 0xff;
    bytes[31] = 0xab;
    let f = bytes32_to_field(bytes);
    assert(f != 0);
}

#[test]
fn test_extract_u32_le() {
    let mut receipt: [u8; RECEIPT_SIZE] = [0; RECEIPT_SIZE];
    // Write sequence = 42 at offset 32 (little-endian)
    receipt[32] = 42;
    receipt[33] = 0;
    receipt[34] = 0;
    receipt[35] = 0;
    let seq = extract_u32_le(receipt, OFF_SEQUENCE);
    assert(seq == 42);
}

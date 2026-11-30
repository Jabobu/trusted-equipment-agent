use crate::ecdsa_low_s::assert_low_s;
use crate::receipt::bytes32_to_field;
use crate::sha256::sha256;
use std::ecdsa_secp256r1;

pub global CELL_COMMITMENT_STATEMENT_SIZE: u32 = 266;
pub global CELL_COMMITMENT_SIGNATURE_SIZE: u32 = 64;
pub global CELL_COMMITMENT_PURPOSE_REGISTRATION: u8 = 1;
pub global CELL_COMMITMENT_PURPOSE_OPENING: u8 = 2;

global STATEMENT_BODY_OFFSET: u32 = 26;
global BODY_OFFSET_PURPOSE: u32 = 0;
global BODY_OFFSET_CHAIN_CONTEXT: u32 = 8;
global BODY_OFFSET_REGISTRY_ADDRESS: u32 = 40;
global BODY_OFFSET_REGISTERED_CELL_LEAF: u32 = 72;
global BODY_OFFSET_CELL_COMMITMENT: u32 = 104;
global BODY_OFFSET_COMMITMENT_EPOCH: u32 = 136;
global BODY_OFFSET_CHALLENGE: u32 = 144;
global BODY_OFFSET_RECEIPT_KEY_HASH: u32 = 176;
global BODY_OFFSET_POLICY_CONTEXT: u32 = 208;

global STATEMENT_DOMAIN: [u8; 22] = [
    0x4d, 0x46, 0x47, 0x5f, 0x43, 0x45, 0x4c, 0x4c,
    0x5f, 0x43, 0x4f, 0x4d, 0x4d, 0x49, 0x54, 0x4d,
    0x45, 0x4e, 0x54, 0x5f, 0x56, 0x32,
];
global REGISTRATION_CHALLENGE_DOMAIN: [u8; 22] = [
    0x4d, 0x46, 0x47, 0x5f, 0x43, 0x45, 0x4c, 0x4c,
    0x5f, 0x43, 0x4f, 0x4d, 0x4d, 0x49, 0x54, 0x5f,
    0x52, 0x45, 0x47, 0x5f, 0x56, 0x32,
];
global OPENING_CHALLENGE_DOMAIN: [u8; 23] = [
    0x4d, 0x46, 0x47, 0x5f, 0x43, 0x45, 0x4c, 0x4c,
    0x5f, 0x43, 0x4f, 0x4d, 0x4d, 0x49, 0x54, 0x5f,
    0x4f, 0x50, 0x45, 0x4e, 0x5f, 0x56, 0x32,
];
global REGISTRATION_ATTESTATION_DOMAIN: [u8; 31] = [
    0x4d, 0x46, 0x47, 0x5f, 0x52, 0x45, 0x47, 0x49,
    0x53, 0x54, 0x52, 0x41, 0x54, 0x49, 0x4f, 0x4e,
    0x5f, 0x41, 0x54, 0x54, 0x45, 0x53, 0x54, 0x41,
    0x54, 0x49, 0x4f, 0x4e, 0x5f, 0x56, 0x31,
];
global OPENING_ATTESTATION_DOMAIN: [u8; 26] = [
    0x4d, 0x46, 0x47, 0x5f, 0x4f, 0x50, 0x45, 0x4e,
    0x49, 0x4e, 0x47, 0x5f, 0x41, 0x54, 0x54, 0x45,
    0x53, 0x54, 0x41, 0x54, 0x49, 0x4f, 0x4e, 0x5f,
    0x56, 0x31,
];

pub struct ParsedCellCommitmentStatement {
    pub purpose: u8,
    pub chain_context: Field,
    pub registry_address: Field,
    pub registered_cell_leaf: Field,
    pub cell_commitment: Field,
    pub commitment_epoch: u64,
    pub challenge: [u8; 32],
    pub receipt_public_key_hash: [u8; 32],
    pub policy_context: Field,
}

fn extract32(statement: [u8; CELL_COMMITMENT_STATEMENT_SIZE], offset: u32) -> [u8; 32] {
    let mut out: [u8; 32] = [0; 32];
    for i in 0..32 {
        out[i] = statement[offset + i];
    }
    out
}

fn canonical_field(bytes: [u8; 32]) -> Field {
    let value = bytes32_to_field(bytes);
    let encoded: [u8; 32] = value.to_be_bytes();
    for i in 0..32 {
        assert(encoded[i] == bytes[i], "commitment statement field not canonical");
    }
    value
}

fn extract_u64_be(statement: [u8; CELL_COMMITMENT_STATEMENT_SIZE], offset: u32) -> u64 {
    let mut value: u64 = 0;
    for i in 0..8 {
        value = value * 256 + statement[offset + i] as u64;
    }
    value
}

pub fn registration_commitment_challenge(
    registration_context_hash: [u8; 32],
) -> [u8; 32] {
    let mut input: [u8; 54] = [0; 54];
    for i in 0..22 {
        input[i] = REGISTRATION_CHALLENGE_DOMAIN[i];
    }
    for i in 0..32 {
        input[22 + i] = registration_context_hash[i];
    }
    sha256(input)
}

pub fn opening_commitment_challenge(
    opening_request_hash: [u8; 32],
    availability_epoch_snapshot: Field,
) -> [u8; 32] {
    let mut input: [u8; 87] = [0; 87];
    for i in 0..23 {
        input[i] = OPENING_CHALLENGE_DOMAIN[i];
    }
    for i in 0..32 {
        input[23 + i] = opening_request_hash[i];
    }
    let epoch_be: [u8; 32] = availability_epoch_snapshot.to_be_bytes();
    for i in 0..32 {
        input[55 + i] = epoch_be[i];
    }
    sha256(input)
}

pub fn registration_platform_challenge(
    registration_context_hash: [u8; 32],
    statement: [u8; CELL_COMMITMENT_STATEMENT_SIZE],
) -> [u8; 32] {
    let statement_hash = sha256(statement);
    let mut input: [u8; 95] = [0; 95];
    for i in 0..31 {
        input[i] = REGISTRATION_ATTESTATION_DOMAIN[i];
    }
    for i in 0..32 {
        input[31 + i] = registration_context_hash[i];
        input[63 + i] = statement_hash[i];
    }
    sha256(input)
}

pub fn opening_platform_challenge(
    opening_request_hash: [u8; 32],
    statement: [u8; CELL_COMMITMENT_STATEMENT_SIZE],
) -> [u8; 32] {
    let statement_hash = sha256(statement);
    let mut input: [u8; 90] = [0; 90];
    for i in 0..26 {
        input[i] = OPENING_ATTESTATION_DOMAIN[i];
    }
    for i in 0..32 {
        input[26 + i] = opening_request_hash[i];
        input[58 + i] = statement_hash[i];
    }
    sha256(input)
}

pub fn parse_and_verify(
    statement: [u8; CELL_COMMITMENT_STATEMENT_SIZE],
    signature: [u8; CELL_COMMITMENT_SIGNATURE_SIZE],
    pubkey_x: [u8; 32],
    pubkey_y: [u8; 32],
    expected_purpose: u8,
) -> ParsedCellCommitmentStatement {
    for i in 0..22 {
        assert(statement[i] == STATEMENT_DOMAIN[i], "commitment statement domain mismatch");
    }
    assert(
        (statement[22] == 0) & (statement[23] == 2),
        "commitment statement version mismatch",
    );
    assert(
        (statement[24] == 0) & (statement[25] == 240),
        "commitment statement body length mismatch",
    );
    let purpose = statement[STATEMENT_BODY_OFFSET + BODY_OFFSET_PURPOSE];
    assert(purpose == expected_purpose, "commitment statement purpose mismatch");
    assert(
        (purpose == CELL_COMMITMENT_PURPOSE_REGISTRATION) |
        (purpose == CELL_COMMITMENT_PURPOSE_OPENING),
        "unsupported commitment statement purpose",
    );
    for i in 1..8 {
        assert(
            statement[STATEMENT_BODY_OFFSET + i] == 0,
            "commitment statement reserved bytes nonzero",
        );
    }

    let commitment_epoch = extract_u64_be(
        statement,
        STATEMENT_BODY_OFFSET + BODY_OFFSET_COMMITMENT_EPOCH,
    );
    assert(commitment_epoch != 0, "commitment statement epoch is zero");

    let digest = sha256(statement);
    assert(
        ecdsa_secp256r1::verify_signature(pubkey_x, pubkey_y, signature, digest),
        "commitment statement signature verification failed",
    );
    assert_low_s(signature);

    ParsedCellCommitmentStatement {
        purpose,
        chain_context: canonical_field(extract32(
            statement,
            STATEMENT_BODY_OFFSET + BODY_OFFSET_CHAIN_CONTEXT,
        )),
        registry_address: canonical_field(extract32(
            statement,
            STATEMENT_BODY_OFFSET + BODY_OFFSET_REGISTRY_ADDRESS,
        )),
        registered_cell_leaf: canonical_field(extract32(
            statement,
            STATEMENT_BODY_OFFSET + BODY_OFFSET_REGISTERED_CELL_LEAF,
        )),
        cell_commitment: canonical_field(extract32(
            statement,
            STATEMENT_BODY_OFFSET + BODY_OFFSET_CELL_COMMITMENT,
        )),
        commitment_epoch,
        challenge: extract32(statement, STATEMENT_BODY_OFFSET + BODY_OFFSET_CHALLENGE),
        receipt_public_key_hash: extract32(
            statement,
            STATEMENT_BODY_OFFSET + BODY_OFFSET_RECEIPT_KEY_HASH,
        ),
        policy_context: canonical_field(extract32(
            statement,
            STATEMENT_BODY_OFFSET + BODY_OFFSET_POLICY_CONTEXT,
        )),
    }
}

#[test(should_fail_with = "commitment statement field not canonical")]
fn canonical_field_rejects_modulus() {
    let modulus: [u8; 32] = [
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29,
        0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
        0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91,
        0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
    ];
    let _ = canonical_field(modulus);
}

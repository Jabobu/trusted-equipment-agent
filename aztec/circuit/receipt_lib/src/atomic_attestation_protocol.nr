// Frozen Task 23B.2 opening request and authorization wire formats.

use crate::receipt::bytes32_to_field;
use crate::sha256::sha256;

pub global OPENING_REQUEST_SIZE: u32 = 256;
pub global OPENING_AUTHORIZATION_SIZE: u32 = 356;

global OPENING_REQUEST_DOMAIN: [u8; 22] = [
    0x4d, 0x46, 0x47, 0x5f, 0x4f, 0x50, 0x45, 0x4e,
    0x49, 0x4e, 0x47, 0x5f, 0x52, 0x45, 0x51, 0x55,
    0x45, 0x53, 0x54, 0x5f, 0x56, 0x31,
];
global OPENING_AUTHORIZATION_DOMAIN: [u8; 28] = [
    0x4d, 0x46, 0x47, 0x5f, 0x4f, 0x50, 0x45, 0x4e,
    0x49, 0x4e, 0x47, 0x5f, 0x41, 0x55, 0x54, 0x48,
    0x4f, 0x52, 0x49, 0x5a, 0x41, 0x54, 0x49, 0x4f,
    0x4e, 0x5f, 0x56, 0x31,
];

pub struct ParsedOpeningRequestV1 {
    pub deal_id: Field,
    pub chain_context: Field,
    pub registry_address: Field,
    pub registry_root: Field,
    pub registered_cell_leaf: Field,
    pub client_pubkey_x: [u8; 32],
    pub client_pubkey_y: [u8; 32],
}

fn extract32(input: [u8; OPENING_REQUEST_SIZE], offset: u32) -> [u8; 32] {
    let mut out: [u8; 32] = [0; 32];
    for i in 0..32 {
        out[i] = input[offset + i];
    }
    out
}

fn canonical_field(bytes: [u8; 32]) -> Field {
    let value = bytes32_to_field(bytes);
    assert(value.to_be_bytes() == bytes, "opening request field is not canonical");
    value
}

pub fn parse_opening_request_v1(
    request: [u8; OPENING_REQUEST_SIZE],
) -> ParsedOpeningRequestV1 {
    for i in 0..22 {
        assert(request[i] == OPENING_REQUEST_DOMAIN[i], "opening request domain mismatch");
    }
    assert(
        (request[22] == 0) & (request[23] == 1),
        "opening request version mismatch",
    );
    assert(
        (request[24] == 0) & (request[25] == 0) &
        (request[26] == 1) & (request[27] == 0),
        "opening request length mismatch",
    );
    for i in 28..32 {
        assert(request[i] == 0, "opening request reserved bytes nonzero");
    }

    let deal_id = canonical_field(extract32(request, 32));
    assert(deal_id != 0, "opening request deal ID is zero");
    ParsedOpeningRequestV1 {
        deal_id,
        chain_context: canonical_field(extract32(request, 64)),
        registry_address: canonical_field(extract32(request, 96)),
        registry_root: canonical_field(extract32(request, 128)),
        registered_cell_leaf: canonical_field(extract32(request, 160)),
        client_pubkey_x: extract32(request, 192),
        client_pubkey_y: extract32(request, 224),
    }
}

pub fn opening_request_hash(
    request: [u8; OPENING_REQUEST_SIZE],
) -> [u8; 32] {
    let _ = parse_opening_request_v1(request);
    sha256(request)
}

pub fn opening_authorization_digest_v1(
    deal_id: Field,
    registry_root: Field,
    admission_profile_commitment: Field,
    device_binding_commitment: Field,
    cell_commitment: Field,
    availability_epoch_snapshot: Field,
    session_receipt_key_hash: [u8; 32],
    opening_request_hash: [u8; 32],
    opening_statement_hash: [u8; 32],
    platform_evidence_hash: [u8; 32],
) -> [u8; 32] {
    assert(deal_id != 0, "opening authorization deal ID is zero");
    let mut authorization: [u8; OPENING_AUTHORIZATION_SIZE] =
        [0; OPENING_AUTHORIZATION_SIZE];
    for i in 0..28 {
        authorization[i] = OPENING_AUTHORIZATION_DOMAIN[i];
    }
    authorization[28] = 0;
    authorization[29] = 1;
    authorization[30] = 0;
    authorization[31] = 0;
    authorization[32] = 1;
    authorization[33] = 100;

    let fields: [Field; 6] = [
        deal_id,
        registry_root,
        admission_profile_commitment,
        device_binding_commitment,
        cell_commitment,
        availability_epoch_snapshot,
    ];
    for field_index in 0..6 {
        let encoded: [u8; 32] = fields[field_index].to_be_bytes();
        for byte_index in 0..32 {
            authorization[36 + field_index * 32 + byte_index] = encoded[byte_index];
        }
    }
    let hashes: [[u8; 32]; 4] = [
        session_receipt_key_hash,
        opening_request_hash,
        opening_statement_hash,
        platform_evidence_hash,
    ];
    for hash_index in 0..4 {
        for byte_index in 0..32 {
            authorization[228 + hash_index * 32 + byte_index] =
                hashes[hash_index][byte_index];
        }
    }
    sha256(authorization)
}
